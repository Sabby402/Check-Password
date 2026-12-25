import re
import hashlib
import urllib.request
import urllib.error
import json

# ------------------------------------------------------------------
# 1. Core strength analyzer (same logic as before, condensed)
# ------------------------------------------------------------------
def check_password_strength(password):
    score = 0
    feedback = []

    length = len(password)
    if length < 8:
        feedback.append("❌ Too short (min 8)")
    elif length < 12:
        score += 1
        feedback.append("⚠️  Acceptable length (12+ better)")
    else:
        score += 2
        feedback.append("✅ Good length")

    checks = {
        "lowercase": bool(re.search(r'[a-z]', password)),
        "uppercase": bool(re.search(r'[A-Z]', password)),
        "digit":     bool(re.search(r'[0-9]', password)),
        "special":   bool(re.search(r'[^A-Za-z0-9]', password)),
    }
    weights = {"lowercase": 1, "uppercase": 1, "digit": 1, "special": 2}
    for k, ok in checks.items():
        if ok:
            score += weights[k]
            feedback.append(f"✅ Contains {k}")
        else:
            feedback.append(f"❌ Missing {k}")

    common = {"password","123456","12345678","qwerty","abc123","monkey",
              "letmein","dragon","111111","baseball","iloveyou","admin"}
    if password.lower() in common:
        score = 0
        feedback.append("❌ Very common password")

    if re.search(r'(.)\1{2,}', password):
        score -= 1
        feedback.append("⚠️  Repeated characters")

    for seq in ("abcdefghijklmnopqrstuvwxyz", "0123456789", "qwertyuiop"):
        for i in range(len(seq) - 2):
            if seq[i:i+3] in password.lower():
                score -= 1
                feedback.append(f"⚠️  Sequential pattern '{seq[i:i+3]}'")
                break

    score = max(0, min(score, 7))
    if score <= 2:   strength = "🔴 Very Weak"
    elif score <= 4: strength = "🟠 Weak"
    elif score == 5: strength = "🟡 Moderate"
    elif score == 6: strength = "🟢 Strong"
    else:            strength = "🔵 Very Strong"

    return {
        "length": length,
        "score": score,
        "max_score": 7,
        "percentage": round(score / 7 * 100),
        "strength": strength,
        "checks": checks,
        "feedback": feedback,
    }


# ------------------------------------------------------------------
# 2. Breach check via HaveIBeenPwned (k-anonymity — safe)
#    The password is hashed locally; only the first 5 hex chars
#    of the SHA-1 are sent. The full password never leaves the device.
# ------------------------------------------------------------------
def check_breach(password):
    try:
        sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
        prefix, suffix = sha1[:5], sha1[5:]
        url = f"https://api.pwnedpasswords.com/range/{prefix}"
        req = urllib.request.Request(url, headers={"User-Agent": "pw-checker"})
        with urllib.request.urlopen(req, timeout=8) as resp:
            body = resp.read().decode("utf-8")
        for line in body.splitlines():
            h, count = line.split(":")
            if h == suffix:
                return {"breached": True, "count": int(count)}
        return {"breached": False, "count": 0}
    except (urllib.error.URLError, TimeoutError, Exception) as e:
        return {"breached": None, "error": str(e)}


# ------------------------------------------------------------------
# 3. Country lookup from an IP (user must supply the IP)
#    Uses free ip-api.com (no key, rate-limited)
# ------------------------------------------------------------------
def lookup_country(ip_address):
    try:
        url = f"http://ip-api.com/json/{ip_address}?fields=status,country,regionName,city,isp"
        with urllib.request.urlopen(url, timeout=8) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        if data.get("status") == "success":
            return {
                "country": data.get("country"),
                "region": data.get("regionName"),
                "city": data.get("city"),
                "isp": data.get("isp"),
            }
        return {"error": data.get("message", "lookup failed")}
    except Exception as e:
        return {"error": str(e)}


# ------------------------------------------------------------------
# 4. Full report
# ------------------------------------------------------------------
def full_report(password, email=None, online=None, ip=None):
    print("\n" + "=" * 58)
    print("              PASSWORD SECURITY REPORT")
    print("=" * 58)

    # --- Strength ---
    r = check_password_strength(password)
    print(f"Length        : {r['length']} characters")
    print(f"Strength      : {r['strength']}")
    print(f"Score         : {r['score']}/{r['max_score']} ({r['percentage']}%)")
    print("-" * 58)
    print("Character checks:")
    for line in r["feedback"]:
        print(f"  {line}")

    # --- Breach check ---
    print("-" * 58)
    print("Breach database check (HaveIBeenPwned, k-anonymity):")
    b = check_breach(password)
    if b["breached"] is None:
        print(f"  ⚠️  Could not check: {b['error']}")
    elif b["breached"]:
        print(f"  ❌ FOUND in breaches — exposed {b['count']:,} times. CHANGE IT.")
    else:
        print("  ✅ Not found in known breaches.")

    # --- User-supplied context ---
    print("-" * 58)
    print("Context (as provided by user — NOT derived from password):")
    if email:
        print(f"  Email attached : {email}  (user-declared)")
    else:
        print("  Email attached : unknown / not provided")

    if online is not None:
        print(f"  Used online    : {'Yes' if online else 'No'}  (user-declared)")
    else:
        print("  Used online    : unknown / not provided")

    if ip:
        geo = lookup_country(ip)
        if "error" in geo:
            print(f"  Location (IP {ip}) : lookup failed — {geo['error']}")
        else:
            print(f"  Location (IP {ip}) : {geo['city']}, {geo['region']}, {geo['country']}  (ISP: {geo['isp']})")
    else:
        print("  Location       : unknown (no IP provided)")

    print("=" * 58 + "\n")
    print("NOTE: A password cannot reveal whether it is used online, tied")
    print("to an email, or its country. Those facts come from the account")
    print("database, breach datasets, or IP logs — not the password string.\n")


# ------------------------------------------------------------------
# 5. Demo
# ------------------------------------------------------------------
if __name__ == "__main__":
    pwd = input("Enter password to analyze: ")

    # Optional context — the user chooses whether to provide these
    email  = input("Email attached (or blank): ").strip() or None
    online_ans = input("Used online? (y/n/blank): ").strip().lower()
    online = True if online_ans == "y" else (False if online_ans == "n" else None)
    ip = input("Your public IP for country lookup (or blank): ").strip() or None

    full_report(pwd, email=email, online=online, ip=ip)