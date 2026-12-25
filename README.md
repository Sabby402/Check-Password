# 🔐 Password Strength & Security Checker

A Python tool that analyzes password strength, checks whether a password
has appeared in known data breaches, and produces a detailed security
report. Optionally accepts user-supplied context (email, online usage,
IP address) to enrich the report — while clearly distinguishing what is
**derived from the password** versus what is **provided by the user**.

---

## ✨ Features

- **Password strength analysis** — length, character variety, common-password
  detection, repeated/sequential pattern detection.
- **Score & rating** — 0–7 score mapped to a 5-tier strength label
  (Very Weak → Very Strong).
- **Breach check** — queries the [HaveIBeenPwned](https://haveibeenpwned.com/)
  Pwned Passwords API using the **k-anonymity** model, so the full password
  never leaves your machine (only a 5-character SHA-1 prefix is sent).
- **Optional context reporting** — attach an email, mark whether the password
  is used online, and look up the country of an IP address.
- **Detailed, human-readable report** with ✅ / ⚠️ / ❌ feedback per check.

---

## 📋 Requirements

- **Python 3.7+**
- Standard library only for the core strength checker
- Internet access required for:
  - Breach check (`api.pwnedpasswords.com`)
  - IP geolocation (`ip-api.com`)

No third-party packages are required.

---

## 🚀 Installation

```bash
git clone https://github.com/your-username/password-strength-checker.git
cd password-strength-checker