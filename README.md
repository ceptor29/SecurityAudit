# 🔐 SecurityAudit

> Windows Security Compliance Audit Toolkit — CIS-aligned checks, secret scanning, and HTML reporting.

[![PowerShell](https://img.shields.io/badge/PowerShell-5.1%2B-blue?logo=powershell)]()
[![License](https://img.shields.io/badge/license-MIT-green)]()
[![Platform](https://img.shields.io/badge/platform-Windows_10%2F11-lightgrey)]()
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen)]()

---

## 📦 Tools

| Tool | File | Purpose |
|------|------|---------|
| **Security Audit** | `SecurityAudit.ps1` | 70+ CIS-aligned checks — password policy, UAC, LSA, firewall, SMB, Defender, BitLocker, RDP, file integrity & more |
| **Secret Scanner** | `SecretScanner.ps1` | Scans files for 20+ secret patterns — AWS keys, tokens, passwords, certs, JWTs |
| **Launcher** | `run.ps1` | Unified runner for both tools |

## 🚀 Quick Start

```powershell
# Run a full security audit with HTML report
.\SecurityAudit.ps1

# Scan the current directory for secrets
.\SecretScanner.ps1 -Path .\src -HTML

# Use the launcher
.\run.ps1 -Mode Audit -HTML
.\run.ps1 -Mode SecretScan -Path C:\Projects -HTML
.\run.ps1 -Mode All -HTML
```

## 📋 Security Audit Checks

| Category | Checks |
|----------|--------|
| **Password Policy** | Min/max password age, length, complexity, history, reversible encryption, lockout threshold |
| **Account Security** | Guest account, Administrators group members |
| **User Account Control** | Admin approval mode, prompt behavior, secure desktop, virtualization |
| **LSA Protection** | RunAsPPL, blank password restriction, LM hash storage |
| **Credential Guard** | VBS & platform security features |
| **Firewall** | Profile status, inbound rule review |
| **Network Security** | SMBv1, SMB signing, LLMNR, listening ports |
| **Services** | High-risk services (RemoteRegistry, Telnet, RasMan, etc.) |
| **Windows Defender** | Antivirus, real-time protection, signature age |
| **BitLocker** | Volume encryption status |
| **Remote Desktop** | RDP enabled/disabled, NLA requirement |
| **File Integrity** | SHA256 hashing of critical system files + baseline comparison |
| **Audit Policy** | Security log size, audit categories |

## 📊 Report Output

Run `.\SecurityAudit.ps1` and an interactive HTML report is generated:

```
E:\git-repos\SecurityAudit\Reports\
  SecurityAudit_HOSTNAME_20260725_172325.html
```

The report features:
- Letter grade (A–F) with color-coded score
- Per-category pass/fail/warn breakdowns
- Collapsible sections with detailed findings
- Prioritized remediation steps

## 🔍 Secret Scanner Patterns

Detects 20+ secret types including:
- **Cloud**: AWS Access/Secret keys, Azure connection strings, Google OAuth
- **Tokens**: GitHub, GitLab, Slack, Discord, NPM, Heroku
- **Keys**: RSA/DSA/EC private keys, PEM certificates, JWTs
- **Credentials**: Generic passwords, API keys, connection strings, Docker auth

## ⚙️ Advanced Usage

```powershell
# Audit with CSV export
.\SecurityAudit.ps1 -CSV

# Save file integrity baseline (run after clean system state)
# (baseline.json is auto-created next to the script)

# Compare against previous baseline on subsequent runs
.\SecurityAudit.ps1

# Quiet mode (no console output, just the report)
.\SecurityAudit.ps1 -Quiet

# Secret scan with specific scope
.\SecretScanner.ps1 -Path C:\Projects\MyApp -Recurse -HTML -Quiet
```

## 📁 Output

All reports are saved to `Reports/` with timestamps:
- `SecurityAudit_HOSTNAME_TIMESTAMP.html`
- `SecurityAudit_HOSTNAME_TIMESTAMP.csv` (if `-CSV` used)
- `SecretScan_TIMESTAMP.html` (if `-HTML` used)

Reports are gitignored by default.

## 🤝 Contributing

Contributions welcome! Open an issue or PR for:
- Additional CIS benchmark checks
- New secret scanner patterns
- Report template improvements

## 📄 License

MIT
