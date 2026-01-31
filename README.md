# 🚀 ROCKED v2.0

**R**econnaissance & **O**ffensive **C**ybersecurity **K**it for **E**numeration & **D**etection

A modern, web-based penetration testing suite with real-time updates, built for Kali Linux.

![Version](https://img.shields.io/badge/version-2.0.0-green)
![Python](https://img.shields.io/badge/python-3.8+-blue)
![Platform](https://img.shields.io/badge/platform-Kali%20Linux-red)

## 🎯 What's New in v2.0

- **Web-Based UI** - Modern dark theme with real-time WebSocket updates
- **3D Animated Rocket** - WebGL-style wireframe animation on dashboard
- **Request Builder** - Burp-lite HTTP request builder with history
- **Payload Toolkit** - Encode/decode + payload generation for multiple attack types
- **Hash Toolkit** - Identify and generate 14+ hash types
- **JWT Analyzer** - Decode tokens and detect vulnerabilities
- **Cheatsheets** - Quick reference for SQLi, XSS, LFI, PrivEsc, and more
- **Report Generator** - Export findings to HTML

## ⚡ Quick Start (Kali Linux)

```bash
# Clone the repo
git clone https://github.com/yourusername/ROCKED.git
cd ROCKED/ROCKED_v2

# Run the setup script (handles everything)
./run.sh
```

Then open your browser to: **http://127.0.0.1:5000**

## 📦 Manual Installation

```bash
# Create virtual environment
python3 -m venv venv
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Run
python app.py
```

## 🛠️ Features

### Core Scanners
| Tool | Description |
|------|-------------|
| **SQLi Scanner** | Error, Boolean, Time, and UNION-based detection |
| **Web Fingerprint** | CMS, Framework, Server, WAF, OS detection |
| **Enumerator** | Directory, Port, Subdomain enumeration |
| **Vuln Lookup** | CVE search via NVD API |

### Utility Tools
| Tool | Description |
|------|-------------|
| **Payload Toolkit** | URL, Base64, Hex, HTML, Unicode encoding + attack payloads |
| **Hash Toolkit** | MD5, SHA1/256/512, NTLM identification & generation |
| **JWT Analyzer** | Decode tokens, detect algorithm vulnerabilities |
| **Request Builder** | Custom HTTP requests with full history |
| **Report Generator** | Export findings to HTML |

### Built-in Cheatsheets
- SQL Injection payloads
- XSS payloads & filter bypasses
- LFI/RFI path traversal
- Useful commands (nmap, gobuster, etc.)
- Privilege escalation (Linux & Windows)

## 🖥️ Screenshots

```
┌─────────────────────────────────────────────────────────────────┐
│  🚀 ROCKED v2.0                                                 │
├─────────────────────────────────────────────────────────────────┤
│                                                                 │
│  [Dashboard]     ╔══════════════════════════════════════════╗  │
│  [SQLi Scanner]  ║                                          ║  │
│  [Enumeration]   ║      R O C K E D                         ║  │
│  [Fingerprint]   ║      ═══════════                         ║  │
│  [Vuln Lookup]   ║                                          ║  │
│  ─────────────   ║    [3D Animated Wireframe Rocket]        ║  │
│  [Request Build] ║                                          ║  │
│  [Payload Tool]  ║                                          ║  │
│  [Hash Tools]    ╚══════════════════════════════════════════╝  │
│  [JWT Analyzer]                                                 │
│  ─────────────   ┌─────────────────────────────────────────┐   │
│  [Cheatsheets]   │ [*] Starting scan...                    │   │
│  [Workspace]     │ [+] Found: /admin (403)                 │   │
│                  │ [!] SQLi detected in parameter: id      │   │
│  [Export Report] └─────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────────┘
```

## 📁 Project Structure

```
ROCKED_v2/
├── app.py              # Flask application
├── run.sh              # Kali Linux run script
├── requirements.txt    # Python dependencies
├── templates/
│   └── index.html      # Main UI template
├── static/
│   ├── css/
│   │   └── style.css   # Dark theme styles
│   └── js/
│       ├── app.js      # Main application JS
│       └── rocket.js   # 3D rocket animation
└── tools/
    ├── sqli_scanner.py
    ├── web_fingerprint.py
    ├── enumerator.py
    ├── vuln_lookup.py
    ├── payload_toolkit.py
    ├── hash_toolkit.py
    ├── jwt_analyzer.py
    ├── request_builder.py
    └── report_generator.py
```

## 🔧 Configuration

Default settings work out of the box. To customize:

- **Port**: Edit `app.py` line ~350: `socketio.run(app, port=5000)`
- **Host**: Change `127.0.0.1` to `0.0.0.0` to allow external access

## ⚠️ Legal Disclaimer

**AUTHORIZED TESTING ONLY**

This tool is designed for:
- Systems you own
- Systems you have explicit written permission to test
- CTF platforms (HackTheBox, TryHackMe, etc.)

Unauthorized access to computer systems is illegal.

## 🤝 Contributing

Pull requests welcome! Please follow the existing code style.

## 📜 License

MIT License - See LICENSE file

---

**Built for HackTheBox Season 10** 🎯

*Happy Hacking!*
