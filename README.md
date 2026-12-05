# VULNEX AI

AI-assisted web vulnerability assessment and intelligence platform.

VULNEX AI is being developed as a modular Python desktop application that combines established security scanners, vulnerability intelligence and AI-assisted analysis to help researchers understand and prioritize web security findings.

## Current status: Version 0.1 foundation

Implemented:
- CustomTkinter desktop dashboard
- Explicit authorization confirmation
- URL and target-scope validation
- Public-target checks and opt-in private lab support
- Basic HTTP response security-header assessment
- Redirects are not followed
- TLS certificate verification
- SQLite scan history
- Background scan execution so the GUI remains responsive

Not implemented yet:
- OWASP ZAP and Nuclei integrations
- CVE/CWE correlation
- Gemini analysis
- Advanced risk scoring
- PDF reporting
- Crawling or active exploitation

## Requirements

- Python 3.10+
- Arch Linux or another supported desktop OS
- Internet access for public targets
- Only scan systems you own or have explicit permission to assess

## Installation (Arch Linux)

```bash
sudo pacman -S --needed python python-pip tk
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python main.py
```

If your Python installation is externally managed, use the virtual environment shown above rather than installing packages system-wide.

## Local lab

For a local lab, start an application you control and enter its local URL. Enable the **private/loopback lab target** checkbox. The app blocks link-local addresses and does not follow redirects.

## Important limitations

This first release checks a small set of HTTP response headers. A missing header is not automatically a confirmed exploitable vulnerability. A clean result does not mean an application is secure. Findings should be manually reviewed.

## Roadmap

1. Foundation and HTTP assessment
2. OWASP ZAP and Nuclei integration
3. CVE/CWE intelligence
4. Gemini AI analyst
5. Contextual prioritization and reports
6. Automated tests and research documentation

## Responsible use

VULNEX AI is intended for authorized defensive security testing and research. Do not scan systems without permission.
