<p align="center">
  <img src="https://img.shields.io/badge/python-3.8+-3776ab?style=for-the-badge&logo=python&logoColor=white" />
  <img src="https://img.shields.io/badge/platform-any-lightgrey?style=for-the-badge" />
  <img src="https://img.shields.io/badge/dependencies-zero-brightgreen?style=for-the-badge" />
  <img src="https://img.shields.io/badge/emails-EML_format-blue?style=for-the-badge" />
  <img src="https://img.shields.io/badge/license-MIT-blue?style=for-the-badge" />
</p>

# 🎣 phish-scanner

**A phishing email analysis toolkit that parses `.eml` files, runs multi-layered detection checks, scores threat severity, and generates professional HTML verdict reports.**

Built for SOC analysts who triage suspicious emails daily and need fast, scriptable analysis without uploading to third-party services.

---

## 🎯 What It Does

Feed phish-scanner a suspicious `.eml` file and it will:

1. **Parse** all headers, body content, URLs, and attachments
2. **Analyse** the email across 6 detection modules
3. **Score** the email on a 0–100 phishing scale
4. **Verdict** it as MALICIOUS, SUSPICIOUS, or CLEAN
5. **Report** everything in a self-contained HTML file

### Analysis Modules

| # | Module | What It Checks |
|---|--------|---------------|
| 1 | **Header Analysis** | Display name spoofing, brand impersonation, return-path mismatches, suspicious X-Mailer, hop count |
| 2 | **SPF / DKIM / DMARC** | Authentication failures — SPF fail/softfail, DKIM fail, DMARC fail |
| 3 | **URL Analysis** | Suspicious TLDs, URL shorteners, IP-based URLs, lookalike domains, excessive subdomains, @ redirects |
| 4 | **Attachment Analysis** | Dangerous file types (.exe, .scr, .bat), macro-enabled Office docs, double extensions, archive files |
| 5 | **Content Analysis** | Urgency/pressure language, credential harvesting phrases, threats, prize scams, generic greetings |
| 6 | **Reply-To Analysis** | Reply-To domain mismatches, free email provider Reply-To on corporate-spoofed emails |

### Scoring System

Each finding contributes points to the overall phishing score:

| Score | Verdict | Meaning |
|-------|---------|---------|
| 0–24 | 🟢 **CLEAN** | Minimal indicators — standard caution applies |
| 25–59 | 🟠 **SUSPICIOUS** | Several red flags — verify sender independently |
| 60–100 | 🔴 **MALICIOUS** | Strong phishing indicators — quarantine and report |

---

## 🚀 Quick Start

### Prerequisites

- Python 3.8 or higher
- No external dependencies — runs entirely on the Python standard library

### Installation

```bash
git clone https://github.com/Vin2993/phish-scanner.git
cd phish-scanner

# Option A: Run directly
python -m phish_scanner.main --email sample_emails/ --output ./reports/demo.html

# Option B: Install as CLI tool
pip install -e .
phish-scanner --email sample_emails/ --output ./reports/demo.html
```

### Usage

```bash
# Analyse a single email
phish-scanner --email suspicious.eml

# Analyse a directory of emails
phish-scanner --email ./inbox/ --output ./reports/batch_report.html

# Also export as JSON (for SIEM ingestion or scripting)
phish-scanner --email suspicious.eml --json

# Quiet mode
phish-scanner --email suspicious.eml -q -o report.html
```

### CLI Options

| Flag | Description |
|------|-------------|
| `--email`, `-e` | **(Required)** Path to `.eml` file or directory of `.eml` files |
| `--output`, `-o` | Output path for HTML report (default: timestamped in `./reports/`) |
| `--json`, `-j` | Also export findings as JSON |
| `--quiet`, `-q` | Suppress banner and progress output |

---

## 🧪 Sample Emails

The `sample_emails/` directory contains 4 test emails covering different attack types:

| File | Type | Expected Verdict |
|------|------|-----------------|
| `01_microsoft_phish.eml` | Brand impersonation + credential phish + macro attachment | 🔴 MALICIOUS |
| `02_legitimate_github.eml` | Real GitHub notification (clean baseline) | 🟢 CLEAN |
| `03_lottery_scam.eml` | Lottery/advance-fee scam | 🟠 SUSPICIOUS / 🔴 MALICIOUS |
| `04_dhl_phish.eml` | Delivery phish + double-extension .exe attachment | 🔴 MALICIOUS |

Each sample demonstrates different phishing techniques that SOC analysts encounter daily.

---

## 🏗 Architecture

```
phish-scanner/
├── phish_scanner/
│   ├── main.py                  # CLI entry point
│   ├── parser.py                # .eml file parser (headers, body, URLs, attachments)
│   ├── analyzers/
│   │   ├── base.py              # Abstract base class
│   │   ├── header_analyzer.py   # Header anomaly detection
│   │   ├── spf_dkim_analyzer.py # Email authentication checks
│   │   ├── url_analyzer.py      # URL/link analysis
│   │   ├── attachment_analyzer.py # Attachment risk assessment
│   │   ├── content_analyzer.py  # NLP-style body analysis
│   │   └── reply_to_analyzer.py # Reply-To mismatch detection
│   ├── intel/
│   │   └── threat_intel.py      # Known-bad indicators (offline)
│   ├── verdict.py               # Scoring engine and verdict logic
│   └── reporter.py              # HTML report generator
├── sample_emails/               # Test .eml files with attacks
├── reports/                     # Generated reports
├── tests/                       # Unit tests (25+ test cases)
├── requirements.txt
├── setup.py
└── README.md
```

### Design Decisions

- **Zero dependencies**: Runs on Python's standard library only. Critical for incident response — no `pip install` needed on the analyst's machine or the target system.
- **Modular analyzers**: Each analyzer is a standalone class. Adding a new check means adding one file — the pipeline discovers it automatically.
- **Self-contained reports**: The HTML report has all CSS inline. No CDN calls, no JavaScript. Works air-gapped, works offline, opens anywhere.
- **Batch processing**: Point it at a directory and it analyses every `.eml` file, producing a single combined report. Useful for bulk triage.
- **Scoring, not just flagging**: Every finding has a weighted score. The verdict isn't just "bad" — it's "72/100 bad because of these specific reasons." That context matters for escalation decisions.

---

## 🧩 Adding Custom Analyzers

Create a new file in `phish_scanner/analyzers/`:

```python
from phish_scanner.analyzers.base import BaseAnalyzer

class MyCustomAnalyzer(BaseAnalyzer):
    name = "My Custom Check"
    description = "What this checks"

    def analyze(self, email_data):
        findings = []
        # Your detection logic here
        if something_suspicious(email_data):
            findings.append({
                "analyzer": self.name,
                "severity": "high",
                "indicator": "What Was Found",
                "description": "Why it matters",
                "evidence": "The raw data",
                "score": 20,
            })
        return findings
```

Then register it in `main.py`:

```python
from phish_scanner.analyzers.my_custom import MyCustomAnalyzer
analyzers = [..., MyCustomAnalyzer()]
```

---

## ✅ Running Tests

```bash
pip install pytest
cd phish-scanner
python -m pytest tests/ -v
```

---

## 🗺 Roadmap

- [ ] VirusTotal API integration for URL and attachment hash lookups
- [ ] WHOIS enrichment for sender domains
- [ ] Outlook .msg file support
- [ ] Browser extension for one-click analysis
- [ ] PDF report export
- [ ] Sigma-compatible alert output

---

## 🤝 Related Project

Check out [**threat-pulse**](https://github.com/Vin2993/threat-pulse) — a companion Linux threat detection toolkit that analyses system logs, detects attack patterns, and maps findings to MITRE ATT&CK.

---

## 📜 License

MIT — see [LICENSE](LICENSE).

---

<p align="center">
  <strong>Built for SOC analysts. Zero dependencies. Works offline.</strong>
</p>
