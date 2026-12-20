# 📧 Email Threat Investigation & Analysis — SOC Project

A complete, end-to-end **Security Operations Center (SOC) email threat investigation** covering forensic header analysis, IOC extraction, OSINT verification, risk classification, and automated Python tooling for parsing raw `.eml` artifacts.

---

## 🗂️ Project Structure

```
email-threat-investigation/
├── config/
│   └── detection_config.json              # Org profile, VIPs, scoring weights & parser limits
├── schemas/
│   └── analysis.schema.json               # JSON Schema (v2.0) for explainable analysis output
├── src/soc_email/                         # Modular Python stdlib threat intelligence package
│   ├── config.py
│   ├── parser/                            # Hardened header, URL, MIME, IOC & EML pipeline
│   ├── attachments/                       # Magic-byte signature & bounded static inspection
│   ├── detection/                         # BEC/impersonation detector & explainable risk scorer
│   └── enrichment/                        # Opt-in TI adapters, TTL cache & rate limiter
├── soc_email_parser.py                    # 🐍 Backward-compatible CLI entrypoint (v4.0 / Schema 2.0)
├── dashboard.html                         # 🖥️  Offline-safe interactive SOC dashboard (legacy + v2.0 JSON)
├── generate_sample_emails.py              # 🐍 Synthetic .eml test file generator
├── email_threat_investigation_plan.md     # Operational methodology & phase-by-phase blueprint
├── email_threat_investigation_report.md   # Full forensic investigation report (13 email cases)
├── requirements.txt                       # Dependency manifest (stdlib only)
├── tests/                                 # 🧪 Unit tests & adversarial .eml fixtures
│   ├── test_parser.py
│   ├── test_security_and_hardening.py
│   ├── test_bec_and_attachments.py
│   ├── test_enrichment_and_schema.py
│   └── fixtures/
└── sample_emails/                         # 13 synthetic .eml evidence artifacts
    ├── Email_01.eml                       # IT Helpdesk — Password Expiry Reminder (SAFE)
    ├── Email_02.eml                       # Mailbox Full Suspension Lure (SUSPICIOUS)
    ├── Email_03.eml                       # Invoice Bank Account Change (MEDIUM RISK)
    ├── Email_04.eml                       # Revised Leave & WFH Policy (SAFE)
    ├── Email_05.eml                       # CEO Wire Transfer Fraud / BEC (SUSPICIOUS)
    ├── Email_06.eml                       # Google Drive Share Notice (SAFE)
    ├── Email_07.eml                       # Microsoft Phishing / Homoglyph (SUSPICIOUS)
    ├── Email_08.eml                       # Recruiter PII Harvesting Lure (MEDIUM RISK)
    ├── Email_09.eml                       # TallyPrime Renewal Invoice (SAFE)
    ├── Email_10.eml                       # Advance-Fee / 419 Lottery Scam (SUSPICIOUS)
    ├── Email_11.eml                       # CFO Amazon Gift Card Scam (SUSPICIOUS)
    ├── Email_12.eml                       # Mandatory Security Training (SAFE)
    └── Email_13.eml                       # Macro Dropper Invoice (.docm) (SUSPICIOUS)
```

---

## ⚡ Quick Start

### Prerequisites

- **Python 3.8+** (Standard library only — no third-party packages required)
- **Git** (for cloning)

Verify Python is installed:
```bash
python --version
```

### 1. Clone the Repository

```bash
git clone https://github.com/VedantGaikwad123/email-threat-investigation.git
cd email-threat-investigation
```

### 2. Generate the 13 Sample `.eml` Test Artifacts

```bash
python generate_sample_emails.py
```

This creates `sample_emails/Email_01.eml` through `Email_13.eml` — synthetic `.eml` files representing all 13 email cases from Case File CA-ETI-01. Attachments are inert placeholder bytes (no real malicious code is shipped).

### 3. Run the SOC Parser Against All 13 Emails

```bash
python soc_email_parser.py --dir sample_emails --output parsed_iocs.json
```

This produces a consolidated `parsed_iocs.json` containing extracted headers, links, attachments, and SHA-256 hashes for every email in the directory.

### 4. Parse a Single `.eml` File

```bash
python soc_email_parser.py --eml sample_emails/Email_05.eml --output ceo_fraud_iocs.json
```

### 5. Run Automated Unit Tests

```bash
python -m unittest discover -s tests -v
```

---

## 🛠️ Tool Reference — `soc_email_parser.py`

The core SOC automation tool. Parses raw `.eml` files and extracts threat intelligence artifacts into structured JSON.

### What It Extracts

| Artifact | Field / Data |
| :--- | :--- |
| **Evidence Integrity** | SHA-256 of raw `.eml`, byte size, UTC ISO-8601 `ingested_at`, `analysis_id`, and `schema_version: "2.0"` |
| **Email Headers** | Ordered raw headers, `From`/`Sender`/`Reply-To`/`Return-Path`/`List-Unsubscribe`, `Received` chronological hops, duplicate/skew/Message-ID anomalies |
| **Authentication** | Structured SPF / DKIM / DMARC / ARC / `Received-SPF` verdicts, `authserv-id` tracking, alignment checks, and `NEEDS_REVIEW` when auth headers are absent |
| **Hyperlinks** | URLs from text & HTML (`<a>`, `<area>`, `<form>`, `<iframe>`, `<img src>`, `<meta refresh>`), anchor-text mismatch, WHATWG `\` differential, `userinfo@`, shorteners, dangerous URI schemes |
| **IP & Domains** | Global IPv4 & IPv6 (including `::`-compressed) with source provenance, PSL-aware registrable domain extraction, IDN/punycode/Unicode homoglyph & brand lookalikes |
| **Attachments** | Magic-byte signature mismatch, SHA-256/SHA-1/MD5, entropy, RTLO/`Cf`/`Cc` control-char checks, bounded static inspection of ZIP/OOXML macros/PDF JS/HTML forms |
| **BEC & Scoring** | Dedicated VIP/vendor BEC detector + explainable rule evidence (`rule_id`, `weight`, `reason`), separate `severity` & `confidence`, MITRE ATT&CK mapping, and legacy 3-tier `risk_assessment` |
| **TI Enrichment** | Optional (`--enrich`), offline-by-default adapters (VirusTotal, AbuseIPDB, urlscan.io, OTX, GSB, DoH, RDAP) with TTL cache and rate limiting |

### CLI Arguments

```
usage: soc_email_parser.py [-h] [--eml EML] [--dir DIR] [--output OUTPUT]
                           [--export-csv CSV_FILE] [--include-safe]
                           [--max-size-mb N] [--config CONFIG_JSON]
                           [--enrich] [--providers LIST] [--cache-file FILE]
                           [--defang] [-v]

options:
  --eml          PATH    Path to a single .eml file to analyze
  --dir          PATH    Path to a directory containing multiple .eml files
  --output       FILE    Output JSON file path (default: analysis_output.json)
  --export-csv   FILE    Export deduplicated, formula-safe IOC list as CSV
  --include-safe         Include IOCs from SAFE emails in CSV export
  --max-size-mb  N       Maximum .eml file size in MiB (default: 25)
  --config       FILE    Custom detection/organization JSON config path
  --enrich               Enable opt-in external threat-intelligence lookups (env-var API keys)
  --providers    LIST    Comma-separated providers (virustotal,abuseipdb,urlscan,otx,gsb,doh,rdap)
  --cache-file   FILE    Optional JSON TTL cache file for enrichment lookups
  --defang               Defang URLs, domains, and emails in JSON/CSV IOC exports
  -v, --verbose          Enable verbose debug logging
```

### Sample JSON Output (truncated v2.0 + legacy compatible)

```json
{
  "schema_version": "2.0",
  "analysis_id": "ETI-...",
  "file": "Email_05.eml",
  "evidence": {
    "filename": "Email_05.eml",
    "sha256": "...",
    "size_bytes": 992,
    "ingested_at": "2026-12-20T13:35:00Z",
    "parser_version": "4.0"
  },
  "authentication": {
    "spf": "none",
    "dkim": "none",
    "dmarc": "none"
  },
  "detection": {
    "classification": "HIGH_RISK",
    "legacy_classification": "SUSPICIOUS",
    "severity": "CRITICAL",
    "confidence": "HIGH",
    "score": 138,
    "review_required": false,
    "evidence": [
      { "rule_id": "AUTH-003", "dimension": "authentication", "weight": 45 },
      { "rule_id": "BEC-001", "dimension": "bec", "weight": 30 },
      { "rule_id": "BEC-003", "dimension": "bec", "weight": 25 }
    ]
  },
  "risk_assessment": {
    "classification": "SUSPICIOUS",
    "score": 138
  },
  "iocs": {
    "ips": ["45.137.22.9"],
    "domains": ["gmail-corpmail.com"],
    "external_unverified_domains": ["gmail-corpmail.com"],
    "urls": [],
    "hashes": []
  }
}
```

---

## 🔬 Investigation Methodology

The investigation follows a rigorous **5-phase SOC process** aligned with NIST SP 800-61 r2:

```
Phase 0 → Safety Setup & Working File Preparation
Phase 1 → Per-Email Header Forensics, Content & Link Analysis
Phase 2 → IOC Extraction & Deduplication
Phase 3 → OSINT Cross-Verification (VirusTotal / urlscan.io / MXToolbox / AbuseIPDB)
Phase 4 → Risk Classification (SAFE / MEDIUM RISK / SUSPICIOUS)
Phase 5 → Remediation Playbook & Incident Response Actions
```

Full methodology details: [email_threat_investigation_plan.md](email_threat_investigation_plan.md)

---

## 📊 Case File CA-ETI-01 — Key Findings

| Metric | Value |
| :--- | :--- |
| **Total Emails Analyzed** | 13 |
| **SAFE / Legitimate** | 5 (38.5%) |
| **MEDIUM RISK / Suspicious** | 2 (15.4%) |
| **SUSPICIOUS / Malicious** | 6 (46.1%) |
| **DMARC Failures** | 6 (46.1%) |
| **Unique IOCs Extracted** | 27 curated in forensic report (34 automated IOC rows via `soc_email_parser.py --export-csv`, including sender domains, mismatched `Reply-To` addresses, and attachment hashes) |

### Attack Vectors Investigated

| # | Email | Attack Technique | Classification |
| :--- | :--- | :--- | :--- |
| 01 | IT Helpdesk — Password Expiry Reminder | — | ✅ SAFE |
| 02 | Mailbox Storage Full | Credential Phishing / Typosquatting | 🔴 SUSPICIOUS |
| 03 | Invoice SI-4471 + Bank Change | Vendor Account Compromise | 🟡 MEDIUM |
| 04 | Revised Leave & WFH Policy | — | ✅ SAFE |
| 05 | MD Wire Transfer Request | Business Email Compromise (BEC) | 🔴 SUSPICIOUS |
| 06 | Google Drive Share | — | ✅ SAFE |
| 07 | Microsoft Unusual Sign-in | Homoglyph Typosquatting + Phishing | 🔴 SUSPICIOUS |
| 08 | Senior Finance Recruiter | PII Harvesting / Social Engineering | 🟡 MEDIUM |
| 09 | TallyPrime Renewal Invoice | — | ✅ SAFE |
| 10 | USD 1M Lottery Win | Advance-Fee / 419 Fraud | 🔴 SUSPICIOUS |
| 11 | CFO Gift Card Request | Gift Card BEC Fraud | 🔴 SUSPICIOUS |
| 12 | Security Awareness Training | — | ✅ SAFE |
| 13 | Pending Transport Invoice | VBA Macro Dropper (.docm) | 🔴 SUSPICIOUS |

Full detailed evidence write-ups: [email_threat_investigation_report.md](email_threat_investigation_report.md)

---

## 🛡️ Safety Notice

> All `.eml` files in `sample_emails/` are **synthetic test artifacts**. Attachment payloads are inert placeholder bytes — no real malware, shellcode, or macros are present in any file in this repository.
>
> Never open, click, or execute any URLs, domains, or file hashes cited in the investigation report outside of an isolated sandbox environment (e.g., VirusTotal, urlscan.io, Any.run).

---

## 📦 Dependencies

This project uses **Python standard library only** — no `pip install` required.

```
# requirements.txt
# Standard library only — no third-party packages required.
# Compatible with Python 3.8+
```

Modules used internally: `argparse`, `csv`, `email`, `hashlib`, `html`, `html.parser`, `ipaddress`, `json`, `logging`, `os`, `re`, `sys`, `unicodedata`, `urllib.parse`, `unittest`

---

## 📁 Key Output Files

| File | Description |
| :--- | :--- |
| `dashboard.html` | 🖥️ Offline-safe interactive SOC dashboard (supports loading `parsed_iocs.json` in browser) |
| `email_threat_investigation_report.md` | Full SOC forensic report (headers, evidence, OSINT, remediation) |
| `parsed_iocs.json` | Consolidated JSON output of all extracted IOCs from 13 emails |
| `iocs_export.csv` | Flat IOC list (use `--export-csv`) ready for SIEM/firewall import |

---

## 👤 Author

**Vedant Gaikwad**  
GitHub: [@VedantGaikwad123](https://github.com/VedantGaikwad123)

---

