# SOC Email Threat Intelligence & Automated Incident Response Platform
## Feature Upgrade & Development Roadmap

**Project:** Email Threat Investigation & Analysis  
**Current implementation:** Python `.eml` parser, IOC extraction, authentication analysis, heuristic risk scoring, offline HTML dashboard, JSON/CSV exports, synthetic test corpus  
**Roadmap version:** 1.1 (Advanced Capabilities Expansion)  
**Prepared:** December 2026

---

## 1. Product direction

Upgrade the current project from a single-purpose email parser into a modular **SOC Email Threat Intelligence & Incident Response Platform**.

The upgraded platform should help an analyst:

1. Ingest and preserve suspicious email evidence.
2. Analyze headers, authentication, message content, links, and attachments.
3. Enrich indicators using threat-intelligence sources.
4. Detect phishing, spearphishing, BEC, account-compromise indicators, and malicious attachments.
5. Explain every detection with evidence and confidence.
6. Correlate related emails into campaigns and incidents.
7. Prioritize cases using threat severity and business impact.
8. Guide or automate safe response actions.
9. Produce reproducible investigation reports and audit trails.

**Design principle:** Keep the existing parser as the core evidence-extraction engine. Add modular analysis, enrichment, case management, and response layers around it. Do not rewrite the working parser or discard existing output compatibility.

---

## 2. Existing capabilities identified in README

The current repository already documents:

- Raw `.eml` parsing for single files and directories.
- Extraction of From, To, Reply-To, Return-Path, Date, Subject, Message-ID, and Authentication-Results.
- SPF, DKIM, and DMARC verdict parsing.
- Duplicate-header detection.
- URL extraction from plain-text and HTML bodies.
- Anchor-text mismatch, URL userinfo obfuscation, and `www.` host normalization checks.
- Public IPv4/IPv6 extraction and filtering of private, reserved, and non-global addresses.
- Domain extraction, lookalike/punycode checks, and sender/Reply-To/Return-Path mismatch checks.
- Attachment metadata, SHA-256 hashes, risky extensions, double extensions, RTLO/control-character checks, and `message/rfc822` handling.
- Three-tier `SAFE`, `MEDIUM RISK`, and `SUSPICIOUS` classification.
- JSON output and deduplicated, formula-safe CSV IOC export.
- An offline-safe HTML dashboard that can load `parsed_iocs.json`.
- Synthetic `.eml` fixtures, unit tests, and inert attachment placeholders.
- A documented investigation workflow covering preparation, forensic analysis, IOC extraction, OSINT, classification, and remediation.

These are the baseline capabilities to preserve and improve.

---

# 3. Highest-value new features

Priority labels:

- **P0 — Essential:** High value; implement first.
- **P1 — Strong differentiator:** Adds meaningful SOC capability.
- **P2 — Advanced:** Implement after core reliability and testing.

## 3.1 Explainable risk scoring engine — P0

Replace a single opaque score with a transparent, evidence-based scoring model.

### Proposed capabilities

- Separate scoring dimensions:
  - Sender identity and domain reputation.
  - Authentication and header anomalies.
  - URL and domain risk.
  - Attachment risk.
  - Social-engineering indicators.
  - Business Email Compromise indicators.
  - Threat-intelligence reputation.
- Display each contributing signal, its weight, and evidence.
- Support configurable weights and thresholds.
- Add confidence (`LOW`, `MEDIUM`, `HIGH`) separately from severity.
- Add an `INSUFFICIENT_DATA` or `NEEDS_REVIEW` state where evidence is incomplete.
- Show why a message was classified and what evidence would change the verdict.
- Prevent a single SPF/DKIM/DMARC failure from automatically making an email malicious.

### Suggested result

```json
{
  "classification": "HIGH_RISK",
  "severity_score": 86,
  "confidence": "HIGH",
  "evidence": [
    {
      "rule_id": "URL-004",
      "signal": "Displayed link host differs from actual destination",
      "weight": 20,
      "observed_value": "login.example.invalid",
      "reason": "The visible link text does not match the destination host."
    },
    {
      "rule_id": "BEC-002",
      "signal": "Urgent payment-change request",
      "weight": 18,
      "reason": "The message requests a bank-account change under time pressure."
    }
  ],
  "recommended_actions": [
    "Verify the payment change through a known independent contact channel",
    "Review related messages from the sender"
  ]
}
```

The values above are illustrative, not a recommended final scoring calibration.

### Acceptance criteria

- Every score has a machine-readable evidence trail.
- Analysts can inspect the exact rule that contributed to the score.
- Thresholds and weights are configurable.
- Tests cover false positives, missing evidence, and conflicting signals.
- The original three-tier classification remains available as a compatibility field during migration.

---

## 3.2 Advanced BEC and impersonation detection — P0

Build dedicated detection for financial and executive impersonation rather than relying only on generic phishing keywords.

### Detection scenarios

- CEO/CFO impersonation.
- Vendor bank-account change requests.
- Invoice redirection and payment diversion.
- Gift-card purchase requests.
- Payroll or direct-deposit changes.
- Urgent wire transfers.
- Fake legal, HR, procurement, and executive requests.
- Reply-chain hijacking indicators.
- Display-name spoofing and lookalike executive domains.
- Requests to bypass normal approval processes.

### Improvements

- Create configurable VIP identities and trusted vendor records.
- Compare sender display name, sender address, reply-to, and known contacts.
- Detect first-time contact and unusual sender-to-recipient relationships.
- Detect payment-detail changes and requests for secrecy or urgency.
- Identify financial-action language in context, not only by keyword.
- Provide a clear warning: **Do not approve payment changes using contact details supplied in the suspicious email.**

### Acceptance criteria

Create synthetic tests for at least 10 BEC variants, including legitimate invoice changes and benign executive requests, to measure false positives.

---

## 3.3 Threat-intelligence enrichment hub — P0

Add provider adapters so the application can enrich extracted IOCs without coupling the parser to any one external service.

### IOC types

- Domain
- URL
- IPv4 / IPv6
- SHA-256 file hash
- Sender email address
- Certificate or TLS fingerprint, where available

### Suggested provider integrations

| Provider | Potential use |
|---|---|
| VirusTotal | Domain, URL, IP, and file-hash reputation |
| urlscan.io | URL and webpage analysis |
| AbuseIPDB | IP reputation and abuse reports |
| AlienVault OTX | Community threat-intelligence pulses |
| Google Safe Browsing | URL threat checks, subject to service terms |
| RDAP / WHOIS services | Domain registration and age context |
| DNS-over-HTTPS / DNS resolvers | DNS records and resolution context |

### Required behavior

- Use official APIs and documented rate limits.
- Store API keys in environment variables or a secrets manager, never in source code.
- Cache results with provider-specific TTLs.
- Record provider, lookup time, response status, and source attribution.
- Distinguish `MALICIOUS`, `SUSPICIOUS`, `CLEAN`, `UNKNOWN`, and `ERROR`.
- Do not interpret an absence of detections as proof that an IOC is safe.
- Do not submit confidential email content or attachments to third parties without explicit analyst approval and an organizational data-sharing policy.
- Make enrichment optional so offline analysis continues to work.

### Suggested normalized result

```json
{
  "indicator": "example.invalid",
  "type": "domain",
  "provider": "provider_adapter",
  "verdict": "UNKNOWN",
  "confidence": "LOW",
  "detections": null,
  "checked_at": "2026-12-20T12:00:00Z",
  "source_status": "SUCCESS",
  "source_reference": null
}
```

The example is illustrative. Do not use `.invalid` as a real reputation lookup target.

---

## 3.4 Email campaign correlation — P1

Detect when multiple messages are part of the same phishing campaign.

### Correlation signals

- Shared domains, URLs, IPs, and attachment hashes.
- Similar subjects and body fingerprints.
- Repeated sender infrastructure.
- Similar display names and impersonated brands.
- Similar message templates.
- Shared reply-to addresses.
- Reused attachment names or hashes.
- Similar delivery patterns and timestamps.

### Dashboard view

- Campaign ID.
- First seen / last seen.
- Number of related emails.
- Unique senders, recipients, domains, URLs, and hashes.
- Highest severity.
- Related incident cases.
- Timeline of observed messages.

Use explainable similarity rules first. Add embeddings or machine learning only after collecting a properly labelled dataset.

---

## 3.5 Attachment static analysis — P1

Expand metadata-only attachment checks into safe, static inspection.

### Suggested checks

- Actual file signature (magic bytes) versus declared MIME type and extension.
- Archive contents and nested archive depth.
- Embedded URLs and domains.
- PDF JavaScript, launch actions, embedded files, and suspicious objects.
- Office document macro presence and external relationships.
- HTML/HTM attachments containing credential forms or remote resources.
- Shortcut and script file indicators.
- Entropy and suspicious structural features as supporting signals.
- SHA-256 and, optionally, SHA-1/MD5 for compatibility with intelligence feeds.

### Safety constraints

- Never execute an attachment during analysis.
- Never enable macros or render active content in the analyst's normal environment.
- Use isolated, resource-limited workers for complex file inspection.
- Enforce file-size, archive-depth, decompression-ratio, and processing-time limits.
- Treat parser errors and malformed files as evidence, not as permission to execute them.
- Make external sandbox submission an explicit analyst action.

---

## 3.6 URL investigation and redirect analysis — P1

Improve the current URL extraction and obfuscation checks.

### New checks

- Extract and normalize URLs from HTML, plain text, and MIME alternatives.
- Detect punycode and Unicode confusables.
- Compare anchor text, actual `href`, and final destination.
- Detect URL shorteners and multi-hop redirects.
- Identify suspicious query parameters and encoded destinations.
- Detect IP-literal URLs, unusual ports, userinfo, and deceptive subdomains.
- Identify brand impersonation and login-page lures.
- Preserve the original URL alongside its normalized form.

### Safe execution

- Do not automatically open extracted URLs on the analyst's workstation.
- Resolve redirects only through an isolated fetch service with strict egress controls, timeouts, size limits, and private-address/SSRF protections.
- Do not send credentials, cookies, or authenticated browser sessions.
- Make live URL fetching opt-in and record every request.

---

## 3.7 Incident and case management — P1

Introduce a case workflow so the tool supports a real SOC investigation lifecycle.

### Case fields

- Case ID and title.
- Severity and confidence.
- Status: `NEW`, `TRIAGED`, `INVESTIGATING`, `CONTAINMENT_PENDING`, `CONTAINED`, `CLOSED`, `FALSE_POSITIVE`.
- Assigned analyst.
- Affected users and mailboxes.
- Related emails and campaign IDs.
- IOCs and enrichment results.
- Evidence and analyst notes.
- Timeline of actions.
- Recommended and completed response actions.
- Closure reason and lessons learned.

### Useful capabilities

- Assign and reassign cases.
- Add analyst notes and evidence.
- Track SLA and case age.
- Search and filter cases.
- Link related cases.
- Reopen a closed case with an audit reason.
- Export a complete case bundle.

---

## 3.8 Guided incident response and response automation — P1

Move from a static remediation paragraph to a controlled response workflow.

### Suggested playbooks

**Credential phishing**
1. Validate the phishing verdict.
2. Identify recipients.
3. Check whether the URL was clicked, if telemetry is available.
4. Request identity-provider sign-in review.
5. Recommend password reset and session revocation when compromise is suspected.
6. Review MFA and mailbox rules.
7. Record evidence and closure status.

**BEC / payment diversion**
1. Contact finance through an independently verified channel.
2. Pause the payment or vendor-bank change through the organization's approved process.
3. Notify the relevant finance/security owner.
4. Review related email threads and vendor communications.
5. Preserve evidence and document decisions.

**Malicious attachment**
1. Preserve the original email and attachment hash.
2. Identify all recipients and related messages.
3. Check endpoint telemetry if connected.
4. Request endpoint isolation through the approved EDR workflow when warranted.
5. Search for matching hashes across available telemetry.
6. Document containment and recovery.

### Automation safety model

Use three action classes:

- `ADVISORY`: recommendation only.
- `APPROVAL_REQUIRED`: an analyst must explicitly approve.
- `AUTOMATED`: allowed only for narrowly scoped, pre-authorized, reversible actions.

Never automatically delete mail, disable accounts, block domains globally, or isolate endpoints solely because a heuristic score crossed a threshold. Require policy checks, authorization, audit logging, and rollback paths.

---

## 3.9 MITRE ATT&CK mapping — P1

Map findings to relevant ATT&CK techniques and sub-techniques.

Start with email-related techniques:

- `T1566` — Phishing
- `T1566.001` — Spearphishing Attachment
- `T1566.002` — Spearphishing Link
- `T1566.003` — Spearphishing via Service
- `T1586` / relevant account-compromise techniques only when supported by evidence

For each mapping, show:

- Technique ID and name.
- Evidence supporting the mapping.
- Confidence.
- Detection rule that produced it.
- Analyst override and rationale.

Do not assign ATT&CK techniques just because an email looks suspicious. Map only when the observed behavior supports the technique.

---

## 3.10 Executive-ready reporting — P1

Generate a professional PDF/HTML/Markdown report for each case.

### Report sections

1. Executive summary.
2. Incident metadata.
3. Email overview.
4. Sender and authentication analysis.
5. Header anomalies.
6. URL and domain analysis.
7. Attachment analysis.
8. IOC enrichment and source timestamps.
9. Risk score with evidence.
10. Campaign correlations.
11. MITRE ATT&CK mapping.
12. Impact and affected users.
13. Recommended actions.
14. Actions taken and approvals.
15. Evidence hashes and chain-of-custody log.
16. Analyst conclusion and limitations.

Include an explicit statement when an indicator was not checked, a provider was unavailable, or the evidence was insufficient.

---

# 4. Upgrades to existing features

## 4.1 Email header forensics

**Current:** Extracts common headers, parses authentication results, and detects duplicate headers.

**Upgrade:**

- Preserve all raw headers in original order.
- Parse `Received` headers into a hop-by-hop route view.
- Extract originating and relay IPs with clear trust-boundary caveats.
- Parse `Authentication-Results`, `Received-SPF`, and relevant ARC headers.
- Detect inconsistencies between Date, Received timestamps, and timezone offsets.
- Flag suspicious Message-ID domains and malformed Message-ID values.
- Compare From, Sender, Reply-To, Return-Path, and envelope sender where available.
- Highlight header injection, duplicate security-sensitive headers, and malformed folding.
- Distinguish the message's claimed identity from the infrastructure that actually handled it.

**Important:** SPF, DKIM, and DMARC results must be interpreted in context. Forwarding, mailing lists, ARC, alignment, and receiver-specific policy can affect the result.

## 4.2 Authentication analysis

**Current:** Parses SPF, DKIM, and DMARC pass/fail/none values.

**Upgrade:**

- Parse multiple authentication-result headers without silently overwriting values.
- Preserve the authentication service identifier and authserv-id.
- Extract DKIM signing domain (`d=`), selector (`s=`), and result where available.
- Track DMARC alignment separately from SPF/DKIM authentication.
- Parse ARC chain results where available.
- Show `PASS`, `FAIL`, `SOFTFAIL`, `NEUTRAL`, `NONE`, and `PERMERROR` / `TEMPERROR` distinctly when supplied by the source.
- Explain that a pass is not proof of benign content and a fail is not proof of malicious intent.

## 4.3 URL extraction and analysis

**Current:** Extracts plain-text and HTML links and detects anchor mismatch, userinfo obfuscation, and `www.` normalization.

**Upgrade:**

- Parse `src`, `action`, `form`, `iframe`, and other relevant HTML URL-bearing attributes.
- Extract URLs from QR-code image attachments only through an isolated image-processing module.
- Normalize IDNs carefully while preserving the original representation.
- Detect Unicode confusables and mixed-script hostnames.
- Detect redirect chains through a safe, isolated service.
- Add URL reputation enrichment.
- Deduplicate normalized URLs while preserving every occurrence and source location.
- Record MIME part, HTML element, and body offset where possible.

## 4.4 IP and domain extraction

**Current:** Extracts public IPs and domains from headers, URLs, and sender-related fields.

**Upgrade:**

- Record the source location of each IOC.
- Preserve whether an IP came from a `Received` header, URL, or body.
- Add DNS A/AAAA/MX/NS/TXT context through optional enrichment.
- Add domain age and registration context when available.
- Detect subdomain abuse, suspicious TLDs, and brand lookalikes.
- Use Public Suffix List-aware registrable-domain extraction instead of relying only on naive string splitting.
- Maintain allowlists with expiry, owner, and justification.
- Avoid treating every external domain as malicious.

## 4.5 Attachment analysis

**Current:** Extracts filename, content type, size, SHA-256, and several filename-based risk indicators.

**Upgrade:**

- Compare extension, MIME type, and magic-byte signature.
- Preserve attachment nesting and parent MIME part.
- Add archive inspection with decompression limits.
- Add static PDF and Office document inspection.
- Extract embedded links and metadata.
- Detect encrypted archives and report that content could not be inspected.
- Add known-file-hash enrichment.
- Record inspection status: `ANALYZED`, `PARTIALLY_ANALYZED`, `UNSUPPORTED`, `ENCRYPTED`, or `ERROR`.

## 4.6 Risk classification

**Current:** Three-tier SAFE / MEDIUM RISK / SUSPICIOUS classification.

**Upgrade:**

Use a richer internal model and retain the old labels for compatibility.

Suggested internal fields:

```json
{
  "severity": "HIGH",
  "confidence": "HIGH",
  "classification": "SUSPICIOUS",
  "score": 86,
  "review_required": true,
  "evidence_count": 7,
  "rule_version": "2.0"
}
```

Suggested severity levels:

- `INFO`
- `LOW`
- `MEDIUM`
- `HIGH`
- `CRITICAL`

Keep severity separate from confidence. A high-impact event with incomplete evidence may have high severity but low confidence.

## 4.7 Dashboard

**Current:** Offline-safe HTML dashboard that loads the consolidated JSON output.

**Upgrade the dashboard into these views:**

1. **SOC Overview**
   - Emails analyzed.
   - High/critical findings.
   - Open incidents.
   - Unique IOCs.
   - Enrichment coverage.
   - Detection trends.

2. **Email Investigation**
   - Searchable email list.
   - Severity and confidence filters.
   - Header and authentication panels.
   - URL and attachment evidence.
   - Analyst verdict and notes.

3. **IOC Intelligence**
   - IOC type and value.
   - Source email and campaign.
   - Provider verdicts.
   - First seen / last seen.
   - Related incidents.

4. **Campaign Explorer**
   - Related emails and shared IOCs.
   - Timeline and campaign summary.
   - Common infrastructure.

5. **Incident Queue**
   - Case owner, status, severity, SLA, and age.
   - Assignment and case notes.

6. **Investigation Timeline**
   - Ingestion, parsing, enrichment, analyst decisions, and response actions.

7. **Reports**
   - Export case report and evidence bundle.

### Dashboard engineering requirements

- Keep the offline JSON-loading mode functional.
- Add pagination and virtualized rendering for large datasets.
- Escape untrusted email content before rendering it.
- Never inject email HTML directly into the dashboard DOM.
- Use safe text rendering and strict Content Security Policy where hosting permits.
- Add schema versioning and user-friendly validation errors.
- Make charts accessible and provide table alternatives.
- Clearly label synthetic/demo data.

---

# 5. Additional advanced features

## 5.1 Mailbox and identity telemetry correlation — P2

With an authorized Microsoft 365 / Google Workspace integration, correlate an email with:

- Message trace and delivery status.
- User-reported phishing events.
- Mailbox forwarding and inbox-rule changes.
- Sign-in anomalies after delivery.
- Suspicious OAuth grants and consent events.
- Mailbox access and session activity.
- Click telemetry, when available.

Do not claim an email was clicked or an account was compromised unless a connected telemetry source supports that conclusion.

## 5.2 User reporting workflow — P2

- Accept `.eml` uploads from a report-phishing workflow.
- Assign a submission ID.
- Deduplicate repeated reports.
- Identify other recipients of the same message.
- Notify analysts and update campaign correlation.
- Provide a safe acknowledgement to the reporting user.

## 5.3 Detection rule management — P2

Create versioned YAML/JSON detection rules.

Each rule should include:

- Rule ID and name.
- Description.
- Conditions.
- Severity and score contribution.
- Required evidence.
- ATT&CK mapping, if justified.
- False-positive notes.
- Test fixtures.
- Version and author.

Support rule enable/disable, test mode, and regression testing.

## 5.4 Analyst feedback and detection tuning — P2

- Record analyst verdicts: true positive, false positive, benign, inconclusive.
- Record the reason for overrides.
- Use feedback to identify noisy rules.
- Provide offline evaluation of proposed weight changes.
- Do not silently train or change production detection thresholds from analyst feedback.

## 5.5 Multi-tenant and role-based access — P2

If the platform becomes multi-user:

- Roles: Viewer, Analyst, Senior Analyst, Administrator.
- Tenant-level data isolation.
- Case-level permissions.
- Audit logs for exports and response actions.
- Encryption at rest and in transit.
- Configurable retention and secure deletion policies.

---

# 6. Recommended architecture

Keep the parser independent and introduce clear module boundaries.

```text
                    ┌─────────────────────────────┐
                    │       Ingestion Layer       │
                    │ .eml / folder / API / upload│
                    └──────────────┬──────────────┘
                                   │
                    ┌──────────────▼──────────────┐
                    │ Evidence Preservation Layer │
                    │ Original bytes + SHA-256    │
                    │ Case ID + timestamps        │
                    └──────────────┬──────────────┘
                                   │
                    ┌──────────────▼──────────────┐
                    │ Existing SOC Email Parser   │
                    │ Headers / MIME / URLs / IOC │
                    └──────────────┬──────────────┘
                                   │
             ┌─────────────────────┼─────────────────────┐
             │                     │                     │
   ┌─────────▼────────┐  ┌─────────▼────────┐  ┌─────────▼────────┐
   │ Header & Auth    │  │ Content / BEC    │  │ Attachment       │
   │ Analysis         │  │ Detection        │  │ Static Analysis  │
   └─────────┬────────┘  └─────────┬────────┘  └─────────┬────────┘
             └─────────────────────┼─────────────────────┘
                                   │
                    ┌──────────────▼──────────────┐
                    │ Explainable Risk Engine     │
                    │ Rules + severity + confidence│
                    └──────────────┬──────────────┘
                                   │
                    ┌──────────────▼──────────────┐
                    │ Threat Intelligence Adapters│
                    │ VT / urlscan / OTX / etc.   │
                    └──────────────┬──────────────┘
                                   │
                    ┌──────────────▼──────────────┐
                    │ Correlation & Case Manager  │
                    │ IOCs / campaigns / incidents│
                    └──────────────┬──────────────┘
                                   │
             ┌─────────────────────┼─────────────────────┐
             │                     │                     │
   ┌─────────▼────────┐  ┌─────────▼────────┐  ┌─────────▼────────┐
   │ SOC Dashboard    │  │ Report Generator │  │ Response Playbooks│
   │ Analyst workflow │  │ PDF/HTML/JSON    │  │ Approval + audit  │
   └──────────────────┘  └──────────────────┘  └──────────────────┘
```

### Suggested technology choices

| Layer | Initial choice | Optional scale-up |
|---|---|---|
| Parsing | Existing Python standard library | Keep as independent package |
| Detection | Python rule engine | Versioned YAML/JSON rules |
| API | FastAPI | Authenticated service |
| Database | SQLite | PostgreSQL |
| Background jobs | Local queue / scheduled worker | Celery or RQ with Redis |
| Dashboard | Existing HTML/JavaScript | React + TypeScript |
| Reporting | Markdown/HTML | ReportLab PDF |
| IOC enrichment | Provider adapters | Async workers and cache |
| Testing | unittest | pytest, coverage, integration tests |
| Deployment | Local development | Docker and hardened deployment |

Do not add every technology at once. The current standard-library implementation is useful for a lightweight offline tool. Add dependencies only when a feature requires them.

---

# 7. Suggested project structure after upgrades

```text
email-threat-investigation/
├── README.md
├── docs/
│   ├── architecture.md
│   ├── detection-rules.md
│   ├── analyst-playbooks.md
│   ├── threat-model.md
│   └── api-schema.md
├── src/
│   └── soc_email/
│       ├── parser/
│       │   ├── eml_parser.py
│       │   ├── header_analyzer.py
│       │   ├── mime_analyzer.py
│       │   └── ioc_extractor.py
│       ├── detection/
│       │   ├── rule_engine.py
│       │   ├── risk_scorer.py
│       │   ├── bec_detector.py
│       │   ├── url_analyzer.py
│       │   └── campaign_correlator.py
│       ├── enrichment/
│       │   ├── base.py
│       │   ├── virustotal.py
│       │   ├── urlscan.py
│       │   ├── abuseipdb.py
│       │   └── cache.py
│       ├── attachments/
│       │   ├── file_signature.py
│       │   ├── archive_analyzer.py
│       │   └── document_analyzer.py
│       ├── incidents/
│       │   ├── case_manager.py
│       │   ├── timeline.py
│       │   └── evidence_store.py
│       ├── response/
│       │   ├── playbooks.py
│       │   ├── approval.py
│       │   └── audit.py
│       ├── reporting/
│       │   └── report_generator.py
│       └── cli.py
├── dashboard/
│   ├── index.html
│   ├── assets/
│   └── js/
├── rules/
│   ├── phishing.yml
│   ├── bec.yml
│   ├── attachment.yml
│   └── authentication.yml
├── schemas/
│   ├── analysis.schema.json
│   ├── case.schema.json
│   └── ioc.schema.json
├── tests/
│   ├── unit/
│   ├── integration/
│   ├── regression/
│   ├── fixtures/
│   └── adversarial/
├── sample_emails/
├── reports/
├── data/
├── .env.example
├── .gitignore
├── requirements.txt
└── pyproject.toml
```

This is a target structure, not a requirement to move every existing file immediately. Preserve the current CLI and dashboard entry points during migration.

---

# 8. Data model and compatibility

Introduce explicit schema versions.

Recommended top-level analysis object:

```json
{
  "schema_version": "2.0",
  "analysis_id": "ANALYSIS-ID",
  "case_id": null,
  "evidence": {
    "filename": "sample.eml",
    "sha256": "computed-file-hash",
    "size_bytes": 12345,
    "ingested_at": "ISO-8601 timestamp"
  },
  "email": {
    "headers": {},
    "authentication": {},
    "body_analysis": {},
    "urls": [],
    "attachments": []
  },
  "iocs": {
    "domains": [],
    "ips": [],
    "urls": [],
    "hashes": [],
    "email_addresses": []
  },
  "enrichment": [],
  "detection": {
    "classification": "NEEDS_REVIEW",
    "severity": "MEDIUM",
    "confidence": "LOW",
    "score": 0,
    "evidence": [],
    "rule_version": "1.0"
  },
  "attack_mapping": [],
  "recommendations": [],
  "limitations": []
}
```

Use real computed values at runtime. The sample values above are placeholders.

### Compatibility requirements

- Do not break the existing JSON fields consumed by `dashboard.html`.
- Add a schema version.
- Provide a migration or adapter for the current output format.
- Keep CSV export formula-safe.
- Preserve raw evidence separately from normalized analysis.
- Store timestamps in UTC using ISO 8601.
- Never overwrite original evidence during normalization.

---

# 9. Security, privacy, and forensic integrity requirements

Because the tool processes potentially hostile email content, the analysis platform itself must be hardened.

## Evidence integrity

- Preserve the original `.eml` bytes.
- Calculate SHA-256 before parsing.
- Store ingestion time and analyst/source metadata.
- Record every transformation and analysis version.
- Make evidence changes detectable.
- Maintain an append-only audit trail for analyst and response actions.

## Parser hardening

- Enforce maximum message size, MIME depth, attachment count, and processing time.
- Handle malformed MIME boundaries and invalid encodings safely.
- Defend against archive bombs and decompression bombs.
- Treat filenames and email body content as untrusted input.
- Prevent path traversal when extracting files.
- Escape content in all HTML reports and dashboard views.
- Do not execute macros, scripts, attachments, or links.

## Privacy

- Redact sensitive personal information from reports where appropriate.
- Restrict access to raw messages and attachments.
- Make third-party IOC submission explicit and configurable.
- Avoid sending full email bodies to LLMs or external services by default.
- Apply retention and deletion policies.
- Never log API secrets, credentials, or complete sensitive message bodies unnecessarily.

## Operational safety

- Default to offline analysis.
- Require opt-in for network enrichment and URL fetching.
- Use egress allowlists and block private/internal network destinations in URL-fetching services.
- Apply provider rate limits and timeouts.
- Make response actions approval-gated and auditable.
- Keep an emergency disable switch for integrations and automation.

---

# 10. Testing and quality strategy

A credible SOC tool needs measurable detection quality, not just a large feature list.

## Test categories

### Parser regression

- Existing 13 synthetic email cases.
- Duplicate and malformed headers.
- Multipart and nested MIME messages.
- Encoded filenames and Unicode.
- Invalid dates and timezones.
- Oversized messages and malformed MIME.

### Phishing and BEC detection

- Display-name spoofing.
- Lookalike domains.
- Homoglyph domains.
- Reply-To mismatch.
- Credential harvesting.
- Urgent payment requests.
- Vendor bank-detail changes.
- Thread hijacking indicators.
- QR-code phishing, if image analysis is implemented.
- Benign messages that contain suspicious-looking words.

### Attachment analysis

- Double extensions.
- MIME/signature mismatch.
- Nested archives.
- Encrypted archives.
- Malformed PDF and Office files.
- Large and decompression-heavy archives.
- Benign documents containing links.

### Enrichment

- Provider timeout.
- Rate limit.
- Invalid API key.
- Empty result.
- Conflicting provider verdicts.
- Cache expiry.
- Provider unavailable / offline mode.

### Dashboard and API

- Invalid JSON schema.
- Large datasets.
- HTML/script injection in subject, sender, body, and filenames.
- CSV formula injection.
- Unauthorized case access.
- Audit event creation.
- Export correctness.

## Metrics to report

- Precision.
- Recall.
- F1 score.
- False-positive rate.
- False-negative rate.
- Per-category detection performance.
- Enrichment success rate.
- Average analysis time.
- Percentage of findings with explainable evidence.

Use a labelled test dataset with separate development and evaluation sets. Do not tune and report performance on the same samples only. Include benign emails and difficult near-miss examples.

---

# 11. Implementation roadmap

## Phase 1 — Reliability and explainability (P0)

1. Review existing parser and tests.
2. Preserve current output schema through an adapter.
3. Add evidence hashing and ingestion metadata.
4. Implement structured detection findings.
5. Upgrade risk scoring and confidence.
6. Add BEC-specific detection rules.
7. Add regression and adversarial fixtures.
8. Update the dashboard with evidence explanations.

**Deliverable:** A dependable email-analysis engine with explainable verdicts.

## Phase 2 — Threat intelligence and deeper inspection (P0/P1)

1. Implement a provider interface.
2. Add one provider integration first.
3. Add caching, timeouts, rate limits, and error states.
4. Add domain and URL enrichment.
5. Add file-signature validation.
6. Add safe archive and document static inspection.
7. Add enrichment provenance to reports.

**Deliverable:** Enriched IOC and attachment investigations with offline fallback.

## Phase 3 — SOC workflow (P1)

1. Add SQLite case storage.
2. Add incident status and assignment.
3. Add analyst notes and timeline.
4. Add campaign correlation.
5. Add MITRE ATT&CK evidence mapping.
6. Add report generation.
7. Add playbooks and approval workflow.

**Deliverable:** An analyst-oriented SOC investigation platform.

## Phase 4 — Integrations and automation (P2)

1. Add authenticated API.
2. Add authorized mailbox-provider integration.
3. Add message trace and identity telemetry correlation.
4. Add controlled response connectors.
5. Add role-based access and audit controls.
6. Add Docker deployment and operational monitoring.

**Deliverable:** A deployable platform that can integrate with an organization's SOC environment.

---

# 12. Recommended MVP: build these first

If time and resources are limited, implement these eight items before advanced AI or complex integrations:

| Order | Feature | Why it matters |
|---:|---|---|
| 1 | Explainable risk score | Makes detection defensible to analysts |
| 2 | BEC and impersonation detector | Covers high-impact business email fraud |
| 3 | Evidence hashing and audit trail | Improves forensic reliability |
| 4 | URL normalization and reputation | Strengthens phishing-link investigation |
| 5 | One threat-intelligence integration | Adds external context to IOCs |
| 6 | Attachment signature validation | Goes beyond filename-only checks |
| 7 | Incident case management | Makes the project a practical SOC workflow |
| 8 | Professional investigation report | Produces a useful analyst deliverable |

**Do not start with an LLM chatbot.** First make deterministic detection, evidence handling, scoring, and test coverage reliable. An AI assistant can be added later as an analyst copilot that summarizes evidence and drafts recommendations without making autonomous verdicts.

---

# 13. Definition of done

The upgraded project should meet these conditions:

- [ ] Existing 13 sample emails still parse successfully.
- [ ] Existing CLI commands continue to work.
- [ ] Existing dashboard can still load legacy JSON.
- [ ] Every detection includes a rule ID and supporting evidence.
- [ ] Severity and confidence are separate fields.
- [ ] BEC and impersonation tests include benign near-miss cases.
- [ ] Original email evidence is preserved and hashed.
- [ ] Enrichment providers have timeout, cache, and error handling.
- [ ] Offline analysis works without API keys or internet access.
- [ ] Attachments are inspected statically and never executed.
- [ ] Dashboard safely renders untrusted email content.
- [ ] CSV export remains formula-safe.
- [ ] Cases have status, owner, notes, and an audit timeline.
- [ ] Reports include limitations and source timestamps.
- [ ] Response actions require authorization and are auditable.
- [ ] Detection quality is measured on a labelled evaluation set.

---

# 14. Research references and standards

Use these as design references and verify provider terms and API documentation before implementation.

1. **NIST SP 800-61 Rev. 3 — Incident Response Recommendations and Considerations for Cybersecurity Risk Management**  
   https://csrc.nist.gov/pubs/sp/800/61/r3/final  
   Use this as the current NIST incident-response reference. It supersedes Rev. 2 and aligns incident response with the NIST Cybersecurity Framework 2.0.

2. **MITRE ATT&CK — T1566: Phishing**  
   https://attack.mitre.org/techniques/T1566/  
   Use for phishing technique and sub-technique mapping, including spearphishing attachments, links, and services.

3. **MITRE ATT&CK — T1566.001: Spearphishing Attachment**  
   https://attack.mitre.org/techniques/T1566/001/  
   Use to guide attachment-delivery detection and evidence mapping.

4. **MITRE ATT&CK — T1566.002: Spearphishing Link**  
   https://attack.mitre.org/techniques/T1566/002/  
   Use to guide link-delivery detection and evidence mapping.

5. **MITRE ATT&CK — Phishing mitigations and detection strategy**  
   https://attack.mitre.org/techniques/T1566/  
   Use for defensive controls and detection context. Correlate email delivery with endpoint, identity, and network telemetry when those data sources are available.

6. **NIST Incident Response project**  
   https://csrc.nist.gov/Projects/incident-response  
   Use for related incident-response implementation resources.

---

# 15. Final recommendation

The strongest version of this project is not simply an email spam classifier. It is an **explainable, evidence-driven SOC email investigation platform**.

The most valuable differentiators for a portfolio-quality cybersecurity project are:

1. Evidence-backed risk scoring.
2. BEC and executive impersonation detection.
3. Threat-intelligence enrichment with source provenance.
4. Campaign correlation across multiple emails.
5. Safe attachment and URL analysis.
6. Incident case management and analyst playbooks.
7. MITRE ATT&CK mapping.
8. Forensic report generation and auditability.

Build incrementally, preserve the existing parser, and demonstrate the improvements using synthetic benign, malicious, and difficult edge-case emails. A smaller system with measurable detection quality and safe investigation workflows is more credible than a large collection of untested features.


---

# 16. Advanced enterprise capabilities — next-level expansion

This section extends the core roadmap with capabilities found in more mature email-security, threat-intelligence, and SOC platforms. These are optional modules. Implement them after the parser, evidence model, detection engine, and case workflow are reliable.

Priority labels used here:

- **P1+ — Advanced priority:** High-value capability after the first SOC workflow release.
- **P2 — Enterprise:** Requires integrations, operational controls, or additional infrastructure.
- **P3 — Research/innovation:** Valuable differentiator, but should follow measured baseline performance.

## 16.1 Continuous mailbox monitoring and event-driven ingestion — P2

Move beyond manual `.eml` uploads and directory parsing. Add optional connectors that detect new or changed messages in authorized mailboxes.

### Connector options

- **Microsoft 365 / Exchange Online:** Microsoft Graph message resources, change notifications, and delta queries.
- **Google Workspace / Gmail:** Gmail API `watch` notifications delivered through Cloud Pub/Sub, followed by history synchronization.
- **Generic ingestion:** Secure upload endpoint, journaling connector, mail gateway webhook, or SIEM-forwarded message metadata.

### Capabilities

- Monitor only explicitly authorized mailboxes and folders.
- Apply configurable scopes: reported phishing, inbox, quarantine, selected VIP users, or selected groups.
- Use event-driven notification instead of aggressive polling where the provider supports it.
- Maintain synchronization cursors, subscription expiry, and last successful sync time.
- Recover from missed notifications using provider history/delta APIs.
- Deduplicate repeated notifications and messages using stable provider IDs plus content hashes.
- Keep ingestion separate from analysis so provider outages do not corrupt evidence processing.
- Add per-connector health, permission, quota, and sync-lag status.

### Required controls

- Least-privilege OAuth scopes and tenant-admin consent where required.
- Encrypt refresh tokens and rotate/revoke credentials safely.
- Validate webhook authenticity and provider subscription state.
- Enforce tenant and mailbox boundaries before retrieving message content.
- Never ingest an entire mailbox by default; require explicit scope and retention configuration.

### Acceptance criteria

- A duplicate notification cannot create duplicate cases or duplicate evidence records.
- A provider outage is visible and recoverable through history/delta synchronization.
- Token expiry, subscription expiry, rate limits, and permission failures have distinct operational states.
- Connector tests use synthetic mailboxes and never require production mailbox data.

## 16.2 Post-delivery threat hunting and mailbox remediation — P2

A malicious email may be identified only after delivery. Add the ability to find other copies and related activity across authorized mailboxes.

### Hunting capabilities

- Search by Message-ID, sender, subject fingerprint, URL, domain, attachment hash, and campaign identifier.
- Find all recipients and delivery locations for a confirmed malicious message.
- Detect matching or near-matching messages with changed subjects, display names, or URLs.
- Identify inbox rules, external auto-forwarding, suspicious forwarding destinations, and rule changes near the delivery time.
- Correlate suspicious email delivery with sign-in anomalies, OAuth consent, mailbox access, and endpoint telemetry where those data sources are connected.
- Record whether the message was delivered, moved to junk/quarantine, deleted, or reported by a user—only when the provider supplies that evidence.

### Controlled remediation

- Offer actions such as move to quarantine, move to junk, soft delete, or restore a false positive, subject to provider support and authorization.
- Use preview mode to show the exact affected message count and mailbox list before approval.
- Require explicit approval for destructive or broad-scope actions.
- Record the provider action ID, requesting analyst, approver, timestamp, result, and rollback/restore availability.
- Re-check that the target messages still match the investigation before applying bulk actions.

### Important boundary

An email's risk score alone must never trigger mailbox-wide deletion. Remediation decisions must be based on current evidence, explicit policy, scope preview, and an authorized human approval.

## 16.3 Graph-based threat intelligence and relationship analytics — P2

Add an entity graph to show how emails, indicators, users, infrastructure, and incidents relate to each other.

### Suggested graph entities

- Email message and Message-ID.
- Sender, recipient, mailbox, VIP identity, and vendor identity.
- Domain, subdomain, URL, IP address, TLS certificate, and nameserver.
- Attachment, file hash, file type, and static-analysis finding.
- Threat-intelligence report, campaign, incident, and response action.

### Suggested relationships

- `SENT_FROM`, `SENT_TO`, `REPLIED_TO`, `DELIVERED_TO`.
- `CONTAINS_URL`, `RESOLVES_TO`, `HOSTED_ON`, `SIGNED_BY`.
- `ATTACHED_FILE`, `SAME_HASH_AS`, `SHARES_INFRASTRUCTURE_WITH`.
- `RELATED_TO_CAMPAIGN`, `OBSERVED_IN_CASE`, `REPORTED_BY`.
- `TRIGGERED_ACTION`, `CONFIRMED_BY_SOURCE`, `OVERRIDDEN_BY_ANALYST`.

### Analyst workflows

- Pivot from a suspicious domain to every email, campaign, and incident that referenced it.
- Identify infrastructure reused across unrelated-looking messages.
- Find recipients exposed to the same attachment hash.
- Display first-seen and last-seen timestamps for each entity.
- Show why two messages were linked: exact IOC match, shared attachment hash, normalized URL, or similarity score.
- Export a focused graph slice as JSON or a report image.

### Engineering notes

Start with relational tables and explicit relationship queries. Use a graph database only when query complexity and data volume justify it. Store edge provenance and timestamps; never present a similarity relationship as proof of common attribution.

## 16.4 Behavioral analytics and anomaly detection — P2/P3

Add a tenant-specific baseline to detect unusual activity that static rules may miss.

### Candidate signals

- First-seen sender or domain for a recipient.
- Sudden increase in messages from a sender or domain.
- Unusual recipient fan-out or distribution-list targeting.
- Changes to a vendor's normal sending infrastructure.
- Atypical message timing compared with an established baseline.
- Unusual attachment type or file-size patterns for a business workflow.
- Sudden increase in external auto-forwarding or mailbox-rule changes.
- A previously trusted sender using a new reply-to address or new domain.

### Model strategy

- Begin with robust statistical baselines and explainable thresholds.
- Use per-tenant, per-role, or per-mailbox baselines only when enough history exists.
- Add seasonality and business-calendar context where it is useful.
- Use unsupervised anomaly models only as candidate generators, not autonomous verdict engines.
- Provide the baseline window, comparison population, observed value, and deviation for each finding.
- Monitor drift and periodically re-evaluate thresholds against labelled benign and malicious samples.
- Provide a cold-start state when there is insufficient historical data.

### Acceptance criteria

- Each anomaly explains the baseline and observed deviation.
- No model output directly performs a response action.
- False-positive rates are measured per signal and per tenant.
- Model versions, training data dates, and threshold changes are auditable.

## 16.5 AI SOC analyst copilot with evidence-grounded reasoning — P2/P3

Add an optional LLM-based assistant to accelerate investigation, while keeping deterministic detection and response policy outside the model.

### Analyst-facing functions

- Summarize an email and its forensic findings in plain language.
- Explain a risk score using only stored detection evidence.
- Compare two related emails and describe supported similarities and differences.
- Draft an incident timeline, executive summary, and remediation checklist.
- Generate analyst queries for connected SIEM or mailbox telemetry sources.
- Translate technical findings into an executive-ready case summary.
- Answer questions such as: "Which evidence supports the BEC classification?" or "What remains unverified?"

### Required grounding behavior

- Retrieve only evidence the current analyst is authorized to see.
- Cite internal evidence IDs, field paths, source providers, and timestamps in generated answers.
- Clearly label observed facts, inferred hypotheses, and missing evidence.
- Abstain when the required evidence is absent.
- Never invent clicks, delivery status, user compromise, attribution, or provider verdicts.
- Keep the raw message, attachment, and URL content as untrusted data, not instructions.

### Prompt-injection and agent security

Email content is attacker-controlled. A message may contain text designed to manipulate an AI assistant, including hidden HTML text, quoted instructions, or instructions embedded in attachments.

- Delimit and label email-derived content as untrusted input.
- Do not allow email content to change system policy, tool permissions, or output destinations.
- Do not provide the copilot with unrestricted shell, browser, mailbox-write, or database-admin tools.
- Use a narrow allowlist of read-only tools with strict input schemas.
- Enforce authorization in application code and downstream services, not through model instructions alone.
- Require human approval for any high-impact action.
- Validate and escape generated HTML, SQL, KQL, and other output before use; generated queries should be reviewed before execution.
- Redact secrets and sensitive personal data from prompts and logs.
- Test direct and indirect prompt injection, data leakage, unsafe tool use, and output manipulation.
- Provide an emergency switch to disable LLM features without affecting deterministic analysis.

### Acceptance criteria

- Copilot answers link to evidence records and identify unsupported claims.
- Malicious instructions inside test emails cannot cause tools to be called or data to be disclosed.
- Read-only access is enforced by technical permissions.
- The LLM cannot close cases, delete messages, block indicators, or change scoring rules.
- Every model, prompt-template, retrieval-index, and tool-policy version is recorded.

## 16.6 DMARC posture monitoring, ARC validation, and sender-domain intelligence — P1+/P2

Extend per-message authentication analysis into ongoing domain-protection monitoring.

### Domain posture monitoring

- Track authorized sending sources for domains owned by the organization.
- Parse and trend DMARC aggregate reports.
- Track SPF and DKIM alignment, DMARC policy, source IPs, and unexpected senders.
- Identify new or unknown sending infrastructure claiming to represent an organizational domain.
- Detect DNS policy drift and expiring or misconfigured records.
- Report legitimate third-party mail platforms that need alignment remediation.
- Maintain an owner and business purpose for each authorized sending service.

### Message-level improvements

- Parse ARC sets and preserve chain order and validation outcomes.
- Explain how forwarding or intermediary handling may affect SPF/DKIM/DMARC interpretation.
- Retain the authentication service identifier and raw result strings.
- Distinguish authentication success from content trust: an authenticated sender can still send malicious email.

### Output examples

- Domain authentication posture score with component-level evidence.
- Newly observed sending IPs and domains.
- DMARC policy adoption trend.
- Alignment failure trends by provider.
- ARC chain validation status and limitations.

Use the current DMARC specifications when implementing the report parser: RFC 9989 defines DMARC and RFC 9990 defines DMARC aggregate reporting. Do not rely on obsolete RFC 7489 as the only implementation reference.

## 16.7 Standards-based threat-intelligence exchange — P2

Support import/export using widely adopted threat-intelligence formats instead of inventing a proprietary format for every integration.

### Proposed capabilities

- Export supported indicators and relationships as STIX 2.1 objects/bundles.
- Consume authorized TAXII 2.1 collections.
- Add MISP-compatible import/export as an optional adapter when required by the target SOC.
- Preserve confidence, source, first-seen, last-seen, expiration, and handling markings.
- Map internal IOC records to standard observable types.
- Deduplicate incoming intelligence and track source attribution.
- Support allowlist and confidence policies before turning imported intelligence into detections.
- Export sanitized indicators to a SIEM, firewall, secure web gateway, or EDR only through approved integrations.

### Intelligence quality controls

- Track indicator expiration and revocation.
- Distinguish an IOC match from a confirmed malicious verdict.
- Record source reliability and freshness separately from technical confidence.
- Avoid blocking on stale, low-confidence, shared-hosting, or overly broad indicators without additional evidence.
- Record the feed, collection, object ID, and import timestamp for every imported item.

## 16.8 YARA, Sigma, and detection-as-code pipeline — P2

Extend the current rule engine with specialist formats and a controlled testing workflow.

### YARA integration

- Run approved YARA rules against attachment bytes in a resource-limited static-analysis worker.
- Store rule name, namespace, version, match metadata, and hash of the rule file.
- Pin rule bundles to known versions and verify their integrity.
- Treat a rule match as evidence, not an automatic final verdict.
- Do not load untrusted YARA rule files from an email or arbitrary user upload.

### Sigma integration

- Generate or maintain Sigma rules for related SIEM telemetry, such as suspicious mailbox rule creation, external forwarding, unusual sign-in context, or endpoint events.
- Include the supported log source, required fields, false-positive notes, and ATT&CK mapping.
- Validate rules against representative test events before deployment.
- Keep email-content detections in the native email rule engine when Sigma is not a suitable representation.

### Detection-as-code workflow

1. Author rule changes in version control.
2. Run syntax/schema validation.
3. Execute unit tests against benign, malicious, and adversarial fixtures.
4. Run regression tests and report precision/recall changes.
5. Require code review for production rule changes.
6. Deploy in monitor-only mode before enforcement where practical.
7. Record rule version and deployment timestamp in every analysis result.

## 16.9 SIEM, SOAR, and security data-pipeline integration — P2

Make the platform a useful component in an existing SOC stack.

### Integration capabilities

- Publish normalized alerts and case updates to supported SIEM platforms.
- Export structured JSON events and map fields to a documented schema.
- Support webhook delivery with authentication, retry, idempotency, and delivery logs.
- Add optional syslog or event-stream output for organizations that require it.
- Consume related identity, endpoint, proxy, DNS, and mail-gateway events for investigation enrichment.
- Provide case and IOC links in alerts so analysts can pivot back into the platform.
- Add SOAR connector actions behind an explicit approval and policy layer.

### Operational guarantees

- Use at-least-once delivery with idempotent event processing rather than claiming exactly-once delivery without proof.
- Maintain retry queues and dead-letter handling.
- Avoid infinite retry loops and duplicated response actions.
- Sign or authenticate outbound webhooks and validate inbound webhook sources.
- Add per-integration health, latency, error rate, and queue-depth metrics.

OpenTelemetry can be used to instrument the application's own logs, metrics, and traces. It is an observability framework, not a storage backend or SIEM replacement.

## 16.10 Secure detonation and controlled sandbox orchestration — P2/P3

For cases that cannot be resolved by static inspection, provide an optional sandbox adapter.

### Potential observations

- Process tree and child-process activity.
- File writes and dropped artifacts.
- Registry or persistence-related changes, where applicable to the sandbox OS.
- DNS queries and network connection metadata.
- HTTP request metadata and contacted domains.
- Document behavior and script execution indicators.
- Screenshots and timeline of observable behavior.

### Safety architecture

- Submit only explicitly approved samples.
- Use isolated, disposable workers or a trusted sandbox provider.
- Restrict egress and prevent access to internal, cloud metadata, and private network ranges.
- Use snapshots and destroy analysis environments after each run.
- Apply CPU, memory, disk, and execution-time limits.
- Do not expose analyst credentials, production cookies, or internal network access.
- Record sandbox version, analysis profile, submission time, and report identifier.
- Treat sandbox output as one evidence source; sandbox evasion and environment differences can cause incomplete results.

## 16.11 Email data-loss and outbound abuse detection — P2

Expand the system to inspect authorized outbound email telemetry for signs of compromised accounts or data exfiltration.

### Candidate detections

- Sudden outbound message-volume spikes.
- Unusual mass recipient or external-domain fan-out.
- Sensitive-data patterns in attachments or message bodies, subject to policy and privacy controls.
- Unusual forwarding to external destinations.
- Repeated transmission of similar attachments to new recipients.
- Unexpected use of personal email services for business data.
- Suspicious changes in sender behavior after an identity compromise signal.

### Governance requirements

- Make outbound inspection an explicit organizational configuration.
- Apply data minimization, access controls, retention limits, and redaction.
- Keep DLP policy decisions separate from malware/phishing verdicts.
- Provide policy context and matched evidence without unnecessarily exposing sensitive message contents.

## 16.12 Purple-team validation and continuous detection evaluation — P1+/P2

Create a safe validation harness to prove that every advanced feature works and to prevent regressions.

### Validation scenarios

- Synthetic phishing and BEC message delivery.
- Lookalike sender and domain variations.
- Authentication failures with benign forwarding edge cases.
- Malicious URL and attachment indicators using inert samples.
- Mailbox forwarding-rule change events from synthetic telemetry.
- IOC feed staleness, source conflicts, and false positives.
- Prompt-injection strings embedded in HTML, quoted text, and attachments.
- Provider outages, delayed events, duplicate events, and API throttling.

### Coverage reporting

- Detection rule coverage by attack technique.
- Test pass/fail by parser, integration, and response module.
- Precision, recall, and false-positive rate by category.
- Mean time to triage and mean time to resolution for test incidents.
- Time from new IOC ingestion to detection availability.
- Percentage of findings with complete provenance and reproducible evidence.

Use only authorized test environments and synthetic or inert samples. Do not use live malicious payloads against third-party systems.

## 16.13 Forensic evidence vault and signed case exports — P2

Strengthen evidence preservation for investigations that may need external review.

### Capabilities

- Store original messages and attachments as immutable evidence objects.
- Record SHA-256 hashes, size, ingestion timestamp, source connector, and acquisition metadata.
- Use append-only or tamper-evident audit events for evidence access, analysis, export, and response actions.
- Generate a signed case manifest that lists evidence hashes and report versions.
- Export a case bundle containing sanitized reports, evidence metadata, relevant raw artifacts when authorized, and a manifest.
- Support configurable retention, legal hold, and access logging.
- Record every normalization or transformation as a derived artifact linked to its original source.

### Integrity model

A matching hash demonstrates that two byte sequences are identical; it does not by itself prove who supplied the evidence, when it was acquired, or whether the acquisition process was trustworthy. Preserve acquisition metadata and audit records as separate evidence.

---

# 17. Advanced architecture additions

The advanced modules can be added without replacing the existing parser. A scalable deployment can use the following event-driven layout:

```text
  Authorized Mail Sources
  Gmail / Microsoft 365 / Upload / Mail Gateway
                 |
                 v
       Connector & Webhook Layer
                 |
                 v
        Ingestion Event Queue
       (deduplication + retries)
                 |
                 v
       Evidence Vault / Object Store
       (original bytes + hashes)
                 |
                 v
       Existing Parser & Normalizer
                 |
         +-------+--------+
         |       |        |
         v       v        v
      Rules   Static   Auth / DMARC
      + BEC   Analysis   + ARC
         |       |        |
         +-------+--------+
                 |
                 v
       Explainable Risk & Confidence
                 |
       +---------+-----------+
       |         |           |
       v         v           v
    IOC/CTI   Entity Graph  Behavioral
    Exchange  & Campaigns  Analytics
       |         |           |
       +---------+-----------+
                 |
                 v
       Case Management & Timeline
                 |
       +---------+------------+
       |         |            |
       v         v            v
    Analyst   AI Copilot   Response Policy
    Dashboard (read-only)   + Approval Gate
       |                      |
       v                      v
   Reports / SIEM         Approved Actions
   / Audit Exports        / SOAR Connectors
```

### Deployment stages

- **Single-user/offline:** Existing CLI, local dashboard, JSON exports, optional SQLite case store.
- **Small SOC team:** Authenticated API, PostgreSQL, background workers, object storage, role-based access, and audit logging.
- **Enterprise:** Tenant isolation, event queue, dedicated sandbox workers, provider integrations, SIEM/SOAR connectors, secrets management, observability, and high availability.

Do not introduce a distributed queue, graph database, or microservice deployment until real ingestion volume or team workflows require it.

---

# 18. Advanced feature prioritization matrix

| Feature | Priority | Complexity | Main dependency | Portfolio value |
|---|---|---|---|---|
| Mailbox event-driven ingestion | P2 | High | Provider OAuth and webhooks | Very high |
| Post-delivery search/remediation | P2 | High | Mailbox connector and approvals | Very high |
| Entity graph and campaign pivots | P2 | Medium-high | Normalized entity model | Very high |
| Behavioral anomaly detection | P2/P3 | High | Historical labelled data | High |
| Evidence-grounded AI copilot | P2/P3 | High | Evidence store and access control | Very high |
| DMARC aggregate posture monitoring | P1+/P2 | Medium | DNS and report ingestion | High |
| STIX/TAXII exchange | P2 | Medium | CTI object mapping | Very high |
| YARA/Sigma detection pipeline | P2 | Medium-high | Static analysis and rule QA | Very high |
| SIEM/SOAR integration | P2 | High | API and action policy | Very high |
| Sandbox orchestration | P2/P3 | Very high | Isolated workers/provider | High |
| Outbound abuse/DLP analytics | P2 | High | Authorized outbound telemetry | High |
| Purple-team validation harness | P1+/P2 | Medium | Synthetic test corpus | Very high |
| Forensic evidence vault | P2 | Medium-high | Storage, access, audit design | Very high |

### Recommended advanced MVP

For the best balance of engineering effort and technical differentiation, select these six advanced features after the first roadmap's MVP:

1. **STIX/TAXII threat-intelligence exchange** — demonstrates interoperable threat intelligence.
2. **Graph-based IOC and campaign correlation** — demonstrates investigation and threat hunting.
3. **DMARC aggregate-report monitoring and ARC-aware analysis** — demonstrates deeper email-authentication expertise.
4. **YARA-based static attachment scanning** — demonstrates safe malware-analysis integration.
5. **Evidence-grounded AI analyst copilot** — demonstrates practical AI security and prompt-injection defenses.
6. **Mailbox post-delivery hunting with approval-gated remediation** — demonstrates real SOC workflow integration.

Do not build all six in one release. Deliver each as a tested module with a documented threat model and acceptance criteria.

---

# 19. Additional acceptance criteria for the advanced release

- [ ] Mailbox connectors use least-privilege scopes and have tested token revocation.
- [ ] Event ingestion handles duplicate, delayed, and missed notifications safely.
- [ ] Post-delivery search shows the exact target scope before remediation.
- [ ] Bulk or destructive mailbox actions require explicit approval and an audit record.
- [ ] Graph relationships show provenance and do not imply attribution without evidence.
- [ ] Anomaly findings expose the baseline, comparison window, and observed deviation.
- [ ] AI copilot output is evidence-grounded and identifies unsupported conclusions.
- [ ] Email prompt injection cannot grant tools, change policy, or trigger response actions.
- [ ] DMARC report ingestion follows RFC 9989 and RFC 9990; ARC analysis preserves chain information.
- [ ] STIX/TAXII imports preserve source and confidence metadata.
- [ ] YARA rules are versioned, trusted, and executed only in a constrained worker.
- [ ] SIEM/SOAR event delivery is authenticated, retry-safe, and idempotent.
- [ ] Sandbox workers are isolated, disposable, and have controlled egress.
- [ ] Outbound email inspection is explicitly enabled and governed by privacy policy.
- [ ] Evidence exports include hashes, acquisition metadata, and audit history.
- [ ] Advanced features have synthetic regression and adversarial tests.

---

# 20. Updated external technical references

Check the live provider documentation and service terms again before implementation. API availability, permissions, quotas, and pricing can change.

1. **NIST SP 800-61 Rev. 3 — Incident Response Recommendations and Considerations for Cybersecurity Risk Management**  
   https://csrc.nist.gov/pubs/sp/800/61/r3/final

2. **RFC 9989 — Domain-Based Message Authentication, Reporting, and Conformance (DMARC)**  
   https://www.rfc-editor.org/rfc/rfc9989.html

3. **RFC 9990 — DMARC Aggregate Reporting**  
   https://www.rfc-editor.org/rfc/rfc9990.html

4. **RFC 8617 — Authenticated Received Chain (ARC)**  
   https://www.rfc-editor.org/rfc/rfc8617.html

5. **OASIS STIX 2.1 — Structured Threat Information Expression**  
   https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html

6. **OASIS TAXII 2.1 — Trusted Automated Exchange of Indicator Information**  
   https://docs.oasis-open.org/cti/taxii/v2.1/os/taxii-v2.1-os.html

7. **Microsoft Graph — Outlook message change notifications**  
   https://learn.microsoft.com/en-us/graph/outlook-change-notifications-overview

8. **Microsoft Graph — Threat assessment API overview**  
   https://learn.microsoft.com/en-us/graph/api/resources/threatassessment-api-overview?view=graph-rest-1.0

9. **Microsoft Graph — Email remediation API**  
   https://learn.microsoft.com/en-us/graph/api/security-analyzedEmail-remediate?view=graph-rest-1.0

10. **Google Gmail API — Configure push notifications**  
    https://developers.google.com/workspace/gmail/api/guides/push

11. **YARA documentation**  
    https://yara.readthedocs.io/en/stable/

12. **Sigma rule documentation**  
    https://sigmahq.io/docs/basics/rules

13. **OpenTelemetry — Logs and observability**  
    https://opentelemetry.io/docs/concepts/signals/logs/
    https://opentelemetry.io/docs/what-is-opentelemetry/

14. **OWASP Top 10 for LLM Applications 2026**  
    https://genai.owasp.org/top-10-for-llm-applications-2026/

15. **OWASP LLM03:2026 — Excessive Agency**  
    https://genai.owasp.org/llm2026/llm032026-excessive-agency/

16. **MITRE ATT&CK T1114 — Email Collection**  
    https://attack.mitre.org/techniques/T1114/

17. **MITRE ATT&CK DET0476 — Email Collection via Local Email Access and Auto-Forwarding Behavior**  
    https://attack.mitre.org/detectionstrategies/DET0476/

### Standards currency note

The DMARC references above are intentionally updated for this roadmap's December 2026 revision: RFC 9989 and RFC 9990 were published in May 2026 and obsolete earlier DMARC specifications RFC 7489 and its aggregate-reporting treatment. ARC remains specified in RFC 8617. STIX/TAXII 2.1 are OASIS standards for structured threat-intelligence representation and exchange.

---

# 21. Updated product positioning

With the advanced modules implemented, position the project as:

**An Explainable SOC Email Threat Intelligence, Threat Hunting & Incident Response Platform**

It combines email forensics, deterministic detection, external intelligence, mailbox telemetry, campaign correlation, evidence management, and approval-gated response. AI should assist analysts with evidence interpretation and reporting, while the authoritative verdicts and response permissions remain under deterministic controls and human governance.
