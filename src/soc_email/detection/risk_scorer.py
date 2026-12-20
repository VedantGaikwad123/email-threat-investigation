"""Explainable evidence-based risk scoring engine with separate severity and confidence."""

import re
from typing import Any, Dict, List, Optional, Set

from .bec_detector import detect_bec_signals

SE_HIGH_RE = re.compile(
    r"\b(?:lottery|verify\s+your\s+identity|account.*suspend|enable.*macro|permanent\s+loss\s+of\s+access)\b",
    re.I,
)
SE_MED_RE = re.compile(r"\b(?:urgent|24\s*hours|12\s*hours|48\s*hours|immediately)\b", re.I)


def evaluate_risk(
    header_info: Dict[str, Any],
    effective_text: str,
    link_info: Dict[str, Any],
    attachments: List[Dict[str, Any]],
    lookalikes: List[str],
    mime_limits_exceeded: List[str],
    enrichment_results: List[Dict[str, Any]],
    config: Dict[str, Any],
) -> Dict[str, Any]:
    """
    Compute explainable severity score, separate confidence, v2.0 detection evidence,
    MITRE ATT&CK mappings, recommendations, limitations, and legacy compatibility assessment.
    """
    scoring_cfg = config.get("scoring", {})
    weights = scoring_cfg.get("weights", {})
    sev_thresholds = scoring_cfg.get("severity_thresholds", {})
    legacy_thresholds = scoring_cfg.get("legacy_thresholds", {})
    org_profile = config.get("org_profile", {})

    evidence: List[Dict[str, Any]] = []
    recommendations: List[str] = []
    limitations: List[str] = []
    dimensions: Dict[str, int] = {
        "authentication": 0,
        "headers": 0,
        "urls_domains": 0,
        "attachments": 0,
        "bec": 0,
        "social_engineering": 0,
        "threat_intelligence": 0,
    }

    def add_evidence(
        rule_id: str,
        dimension: str,
        signal: str,
        observed_value: Any,
        reason: str,
        default_weight: int,
    ) -> None:
        w = int(weights.get(rule_id, default_weight))
        dimensions[dimension] = dimensions.get(dimension, 0) + w
        evidence.append({
            "rule_id": rule_id,
            "dimension": dimension,
            "signal": signal,
            "weight": w,
            "observed_value": observed_value,
            "reason": reason,
        })

    # ── 1. Authentication Dimension ────────────────────────────────────────
    auth = header_info.get("authentication", {})
    spf = auth.get("spf", "unknown")
    dkim = auth.get("dkim", "unknown")
    dmarc = auth.get("dmarc", "unknown")

    auth_failures = [m for m, v in (("SPF", spf), ("DKIM", dkim), ("DMARC", dmarc)) if v in ("fail", "softfail")]
    auth_none = [m for m, v in (("SPF", spf), ("DKIM", dkim), ("DMARC", dmarc)) if v == "none"]
    auth_errors = [m for m, v in (("SPF", spf), ("DKIM", dkim), ("DMARC", dmarc)) if v in ("permerror", "temperror")]

    auth_missing = spf == "unknown" and dkim == "unknown" and dmarc == "unknown"
    if auth_missing:
        add_evidence(
            "AUTH-005",
            "authentication",
            "Missing Authentication-Results header",
            "spf=unknown, dkim=unknown, dmarc=unknown",
            "No Authentication-Results or Received-SPF header present; sender identity could not be verified.",
            25,
        )
        limitations.append("Authentication-Results header absent; SPF, DKIM, and DMARC could not be verified.")

    if len(auth_failures) == 1:
        add_evidence(
            "AUTH-001",
            "authentication",
            f"Single authentication mechanism failure ({auth_failures[0]})",
            f"{auth_failures[0]}={ {'SPF': spf, 'DKIM': dkim, 'DMARC': dmarc}[auth_failures[0]] }",
            "A single authentication check failed (can occur during benign forwarding); interpret with other signals.",
            18,
        )
    elif len(auth_failures) >= 2:
        add_evidence(
            "AUTH-001",
            "authentication",
            f"Email authentication failure ({auth_failures[0]})",
            ", ".join(auth_failures),
            f"Multiple authentication mechanisms failed ({', '.join(auth_failures)}).",
            18,
        )
        add_evidence(
            "AUTH-002",
            "authentication",
            "Multi-mechanism authentication failure",
            ", ".join(auth_failures),
            f"{len(auth_failures)} of 3 email authentication checks failed ({', '.join(auth_failures)}).",
            32,
        )

    if len(auth_none) == 3:
        add_evidence(
            "AUTH-003",
            "authentication",
            "No email authentication present (SPF/DKIM/DMARC all none)",
            "spf=none, dkim=none, dmarc=none",
            "Sender domain lacks enforced SPF, DKIM, and DMARC records.",
            45,
        )
    elif "DMARC" in auth_none:
        add_evidence(
            "AUTH-004",
            "authentication",
            "DMARC policy not enforced (dmarc=none)",
            f"spf={spf}, dkim={dkim}, dmarc=none",
            "Sender domain does not publish or enforce a DMARC policy.",
            15,
        )

    if auth_errors:
        add_evidence(
            "AUTH-006",
            "authentication",
            f"Authentication evaluation error ({', '.join(auth_errors)})",
            ", ".join(auth_errors),
            "Mail receiver reported permerror/temperror while evaluating authentication.",
            20,
        )
        limitations.append(f"Authentication evaluation error reported for {', '.join(auth_errors)}.")

    # ── 2. Header Integrity Dimension ──────────────────────────────────────
    anomalies: List[str] = list(header_info.get("anomalies", []))
    dup_headers = [a for a in anomalies if a.startswith("duplicate_")]
    if dup_headers:
        add_evidence(
            "HDR-001",
            "headers",
            "Duplicate identity or Authentication-Results headers detected",
            dup_headers,
            "Duplicate headers can indicate header smuggling or injection across mail relays.",
            35,
        )

    if header_info.get("internal_from") and header_info.get("reply_mismatch"):
        add_evidence(
            "HDR-003",
            "headers",
            "Internal corporate From domain paired with external Reply-To hijack",
            sorted(header_info.get("reply_domains", set())),
            "Message claims an internal corporate sender while directing replies to an external domain (possible account compromise).",
            55,
        )
        recommendations.append(
            "Immediately audit the claimed internal sender account for unauthorized sign-ins, inbox forwarding rules, and revoke active sessions."
        )
    elif header_info.get("reply_mismatch"):
        add_evidence(
            "HDR-002",
            "headers",
            "Reply-To domain differs from From domain",
            sorted(header_info.get("reply_domains", set())),
            "Replies are redirected to a domain different from the displayed From address.",
            25,
        )

    if header_info.get("return_mismatch") or header_info.get("sender_mismatch"):
        add_evidence(
            "HDR-004",
            "headers",
            "Envelope Return-Path or Sender header differs from From domain",
            [a for a in anomalies if a.startswith(("return_path_domain_mismatch", "sender_header_domain_mismatch"))],
            "Envelope/Sender infrastructure domain diverges from the visible From domain.",
            15,
        )

    if "untrusted_authentication_results_authserv_id" in anomalies or "date_received_timestamp_skew" in anomalies:
        add_evidence(
            "HDR-005",
            "headers",
            "Untrusted Authentication-Results service or header timestamp skew",
            [a for a in anomalies if a in ("untrusted_authentication_results_authserv_id", "date_received_timestamp_skew")],
            "Authentication header originated from an untrusted authserv-id or Date/Received timestamps skew > 24h.",
            12,
        )

    if any(a in anomalies for a in ("malformed_message_id", "suspicious_message_id_domain", "malformed_date_header")) or mime_limits_exceeded:
        add_evidence(
            "HDR-006",
            "headers",
            "Malformed header or MIME structural limit exceeded",
            [a for a in anomalies if "message_id" in a or "date" in a] + mime_limits_exceeded,
            "Header syntax or MIME recursion/part limits triggered safety boundaries.",
            15,
        )

    # ── 3. URL & Domain Dimension ──────────────────────────────────────────
    link_details = link_info.get("link_details", [])
    url_anomalies = link_info.get("anomalies", [])

    anchor_mismatches = [ld["url"] for ld in link_details if ld.get("anchor_mismatch")]
    if anchor_mismatches:
        add_evidence(
            "URL-001",
            "urls_domains",
            "Displayed anchor text host differs from actual href destination",
            anchor_mismatches,
            "Visible link text claims a different domain than the underlying URL target.",
            35,
        )

    userinfo_or_bs = [
        ld["url"] for ld in link_details if ld.get("has_userinfo") or ld.get("backslash_differential")
    ]
    if userinfo_or_bs:
        add_evidence(
            "URL-002",
            "urls_domains",
            "URL userinfo (@) or backslash parser-differential obfuscation",
            userinfo_or_bs,
            "URL embeds credentials/userinfo or backslash authority characters to mask the true destination host.",
            35,
        )

    if lookalikes:
        add_evidence(
            "URL-003",
            "urls_domains",
            "Lookalike, homoglyph, IDN/punycode, or brand-spoofing domain",
            lookalikes,
            f"Domain mimics a protected brand or sender via homoglyphs, punycode, or subdomain embedding ({', '.join(lookalikes)}).",
            45,
        )

    ip_or_port = [ld["url"] for ld in link_details if ld.get("is_ip_literal") or ld.get("unusual_port")]
    if ip_or_port:
        add_evidence(
            "URL-004",
            "urls_domains",
            "IP-literal URL or non-standard port",
            ip_or_port,
            "URL targets a raw IP address or non-standard HTTP/HTTPS port.",
            25,
        )

    short_or_redir = [ld["url"] for ld in link_details if ld.get("is_shortener") or ld.get("redirect_params")]
    if short_or_redir:
        add_evidence(
            "URL-005",
            "urls_domains",
            "URL shortener or open-redirect query parameter detected",
            short_or_redir,
            "Link obscures final destination via a URL shortener or redirect query parameter.",
            20,
        )

    dangerous_schemes = [a for a in url_anomalies if a.startswith("dangerous_uri_scheme:")]
    if dangerous_schemes:
        add_evidence(
            "URL-006",
            "urls_domains",
            "Executable or local-handler URI scheme in HTML body",
            dangerous_schemes,
            "HTML contains a non-HTTP executable or handler URI scheme (e.g., javascript:, data:, file:, ms-msdt:).",
            30,
        )

    # ── 4. Attachment Dimension ────────────────────────────────────────────
    crit_atts = [
        a["filename"]
        for a in attachments
        if a.get("critical_risk_extension")
        or a.get("double_extension")
        or a.get("rtlo_detected")
        or a.get("control_chars_detected")
        or a.get("trailing_ws_or_dot")
    ]
    if crit_atts:
        add_evidence(
            "ATT-001",
            "attachments",
            "High-risk executable/macro, double-extension, RTLO, or control-character filename",
            crit_atts,
            "Attachment carries a dangerous executable/macro extension or filename-spoofing characters.",
            50,
        )
    elif any(a.get("suspicious") and a.get("extension") in (".zip", ".rar", ".7z", ".htm", ".html", ".svg", ".mht", ".mhtml") for a in attachments):
        arch_atts = [a["filename"] for a in attachments if a.get("suspicious")]
        add_evidence(
            "ATT-002",
            "attachments",
            "Archive or HTML/SVG attachment requires isolated inspection",
            arch_atts,
            "Attachment uses an archive or active web container format commonly used to bypass email gateways.",
            20,
        )

    sig_mismatches = [a["filename"] for a in attachments if a.get("signature_mismatch")]
    if sig_mismatches:
        add_evidence(
            "ATT-003",
            "attachments",
            "File magic-byte signature contradicts declared extension",
            sig_mismatches,
            "Binary/header signature does not match the claimed attachment extension.",
            50,
        )

    high_static = [
        f"{a['filename']}: {', '.join(a.get('static_findings', []))}"
        for a in attachments
        if any(
            f.startswith((
                "ooxml_vba_macro_present",
                "ooxml_external_relationship",
                "ole2_vba_macro",
                "pdf_javascript",
                "pdf_js_action",
                "pdf_launch_action",
                "archive_contains_high_risk_file",
                "archive_contains_double_extension",
                "archive_contains_control_or_rtlo",
                "archive_path_traversal",
            ))
            for f in a.get("static_findings", [])
        )
    ]
    if high_static:
        add_evidence(
            "ATT-004",
            "attachments",
            "Malicious static payload indicators (VBA macro, PDF JS/Launch, or risky archive member)",
            high_static,
            "Static non-executing inspection uncovered embedded macros, scripts, external template links, or risky archive entries.",
            40,
        )

    html_att_risks = [
        a["filename"]
        for a in attachments
        if any(f in ("html_attachment_password_input", "html_attachment_active_script") for f in a.get("static_findings", []))
    ]
    if html_att_risks:
        add_evidence(
            "ATT-005",
            "attachments",
            "HTML/SVG attachment contains credential form or active script",
            html_att_risks,
            "Attached HTML/SVG payload includes password inputs or embedded JavaScript.",
            35,
        )

    encrypted_or_limited = [
        a["filename"]
        for a in attachments
        if a.get("inspection_status") in ("ENCRYPTED", "PARTIALLY_ANALYZED", "ERROR")
    ]
    if encrypted_or_limited:
        add_evidence(
            "ATT-006",
            "attachments",
            "Attachment encrypted or exceeded static decompression limits",
            encrypted_or_limited,
            "Archive could not be fully inspected statically due to encryption or decompression bounds.",
            25,
        )
        limitations.append(f"Attachment static inspection incomplete for: {', '.join(encrypted_or_limited)}.")

    pdf_medium = [
        a["filename"]
        for a in attachments
        if any(f in ("pdf_open_action", "pdf_additional_actions", "pdf_embedded_files") for f in a.get("static_findings", []))
    ]
    if pdf_medium:
        add_evidence(
            "ATT-007",
            "attachments",
            "PDF contains automatic action or embedded files",
            pdf_medium,
            "PDF attachment declares OpenAction, AA, or EmbeddedFiles structures.",
            20,
        )

    # ── 5. BEC & Social Engineering Dimensions ─────────────────────────────
    bec_signals = detect_bec_signals(header_info, effective_text, org_profile)
    for sig in bec_signals:
        add_evidence(
            sig["rule_id"],
            "bec",
            sig["signal"],
            sig["observed_value"],
            sig["reason"],
            30 if sig["rule_id"] in ("BEC-001", "BEC-007") else 18,
        )

    subject = str(header_info.get("headers", {}).get("Subject", "") or "")
    combined_se = f"{subject}\n{effective_text}"
    se_high = SE_HIGH_RE.search(combined_se)
    se_med = SE_MED_RE.search(combined_se)
    if se_high:
        add_evidence(
            "SE-001",
            "social_engineering",
            "High-risk phishing or macro-enable lure language",
            se_high.group(0),
            "Text uses classic phishing threats (account suspension, lottery, or macro-enable instructions).",
            15,
        )
    elif se_med and not bec_signals:
        add_evidence(
            "SE-002",
            "social_engineering",
            "Urgency or short-deadline pressure phrasing",
            se_med.group(0),
            "Message applies artificial time pressure to discourage verification.",
            10,
        )

    # ── 6. Threat Intelligence Dimension ───────────────────────────────────
    ti_malicious = [r for r in enrichment_results if r.get("verdict") == "MALICIOUS"]
    ti_suspicious = [r for r in enrichment_results if r.get("verdict") == "SUSPICIOUS"]
    if ti_malicious:
        add_evidence(
            "TI-001",
            "threat_intelligence",
            "Threat-intelligence provider flagged indicator as MALICIOUS",
            [f"{r['provider']}:{r['indicator']}" for r in ti_malicious],
            "External enrichment provider returned a malicious reputation verdict.",
            40,
        )
    elif ti_suspicious:
        add_evidence(
            "TI-002",
            "threat_intelligence",
            "Threat-intelligence provider flagged indicator as SUSPICIOUS",
            [f"{r['provider']}:{r['indicator']}" for r in ti_suspicious],
            "External enrichment provider returned a suspicious reputation verdict.",
            20,
        )

    if not enrichment_results:
        limitations.append("Offline analysis only; external threat-intelligence enrichment was not executed.")

    # ── 7. Aggregate Score, Severity, Confidence & Classification ──────────
    score = sum(dimensions.values())

    crit_th = int(sev_thresholds.get("CRITICAL", 85))
    high_th = int(sev_thresholds.get("HIGH", 50))
    med_th = int(sev_thresholds.get("MEDIUM", 25))
    low_th = int(sev_thresholds.get("LOW", 10))

    if score >= crit_th:
        severity = "CRITICAL"
    elif score >= high_th:
        severity = "HIGH"
    elif score >= med_th:
        severity = "MEDIUM"
    elif score >= low_th:
        severity = "LOW"
    else:
        severity = "INFO"

    susp_th = int(legacy_thresholds.get("SUSPICIOUS", 50))
    med_legacy_th = int(legacy_thresholds.get("MEDIUM RISK", 25))

    if score >= susp_th:
        legacy_classification = "SUSPICIOUS"
    elif score >= med_legacy_th:
        legacy_classification = "MEDIUM RISK"
    else:
        legacy_classification = "SAFE"

    review_required = bool(
        auth_missing
        or auth_errors
        or encrypted_or_limited
        or mime_limits_exceeded
        or (len(auth_failures) == 1 and score < susp_th)
    )

    if score >= high_th:
        v2_classification = "HIGH_RISK"
    elif auth_missing and score < high_th:
        v2_classification = "NEEDS_REVIEW"
    elif score >= med_th:
        v2_classification = "MEDIUM_RISK"
    elif review_required:
        v2_classification = "NEEDS_REVIEW"
    else:
        v2_classification = "SAFE"

    active_dimensions = sum(1 for v in dimensions.values() if v > 0)
    if auth_missing and active_dimensions <= 1:
        confidence = "LOW"
    elif active_dimensions >= 2 or (score == 0 and not auth_missing and not review_required):
        confidence = "HIGH"
    elif active_dimensions == 1 and not auth_missing:
        confidence = "MEDIUM"
    else:
        confidence = "LOW"

    # ── 8. MITRE ATT&CK Evidence-Based Mapping ─────────────────────────────
    attack_mapping: List[Dict[str, Any]] = []
    att_ev_rules = [e["rule_id"] for e in evidence if e["dimension"] == "attachments" and e["rule_id"] in ("ATT-001", "ATT-002", "ATT-003", "ATT-004", "ATT-005")]
    url_ev_rules = [e["rule_id"] for e in evidence if e["dimension"] == "urls_domains" and e["rule_id"] in ("URL-001", "URL-002", "URL-003", "URL-004", "URL-005", "URL-006")]
    bec_ev_rules = [e["rule_id"] for e in evidence if e["dimension"] == "bec"]

    if att_ev_rules and score >= med_th:
        attack_mapping.append({
            "technique_id": "T1566.001",
            "technique_name": "Phishing: Spearphishing Attachment",
            "confidence": confidence,
            "rule_ids": att_ev_rules,
            "evidence": "Suspicious or weaponized attachment indicators observed.",
        })
    if url_ev_rules and score >= med_th:
        attack_mapping.append({
            "technique_id": "T1566.002",
            "technique_name": "Phishing: Spearphishing Link",
            "confidence": confidence,
            "rule_ids": url_ev_rules,
            "evidence": "Deceptive, obfuscated, or lookalike URL indicators observed.",
        })
    if bec_ev_rules and not att_ev_rules and not url_ev_rules and score >= med_th:
        attack_mapping.append({
            "technique_id": "T1566",
            "technique_name": "Phishing (Social Engineering / BEC)",
            "confidence": confidence,
            "rule_ids": bec_ev_rules,
            "evidence": "Executive impersonation or financial redirection lures without link/attachment payload.",
        })

    # ── 9. Recommended Actions ─────────────────────────────────────────────
    if any(e["rule_id"] in ("BEC-001", "BEC-002", "BEC-003", "BEC-004", "HDR-002", "HDR-003") for e in evidence):
        recommendations.append(
            "Do not approve payment changes, wire transfers, or gift-card purchases using contact details supplied in the email; verify via an independently known channel."
        )
    if att_ev_rules or encrypted_or_limited:
        recommendations.append("Do not open or enable macros on attachments; detonate suspicious files in an isolated sandbox.")
    if url_ev_rules:
        recommendations.append("Block flagged domains/URLs at the secure web gateway and DNS sinkhole; check proxy logs for clicks.")
    if len(auth_failures) >= 2 or len(auth_none) == 3:
        recommendations.append("Quarantine unauthenticated/spoofed message and enforce DMARC p=reject on protected domains.")
    if not recommendations:
        recommendations.append("No immediate threat indicators detected; retain baseline audit log.")

    recommendations = list(dict.fromkeys(recommendations))
    reasons = [e["signal"] for e in evidence]
    if not reasons:
        reasons = ["Valid authentication with no suspicious links, attachments, or header anomalies"]

    return {
        "detection": {
            "classification": v2_classification,
            "legacy_classification": legacy_classification,
            "severity": severity,
            "confidence": confidence,
            "score": score,
            "severity_score": score,
            "review_required": review_required,
            "evidence_count": len(evidence),
            "rule_version": str(scoring_cfg.get("rule_version", "2.0")),
            "dimensions": dimensions,
            "evidence": evidence,
        },
        "risk_assessment": {
            "classification": legacy_classification,
            "score": score,
            "severity": severity,
            "confidence": confidence,
            "reasons": reasons,
        },
        "attack_mapping": attack_mapping,
        "recommendations": recommendations,
        "limitations": limitations,
    }
