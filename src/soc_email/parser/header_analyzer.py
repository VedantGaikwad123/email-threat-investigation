"""Email header forensics, authentication parsing, and hop-by-hop route extraction."""

import ipaddress
import re
from email.utils import getaddresses, parsedate_to_datetime
from typing import Any, Dict, List, Optional, Set, Tuple

REGEX_IPV4_SIMPLE = (
    r"(?<![\d.])"
    r"(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}"
    r"(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)"
    r"(?![\d.])"
)
REGEX_IPV6_TOKEN = r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:])"

AUTH_PRIORITY = (
    "fail",
    "permerror",
    "temperror",
    "softfail",
    "none",
    "neutral",
    "bestguesspass",
    "pass",
)

IDENTITY_SENSITIVE_HEADERS = (
    "From",
    "Reply-To",
    "Return-Path",
    "Sender",
    "Authentication-Results",
    "Subject",
)


def extract_addresses(header_values: List[str]) -> List[str]:
    """Extract normalized lowercase email addresses from header value list."""
    addrs: List[str] = []
    for _, addr in getaddresses(header_values):
        cleaned = addr.strip().lower()
        if cleaned and "@" in cleaned:
            addrs.append(cleaned)
    return list(dict.fromkeys(addrs))


def extract_display_and_addresses(header_values: List[str]) -> List[Tuple[str, str]]:
    """Extract (display_name, lowercase_email_address) pairs from headers."""
    pairs: List[Tuple[str, str]] = []
    for name, addr in getaddresses(header_values):
        cleaned_addr = addr.strip().lower()
        if cleaned_addr and "@" in cleaned_addr:
            pairs.append((name.strip(), cleaned_addr))
    return pairs


def domain_of_address(addr: str) -> str:
    """Return lowercase domain portion of an email address."""
    if "@" not in addr:
        return ""
    return addr.rsplit("@", 1)[-1].strip().lower().rstrip(".")


def _strip_rfc8601_comments_and_quotes(text: str) -> str:
    """Remove parenthesized RFC 5322/8601 comments and quoted strings before clause matching."""
    out: List[str] = []
    depth = 0
    in_quote = False
    escaped = False
    for ch in text:
        if in_quote:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_quote = False
            continue
        if ch == '"':
            in_quote = True
            continue
        if ch == "(":
            depth += 1
            continue
        if ch == ")":
            if depth > 0:
                depth -= 1
            continue
        if depth == 0:
            out.append(ch)
    return "".join(out)


def _summarize_verdicts(vals: List[str]) -> str:
    """Pick the most severe/worst verdict across multiple observations."""
    if not vals:
        return "unknown"
    for priority in AUTH_PRIORITY:
        if priority in vals:
            return priority
    return vals[0]


def parse_auth_results(
    raw_headers: List[str],
    trusted_authserv_ids: Optional[Set[str]] = None,
    arc_headers: Optional[List[str]] = None,
    received_spf_headers: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Parse SPF, DKIM, and DMARC verdicts safely from Authentication-Results, ARC, and Received-SPF."""
    statuses: Dict[str, List[str]] = {"spf": [], "dkim": [], "dmarc": []}
    authserv_ids: List[str] = []
    untrusted_authserv_ids: List[str] = []
    dkim_domains: List[str] = []
    dkim_selectors: List[str] = []
    spf_mailfrom: List[str] = []
    dmarc_header_from: List[str] = []
    trusted_set = {t.lower().strip() for t in (trusted_authserv_ids or set()) if t.strip()}

    for hdr in raw_headers:
        stripped = _strip_rfc8601_comments_and_quotes(hdr).strip()
        clauses = [c.strip() for c in stripped.split(";") if c.strip()]
        if not clauses:
            continue

        first_clause = clauses[0]
        # First semicolon clause is authserv-id if it does not begin with mech=result
        authserv_id = ""
        mech_clauses = clauses
        if not re.match(r"^(?:spf|dkim|dmarc|arc|iprev|compauth)\s*=", first_clause, re.I):
            authserv_id = first_clause.split()[0].lower()
            authserv_ids.append(authserv_id)
            mech_clauses = clauses[1:]
            if trusted_set and authserv_id not in trusted_set:
                untrusted_authserv_ids.append(authserv_id)
        elif trusted_set:
            untrusted_authserv_ids.append("missing_authserv_id")

        for clause in mech_clauses:
            lower_clause = clause.lower()
            m_verdict = re.match(r"^(spf|dkim|dmarc)\s*=\s*([a-z0-9_-]+)\b", lower_clause)
            if not m_verdict:
                continue
            mech, result = m_verdict.group(1), m_verdict.group(2)
            statuses[mech].append(result)
            if mech == "dkim":
                d_match = re.search(r"\bheader\.d\s*=\s*([^\s;]+)", lower_clause)
                s_match = re.search(r"\bheader\.s\s*=\s*([^\s;]+)", lower_clause)
                if d_match:
                    dkim_domains.append(d_match.group(1).strip().rstrip("."))
                if s_match:
                    dkim_selectors.append(s_match.group(1).strip())
            elif mech == "spf":
                mf_match = re.search(r"\bsmtp\.mailfrom\s*=\s*([^\s;]+)", lower_clause)
                if mf_match:
                    spf_mailfrom.append(mf_match.group(1).strip())
            elif mech == "dmarc":
                hf_match = re.search(r"\bheader\.from\s*=\s*([^\s;]+)", lower_clause)
                if hf_match:
                    dmarc_header_from.append(hf_match.group(1).strip().rstrip("."))

    # Parse Received-SPF if present as supporting metadata
    received_spf_verdicts: List[str] = []
    for spf_hdr in (received_spf_headers or []):
        m_rspf = re.match(r"^\s*([a-z0-9_-]+)\b", spf_hdr.lower())
        if m_rspf:
            received_spf_verdicts.append(m_rspf.group(1))
            if not statuses["spf"]:
                statuses["spf"].append(m_rspf.group(1))

    # Parse ARC-Authentication-Results chain verdicts separately
    arc_chain: List[Dict[str, str]] = []
    for arc_hdr in (arc_headers or []):
        cleaned = _strip_rfc8601_comments_and_quotes(arc_hdr).lower()
        instance_m = re.search(r"\bi\s*=\s*(\d+)", cleaned)
        entry = {"instance": instance_m.group(1) if instance_m else "unknown"}
        for mech in ("spf", "dkim", "dmarc"):
            m_arc = re.search(rf"(?:^|[;\s]){mech}\s*=\s*([a-z0-9_-]+)", cleaned)
            if m_arc:
                entry[mech] = m_arc.group(1)
        if len(entry) > 1:
            arc_chain.append(entry)

    return {
        "spf": _summarize_verdicts(statuses["spf"]),
        "dkim": _summarize_verdicts(statuses["dkim"]),
        "dmarc": _summarize_verdicts(statuses["dmarc"]),
        "all_values": statuses,
        "authserv_ids": list(dict.fromkeys(authserv_ids)),
        "untrusted_authserv_ids": list(dict.fromkeys(untrusted_authserv_ids)),
        "dkim_domains": list(dict.fromkeys(dkim_domains)),
        "dkim_selectors": list(dict.fromkeys(dkim_selectors)),
        "spf_mailfrom": list(dict.fromkeys(spf_mailfrom)),
        "dmarc_header_from": list(dict.fromkeys(dmarc_header_from)),
        "received_spf": received_spf_verdicts,
        "arc_chain": arc_chain,
        "raw": raw_headers,
    }


def parse_received_hops(received_raw: List[str]) -> List[Dict[str, Any]]:
    """Parse Received headers into chronological hops (hop 1 = earliest/originating)."""
    hops: List[Dict[str, Any]] = []
    chronological = list(reversed(received_raw))

    for idx, raw_hop in enumerate(chronological, start=1):
        from_match = re.search(r"\bfrom\s+([^\s(;]+)", raw_hop, re.I)
        by_match = re.search(r"\bby\s+([^\s(;]+)", raw_hop, re.I)
        tls_match = re.search(r"\b(TLSv?1(?:\.[0-3])?)\b", raw_hop, re.I)

        ips: List[str] = []
        for candidate in re.findall(REGEX_IPV4_SIMPLE, raw_hop) + re.findall(REGEX_IPV6_TOKEN, raw_hop):
            try:
                ip_obj = ipaddress.ip_address(candidate)
                ip_str = str(ip_obj)
                if ip_str not in ips:
                    ips.append(ip_str)
            except ValueError:
                continue

        timestamp_iso: Optional[str] = None
        if ";" in raw_hop:
            date_part = raw_hop.rsplit(";", 1)[-1].strip()
            try:
                dt = parsedate_to_datetime(date_part)
                if dt is not None:
                    timestamp_iso = dt.isoformat()
            except (ValueError, TypeError, OverflowError):
                timestamp_iso = None

        hops.append({
            "hop": idx,
            "from_host": from_match.group(1) if from_match else None,
            "by_host": by_match.group(1) if by_match else None,
            "ips": ips,
            "tls": tls_match.group(1) if tls_match else None,
            "timestamp": timestamp_iso,
            "raw": raw_hop,
        })

    return hops


def analyze_headers(
    msg: Any,
    trusted_authserv_ids: Optional[Set[str]] = None,
    internal_domains: Optional[Set[str]] = None,
) -> Dict[str, Any]:
    """Extract ordered raw headers, auth metadata, hops, and header integrity anomalies."""
    fields = (
        "From",
        "Sender",
        "To",
        "Cc",
        "Bcc",
        "Reply-To",
        "Return-Path",
        "Resent-From",
        "Subject",
        "Date",
        "Message-ID",
        "Authentication-Results",
        "Received-SPF",
        "List-Unsubscribe",
        "X-Originating-IP",
        "X-Sender-IP",
    )

    headers: Dict[str, Any] = {}
    headers_all: Dict[str, List[str]] = {}
    anomalies: List[str] = []

    for field in fields:
        all_vals = [str(v) for v in (msg.get_all(field) or [])]
        headers_all[field] = all_vals
        if field in (
            "From",
            "To",
            "Cc",
            "Bcc",
            "Reply-To",
            "Return-Path",
            "Subject",
            "Date",
            "Message-ID",
            "Authentication-Results",
        ):
            headers[field] = all_vals[0] if all_vals else "N/A"
        elif all_vals:
            headers[field] = all_vals[0]

        if field in IDENTITY_SENSITIVE_HEADERS and len(all_vals) > 1:
            anomalies.append(f"duplicate_{field.lower().replace('-', '_')}_header")

    received_raw = [str(r) for r in (msg.get_all("Received") or [])]
    headers["Received"] = received_raw
    raw_ordered = [[str(k), str(v)] for k, v in msg.raw_items()] if hasattr(msg, "raw_items") else [
        [str(k), str(v)] for k, v in msg.items()
    ]

    arc_raw = [str(v) for v in (msg.get_all("ARC-Authentication-Results") or [])]
    authentication = parse_auth_results(
        headers_all.get("Authentication-Results", []),
        trusted_authserv_ids=trusted_authserv_ids,
        arc_headers=arc_raw,
        received_spf_headers=headers_all.get("Received-SPF", []),
    )
    if authentication.get("untrusted_authserv_ids"):
        anomalies.append("untrusted_authentication_results_authserv_id")

    hops = parse_received_hops(received_raw)

    # Address and alignment checks (using subset containment to prevent multi-address masking)
    from_pairs = extract_display_and_addresses(headers_all.get("From", []))
    from_addrs = [addr for _, addr in from_pairs]
    sender_addrs = extract_addresses(headers_all.get("Sender", []))
    reply_to_addrs = extract_addresses(headers_all.get("Reply-To", []))
    return_path_addrs = extract_addresses(headers_all.get("Return-Path", []))

    from_domains = {domain_of_address(a) for a in from_addrs if domain_of_address(a)}
    sender_domains = {domain_of_address(a) for a in sender_addrs if domain_of_address(a)}
    reply_domains = {domain_of_address(a) for a in reply_to_addrs if domain_of_address(a)}
    return_domains = {domain_of_address(a) for a in return_path_addrs if domain_of_address(a)}

    reply_mismatch = bool(from_domains and reply_domains and not reply_domains.issubset(from_domains))
    return_mismatch = bool(from_domains and return_domains and not return_domains.issubset(from_domains))
    sender_mismatch = bool(from_domains and sender_domains and not sender_domains.issubset(from_domains))

    internal_set = {d.lower().strip(".") for d in (internal_domains or set()) if d.strip()}
    internal_from = any(
        d == gd or d.endswith("." + gd) for d in from_domains for gd in internal_set
    )

    if reply_mismatch:
        diff_reply = sorted(reply_domains - from_domains)
        anomalies.append(
            f"reply_to_domain_mismatch:{','.join(sorted(from_domains))}->{','.join(diff_reply)}"
        )
    if return_mismatch:
        diff_return = sorted(return_domains - from_domains)
        anomalies.append(
            f"return_path_domain_mismatch:{','.join(sorted(from_domains))}->{','.join(diff_return)}"
        )
    if sender_mismatch:
        diff_sender = sorted(sender_domains - from_domains)
        anomalies.append(
            f"sender_header_domain_mismatch:{','.join(sorted(from_domains))}->{','.join(diff_sender)}"
        )
    if internal_from and reply_mismatch:
        anomalies.append("internal_sender_external_reply_to_hijack")

    # DMARC alignment context (SPF mailfrom / DKIM d= vs From domain)
    dkim_aligned = None
    if authentication.get("dkim_domains") and from_domains:
        dkim_aligned = any(
            any(dd == fd or dd.endswith("." + fd) or fd.endswith("." + dd) for fd in from_domains)
            for dd in authentication["dkim_domains"]
        )
    spf_domains = {domain_of_address(a) for a in authentication.get("spf_mailfrom", []) if "@" in a}
    spf_aligned = None
    if spf_domains and from_domains:
        spf_aligned = any(
            any(sd == fd or sd.endswith("." + fd) or fd.endswith("." + sd) for fd in from_domains)
            for sd in spf_domains
        )
    authentication["alignment"] = {
        "dkim_aligned": dkim_aligned,
        "spf_aligned": spf_aligned,
    }

    # Message-ID integrity check
    msg_id = headers.get("Message-ID", "N/A")
    if msg_id != "N/A":
        cleaned_mid = msg_id.strip()
        if not (cleaned_mid.startswith("<") and cleaned_mid.endswith(">") and "@" in cleaned_mid):
            anomalies.append("malformed_message_id")
        else:
            mid_domain = cleaned_mid[1:-1].rsplit("@", 1)[-1].strip().lower()
            if not mid_domain or " " in mid_domain or "." not in mid_domain:
                anomalies.append("suspicious_message_id_domain")

    # Date vs Received timestamp skew check (> 24 hours)
    date_val = headers.get("Date", "N/A")
    date_iso: Optional[str] = None
    if date_val != "N/A":
        try:
            date_dt = parsedate_to_datetime(date_val)
            if date_dt is not None:
                date_iso = date_dt.isoformat()
                for hop in hops:
                    if hop.get("timestamp"):
                        try:
                            hop_dt = parsedate_to_datetime(hop["raw"].rsplit(";", 1)[-1].strip())
                            if hop_dt is not None and date_dt.tzinfo is not None and hop_dt.tzinfo is not None:
                                skew_sec = abs((hop_dt - date_dt).total_seconds())
                                if skew_sec > 86400:
                                    anomalies.append("date_received_timestamp_skew")
                                    break
                        except (ValueError, TypeError, OverflowError):
                            continue
        except (ValueError, TypeError, OverflowError):
            anomalies.append("malformed_date_header")

    return {
        "headers": headers,
        "headers_all": headers_all,
        "headers_raw_ordered": raw_ordered,
        "received_raw": received_raw,
        "received_hops": hops,
        "authentication": authentication,
        "from_pairs": from_pairs,
        "from_addrs": from_addrs,
        "sender_addrs": sender_addrs,
        "reply_to_addrs": reply_to_addrs,
        "return_path_addrs": return_path_addrs,
        "from_domains": from_domains,
        "reply_domains": reply_domains,
        "return_domains": return_domains,
        "reply_mismatch": reply_mismatch,
        "return_mismatch": return_mismatch,
        "sender_mismatch": sender_mismatch,
        "internal_from": internal_from,
        "date_iso": date_iso,
        "anomalies": anomalies,
    }
