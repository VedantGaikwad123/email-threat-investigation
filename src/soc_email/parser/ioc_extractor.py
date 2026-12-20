"""IP, domain, and indicator extraction plus defanging and formula-safe CSV export."""

import csv
import ipaddress
import json
import logging
import os
import re
from typing import Any, Dict, List, Optional, Set

from .header_analyzer import domain_of_address, extract_addresses
from .url_analyzer import REGEX_URL, extract_url_host, is_known_good_domain

REGEX_IP = (
    r"(?<![\d.])"
    r"(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}"
    r"(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)"
    r"(?![\d.])"
)
# Matches full, compressed (::), and IPv4-mapped IPv6 literals, validated via ipaddress.ip_address
REGEX_IPV6 = r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}(?:[0-9A-Fa-f]{0,4}|(?:\d{1,3}\.){3}\d{1,3})(?![0-9A-Fa-f:.])"

CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r", "\n", "\v", "\f")


def sanitize_csv_cell(value: Any) -> str:
    """Neutralize spreadsheet formula triggers (CWE-1236) while preserving indicator text."""
    text = "" if value is None else str(value)
    if text and text[0] in CSV_FORMULA_PREFIXES:
        return "'" + text
    if text.lstrip() and text.lstrip()[0] in CSV_FORMULA_PREFIXES:
        return "'" + text
    return text


def defang_ioc(indicator: str, ioc_type: str = "") -> str:
    """Defang URLs, domains, and email addresses for safe analyst display/reporting."""
    if not indicator:
        return indicator
    t = ioc_type.lower()
    if t == "url" or indicator.lower().startswith(("http://", "https://")):
        defanged = re.sub(r"^https?://", lambda m: m.group(0).replace("http", "hxxp"), indicator, flags=re.I)
        host_part = defanged.split("://", 1)[1] if "://" in defanged else defanged
        scheme = defanged.split("://", 1)[0] + "://" if "://" in defanged else ""
        if "/" in host_part:
            netloc, rest = host_part.split("/", 1)
            return f"{scheme}{netloc.replace('.', '[.]')}/{rest}"
        return f"{scheme}{host_part.replace('.', '[.]')}"
    if t in ("domain", "email address") or ("@" in indicator or "." in indicator and not _is_ip(indicator)):
        return indicator.replace(".", "[.]")
    return indicator


def _is_ip(val: str) -> bool:
    try:
        ipaddress.ip_address(val)
        return True
    except ValueError:
        return False


def extract_iocs(
    header_info: Dict[str, Any],
    mime_info: Dict[str, Any],
    link_info: Dict[str, Any],
    known_good_domains: Set[str],
    attachments: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Extract and track source provenance for IPs, domains, URLs, hashes, filenames, and addresses."""
    ips: Set[str] = set()
    ip_sources: Dict[str, List[str]] = {}
    domains: Set[str] = set(link_info.get("domains", set()))
    domain_sources: Dict[str, List[str]] = {}
    urls: Set[str] = set(link_info.get("links", []))
    hashes: Set[str] = set()
    suspicious_filenames: Set[str] = set()
    email_addresses: Set[str] = set()

    def add_ip(ip_val: str, source: str) -> None:
        ips.add(ip_val)
        ip_sources.setdefault(ip_val, [])
        if source not in ip_sources[ip_val]:
            ip_sources[ip_val].append(source)

    def add_domain(dom: str, source: str) -> None:
        if not dom:
            return
        domains.add(dom)
        domain_sources.setdefault(dom, [])
        if source not in domain_sources[dom]:
            domain_sources[dom].append(source)

    for dom in list(domains):
        add_domain(dom, "body_url")

    # Scan headers_all (excluding Received) for IPs
    headers_all = header_info.get("headers_all", {})
    non_received_str = json.dumps({k: v for k, v in headers_all.items() if k != "Received"})
    for ip_str in re.findall(REGEX_IP, non_received_str):
        try:
            ip_obj = ipaddress.ip_address(ip_str)
            if ip_obj.is_global:
                add_ip(str(ip_obj), "header")
        except ValueError:
            pass

    # Scan Received hops with hop provenance
    for hop in header_info.get("received_hops", []):
        hop_label = f"received_hop_{hop.get('hop', '?')}"
        for ip_str in hop.get("ips", []):
            try:
                ip_obj = ipaddress.ip_address(ip_str)
                if ip_obj.is_global:
                    add_ip(str(ip_obj), hop_label)
            except ValueError:
                pass

    # Fallback scan on raw Received strings for compressed IPv6 or bracketed literals
    received_joined = " ".join(header_info.get("received_raw", []))
    for ip6_str in re.findall(REGEX_IPV6, received_joined):
        try:
            ip_obj = ipaddress.ip_address(ip6_str)
            if ip_obj.version == 6 and ip_obj.is_global:
                add_ip(str(ip_obj), "received_header")
        except ValueError:
            pass

    # Scan body text + HTML for global IPv4s
    body_combined = f"{mime_info.get('body_text', '')} {mime_info.get('body_html', '')}"
    for ip_str in re.findall(REGEX_IP, body_combined):
        try:
            ip_obj = ipaddress.ip_address(ip_str)
            if ip_obj.is_global:
                add_ip(str(ip_obj), "body")
        except ValueError:
            pass

    # Capture IP literals appearing inside URLs
    for ld in link_info.get("link_details", []):
        if ld.get("is_ip_literal") and ld.get("domain"):
            try:
                ip_obj = ipaddress.ip_address(ld["domain"])
                if ip_obj.is_global:
                    add_ip(str(ip_obj), "url")
            except ValueError:
                pass

    # Sender, Sender-header, Reply-To, Return-Path, and List-Unsubscribe domains
    for addr in header_info.get("from_addrs", []):
        add_domain(domain_of_address(addr), "header_from")
    for addr in header_info.get("sender_addrs", []):
        add_domain(domain_of_address(addr), "header_sender")
    for addr in header_info.get("reply_to_addrs", []):
        add_domain(domain_of_address(addr), "header_reply_to")
    for addr in header_info.get("return_path_addrs", []):
        add_domain(domain_of_address(addr), "header_return_path")

    # List-Unsubscribe URLs/domains
    for unsub in headers_all.get("List-Unsubscribe", []):
        for u in re.findall(REGEX_URL, unsub):
            host, _, _ = extract_url_host(u)
            if host:
                add_domain(host, "header_list_unsubscribe")
            urls.add(u)
        for addr in extract_addresses([unsub]):
            add_domain(domain_of_address(addr), "header_list_unsubscribe")

    from_addrs = header_info.get("from_addrs", [])
    from_domains = header_info.get("from_domains", set())
    for r_addr in header_info.get("reply_to_addrs", []):
        r_dom = domain_of_address(r_addr)
        if r_addr not in from_addrs and r_dom and r_dom not in from_domains:
            email_addresses.add(r_addr)

    # Attachment hashes (preserve suspicious or explicit attachment hashes; ignore benign inline images unless suspicious)
    for att in attachments:
        is_susp = bool(att.get("suspicious"))
        disp = (att.get("disposition") or "").lower()
        ctype = (att.get("content_type") or "").lower()
        if is_susp or disp == "attachment" or not ctype.startswith("image/"):
            if att.get("sha256"):
                hashes.add(att["sha256"])
        if is_susp and att.get("filename"):
            suspicious_filenames.add(att["filename"])
        for emb_url in att.get("embedded_urls", []):
            urls.add(emb_url)
            host, _, _ = extract_url_host(emb_url)
            if host and not _is_ip(host):
                add_domain(host, f"attachment:{att.get('filename', 'unknown')}")

    external_domains = sorted(
        d for d in domains if not is_known_good_domain(d, known_good_domains)
    )

    return {
        "ips": sorted(ips),
        "domains": sorted(domains),
        "external_unverified_domains": external_domains,
        "urls": sorted(urls),
        "hashes": sorted(hashes),
        "suspicious_filenames": sorted(suspicious_filenames),
        "email_addresses": sorted(email_addresses),
        "ip_sources": {k: ip_sources[k] for k in sorted(ip_sources)},
        "domain_sources": {k: domain_sources[k] for k in sorted(domain_sources)},
    }


def export_iocs_csv(
    reports: List[Dict[str, Any]],
    output_path: str,
    logger: logging.Logger,
    include_safe: bool = False,
    free_webmail_domains: Optional[Set[str]] = None,
    defang: bool = False,
) -> None:
    """Export a deduplicated, formula-safe IOC list across analyzed reports."""
    webmail_set = free_webmail_domains or {
        "gmail.com", "outlook.com", "hotmail.com", "live.com",
        "yahoo.com", "proton.me", "protonmail.com", "yandex.com",
    }
    dedup: Dict[tuple, Dict[str, Any]] = {}
    skipped_safe = 0

    def add_ioc(ioc_type: str, indicator: str, source: str, risk: str, description: str) -> None:
        key = (ioc_type, indicator)
        if key not in dedup:
            dedup[key] = {
                "indicator": indicator,
                "type": ioc_type,
                "risk_level": risk,
                "sources": set(),
                "description": description,
            }
        dedup[key]["sources"].add(source)
        order = {"SAFE": 0, "MEDIUM RISK": 1, "SUSPICIOUS": 2}
        if order.get(risk, 0) > order.get(dedup[key]["risk_level"], 0):
            dedup[key]["risk_level"] = risk

    for report in reports:
        risk = report.get("risk_assessment", {}).get("classification", "UNKNOWN")
        if risk == "ERROR":
            continue
        if not include_safe and risk == "SAFE":
            skipped_safe += 1
            continue

        source = report["file"]
        iocs = report.get("iocs", {})
        for ip in iocs.get("ips", []):
            ip_type = "IPv6" if ":" in ip else "IPv4"
            add_ioc(ip_type, ip, source, risk, "Public IP extracted from headers/body")
        for domain in iocs.get("external_unverified_domains", []):
            if domain not in webmail_set:
                add_ioc("Domain", domain, source, risk, "External/unverified domain")
        for url in iocs.get("urls", []):
            add_ioc("URL", url, source, risk, "URL extracted from body or attachment")
        for addr in iocs.get("email_addresses", []):
            add_ioc("Email Address", addr, source, risk, "Mismatched external Reply-To address")
        for h in iocs.get("hashes", []):
            add_ioc("SHA256", h, source, risk, "Attachment SHA-256 hash")
        for fname in iocs.get("suspicious_filenames", []):
            add_ioc("Filename", fname, source, risk, "Suspicious attachment filename")

    if skipped_safe:
        logger.info(
            f"Skipped {skipped_safe} SAFE email(s) in CSV blocklist export (pass --include-safe to export all)"
        )

    rows = []
    for entry in sorted(dedup.values(), key=lambda x: (x["type"], x["indicator"])):
        val = defang_ioc(entry["indicator"], entry["type"]) if defang else entry["indicator"]
        rows.append({
            "indicator": sanitize_csv_cell(val),
            "type": sanitize_csv_cell(entry["type"]),
            "risk_level": sanitize_csv_cell(entry["risk_level"]),
            "occurrences": len(entry["sources"]),
            "source_email": sanitize_csv_cell("; ".join(sorted(entry["sources"]))),
            "description": sanitize_csv_cell(entry["description"]),
        })

    parent = os.path.dirname(os.path.abspath(output_path))
    if parent:
        os.makedirs(parent, exist_ok=True)

    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["indicator", "type", "risk_level", "occurrences", "source_email", "description"],
        )
        writer.writeheader()
        if rows:
            writer.writerows(rows)

    if rows:
        logger.info(f"CSV export saved -> {output_path} ({len(rows)} unique IOC entries)")
    else:
        logger.info(f"No IOCs matched filter; wrote empty CSV header -> {output_path}")
