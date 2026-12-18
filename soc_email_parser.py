#!/usr/bin/env python3
"""
SOC Email Threat Parser & IOC Extraction Tool
Author: Lead Cybersecurity / SOC Threat Analyst
Version: 3.0 — Hardened URL/domain extraction, structured auth & anomaly detection,
           HTML anchor-text mismatch checks, CSV formula neutralization,
           cross-email IOC deduplication, and 3-tier automated risk classification.
"""

import argparse
import csv
import hashlib
import html
import ipaddress
import json
import logging
import os
import re
import sys
import unicodedata
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses
from html.parser import HTMLParser
from urllib.parse import urlparse

# ─── Limits & Regex Patterns ──────────────────────────────────────────────────
DEFAULT_MAX_EML_MB = 25

# Word-boundary-safe IPv4 matcher that avoids matching version segments like 1.2.3.4.5
REGEX_IP = (
    r'(?<![\d.])'
    r'(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}'
    r'(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)'
    r'(?![\d.])'
)
# Basic IPv6 matcher for Received headers / bracketed literals
REGEX_IPV6 = r'(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:])'
REGEX_URL = r'https?://[^\s<>"\']+|www\.[^\s<>"\']+'
REGEX_DOMAIN_IN_TEXT = r'\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b'

# Critical executable / macro-enabled extensions vs container/archive extensions
CRITICAL_RISK_EXT = {
    '.exe', '.scr', '.vbs', '.vbe', '.js', '.jse', '.bat', '.cmd', '.ps1',
    '.xlsm', '.docm', '.pptm', '.xlam', '.xltm', '.dotm',
    '.hta', '.iso', '.img', '.jar', '.wsf', '.wsh', '.msi', '.dll', '.lnk'
}
ARCHIVE_AND_HTML_EXT = {'.zip', '.rar', '.7z', '.htm', '.html', '.svg'}
HIGH_RISK_EXT = CRITICAL_RISK_EXT | ARCHIVE_AND_HTML_EXT

# Known document/archive/executable extensions used for accurate double-extension detection
KNOWN_FILE_EXTS = CRITICAL_RISK_EXT | ARCHIVE_AND_HTML_EXT | {
    '.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx',
    '.txt', '.csv', '.rtf', '.jpg', '.jpeg', '.png', '.gif', '.eml'
}

# Unicode Right-to-Left / Bidi override characters used to spoof extensions
RTLO_CHARS = {'\u202e', '\u200f', '\u202b', '\u2067', '\u202a', '\u202c', '\u202d'}

# Separate owned internal/vendor domains from public third-party SaaS platforms
# so abused SaaS links (e.g., sites.google.com) are not blindly suppressed.
INTERNAL_TRUSTED_DOMAINS = {'solvexindustries.com'}
VERIFIED_VENDOR_DOMAINS = {'tallysolutions.com'}
KNOWN_GOOD_DOMAINS = INTERNAL_TRUSTED_DOMAINS | VERIFIED_VENDOR_DOMAINS

PROTECTED_BRANDS = {
    'solvexindustries', 'microsoft', 'google', 'tallysolutions',
    'paypal', 'amazon', 'apple', 'office365', 'outlook'
}

FREE_WEBMAIL_DOMAINS = {
    'gmail.com', 'outlook.com', 'hotmail.com', 'live.com',
    'yahoo.com', 'proton.me', 'protonmail.com', 'yandex.com'
}

CSV_FORMULA_PREFIXES = ('=', '+', '-', '@', '\t', '\r')


# ─── Logger Setup ─────────────────────────────────────────────────────────────
def setup_logger(verbose: bool) -> logging.Logger:
    """Configure and return the module logger without duplicating handlers."""
    logger = logging.getLogger('soc_parser')
    level = logging.DEBUG if verbose else logging.INFO
    logger.setLevel(level)

    if not logger.handlers:
        handler = logging.StreamHandler()
        formatter = logging.Formatter('[%(levelname)s] %(message)s')
        handler.setFormatter(formatter)
        logger.addHandler(handler)

    for handler in logger.handlers:
        handler.setLevel(level)

    return logger


# ─── Helper Functions ─────────────────────────────────────────────────────────
def sanitize_csv_cell(value: str) -> str:
    """Neutralize spreadsheet formula triggers (CWE-1236) while preserving indicator text."""
    text = "" if value is None else str(value)
    if text and text[0] in CSV_FORMULA_PREFIXES:
        return "'" + text
    if text.lstrip() and text.lstrip()[0] in CSV_FORMULA_PREFIXES:
        return "'" + text
    return text


def is_known_good_domain(domain: str, known_good_set: set) -> bool:
    """Return True if domain exactly matches or is a strict subdomain of an entry."""
    domain = domain.lower().strip().rstrip('.')
    if not domain:
        return False
    for gd in known_good_set:
        gd = gd.lower().strip().rstrip('.')
        if domain == gd or domain.endswith('.' + gd):
            return True
    return False


def normalize_url(raw_url: str) -> str:
    """Clean trailing punctuation and prepend http:// to scheme-less www. URLs."""
    clean = html.unescape(raw_url).strip().rstrip(')>],."\'')
    if clean.lower().startswith('www.'):
        return 'http://' + clean
    return clean


def extract_url_host(url: str) -> tuple:
    """Return (lowercase_hostname, has_userinfo) using urlparse.hostname to defeat userinfo spoofing."""
    normalized = normalize_url(url)
    parsed = urlparse(normalized)
    host = (parsed.hostname or '').lower().rstrip('.')
    has_userinfo = parsed.username is not None or parsed.password is not None
    return host, has_userinfo


def _normalize_confusables(label: str) -> str:
    """Normalize common leetspeak/homoglyph substitutions for lookalike brand checks."""
    out = label.lower().replace('-', '')
    out = out.replace('0', 'o').replace('1', 'l').replace('3', 'e').replace('5', 's')
    out = out.replace('rn', 'm').replace('vv', 'w')
    return out


def _levenshtein(a: str, b: str) -> int:
    """Compute Levenshtein edit distance between two short strings."""
    if len(a) < len(b):
        return _levenshtein(b, a)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a):
        curr = [i + 1]
        for j, cb in enumerate(b):
            curr.append(min(prev[j + 1] + 1, curr[j] + 1, prev[j] + (ca != cb)))
        prev = curr
    return prev[-1]


def detect_lookalike_domain(domain: str, claimed_sender_domain: str = "") -> list:
    """Detect punycode, subdomain brand embedding, and confusable/typosquat domains."""
    findings = []
    domain = domain.lower().strip().rstrip('.')
    if not domain or is_known_good_domain(domain, KNOWN_GOOD_DOMAINS):
        return findings

    labels = [lbl for lbl in domain.split('.') if lbl]
    if any(lbl.startswith('xn--') for lbl in labels):
        findings.append(f"punycode_idn:{domain}")

    # Check subdomain spoofing (e.g. brand.tld.attacker.com)
    if len(labels) >= 3:
        registrable = '.'.join(labels[-2:])
        subdomain_str = '.'.join(labels[:-2])
        if claimed_sender_domain and claimed_sender_domain in subdomain_str and registrable != claimed_sender_domain:
            findings.append(f"subdomain_brand_spoof:{domain}")
        else:
            for brand in PROTECTED_BRANDS:
                norm_sub = _normalize_confusables(subdomain_str)
                if brand in norm_sub and brand not in registrable:
                    findings.append(f"subdomain_brand_spoof:{domain}")
                    break

    # Check confusable / typosquatting against protected brands
    sld = labels[-2] if len(labels) >= 2 else labels[0]
    norm_domain_body = _normalize_confusables('.'.join(labels[:-1]) if len(labels) >= 2 else sld)
    norm_sld = _normalize_confusables(sld)

    for brand in PROTECTED_BRANDS:
        # Avoid flagging legitimate official domains like google.com or microsoft.com
        if domain == f"{brand}.com" or domain.endswith(f".{brand}.com"):
            continue
        if brand in norm_domain_body:
            findings.append(f"brand_lookalike:{domain}->{brand}")
            break
        if len(brand) >= 6 and _levenshtein(norm_sld, brand) <= 2:
            findings.append(f"typosquat_lookalike:{domain}->{brand}")
            break

    return findings


def is_double_extension(filename: str) -> bool:
    """Detect disguised double extensions (e.g. Invoice.pdf.exe) without flagging multi-dot versions."""
    cleaned = filename.strip().lower()
    parts = [p for p in cleaned.split('.') if p]
    if len(parts) < 3:
        return False
    final_ext = '.' + parts[-1]
    prev_ext = '.' + parts[-2]
    if prev_ext in KNOWN_FILE_EXTS and (final_ext in CRITICAL_RISK_EXT or final_ext in ARCHIVE_AND_HTML_EXT):
        return True
    if any(('.' + p) in CRITICAL_RISK_EXT for p in parts[1:-1]):
        return True
    return False


def parse_auth_results(raw_headers: list) -> dict:
    """Parse SPF, DKIM, and DMARC verdicts from all Authentication-Results headers."""
    statuses = {'spf': [], 'dkim': [], 'dmarc': []}
    for hdr in raw_headers:
        lower = hdr.lower()
        for mech in ('spf', 'dkim', 'dmarc'):
            for match in re.findall(rf'\b{mech}\s*=\s*([a-z0-9_-]+)', lower):
                statuses[mech].append(match)

    def summarize(vals: list) -> str:
        if not vals:
            return 'unknown'
        # Preserve worst/failing verdict if multiple Authentication-Results headers disagree
        for priority in ('fail', 'permerror', 'temperror', 'softfail', 'none', 'neutral', 'bestguesspass', 'pass'):
            if priority in vals:
                return priority
        return vals[0]

    return {
        'spf': summarize(statuses['spf']),
        'dkim': summarize(statuses['dkim']),
        'dmarc': summarize(statuses['dmarc']),
        'all_values': statuses,
        'raw': raw_headers,
    }


def extract_addresses(header_values: list) -> list:
    """Extract normalized lowercase email addresses from header value list."""
    addrs = []
    for _, addr in getaddresses(header_values):
        addr = addr.strip().lower()
        if addr and '@' in addr:
            addrs.append(addr)
    return list(dict.fromkeys(addrs))


def domain_of_address(addr: str) -> str:
    """Return lowercase domain portion of an email address."""
    if '@' not in addr:
        return ''
    return addr.rsplit('@', 1)[-1].strip().lower().rstrip('.')


class LinkHTMLParser(HTMLParser):
    """Extract <a href="..."> visible anchor text pairs safely from HTML email bodies."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links = []
        self._in_anchor = False
        self._current_href = ''
        self._text_parts = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() == 'a':
            href = dict(attrs).get('href', '')
            if href:
                self._in_anchor = True
                self._current_href = href.strip()
                self._text_parts = []

    def handle_data(self, data):
        if self._in_anchor:
            self._text_parts.append(data)

    def handle_endtag(self, tag):
        if tag.lower() == 'a' and self._in_anchor:
            visible = ' '.join(''.join(self._text_parts).split())
            self.links.append((self._current_href, visible))
            self._in_anchor = False
            self._current_href = ''
            self._text_parts = []


# ─── Core Parser Class ────────────────────────────────────────────────────────
class SOCEmailParser:
    """Parse an .eml artifact and extract headers, auth state, links, attachments, IOCs, and risk."""

    def __init__(self, eml_path: str, logger: logging.Logger, max_bytes: int = DEFAULT_MAX_EML_MB * 1024 * 1024):
        self.eml_path = eml_path
        self.log = logger
        self.max_bytes = max_bytes
        self.msg = None
        self.headers = {}
        self.headers_all = {}
        self.authentication = {}
        self.body_text = ""
        self.body_html = ""
        self.received_raw = []
        self.attachments = []
        self.links = []
        self.link_details = []
        self.header_anomalies = []
        self.iocs = {
            "ips": set(),
            "domains": set(),
            "urls": set(),
            "hashes": set(),
            "suspicious_filenames": set(),
            "email_addresses": set(),
        }
        self.risk_assessment = {}

    def parse(self):
        """Load, validate size, and run the full extraction and classification pipeline."""
        if not os.path.exists(self.eml_path):
            raise FileNotFoundError(f"Email file not found: {self.eml_path}")
        if not os.path.isfile(self.eml_path):
            raise ValueError(f"Not a regular file: {self.eml_path}")

        size_bytes = os.path.getsize(self.eml_path)
        if size_bytes > self.max_bytes:
            raise ValueError(
                f"File exceeds size limit ({size_bytes} > {self.max_bytes} bytes): {self.eml_path}"
            )

        with open(self.eml_path, 'rb') as fp:
            self.msg = BytesParser(policy=policy.default).parse(fp)

        self.log.debug(f"Opened: {os.path.basename(self.eml_path)} ({size_bytes} bytes)")
        self._extract_headers()
        self._extract_body_and_attachments()
        self._extract_links()
        self._extract_iocs()
        self._analyze_anomalies_and_risk()

    # ── Header Extraction ──────────────────────────────────────────────────
    def _extract_headers(self):
        fields = (
            'From', 'To', 'Cc', 'Bcc', 'Reply-To', 'Return-Path',
            'Subject', 'Date', 'Message-ID', 'Authentication-Results'
        )
        for field in fields:
            all_vals = [str(v) for v in (self.msg.get_all(field) or [])]
            self.headers_all[field] = all_vals
            self.headers[field] = all_vals[0] if all_vals else 'N/A'
            if field in ('From', 'Reply-To', 'Return-Path', 'Authentication-Results') and len(all_vals) > 1:
                self.header_anomalies.append(f"duplicate_{field.lower().replace('-', '_')}_header")

        self.received_raw = [str(r) for r in (self.msg.get_all('Received') or [])]
        self.headers['Received'] = self.received_raw
        self.authentication = parse_auth_results(self.headers_all['Authentication-Results'])
        self.log.debug(
            f"  Headers extracted. Received hops: {len(self.received_raw)}, "
            f"Auth: spf={self.authentication['spf']} dkim={self.authentication['dkim']} "
            f"dmarc={self.authentication['dmarc']}"
        )

    # ── Body & Attachment Extraction ───────────────────────────────────────
    def _safe_decode_text_part(self, part) -> str:
        """Safely decode text/* MIME parts even when charset or CTE is malformed."""
        try:
            content = part.get_content()
            if isinstance(content, bytes):
                return content.decode('utf-8', errors='replace')
            return str(content)
        except (LookupError, UnicodeDecodeError, ValueError, KeyError, TypeError) as exc:
            self.log.warning(f"  Fallback decode for MIME part ({part.get_content_type()}): {exc}")
            raw_payload = part.get_payload(decode=True)
            if isinstance(raw_payload, bytes):
                return raw_payload.decode('utf-8', errors='replace')
            raw_str = part.get_payload(decode=False)
            return str(raw_str) if raw_str is not None else ''

    def _walk_mime_part(self, part):
        """Recursively inspect MIME tree while isolating nested message/rfc822 attachments."""
        content_type = part.get_content_type()
        filename = part.get_filename()

        if content_type == 'message/rfc822':
            # Treat embedded .eml messages as opaque attachments rather than merging their bodies.
            self._process_attachment(part, filename or 'embedded_message.eml')
            return

        if part.is_multipart():
            for sub in part.get_payload() or []:
                self._walk_mime_part(sub)
            return

        if filename or (not content_type.startswith('text/')):
            if filename:
                self.log.debug(f"  Attachment found: {filename}")
                self._process_attachment(part, filename)
            elif content_type not in ('multipart/mixed', 'multipart/alternative', 'multipart/related'):
                # Non-text part without filename
                self._process_attachment(part, f"unnamed_{content_type.replace('/', '_')}")
            return

        if content_type == 'text/plain':
            self.body_text += self._safe_decode_text_part(part) + "\n"
        elif content_type == 'text/html':
            self.body_html += self._safe_decode_text_part(part) + "\n"

    def _extract_body_and_attachments(self):
        self._walk_mime_part(self.msg)

    def _process_attachment(self, part, filename: str):
        if part.get_content_type() == 'message/rfc822':
            payload_list = part.get_payload()
            if isinstance(payload_list, list) and payload_list:
                payload = b"".join(sub.as_bytes() for sub in payload_list)
            else:
                payload = part.as_bytes()
        else:
            raw_decoded = part.get_payload(decode=True)
            if isinstance(raw_decoded, bytes):
                payload = raw_decoded
            else:
                raw_text = part.get_payload(decode=False)
                payload = str(raw_text).encode('utf-8', errors='replace') if raw_text else b""

        sha256_hash = hashlib.sha256(payload).hexdigest()
        stripped_name = filename.strip()
        extension = os.path.splitext(stripped_name.lower())[-1]
        double_ext = is_double_extension(stripped_name)
        trailing_ws_or_dot = filename != stripped_name or stripped_name.endswith('.')

        has_rtlo = any(c in RTLO_CHARS for c in filename)
        has_control = any(unicodedata.category(c) == 'Cf' for c in filename)

        suspicious = (
            extension in HIGH_RISK_EXT
            or double_ext
            or has_rtlo
            or has_control
            or trailing_ws_or_dot
        )

        self.attachments.append({
            "filename": filename,
            "size_bytes": len(payload),
            "content_type": part.get_content_type(),
            "sha256": sha256_hash,
            "extension": extension,
            "critical_risk_extension": extension in CRITICAL_RISK_EXT,
            "double_extension": double_ext,
            "rtlo_detected": has_rtlo,
            "control_chars_detected": has_control,
            "suspicious": suspicious,
        })
        self.iocs["hashes"].add(sha256_hash)
        if suspicious:
            self.iocs["suspicious_filenames"].add(filename)
            self.log.debug(f"    [!] Suspicious attachment: {filename} (SHA256: {sha256_hash[:16]}...)")

    # ── Link & Anchor Extraction ───────────────────────────────────────────
    def _record_link(self, raw_url: str, source_part: str, anchor_text: str = ""):
        clean = raw_url.strip().rstrip(')>],."\'')
        clean = html.unescape(clean)
        if not clean:
            return
        lower_clean = clean.lower()
        if not (lower_clean.startswith('http://') or lower_clean.startswith('https://') or lower_clean.startswith('www.')):
            return

        host, has_userinfo = extract_url_host(clean)
        anchor_domain = ""
        anchor_mismatch = False
        if anchor_text:
            url_in_anchor = re.findall(REGEX_URL, anchor_text)
            if url_in_anchor:
                anchor_domain, _ = extract_url_host(url_in_anchor[0])
            else:
                dom_in_anchor = re.findall(REGEX_DOMAIN_IN_TEXT, anchor_text.lower())
                if dom_in_anchor:
                    anchor_domain = dom_in_anchor[0].rstrip('.')
            if anchor_domain and host and anchor_domain != host and not host.endswith('.' + anchor_domain):
                anchor_mismatch = True

        if clean not in self.links:
            self.links.append(clean)
            self.iocs["urls"].add(clean)
            self.link_details.append({
                "url": clean,
                "domain": host,
                "anchor_text": anchor_text,
                "anchor_domain": anchor_domain,
                "anchor_mismatch": anchor_mismatch,
                "has_userinfo": has_userinfo,
                "source_part": source_part,
            })
            if host:
                self.iocs["domains"].add(host)
                self.log.debug(f"  URL: {clean} -> Domain: {host}")
            if has_userinfo:
                self.header_anomalies.append(f"url_userinfo_obfuscation:{clean}")
            if anchor_mismatch:
                self.header_anomalies.append(f"anchor_text_url_mismatch:{anchor_domain}->{host}")

    def _extract_links(self):
        if self.body_html:
            html_parser = LinkHTMLParser()
            try:
                html_parser.feed(self.body_html)
                html_parser.close()
                for href, visible_text in html_parser.links:
                    self._record_link(href, 'html_anchor', visible_text)
            except Exception as exc:
                self.log.warning(f"  HTML link parse fallback: {exc}")

        for url in re.findall(REGEX_URL, self.body_text):
            self._record_link(url, 'text_body')

        if self.body_html:
            unescaped_html = html.unescape(self.body_html)
            for url in re.findall(REGEX_URL, unescaped_html):
                self._record_link(url, 'html_raw')

    # ── IP / Header Domain IOC Extraction ──────────────────────────────────
    def _extract_iocs(self):
        # Scan header fields (excluding Received so Received isn't scanned twice) + bodies + Received
        non_received_headers = {k: v for k, v in self.headers.items() if k != 'Received'}
        scan_text = (
            json.dumps(non_received_headers)
            + " " + self.body_text
            + " " + self.body_html
            + " " + " ".join(self.received_raw)
        )

        for ip_str in re.findall(REGEX_IP, scan_text):
            try:
                ip_obj = ipaddress.ip_address(ip_str)
                if ip_obj.is_global:
                    self.iocs["ips"].add(str(ip_obj))
                    self.log.debug(f"  Public IPv4 found: {ip_obj}")
            except ValueError:
                pass

        for ip6_str in re.findall(REGEX_IPV6, " ".join(self.received_raw)):
            try:
                ip_obj = ipaddress.ip_address(ip6_str)
                if ip_obj.version == 6 and ip_obj.is_global:
                    self.iocs["ips"].add(str(ip_obj))
                    self.log.debug(f"  Public IPv6 found: {ip_obj}")
            except ValueError:
                pass

        # Extract sender, Reply-To, and Return-Path domains / addresses
        from_addrs = extract_addresses(self.headers_all.get('From', []))
        reply_to_addrs = extract_addresses(self.headers_all.get('Reply-To', []))
        return_path_addrs = extract_addresses(self.headers_all.get('Return-Path', []))

        for addr in from_addrs + reply_to_addrs + return_path_addrs:
            dom = domain_of_address(addr)
            if dom:
                self.iocs["domains"].add(dom)

        # Record external Reply-To address when it diverges from From
        from_domains = {domain_of_address(a) for a in from_addrs if domain_of_address(a)}
        for r_addr in reply_to_addrs:
            r_dom = domain_of_address(r_addr)
            if r_addr not in from_addrs and r_dom and r_dom not in from_domains:
                self.iocs["email_addresses"].add(r_addr)

    # ── Anomaly & 3-Tier Risk Classification ───────────────────────────────
    def _analyze_anomalies_and_risk(self):
        from_addrs = extract_addresses(self.headers_all.get('From', []))
        reply_to_addrs = extract_addresses(self.headers_all.get('Reply-To', []))
        return_path_addrs = extract_addresses(self.headers_all.get('Return-Path', []))

        from_domains = {domain_of_address(a) for a in from_addrs if domain_of_address(a)}
        reply_domains = {domain_of_address(a) for a in reply_to_addrs if domain_of_address(a)}
        return_domains = {domain_of_address(a) for a in return_path_addrs if domain_of_address(a)}

        reply_mismatch = bool(from_domains and reply_domains and not (from_domains & reply_domains))
        return_mismatch = bool(from_domains and return_domains and not (from_domains & return_domains))
        internal_from = any(is_known_good_domain(d, INTERNAL_TRUSTED_DOMAINS) for d in from_domains)

        if reply_mismatch:
            self.header_anomalies.append(
                f"reply_to_domain_mismatch:{','.join(sorted(from_domains))}->{','.join(sorted(reply_domains))}"
            )
        if return_mismatch:
            self.header_anomalies.append(
                f"return_path_domain_mismatch:{','.join(sorted(from_domains))}->{','.join(sorted(return_domains))}"
            )
        if internal_from and reply_mismatch:
            self.header_anomalies.append("internal_sender_external_reply_to_hijack")

        primary_from_domain = next(iter(sorted(from_domains)), '')
        lookalikes = []
        for dom in sorted(self.iocs["domains"]):
            lookalikes.extend(detect_lookalike_domain(dom, primary_from_domain))
        for item in lookalikes:
            if item not in self.header_anomalies:
                self.header_anomalies.append(item)

        # Deduplicate header_anomalies preserving order
        self.header_anomalies = list(dict.fromkeys(self.header_anomalies))

        # ── 3-Tier Risk Classification (SAFE / MEDIUM RISK / SUSPICIOUS) ──
        spf = self.authentication.get('spf', 'unknown')
        dkim = self.authentication.get('dkim', 'unknown')
        dmarc = self.authentication.get('dmarc', 'unknown')

        reasons = []
        score = 0

        auth_failures = [m for m, v in (('SPF', spf), ('DKIM', dkim), ('DMARC', dmarc)) if v in ('fail', 'softfail')]
        auth_none = [m for m, v in (('SPF', spf), ('DKIM', dkim), ('DMARC', dmarc)) if v == 'none']

        if auth_failures:
            score += 50
            reasons.append(f"Email authentication failed ({', '.join(auth_failures)})")
        if len(auth_none) == 3:
            score += 45
            reasons.append("No email authentication present (SPF/DKIM/DMARC all none)")
        elif 'DMARC' in auth_none:
            score += 15
            reasons.append("DMARC policy not enforced (dmarc=none)")

        if internal_from and reply_mismatch:
            score += 55
            reasons.append("Internal corporate From domain paired with external Reply-To hijack (possible account compromise)")
        elif reply_mismatch:
            score += 25
            reasons.append("Reply-To domain differs from From domain")

        if lookalikes:
            score += 45
            reasons.append(f"Lookalike/punycode domain detected ({', '.join(lookalikes)})")

        if any(a.get('critical_risk_extension') or a.get('double_extension') or a.get('rtlo_detected') or a.get('control_chars_detected') for a in self.attachments):
            score += 50
            reasons.append("High-risk executable/macro, double-extension, or RTLO attachment")
        elif any(a.get('suspicious') for a in self.attachments):
            score += 20
            reasons.append("Archive or HTML attachment requires sandboxing")

        if any(ld.get('anchor_mismatch') or ld.get('has_userinfo') for ld in self.link_details):
            score += 35
            reasons.append("Deceptive URL (anchor-text mismatch or userinfo @ obfuscation)")

        if any(a.startswith('duplicate_') for a in self.header_anomalies):
            score += 35
            reasons.append("Duplicate identity or Authentication-Results headers detected")

        # Social-engineering / BEC / PII cues as supporting context
        combined_text = (self.headers.get('Subject', '') + ' ' + self.body_text).lower()
        if re.search(r'\b(wire transfer|gift card|lottery|usd\s*[\d,]+|verify your identity|account.*suspend|enable.*macro)\b', combined_text):
            score += 15
            reasons.append("High-risk social engineering / BEC / macro-lure phrasing")
        elif re.search(r'\b(bank account|new account|salary slip|pan card|urgent|24 hours)\b', combined_text):
            score += 10
            reasons.append("Urgency or sensitive financial/PII request phrasing")

        if score >= 50:
            classification = "SUSPICIOUS"
        elif score >= 25:
            classification = "MEDIUM RISK"
        else:
            classification = "SAFE"

        if not reasons:
            reasons.append("Valid authentication with no suspicious links, attachments, or header anomalies")

        self.risk_assessment = {
            "classification": classification,
            "score": score,
            "reasons": reasons,
        }

    # ── Report Generator ───────────────────────────────────────────────────
    def generate_report(self) -> dict:
        """Build the structured JSON-serializable report dictionary."""
        external_domains = sorted([
            d for d in self.iocs["domains"]
            if not is_known_good_domain(d, KNOWN_GOOD_DOMAINS)
        ])

        return {
            "file": os.path.basename(self.eml_path),
            "headers": {k: v for k, v in self.headers.items() if k != 'Received'},
            "headers_all": {k: v for k, v in self.headers_all.items() if len(v) > 1},
            "authentication": self.authentication,
            "header_anomalies": self.header_anomalies,
            "received_hops": self.received_raw,
            "attachments": self.attachments,
            "extracted_links": self.links,
            "link_details": self.link_details,
            "risk_assessment": self.risk_assessment,
            "iocs": {
                "ips": sorted(self.iocs["ips"]),
                "domains": sorted(self.iocs["domains"]),
                "external_unverified_domains": external_domains,
                "urls": sorted(self.iocs["urls"]),
                "hashes": sorted(self.iocs["hashes"]),
                "suspicious_filenames": sorted(self.iocs["suspicious_filenames"]),
                "email_addresses": sorted(self.iocs["email_addresses"]),
            },
        }


# ─── Directory Batch Analysis ─────────────────────────────────────────────────
def analyze_directory(directory_path: str, logger: logging.Logger, max_bytes: int = DEFAULT_MAX_EML_MB * 1024 * 1024) -> list:
    """Parse all .eml files in a directory with per-file error isolation."""
    if not os.path.isdir(directory_path):
        raise FileNotFoundError(f"Directory not found: {directory_path}")

    results = []
    eml_files = sorted(f for f in os.listdir(directory_path) if f.lower().endswith('.eml'))
    logger.info(f"Found {len(eml_files)} .eml file(s) in '{directory_path}'")

    for filename in eml_files:
        eml_path = os.path.join(directory_path, filename)
        logger.info(f"  Parsing: {filename}")
        try:
            parser = SOCEmailParser(eml_path, logger, max_bytes=max_bytes)
            parser.parse()
            results.append(parser.generate_report())
        except Exception as exc:
            logger.error(f"  Failed to parse '{filename}': {exc}")
            results.append({
                "file": filename,
                "error": str(exc),
                "risk_assessment": {"classification": "ERROR", "score": 0, "reasons": [str(exc)]},
                "iocs": {
                    "ips": [], "domains": [], "external_unverified_domains": [],
                    "urls": [], "hashes": [], "suspicious_filenames": [], "email_addresses": []
                },
            })

    return results


# ─── Deduplicated CSV Export ──────────────────────────────────────────────────
def export_iocs_csv(reports: list, output_path: str, logger: logging.Logger, include_safe: bool = False):
    """Export a truly deduplicated, formula-safe IOC list across all analyzed reports."""
    dedup = {}
    skipped_safe = 0

    def add_ioc(ioc_type: str, indicator: str, source: str, risk: str, description: str):
        key = (ioc_type, indicator)
        if key not in dedup:
            dedup[key] = {
                'indicator': indicator,
                'type': ioc_type,
                'risk_level': risk,
                'sources': set(),
                'description': description,
            }
        dedup[key]['sources'].add(source)
        # Escalate highest risk level if indicator appears across multiple emails
        order = {'SAFE': 0, 'MEDIUM RISK': 1, 'SUSPICIOUS': 2}
        if order.get(risk, 0) > order.get(dedup[key]['risk_level'], 0):
            dedup[key]['risk_level'] = risk

    for report in reports:
        risk = report.get('risk_assessment', {}).get('classification', 'UNKNOWN')
        if risk == 'ERROR':
            continue
        if not include_safe and risk == 'SAFE':
            skipped_safe += 1
            continue

        source = report['file']
        iocs = report['iocs']
        for ip in iocs.get('ips', []):
            ip_type = 'IPv6' if ':' in ip else 'IPv4'
            add_ioc(ip_type, ip, source, risk, 'Public IP extracted from headers/body')
        for domain in iocs.get('external_unverified_domains', []):
            if domain not in FREE_WEBMAIL_DOMAINS:
                add_ioc('Domain', domain, source, risk, 'External/unverified domain')
        for url in iocs.get('urls', []):
            add_ioc('URL', url, source, risk, 'URL extracted from body')
        for addr in iocs.get('email_addresses', []):
            add_ioc('Email Address', addr, source, risk, 'Mismatched external Reply-To address')
        for h in iocs.get('hashes', []):
            add_ioc('SHA256', h, source, risk, 'Attachment SHA-256 hash')
        for fname in iocs.get('suspicious_filenames', []):
            add_ioc('Filename', fname, source, risk, 'Suspicious attachment filename')

    if skipped_safe:
        logger.info(f"Skipped {skipped_safe} SAFE email(s) in CSV blocklist export (pass --include-safe to export all)")

    rows = []
    for entry in sorted(dedup.values(), key=lambda x: (x['type'], x['indicator'])):
        rows.append({
            'indicator': sanitize_csv_cell(entry['indicator']),
            'type': sanitize_csv_cell(entry['type']),
            'risk_level': sanitize_csv_cell(entry['risk_level']),
            'occurrences': len(entry['sources']),
            'source_email': sanitize_csv_cell('; '.join(sorted(entry['sources']))),
            'description': sanitize_csv_cell(entry['description']),
        })

    if rows:
        with open(output_path, 'w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(
                f,
                fieldnames=['indicator', 'type', 'risk_level', 'occurrences', 'source_email', 'description'],
            )
            writer.writeheader()
            writer.writerows(rows)
        logger.info(f"CSV export saved -> {output_path} ({len(rows)} unique IOC entries)")
    else:
        logger.info("No IOCs to export to CSV.")


# ─── CLI Entry Point ──────────────────────────────────────────────────────────
def main():
    arg_parser = argparse.ArgumentParser(
        description="SOC Email Threat Parser & IOC Extractor — v3.0",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  Parse a single .eml file:
    python soc_email_parser.py --eml sample_emails/Email_05.eml --output ceo_fraud.json

  Parse all emails in a directory:
    python soc_email_parser.py --dir sample_emails --output parsed_iocs.json

  Parse directory, export deduplicated IOCs to CSV, with verbose logging:
    python soc_email_parser.py --dir sample_emails --output parsed_iocs.json --export-csv iocs.csv -v
        """
    )
    arg_parser.add_argument('--eml', help='Path to a single .eml file to analyze')
    arg_parser.add_argument('--dir', help='Directory containing multiple .eml files')
    arg_parser.add_argument('--output', default='analysis_output.json', help='Output JSON file (default: analysis_output.json)')
    arg_parser.add_argument('--export-csv', metavar='CSV_FILE', help='Export deduplicated IOC list as CSV')
    arg_parser.add_argument('--include-safe', action='store_true', help='Include IOCs from SAFE emails in CSV export')
    arg_parser.add_argument('--max-size-mb', type=int, default=DEFAULT_MAX_EML_MB, help='Max .eml file size in MiB (default: 25)')
    arg_parser.add_argument('-v', '--verbose', action='store_true', help='Enable verbose debug logging')
    args = arg_parser.parse_args()

    logger = setup_logger(args.verbose)
    max_bytes = max(1, args.max_size_mb) * 1024 * 1024

    try:
        if args.eml:
            parser = SOCEmailParser(args.eml, logger, max_bytes=max_bytes)
            parser.parse()
            report = parser.generate_report()
            with open(args.output, 'w', encoding='utf-8') as f:
                json.dump(report, f, indent=2)
            logger.info(f"Analysis complete -> {args.output}")
            if args.export_csv:
                export_iocs_csv([report], args.export_csv, logger, include_safe=args.include_safe)

        elif args.dir:
            reports = analyze_directory(args.dir, logger, max_bytes=max_bytes)
            with open(args.output, 'w', encoding='utf-8') as f:
                json.dump(reports, f, indent=2)
            logger.info(f"Analyzed {len(reports)} email(s) -> {args.output}")
            if args.export_csv:
                export_iocs_csv(reports, args.export_csv, logger, include_safe=args.include_safe)

        else:
            arg_parser.print_help()

    except FileNotFoundError as e:
        logger.error(f"File not found: {e}")
        sys.exit(1)
    except Exception as e:
        logger.error(f"Execution error: {e}")
        sys.exit(1)


if __name__ == '__main__':
    main()
