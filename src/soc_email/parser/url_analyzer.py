"""URL extraction, parser-differential defense, HTML anchor analysis, and lookalike domain detection."""

import html
import ipaddress
import re
from html.parser import HTMLParser
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import parse_qs, urlparse

REGEX_URL = r'https?://[^\s<>"\']+|www\.[^\s<>"\']+'
REGEX_DOMAIN_IN_TEXT = r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b"

ZERO_WIDTH_CHARS_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff]")

DANGEROUS_URI_SCHEMES = (
    "javascript:",
    "vbscript:",
    "data:",
    "file:",
    "ms-msdt:",
    "search-ms:",
    "mhtml:",
)

DEFAULT_URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "rb.gy",
    "cutt.ly",
    "rebrand.ly",
    "shorturl.at",
}

REDIRECT_PARAM_NAMES = {
    "redirect",
    "redirect_uri",
    "redirect_url",
    "url",
    "next",
    "dest",
    "destination",
    "target",
    "return",
    "return_to",
    "goto",
    "u",
    "continue",
}

# Common non-TLD document/binary extensions that should NOT trigger anchor-domain mismatches
NON_DOMAIN_FILE_EXTENSIONS = {
    "pdf", "doc", "docx", "docm", "xls", "xlsx", "xlsm", "ppt", "pptx", "pptm",
    "txt", "csv", "rtf", "zip", "rar", "7z", "tar", "gz", "exe", "scr", "bat",
    "ps1", "vbs", "js", "lnk", "iso", "img", "jpg", "jpeg", "png", "gif", "svg",
    "eml", "msg", "json", "xml", "yaml", "yml", "log",
}

# Multi-label public suffixes to avoid misclassifying .co.uk / .co.in registrable domains
MULTIPART_PUBLIC_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "net.uk", "me.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.in", "net.in", "org.in", "gen.in", "ind.in", "firm.in", "ac.in", "gov.in",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
    "com.br", "net.br", "org.br", "gov.br",
    "com.cn", "net.cn", "org.cn", "gov.cn",
    "com.sg", "com.hk", "co.nz", "co.za", "com.mx", "com.tr", "com.ua",
    "co.kr", "com.tw", "co.il", "com.ar", "com.my", "com.ph", "co.id",
    "com.vn", "com.pk", "com.ng", "co.ke", "eu.org",
}


def strip_zero_width(text: str) -> str:
    """Remove zero-width obfuscation characters."""
    return ZERO_WIDTH_CHARS_RE.sub("", text)


def _strip_trailing_url_punct(url: str) -> str:
    """Strip trailing sentence punctuation while preserving balanced parentheses inside URLs."""
    cleaned = url.strip().rstrip('>],."\'')
    while cleaned.endswith(")") and cleaned.count("(") < cleaned.count(")"):
        cleaned = cleaned[:-1].rstrip('>],."\'')
    return cleaned


def normalize_url(raw_url: str) -> str:
    """Decode HTML entities, strip zero-width chars/punctuation, and prepend http:// to www. URLs."""
    unescaped = html.unescape(raw_url)
    cleaned = _strip_trailing_url_punct(strip_zero_width(unescaped))
    if cleaned.lower().startswith("www."):
        return "http://" + cleaned
    return cleaned


def _parse_obfuscated_ip_host(host: str) -> Optional[str]:
    """Detect decimal, hex, or octal IPv4 literals (e.g. 3240709484 or 0xc1294d6c)."""
    if not host:
        return None
    if re.fullmatch(r"0x[0-9a-f]+", host, re.I) or re.fullmatch(r"\d{8,10}", host):
        try:
            val = int(host, 0)
            if 0 <= val <= 0xFFFFFFFF:
                return str(ipaddress.IPv4Address(val))
        except ValueError:
            return None
    return None


def extract_url_host(url: str) -> Tuple[str, bool, Dict[str, Any]]:
    """
    Extract hostname and userinfo while detecting RFC 3986 vs WHATWG backslash differentials.

    Returns:
        (primary_host, has_userinfo, details_dict)
    """
    normalized = normalize_url(url)
    whatwg_norm = re.sub(r"^(https?://)([^/?#]*)", lambda m: m.group(1) + m.group(2).replace("\\", "/"), normalized, flags=re.I)

    try:
        parsed_rfc = urlparse(normalized)
    except ValueError:
        return "", False, {"malformed_url": True, "backslash_differential": False}

    try:
        parsed_whatwg = urlparse(whatwg_norm)
    except ValueError:
        parsed_whatwg = parsed_rfc

    rfc_host = ""
    whatwg_host = ""
    port: Optional[int] = None
    malformed = False

    try:
        rfc_host = (parsed_rfc.hostname or "").lower().rstrip(".")
        port = parsed_rfc.port
    except ValueError:
        malformed = True

    try:
        whatwg_host = (parsed_whatwg.hostname or "").lower().rstrip(".")
        if port is None:
            port = parsed_whatwg.port
    except ValueError:
        malformed = True

    backslash_diff = "\\" in (parsed_rfc.netloc or "") and rfc_host != whatwg_host
    # Prefer browser-effective WHATWG host when a backslash differential exists
    primary_host = whatwg_host or rfc_host
    has_userinfo = (
        parsed_rfc.username is not None
        or parsed_rfc.password is not None
        or parsed_whatwg.username is not None
        or parsed_whatwg.password is not None
    )

    is_ip_literal = False
    resolved_obfuscated_ip = _parse_obfuscated_ip_host(primary_host)
    if primary_host:
        try:
            ipaddress.ip_address(primary_host)
            is_ip_literal = True
        except ValueError:
            is_ip_literal = resolved_obfuscated_ip is not None

    unusual_port = port is not None and port not in (80, 443)

    redirect_params: List[str] = []
    try:
        qs = parse_qs(parsed_whatwg.query, keep_blank_values=False)
        for k, vals in qs.items():
            kl = k.lower()
            if kl in REDIRECT_PARAM_NAMES or any(
                v.lower().startswith(("http://", "https://", "www.", "%68%74%74%70")) for v in vals
            ):
                redirect_params.append(k)
    except ValueError:
        pass

    meta = {
        "normalized_url": normalized,
        "rfc_host": rfc_host,
        "whatwg_host": whatwg_host,
        "backslash_differential": backslash_diff,
        "port": port,
        "unusual_port": unusual_port,
        "is_ip_literal": is_ip_literal,
        "obfuscated_ip": resolved_obfuscated_ip,
        "redirect_params": redirect_params,
        "malformed_url": malformed,
    }
    return primary_host, has_userinfo, meta


def is_known_good_domain(domain: str, known_good_set: Set[str]) -> bool:
    """Return True if domain exactly matches or is a strict subdomain of an entry."""
    cleaned = domain.lower().strip().rstrip(".")
    if not cleaned:
        return False
    for gd in known_good_set:
        gd_clean = gd.lower().strip().rstrip(".")
        if cleaned == gd_clean or cleaned.endswith("." + gd_clean):
            return True
    return False


def get_registrable_domain(domain: str) -> str:
    """Return PSL-aware registrable domain (handles common multi-label ccTLDs)."""
    cleaned = domain.lower().strip().rstrip(".")
    labels = [lbl for lbl in cleaned.split(".") if lbl]
    if len(labels) <= 2:
        return ".".join(labels)
    last_two = ".".join(labels[-2:])
    if last_two in MULTIPART_PUBLIC_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return last_two


def _normalize_confusables(label: str) -> str:
    """Normalize common leetspeak/homoglyph substitutions without breaking numeric brands."""
    out = label.lower().replace("-", "")
    out = out.replace("0", "o").replace("1", "l").replace("3", "e").replace("5", "s")
    out = out.replace("rn", "m").replace("vv", "w")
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


def detect_lookalike_domain(
    domain: str,
    claimed_sender_domain: str = "",
    known_good_domains: Optional[Set[str]] = None,
    protected_brands: Optional[Set[str]] = None,
) -> List[str]:
    """Detect non-ASCII IDN homographs, punycode, subdomain brand embedding, and typosquats."""
    findings: List[str] = []
    cleaned = domain.lower().strip().rstrip(".")
    if not cleaned:
        return findings

    if known_good_domains and is_known_good_domain(cleaned, known_good_domains):
        return findings

    # Check non-ASCII Unicode characters and IDNA punycode form
    has_non_ascii = any(ord(ch) > 127 for ch in cleaned)
    ascii_idna = cleaned
    if has_non_ascii:
        findings.append(f"non_ascii_idn:{cleaned}")
        try:
            ascii_idna = cleaned.encode("idna").decode("ascii").lower()
        except UnicodeError:
            ascii_idna = cleaned

    labels = [lbl for lbl in ascii_idna.split(".") if lbl]
    if any(lbl.startswith("xn--") for lbl in labels):
        findings.append(f"punycode_idn:{ascii_idna}")

    brands = protected_brands or {
        "solvexindustries", "solvex", "microsoft", "google", "tallysolutions",
        "paypal", "amazon", "apple", "office365", "outlook",
    }

    # Subdomain spoofing using PSL-aware registrable domain
    registrable = get_registrable_domain(cleaned)
    claimed_reg = get_registrable_domain(claimed_sender_domain) if claimed_sender_domain else ""
    if registrable and len(cleaned) > len(registrable) + 1:
        subdomain_str = cleaned[: -(len(registrable) + 1)]
        if claimed_reg and claimed_reg in subdomain_str and registrable != claimed_reg:
            findings.append(f"subdomain_brand_spoof:{cleaned}")
        elif claimed_sender_domain and claimed_sender_domain in subdomain_str and registrable != claimed_sender_domain:
            findings.append(f"subdomain_brand_spoof:{cleaned}")
        else:
            norm_sub = _normalize_confusables(subdomain_str)
            for brand in sorted(brands):
                if brand in norm_sub and brand not in registrable:
                    findings.append(f"subdomain_brand_spoof:{cleaned}")
                    break

    # Check confusable / typosquatting against SLD of registrable domain
    reg_labels = [lbl for lbl in registrable.split(".") if lbl]
    sld = reg_labels[0] if reg_labels else (labels[0] if labels else "")
    body_without_suffix = cleaned[: -(len(registrable) - len(sld) + 1)] if registrable and len(reg_labels) >= 2 and len(cleaned) > len(registrable) - len(sld) else sld
    norm_domain_body = _normalize_confusables(body_without_suffix)
    raw_domain_body = body_without_suffix.lower().replace("-", "")
    norm_sld = _normalize_confusables(sld)
    raw_sld = sld.lower().replace("-", "")

    for brand in sorted(brands):
        if cleaned == f"{brand}.com" or cleaned.endswith(f".{brand}.com"):
            continue
        # Handle brands with digits like office365 before confusable replacement mangles digits
        if brand in raw_domain_body or brand in norm_domain_body:
            findings.append(f"brand_lookalike:{cleaned}->{brand}")
            break
        if len(brand) >= 5 and (_levenshtein(raw_sld, brand) <= 2 or _levenshtein(norm_sld, brand) <= 2):
            if not (brand == "solvex" and registrable == "solvexindustries.com"):
                findings.append(f"typosquat_lookalike:{cleaned}->{brand}")
                break

    return findings


def _first_attr(attrs: List[Tuple[str, Optional[str]]], name: str) -> str:
    """Return the first matching HTML attribute value (HTML5 first-attribute-wins rule)."""
    target = name.lower()
    for k, v in attrs:
        if k and k.lower() == target and v is not None:
            return v
    return ""


class LinkHTMLParser(HTMLParser):
    """Safely extract anchor, form, iframe, img, and meta-refresh links from HTML bodies."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: List[Tuple[str, str, str]] = []
        self.dangerous_uris: List[str] = []
        self._anchor_stack: List[Tuple[str, List[str]]] = []

    def _record_raw_attr(self, raw_uri: str, tag_name: str, visible_text: str = "") -> None:
        stripped = strip_zero_width(raw_uri).strip()
        if not stripped:
            return
        lower = stripped.lower()
        if any(lower.startswith(scheme) for scheme in DANGEROUS_URI_SCHEMES):
            self.dangerous_uris.append(f"{tag_name}:{stripped[:120]}")
            return
        self.links.append((stripped, visible_text, tag_name))

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        if t == "a":
            href = _first_attr(attrs, "href")
            if href:
                stripped = strip_zero_width(href).strip()
                if any(stripped.lower().startswith(s) for s in DANGEROUS_URI_SCHEMES):
                    self.dangerous_uris.append(f"a:{stripped[:120]}")
                else:
                    self._anchor_stack.append((stripped, []))
        elif t == "area":
            href = _first_attr(attrs, "href")
            if href:
                self._record_raw_attr(href, "area", _first_attr(attrs, "alt"))
        elif t == "form":
            action = _first_attr(attrs, "action")
            if action:
                self._record_raw_attr(action, "form")
        elif t == "iframe":
            src = _first_attr(attrs, "src")
            if src:
                self._record_raw_attr(src, "iframe")
        elif t == "img":
            src = _first_attr(attrs, "src")
            if src and not src.strip().lower().startswith(("cid:", "data:")):
                self._record_raw_attr(src, "img", _first_attr(attrs, "alt"))
        elif t == "meta":
            equiv = _first_attr(attrs, "http-equiv").strip().lower()
            content = _first_attr(attrs, "content")
            if equiv == "refresh" and content:
                m = re.search(r"url\s*=\s*['\"]?([^'\"\s;>]+)", content, re.I)
                if m:
                    self._record_raw_attr(m.group(1), "meta_refresh")

    def handle_data(self, data: str) -> None:
        if self._anchor_stack:
            self._anchor_stack[-1][1].append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "a" and self._anchor_stack:
            href, parts = self._anchor_stack.pop()
            visible = " ".join("".join(parts).split())
            self.links.append((href, visible, "html_anchor"))

    def close(self) -> None:
        super().close()
        while self._anchor_stack:
            href, parts = self._anchor_stack.pop()
            visible = " ".join("".join(parts).split())
            self.links.append((href, visible, "html_anchor"))


def _extract_anchor_domain(anchor_text: str) -> str:
    """Extract claimed domain from visible link text without false-positiving on filenames."""
    if not anchor_text:
        return ""
    cleaned_anchor = strip_zero_width(anchor_text)
    url_in_anchor = re.findall(REGEX_URL, cleaned_anchor)
    if url_in_anchor:
        host, _, _ = extract_url_host(url_in_anchor[0])
        return host

    for match in re.findall(REGEX_DOMAIN_IN_TEXT, cleaned_anchor.lower()):
        cand = match.rstrip(".")
        tld = cand.rsplit(".", 1)[-1]
        if tld in NON_DOMAIN_FILE_EXTENSIONS:
            continue
        return cand
    return ""


def extract_links_from_bodies(
    body_text: str,
    body_html: str,
    shorteners: Optional[Set[str]] = None,
) -> Dict[str, Any]:
    """Extract links, domains, URL anomalies, and dangerous HTML schemes from email bodies."""
    shortener_set = {s.lower() for s in (shorteners or DEFAULT_URL_SHORTENERS)}
    links: List[str] = []
    link_details: List[Dict[str, Any]] = []
    link_index_by_url: Dict[str, int] = {}
    domains: Set[str] = set()
    anomalies: List[str] = []

    def record(raw_url: str, source_part: str, anchor_text: str = "") -> None:
        norm = normalize_url(raw_url)
        if not norm:
            return
        lower_norm = norm.lower()
        if any(lower_norm.startswith(s) for s in DANGEROUS_URI_SCHEMES):
            anomalies.append(f"dangerous_uri_scheme:{lower_norm.split(':', 1)[0]}")
            return
        if not (lower_norm.startswith("http://") or lower_norm.startswith("https://")):
            return

        host, has_userinfo, meta = extract_url_host(norm)
        anchor_domain = _extract_anchor_domain(anchor_text)
        anchor_mismatch = False
        if anchor_domain and host and anchor_domain != host and not host.endswith("." + anchor_domain):
            anchor_mismatch = True

        is_shortener = host in shortener_set if host else False

        if norm not in link_index_by_url:
            link_index_by_url[norm] = len(link_details)
            links.append(norm)
            link_details.append({
                "url": norm,
                "raw_url": raw_url.strip(),
                "domain": host,
                "anchor_text": anchor_text,
                "anchor_domain": anchor_domain,
                "anchor_mismatch": anchor_mismatch,
                "has_userinfo": has_userinfo,
                "backslash_differential": meta.get("backslash_differential", False),
                "rfc_host": meta.get("rfc_host", host),
                "is_ip_literal": meta.get("is_ip_literal", False),
                "unusual_port": meta.get("unusual_port", False),
                "port": meta.get("port"),
                "is_shortener": is_shortener,
                "redirect_params": meta.get("redirect_params", []),
                "source_part": source_part,
            })
        else:
            # Preserve anchor mismatch even when the same URL appeared earlier in another anchor/body
            existing = link_details[link_index_by_url[norm]]
            if anchor_mismatch and not existing["anchor_mismatch"]:
                existing["anchor_mismatch"] = True
                existing["anchor_text"] = anchor_text
                existing["anchor_domain"] = anchor_domain

        if host and not meta.get("is_ip_literal"):
            domains.add(host)
        if meta.get("rfc_host") and meta["rfc_host"] != host and not meta.get("is_ip_literal"):
            domains.add(meta["rfc_host"])

        if has_userinfo:
            anomalies.append(f"url_userinfo_obfuscation:{norm}")
        if meta.get("backslash_differential"):
            anomalies.append(f"url_backslash_differential:{norm}")
        if anchor_mismatch:
            anomalies.append(f"anchor_text_url_mismatch:{anchor_domain}->{host}")
        if meta.get("is_ip_literal"):
            anomalies.append(f"ip_literal_url:{host}")
        if meta.get("unusual_port"):
            anomalies.append(f"unusual_url_port:{host}:{meta.get('port')}")
        if is_shortener:
            anomalies.append(f"url_shortener:{host}")
        if meta.get("redirect_params"):
            anomalies.append(f"open_redirect_param:{host}")

    html_parse_warning: Optional[str] = None
    if body_html:
        html_parser = LinkHTMLParser()
        try:
            html_parser.feed(body_html)
            html_parser.close()
            for href, visible_text, tag_source in html_parser.links:
                record(href, tag_source, visible_text)
            for danger in html_parser.dangerous_uris:
                anomalies.append(f"dangerous_uri_scheme:{danger.split(':', 2)[1]}")
        except Exception as exc:
            html_parse_warning = str(exc)

    cleaned_text = strip_zero_width(body_text or "")
    for url in re.findall(REGEX_URL, cleaned_text):
        record(url, "text_body")

    if body_html:
        unescaped_html = strip_zero_width(html.unescape(body_html))
        for url in re.findall(REGEX_URL, unescaped_html):
            record(url, "html_raw")

    return {
        "links": links,
        "link_details": link_details,
        "domains": domains,
        "anomalies": list(dict.fromkeys(anomalies)),
        "html_parse_warning": html_parse_warning,
    }
