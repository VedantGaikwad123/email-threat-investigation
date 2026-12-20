"""Bounded static inspection of email attachments (archives, PDFs, Office, HTML/SVG)."""

import hashlib
import html
import io
import math
import os
import re
import unicodedata
import zipfile
from typing import Any, Dict, List, Optional

from ..parser.url_analyzer import REGEX_URL
from .file_signature import detect_magic_type, is_signature_extension_mismatch

CRITICAL_RISK_EXT = {
    ".exe", ".scr", ".vbs", ".vbe", ".js", ".jse", ".bat", ".cmd", ".ps1",
    ".xlsm", ".docm", ".pptm", ".xlam", ".xltm", ".dotm", ".ppam", ".ppsm",
    ".hta", ".iso", ".img", ".vhd", ".vhdx", ".jar", ".wsf", ".wsh", ".msi",
    ".dll", ".lnk", ".one", ".xll", ".url", ".reg", ".chm", ".cpl", ".scf",
    ".slk", ".iqy",
}
ARCHIVE_AND_HTML_EXT = {".zip", ".rar", ".7z", ".htm", ".html", ".svg", ".mht", ".mhtml"}
HIGH_RISK_EXT = CRITICAL_RISK_EXT | ARCHIVE_AND_HTML_EXT

KNOWN_FILE_EXTS = CRITICAL_RISK_EXT | ARCHIVE_AND_HTML_EXT | {
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".txt", ".csv", ".rtf", ".jpg", ".jpeg", ".png", ".gif", ".eml",
}

RTLO_CHARS = {"\u202e", "\u200f", "\u202b", "\u2067", "\u202a", "\u202c", "\u202d"}


def _shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy in bits/byte (0.0 to 8.0)."""
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    length = len(data)
    entropy = 0.0
    for c in counts:
        if c:
            p = c / length
            entropy -= p * math.log2(p)
    return round(entropy, 3)


def is_double_extension(filename: str) -> bool:
    """Detect disguised double extensions (e.g. Invoice.pdf.exe) without flagging multi-dot versions."""
    cleaned = filename.strip().rstrip(".").lower()
    parts = [p for p in cleaned.split(".") if p]
    if len(parts) < 3:
        return False
    final_ext = "." + parts[-1]
    prev_ext = "." + parts[-2]
    if prev_ext in KNOWN_FILE_EXTS and (final_ext in CRITICAL_RISK_EXT or final_ext in ARCHIVE_AND_HTML_EXT):
        return True
    if any(("." + p) in CRITICAL_RISK_EXT for p in parts[1:-1]):
        return True
    return False


def _inspect_zip_bytes(
    payload: bytes,
    limits: Dict[str, Any],
    depth: int = 0,
) -> Dict[str, Any]:
    """Safely inspect ZIP / OOXML archive metadata and bounded contents without writing to disk."""
    max_entries = int(limits.get("max_archive_entries", 128))
    max_depth = int(limits.get("max_archive_depth", 3))
    max_uncomp = int(limits.get("max_archive_uncompressed_bytes", 10 * 1024 * 1024))
    max_ratio = float(limits.get("max_archive_compression_ratio", 50))

    findings: List[str] = []
    embedded_urls: List[str] = []
    entries_meta: List[Dict[str, Any]] = []
    status = "ANALYZED"
    encrypted = False
    is_ooxml = False
    has_vba_macro = False
    has_external_rel = False
    total_uncompressed = 0

    if depth > max_depth:
        return {
            "status": "PARTIALLY_ANALYZED",
            "findings": ["archive_max_depth_exceeded"],
            "embedded_urls": [],
            "entries": [],
            "encrypted": False,
            "is_ooxml": False,
            "has_vba_macro": False,
            "has_external_rel": False,
        }

    try:
        with zipfile.ZipFile(io.BytesIO(payload), "r") as zf:
            infos = zf.infolist()
            if len(infos) > max_entries:
                findings.append("archive_max_entries_exceeded")
                status = "PARTIALLY_ANALYZED"
                infos = infos[:max_entries]

            names = {i.filename for i in infos}
            if "[Content_Types].xml" in names or any(n.startswith(("word/", "xl/", "ppt/")) for n in names):
                is_ooxml = True

            for info in infos:
                inner_name = info.filename
                total_uncompressed += max(0, info.file_size)
                comp_size = max(1, info.compress_size)
                ratio = info.file_size / comp_size if info.file_size > 0 else 0.0

                if info.flag_bits & 0x1:
                    encrypted = True
                    status = "ENCRYPTED"
                    findings.append(f"encrypted_archive_entry:{inner_name}")

                if inner_name.startswith(("/", "\\")) or ".." in inner_name.replace("\\", "/").split("/"):
                    findings.append(f"archive_path_traversal_entry:{inner_name}")

                inner_ext = os.path.splitext(inner_name.strip().rstrip(".").lower())[-1]
                if inner_ext in CRITICAL_RISK_EXT:
                    findings.append(f"archive_contains_high_risk_file:{inner_name}")
                elif is_double_extension(inner_name):
                    findings.append(f"archive_contains_double_extension:{inner_name}")

                if any(c in RTLO_CHARS or unicodedata.category(c) in ("Cf", "Cc", "Zl", "Zp") for c in inner_name):
                    findings.append(f"archive_contains_control_or_rtlo_name:{inner_name}")

                if inner_name.lower().endswith("vbaproject.bin"):
                    has_vba_macro = True
                    findings.append(f"ooxml_vba_macro_present:{inner_name}")

                if total_uncompressed > max_uncomp or ratio > max_ratio:
                    findings.append("archive_decompression_limit_exceeded")
                    status = "PARTIALLY_ANALYZED"
                    entries_meta.append({
                        "filename": inner_name,
                        "file_size": info.file_size,
                        "compress_size": info.compress_size,
                        "encrypted": bool(info.flag_bits & 0x1),
                    })
                    break

                entries_meta.append({
                    "filename": inner_name,
                    "file_size": info.file_size,
                    "compress_size": info.compress_size,
                    "encrypted": bool(info.flag_bits & 0x1),
                })

                # Safely inspect small unencrypted XML relationship / HTML / nested ZIP members
                if not (info.flag_bits & 0x1) and 0 < info.file_size <= 512 * 1024 and not info.is_dir():
                    lower_inner = inner_name.lower()
                    if lower_inner.endswith(".rels") or lower_inner.endswith((".htm", ".html", ".svg", ".xml")):
                        try:
                            with zf.open(info, "r") as member_fp:
                                member_bytes = member_fp.read(512 * 1024 + 1)
                            if len(member_bytes) <= 512 * 1024:
                                text_data = member_bytes.decode("utf-8", errors="replace")
                                if lower_inner.endswith(".rels") and 'targetmode="external"' in text_data.lower():
                                    has_external_rel = True
                                    findings.append(f"ooxml_external_relationship:{inner_name}")
                                for url in re.findall(REGEX_URL, html.unescape(text_data)):
                                    if url not in embedded_urls:
                                        embedded_urls.append(url)
                        except (RuntimeError, zipfile.BadZipFile, OSError):
                            status = "PARTIALLY_ANALYZED"
                    elif lower_inner.endswith(".zip") and depth + 1 <= max_depth:
                        try:
                            with zf.open(info, "r") as member_fp:
                                nested_bytes = member_fp.read(max_uncomp + 1)
                            if len(nested_bytes) <= max_uncomp:
                                nested_res = _inspect_zip_bytes(nested_bytes, limits, depth + 1)
                                findings.extend(nested_res["findings"])
                                for u in nested_res["embedded_urls"]:
                                    if u not in embedded_urls:
                                        embedded_urls.append(u)
                                if nested_res["status"] != "ANALYZED":
                                    status = nested_res["status"]
                        except (RuntimeError, zipfile.BadZipFile, OSError):
                            status = "PARTIALLY_ANALYZED"
    except zipfile.BadZipFile:
        findings.append("malformed_zip_container")
        status = "ERROR"
    except Exception:
        findings.append("archive_inspection_error")
        status = "ERROR"

    return {
        "status": status,
        "findings": list(dict.fromkeys(findings)),
        "embedded_urls": embedded_urls,
        "entries": entries_meta,
        "encrypted": encrypted,
        "is_ooxml": is_ooxml,
        "has_vba_macro": has_vba_macro,
        "has_external_rel": has_external_rel,
    }


def _inspect_pdf_bytes(payload: bytes, max_bytes: int) -> Dict[str, Any]:
    """Perform bounded static inspection of PDF action/script/URI keywords."""
    bounded = payload[:max_bytes]
    findings: List[str] = []
    embedded_urls: List[str] = []
    status = "PARTIALLY_ANALYZED" if len(payload) > max_bytes else "ANALYZED"

    # Match classic PDF action/script dictionaries
    pdf_markers = {
        b"/JavaScript": "pdf_javascript_object",
        b"/JS": "pdf_js_action",
        b"/Launch": "pdf_launch_action",
        b"/OpenAction": "pdf_open_action",
        b"/AA": "pdf_additional_actions",
        b"/EmbeddedFiles": "pdf_embedded_files",
        b"/RichMedia": "pdf_rich_media",
    }
    for token, label in pdf_markers.items():
        if re.search(re.escape(token) + rb"(?![A-Za-z0-9])", bounded):
            findings.append(label)

    # Extract /URI (...) targets and bare URLs safely
    for m in re.findall(rb"/URI\s*\(([^)]{4,512})\)", bounded):
        decoded = m.decode("utf-8", errors="ignore").strip()
        if decoded.lower().startswith(("http://", "https://", "www.")) and decoded not in embedded_urls:
            embedded_urls.append(decoded)

    text_view = bounded.decode("latin-1", errors="ignore")
    for u in re.findall(REGEX_URL, text_view):
        if u not in embedded_urls:
            embedded_urls.append(u)

    return {
        "status": status,
        "findings": list(dict.fromkeys(findings)),
        "embedded_urls": embedded_urls,
    }


def _inspect_ole2_bytes(payload: bytes, max_bytes: int) -> Dict[str, Any]:
    """Perform bounded static inspection of OLE2 legacy Office containers for VBA macro streams."""
    bounded = payload[:max_bytes]
    findings: List[str] = []
    embedded_urls: List[str] = []
    status = "PARTIALLY_ANALYZED" if len(payload) > max_bytes else "ANALYZED"

    vba_tokens = (b"_VBA_PROJECT", b"VBA\x00", b"V\x00B\x00A\x00", b"M\x00a\x00c\x00r\x00o\x00s\x00")
    if any(tok in bounded for tok in vba_tokens):
        findings.append("ole2_vba_macro_stream_indicator")

    text_view = bounded.decode("latin-1", errors="ignore")
    for u in re.findall(REGEX_URL, text_view):
        if u not in embedded_urls:
            embedded_urls.append(u)

    return {
        "status": status,
        "findings": list(dict.fromkeys(findings)),
        "embedded_urls": embedded_urls,
    }


def _inspect_html_or_svg_bytes(payload: bytes, max_bytes: int) -> Dict[str, Any]:
    """Static inspection of HTML/HTM/SVG attachments for credential forms, scripts, and external URLs."""
    bounded = payload[:max_bytes]
    text = bounded.decode("utf-8", errors="replace")
    lower = text.lower()
    findings: List[str] = []
    embedded_urls: List[str] = []
    status = "PARTIALLY_ANALYZED" if len(payload) > max_bytes else "ANALYZED"

    if "<form" in lower:
        findings.append("html_attachment_form_element")
    if 'type="password"' in lower or "type='password'" in lower or "type=password" in lower:
        findings.append("html_attachment_password_input")
    if "<script" in lower or re.search(r"\bon(?:load|error|click|submit)\s*=", lower):
        findings.append("html_attachment_active_script")

    for u in re.findall(REGEX_URL, html.unescape(text)):
        if u not in embedded_urls:
            embedded_urls.append(u)

    if embedded_urls:
        findings.append("html_attachment_external_urls")

    return {
        "status": status,
        "findings": list(dict.fromkeys(findings)),
        "embedded_urls": embedded_urls,
    }


def inspect_attachment(raw_att: Dict[str, Any], limits: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Analyze a single attachment safely using metadata, magic bytes, hashes, and bounded static checks."""
    cfg_limits = limits or {}
    max_doc_bytes = int(cfg_limits.get("max_document_inspect_bytes", 5 * 1024 * 1024))

    filename = raw_att.get("filename") or "unnamed"
    payload: bytes = raw_att.get("payload", b"")
    content_type = raw_att.get("content_type", "application/octet-stream")
    disposition = raw_att.get("disposition", "attachment")
    parent_mime = raw_att.get("parent_mime", "root")

    sha256_hash = hashlib.sha256(payload).hexdigest()
    sha1_hash = hashlib.sha1(payload).hexdigest()
    md5_hash = hashlib.md5(payload).hexdigest()
    entropy = _shannon_entropy(payload)

    stripped_name = filename.strip()
    normalized_for_ext = stripped_name.rstrip(".")
    extension = os.path.splitext(normalized_for_ext.lower())[-1]
    double_ext = is_double_extension(stripped_name)
    trailing_ws_or_dot = filename != stripped_name or stripped_name.endswith(".")

    has_rtlo = any(c in RTLO_CHARS for c in filename)
    has_control = any(unicodedata.category(c) in ("Cf", "Cc", "Zl", "Zp") for c in filename)

    magic_type = detect_magic_type(payload)
    sig_mismatch = is_signature_extension_mismatch(magic_type, extension)

    static_findings: List[str] = []
    embedded_urls: List[str] = []
    archive_summary: Optional[Dict[str, Any]] = None
    inspection_status = "ANALYZED"

    if sig_mismatch:
        static_findings.append(f"extension_magic_mismatch:{extension}->{magic_type}")

    if magic_type == "ZIP_CONTAINER":
        zip_res = _inspect_zip_bytes(payload, cfg_limits, depth=0)
        inspection_status = zip_res["status"]
        static_findings.extend(zip_res["findings"])
        embedded_urls.extend(zip_res["embedded_urls"])
        archive_summary = {
            "entry_count": len(zip_res["entries"]),
            "encrypted": zip_res["encrypted"],
            "is_ooxml": zip_res["is_ooxml"],
            "has_vba_macro": zip_res["has_vba_macro"],
            "has_external_rel": zip_res["has_external_rel"],
        }
    elif magic_type == "PDF":
        pdf_res = _inspect_pdf_bytes(payload, max_doc_bytes)
        inspection_status = pdf_res["status"]
        static_findings.extend(pdf_res["findings"])
        embedded_urls.extend(pdf_res["embedded_urls"])
    elif magic_type == "OLE2_OFFICE":
        ole_res = _inspect_ole2_bytes(payload, max_doc_bytes)
        inspection_status = ole_res["status"]
        static_findings.extend(ole_res["findings"])
        embedded_urls.extend(ole_res["embedded_urls"])
    elif extension in (".htm", ".html", ".svg", ".hta", ".mht", ".mhtml") or magic_type in ("HTML_DOCUMENT", "SVG_OR_XML"):
        html_res = _inspect_html_or_svg_bytes(payload, max_doc_bytes)
        inspection_status = html_res["status"]
        static_findings.extend(html_res["findings"])
        embedded_urls.extend(html_res["embedded_urls"])
    elif extension in (".rar", ".7z") or magic_type in ("RAR_ARCHIVE", "7Z_ARCHIVE"):
        inspection_status = "UNSUPPORTED"
        static_findings.append("archive_format_requires_external_sandbox")

    has_high_risk_static = any(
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
            "archive_decompression_limit",
            "html_attachment_active_script",
            "html_attachment_password_input",
            "extension_magic_mismatch",
        ))
        for f in static_findings
    )

    suspicious = (
        extension in HIGH_RISK_EXT
        or double_ext
        or has_rtlo
        or has_control
        or trailing_ws_or_dot
        or sig_mismatch
        or has_high_risk_static
        or magic_type in ("PE_EXECUTABLE", "ELF_EXECUTABLE", "MACH_O", "WINDOWS_LNK", "ISO_9660", "SCRIPT_SHEBANG")
    )

    return {
        "filename": filename,
        "size_bytes": len(payload),
        "content_type": content_type,
        "disposition": disposition,
        "parent_mime": parent_mime,
        "sha256": sha256_hash,
        "sha1": sha1_hash,
        "md5": md5_hash,
        "entropy": entropy,
        "extension": extension,
        "magic_type": magic_type,
        "signature_mismatch": sig_mismatch,
        "inspection_status": inspection_status,
        "static_findings": list(dict.fromkeys(static_findings)),
        "embedded_urls": list(dict.fromkeys(embedded_urls)),
        "archive_summary": archive_summary,
        "critical_risk_extension": extension in CRITICAL_RISK_EXT,
        "double_extension": double_ext,
        "rtlo_detected": has_rtlo,
        "control_chars_detected": has_control,
        "trailing_ws_or_dot": trailing_ws_or_dot,
        "suspicious": suspicious,
    }
