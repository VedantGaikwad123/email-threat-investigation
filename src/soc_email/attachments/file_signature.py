"""Magic-byte file signature identification and extension mismatch detection."""

from typing import Dict, Set

# Map detected binary/container magic types to expected filename extensions
EXPECTED_EXTENSIONS_BY_MAGIC: Dict[str, Set[str]] = {
    "PE_EXECUTABLE": {".exe", ".dll", ".scr", ".sys", ".cpl", ".xll", ".ocx"},
    "ELF_EXECUTABLE": {".elf", ".so", ".bin", ""},
    "MACH_O": {".dylib", ".bundle", ""},
    "PDF": {".pdf"},
    "ZIP_CONTAINER": {
        ".zip", ".docx", ".docm", ".xlsx", ".xlsm", ".pptx", ".pptm",
        ".ppam", ".ppsm", ".xlam", ".xltm", ".dotm", ".jar", ".apk", ".odt", ".ods",
    },
    "OLE2_OFFICE": {".doc", ".xls", ".ppt", ".msi", ".msg", ".dot", ".xlt"},
    "RAR_ARCHIVE": {".rar"},
    "7Z_ARCHIVE": {".7z"},
    "GZIP_ARCHIVE": {".gz", ".tgz"},
    "RTF_DOCUMENT": {".rtf"},
    "WINDOWS_LNK": {".lnk"},
    "ISO_9660": {".iso", ".img"},
    "PNG_IMAGE": {".png"},
    "JPEG_IMAGE": {".jpg", ".jpeg"},
    "GIF_IMAGE": {".gif"},
    "HTML_DOCUMENT": {".html", ".htm", ".hta", ".mht", ".mhtml"},
    "SVG_OR_XML": {".svg", ".xml", ".xhtml"},
    "SCRIPT_SHEBANG": {".sh", ".py", ".pl", ".rb"},
}

# Benign or document extensions where a concrete conflicting executable/archive/HTML magic signature is high risk
DOC_AND_MEDIA_EXTENSIONS: Set[str] = {
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".txt", ".csv", ".rtf", ".jpg", ".jpeg", ".png", ".gif",
}


def detect_magic_type(payload: bytes) -> str:
    """Identify file format from leading magic bytes without executing payload."""
    if not payload:
        return "EMPTY"

    if payload.startswith(b"MZ"):
        return "PE_EXECUTABLE"
    if payload.startswith(b"\x7fELF"):
        return "ELF_EXECUTABLE"
    if payload[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
        return "MACH_O"
    if payload[:5] == b"%PDF-" or b"%PDF-" in payload[:1024]:
        return "PDF"
    if payload.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        return "ZIP_CONTAINER"
    if payload.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "OLE2_OFFICE"
    if payload.startswith((b"Rar!\x1a\x07\x00", b"Rar!\x1a\x07\x01\x00")):
        return "RAR_ARCHIVE"
    if payload.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7Z_ARCHIVE"
    if payload.startswith(b"\x1f\x8b"):
        return "GZIP_ARCHIVE"
    if payload.startswith(b"{\\rtf"):
        return "RTF_DOCUMENT"
    if payload.startswith(b"\x4c\x00\x00\x00\x01\x14\x02\x00"):
        return "WINDOWS_LNK"
    if len(payload) > 0x8006 and payload[0x8001:0x8006] == b"CD001":
        return "ISO_9660"
    if payload.startswith(b"\x89PNG\r\n\x1a\n"):
        return "PNG_IMAGE"
    if payload.startswith(b"\xff\xd8\xff"):
        return "JPEG_IMAGE"
    if payload.startswith((b"GIF87a", b"GIF89a")):
        return "GIF_IMAGE"
    if payload.startswith(b"#!"):
        return "SCRIPT_SHEBANG"

    head_text = payload[:2048].lstrip().lower()
    if head_text.startswith((b"<!doctype html", b"<html", b"<script", b"<body")):
        return "HTML_DOCUMENT"
    if head_text.startswith((b"<svg", b"<?xml")):
        return "SVG_OR_XML"

    return "UNKNOWN"


def is_signature_extension_mismatch(magic_type: str, extension: str) -> bool:
    """
    Return True when a concrete magic signature contradicts the declared filename extension.

    Ignores UNKNOWN/EMPTY payloads so inert ASCII placeholders in test suites do not false-positive.
    """
    ext = (extension or "").lower().strip()
    if not ext or magic_type in ("UNKNOWN", "EMPTY"):
        return False

    allowed = EXPECTED_EXTENSIONS_BY_MAGIC.get(magic_type)
    if not allowed:
        return False

    if ext in allowed:
        return False

    # Flag concrete masquerading (e.g., PE/HTML/Script/ZIP/OLE2 disguised as PDF or image)
    if ext in DOC_AND_MEDIA_EXTENSIONS:
        return True
    if magic_type in ("PE_EXECUTABLE", "ELF_EXECUTABLE", "MACH_O", "WINDOWS_LNK", "SCRIPT_SHEBANG"):
        return True
    return False
