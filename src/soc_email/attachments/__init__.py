"""Static, non-executing attachment analysis subpackage."""

from .file_signature import detect_magic_type, is_signature_extension_mismatch
from .static_inspector import (
    ARCHIVE_AND_HTML_EXT,
    CRITICAL_RISK_EXT,
    HIGH_RISK_EXT,
    KNOWN_FILE_EXTS,
    RTLO_CHARS,
    inspect_attachment,
    is_double_extension,
)

__all__ = [
    "ARCHIVE_AND_HTML_EXT",
    "CRITICAL_RISK_EXT",
    "HIGH_RISK_EXT",
    "KNOWN_FILE_EXTS",
    "RTLO_CHARS",
    "detect_magic_type",
    "inspect_attachment",
    "is_double_extension",
    "is_signature_extension_mismatch",
]
