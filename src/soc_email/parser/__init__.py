"""Email parsing subpackage for headers, URLs, MIME parts, and IOCs."""

from .eml_parser import SOCEmailParser, analyze_directory

__all__ = ["SOCEmailParser", "analyze_directory"]
