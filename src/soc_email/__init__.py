"""SOC Email Threat Intelligence & Forensic Analysis Package."""

from .config import DEFAULT_CONFIG, load_detection_config
from .parser.eml_parser import SOCEmailParser, analyze_directory

__all__ = [
    "DEFAULT_CONFIG",
    "SOCEmailParser",
    "analyze_directory",
    "load_detection_config",
]
