"""Configuration loading and validation for SOC Email Threat Intelligence."""

import copy
import json
import os
from typing import Any, Dict, Optional

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DEFAULT_CONFIG_PATH = os.path.join(_REPO_ROOT, "config", "detection_config.json")

DEFAULT_CONFIG: Dict[str, Any] = {
    "schema_version": "2.0",
    "org_profile": {
        "organization": "Solvex Industries Pvt. Ltd.",
        "internal_domains": ["solvexindustries.com"],
        "verified_vendor_domains": ["tallysolutions.com"],
        "protected_brands": [
            "solvexindustries",
            "solvex",
            "microsoft",
            "google",
            "tallysolutions",
            "paypal",
            "amazon",
            "apple",
            "office365",
            "outlook",
        ],
        "free_webmail_domains": [
            "gmail.com",
            "outlook.com",
            "hotmail.com",
            "live.com",
            "yahoo.com",
            "proton.me",
            "protonmail.com",
            "yandex.com",
        ],
        "url_shorteners": [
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
        ],
        "trusted_authserv_ids": [],
        "trusted_relay_ips": [],
        "vip_identities": [
            {
                "name": "Rajeev Malhotra",
                "titles": ["managing director", "md", "ceo"],
                "email": "rajeev.malhotra@solvexindustries.com",
            },
            {
                "name": "Suresh Iyer",
                "titles": ["cfo", "chief financial officer"],
                "email": "suresh.iyer@solvexindustries.com",
            },
            {
                "name": "Aditya Rao",
                "titles": ["senior finance executive", "sr. finance"],
                "email": "aditya.rao@solvexindustries.com",
            },
        ],
        "trusted_vendors": [
            {
                "name": "Apex Steel Traders",
                "domains": ["apex-steeltraders.co"],
                "known_emails": ["ramesh.kulkarni@apex-steeltraders.co"],
            },
            {
                "name": "Tally Solutions",
                "domains": ["tallysolutions.com"],
                "known_emails": ["billing@tallysolutions.com"],
            },
        ],
    },
    "limits": {
        "max_eml_mb": 25,
        "max_mime_depth": 32,
        "max_mime_parts": 256,
        "max_attachments": 64,
        "max_archive_entries": 128,
        "max_archive_depth": 3,
        "max_archive_uncompressed_bytes": 10 * 1024 * 1024,
        "max_archive_compression_ratio": 50,
        "max_document_inspect_bytes": 5 * 1024 * 1024,
    },
    "scoring": {
        "rule_version": "2.0",
        "severity_thresholds": {
            "CRITICAL": 85,
            "HIGH": 50,
            "MEDIUM": 25,
            "LOW": 10,
            "INFO": 0,
        },
        "legacy_thresholds": {
            "SUSPICIOUS": 50,
            "MEDIUM RISK": 25,
        },
        "weights": {
            "AUTH-001": 18,
            "AUTH-002": 32,
            "AUTH-003": 45,
            "AUTH-004": 15,
            "AUTH-005": 25,
            "AUTH-006": 20,
            "HDR-001": 35,
            "HDR-002": 25,
            "HDR-003": 55,
            "HDR-004": 15,
            "HDR-005": 12,
            "HDR-006": 15,
            "URL-001": 35,
            "URL-002": 35,
            "URL-003": 45,
            "URL-004": 25,
            "URL-005": 20,
            "URL-006": 30,
            "ATT-001": 50,
            "ATT-002": 20,
            "ATT-003": 50,
            "ATT-004": 40,
            "ATT-005": 35,
            "ATT-006": 25,
            "ATT-007": 20,
            "BEC-001": 30,
            "BEC-002": 18,
            "BEC-003": 25,
            "BEC-004": 20,
            "BEC-005": 12,
            "BEC-006": 18,
            "BEC-007": 30,
            "SE-001": 15,
            "SE-002": 10,
            "TI-001": 40,
            "TI-002": 20,
        },
    },
    "enrichment": {
        "enabled_by_default": False,
        "timeout_seconds": 5.0,
        "cache_ttl_seconds": 3600,
        "max_response_bytes": 1048576,
        "rate_limits_per_minute": {
            "virustotal": 4,
            "abuseipdb": 30,
            "urlscan": 20,
            "otx": 30,
            "gsb": 30,
            "doh": 60,
            "rdap": 20,
        },
    },
}


def _deep_merge(base: Dict[str, Any], override: Dict[str, Any]) -> Dict[str, Any]:
    """Recursively merge override dictionaries into a fresh copy of base."""
    merged = copy.deepcopy(base)
    for key, val in override.items():
        if isinstance(val, dict) and isinstance(merged.get(key), dict):
            merged[key] = _deep_merge(merged[key], val)
        else:
            merged[key] = copy.deepcopy(val)
    return merged


def _validate_positive_limits(cfg: Dict[str, Any]) -> None:
    """Reject invalid non-positive limits in configuration."""
    limits = cfg.get("limits", {})
    for name, val in limits.items():
        if not isinstance(val, (int, float)) or isinstance(val, bool) or val <= 0:
            raise ValueError(f"Invalid positive limit for limits.{name}: {val!r}")


def load_detection_config(config_path: Optional[str] = None) -> Dict[str, Any]:
    """Load detection configuration from file or repository default, merged with built-in defaults."""
    resolved = copy.deepcopy(DEFAULT_CONFIG)
    path_to_read = config_path

    if path_to_read is None and os.path.isfile(DEFAULT_CONFIG_PATH):
        path_to_read = DEFAULT_CONFIG_PATH

    if path_to_read is not None:
        if not os.path.isfile(path_to_read):
            raise FileNotFoundError(f"Configuration file not found: {path_to_read}")
        with open(path_to_read, "r", encoding="utf-8") as fp:
            loaded = json.load(fp)
        if not isinstance(loaded, dict):
            raise ValueError("Detection configuration root must be a JSON object")
        resolved = _deep_merge(resolved, loaded)

    _validate_positive_limits(resolved)
    return resolved
