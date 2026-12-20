#!/usr/bin/env python3
"""
SOC Email Threat Parser & IOC Extraction Tool (CLI Compatibility Entrypoint)
Version: 4.0 — Modular src/soc_email architecture with explainable risk scoring,
           advanced BEC detection, bounded static attachment inspection,
           opt-in threat-intelligence enrichment, and schema v2.0 + legacy JSON/CSV export.
"""

import argparse
import json
import logging
import os
import sys

_REPO_ROOT = os.path.dirname(os.path.abspath(__file__))
_SRC_DIR = os.path.join(_REPO_ROOT, "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from soc_email.attachments.static_inspector import (  # noqa: E402
    ARCHIVE_AND_HTML_EXT,
    CRITICAL_RISK_EXT,
    HIGH_RISK_EXT,
    KNOWN_FILE_EXTS,
    RTLO_CHARS,
    is_double_extension,
)
from soc_email.config import DEFAULT_CONFIG, load_detection_config  # noqa: E402
from soc_email.enrichment import EnrichmentCache, EnrichmentHub, build_providers  # noqa: E402
from soc_email.parser.eml_parser import (  # noqa: E402
    DEFAULT_MAX_EML_MB,
    SOCEmailParser,
    analyze_directory,
)
from soc_email.parser.header_analyzer import (  # noqa: E402
    domain_of_address,
    extract_addresses,
    parse_auth_results,
)
from soc_email.parser.ioc_extractor import (  # noqa: E402
    CSV_FORMULA_PREFIXES,
    REGEX_IP,
    REGEX_IPV6,
    defang_ioc,
    export_iocs_csv,
    sanitize_csv_cell,
)
from soc_email.parser.url_analyzer import (  # noqa: E402
    REGEX_DOMAIN_IN_TEXT,
    REGEX_URL,
    LinkHTMLParser,
    detect_lookalike_domain,
    extract_url_host,
    is_known_good_domain,
    normalize_url,
)

INTERNAL_TRUSTED_DOMAINS = set(DEFAULT_CONFIG["org_profile"]["internal_domains"])
VERIFIED_VENDOR_DOMAINS = set(DEFAULT_CONFIG["org_profile"]["verified_vendor_domains"])
KNOWN_GOOD_DOMAINS = INTERNAL_TRUSTED_DOMAINS | VERIFIED_VENDOR_DOMAINS
PROTECTED_BRANDS = set(DEFAULT_CONFIG["org_profile"]["protected_brands"])
FREE_WEBMAIL_DOMAINS = set(DEFAULT_CONFIG["org_profile"]["free_webmail_domains"])


def setup_logger(verbose: bool) -> logging.Logger:
    """Configure and return the module logger without duplicating handlers."""
    logger = logging.getLogger("soc_parser")
    level = logging.DEBUG if verbose else logging.INFO
    logger.setLevel(level)

    if not logger.handlers:
        handler = logging.StreamHandler()
        formatter = logging.Formatter("[%(levelname)s] %(message)s")
        handler.setFormatter(formatter)
        logger.addHandler(handler)

    for handler in logger.handlers:
        handler.setLevel(level)

    return logger


def _write_json_output(output_path: str, data) -> None:
    parent = os.path.dirname(os.path.abspath(output_path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def main() -> None:
    arg_parser = argparse.ArgumentParser(
        description="SOC Email Threat Parser & IOC Extractor — v4.0 (Schema 2.0 + Legacy Compat)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  Parse a single .eml file (offline default):
    python soc_email_parser.py --eml sample_emails/Email_05.eml --output ceo_fraud.json

  Parse all emails in a directory and export formula-safe CSV:
    python soc_email_parser.py --dir sample_emails --output parsed_iocs.json --export-csv iocs.csv

  Run with custom org config and opt-in enrichment:
    python soc_email_parser.py --dir sample_emails --config config/detection_config.json --enrich --providers virustotal,doh
        """,
    )
    arg_parser.add_argument("--eml", help="Path to a single .eml file to analyze")
    arg_parser.add_argument("--dir", help="Directory containing multiple .eml files")
    arg_parser.add_argument("--output", default="analysis_output.json", help="Output JSON file (default: analysis_output.json)")
    arg_parser.add_argument("--export-csv", metavar="CSV_FILE", help="Export deduplicated, formula-safe IOC list as CSV")
    arg_parser.add_argument("--include-safe", action="store_true", help="Include IOCs from SAFE emails in CSV export")
    arg_parser.add_argument("--max-size-mb", type=int, default=None, help="Max .eml file size in MiB (default: 25)")
    arg_parser.add_argument("--config", metavar="CONFIG_JSON", help="Path to custom detection/org JSON configuration")
    arg_parser.add_argument("--enrich", action="store_true", help="Enable opt-in external threat-intelligence enrichment")
    arg_parser.add_argument("--providers", help="Comma-separated enrichment providers (e.g. virustotal,abuseipdb,otx,doh,rdap)")
    arg_parser.add_argument("--cache-file", metavar="CACHE_JSON", help="Path to TTL JSON cache for enrichment lookups")
    arg_parser.add_argument("--defang", action="store_true", help="Defang URLs, domains, and emails in JSON/CSV IOC exports")
    arg_parser.add_argument("-v", "--verbose", action="store_true", help="Enable verbose debug logging")
    args = arg_parser.parse_args()

    logger = setup_logger(args.verbose)

    try:
        config = load_detection_config(args.config)
        max_bytes = None
        if args.max_size_mb is not None:
            if args.max_size_mb <= 0:
                raise ValueError("--max-size-mb must be a positive integer")
            max_bytes = args.max_size_mb * 1024 * 1024

        enrichment_hub = None
        if args.enrich:
            enr_cfg = config.get("enrichment", {})
            provider_names = [p.strip() for p in args.providers.split(",")] if args.providers else None
            providers = build_providers(provider_names, enr_cfg)
            cache = EnrichmentCache(
                cache_file=args.cache_file,
                default_ttl_seconds=float(enr_cfg.get("cache_ttl_seconds", 3600.0)),
            )
            enrichment_hub = EnrichmentHub(providers=providers, cache=cache)

        webmail_set = {d.lower() for d in config.get("org_profile", {}).get("free_webmail_domains", [])}

        if args.eml:
            parser = SOCEmailParser(
                args.eml,
                logger,
                max_bytes=max_bytes,
                config=config,
                enrichment_hub=enrichment_hub,
                defang=args.defang,
            )
            parser.parse()
            report = parser.generate_report()
            _write_json_output(args.output, report)
            logger.info(f"Analysis complete -> {args.output}")
            if args.export_csv:
                export_iocs_csv(
                    [report],
                    args.export_csv,
                    logger,
                    include_safe=args.include_safe,
                    free_webmail_domains=webmail_set,
                    defang=args.defang,
                )

        elif args.dir:
            reports = analyze_directory(
                args.dir,
                logger,
                max_bytes=max_bytes,
                config=config,
                enrichment_hub=enrichment_hub,
                defang=args.defang,
            )
            _write_json_output(args.output, reports)
            logger.info(f"Analyzed {len(reports)} email(s) -> {args.output}")
            if args.export_csv:
                export_iocs_csv(
                    reports,
                    args.export_csv,
                    logger,
                    include_safe=args.include_safe,
                    free_webmail_domains=webmail_set,
                    defang=args.defang,
                )

        else:
            arg_parser.print_help()

    except FileNotFoundError as e:
        logger.error(f"File not found: {e}")
        sys.exit(1)
    except Exception as e:
        logger.error(f"Execution error: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
