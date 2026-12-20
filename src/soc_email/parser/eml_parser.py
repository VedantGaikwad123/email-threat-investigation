"""Core EML ingestion, evidence integrity, orchestration, and v2.0/legacy reporting."""

import hashlib
import logging
import os
from datetime import datetime, timezone
from email import policy
from email.parser import BytesParser
from typing import Any, Dict, List, Optional

from ..attachments.static_inspector import inspect_attachment
from ..config import DEFAULT_CONFIG, load_detection_config
from ..detection.risk_scorer import evaluate_risk
from ..enrichment.base import EnrichmentHub
from .header_analyzer import analyze_headers
from .ioc_extractor import defang_ioc, extract_iocs
from .mime_analyzer import extract_mime_parts
from .url_analyzer import detect_lookalike_domain, extract_links_from_bodies

PARSER_VERSION = "4.0"
DEFAULT_MAX_EML_MB = 25


class SOCEmailParser:
    """Parse an .eml artifact and produce explainable v2.0 + backward-compatible threat reports."""

    def __init__(
        self,
        eml_path: str,
        logger: logging.Logger,
        max_bytes: Optional[int] = None,
        config: Optional[Dict[str, Any]] = None,
        enrichment_hub: Optional[EnrichmentHub] = None,
        defang: bool = False,
    ) -> None:
        self.eml_path = eml_path
        self.log = logger
        self.config = config if config is not None else load_detection_config()
        limits = self.config.get("limits", DEFAULT_CONFIG["limits"])
        default_limit = int(limits.get("max_eml_mb", DEFAULT_MAX_EML_MB)) * 1024 * 1024
        self.max_bytes = max_bytes if max_bytes is not None else default_limit
        self.enrichment_hub = enrichment_hub
        self.defang = defang

        self.msg = None
        self.evidence: Dict[str, Any] = {}
        self.headers: Dict[str, Any] = {}
        self.headers_all: Dict[str, List[str]] = {}
        self.headers_raw_ordered: List[List[str]] = []
        self.authentication: Dict[str, Any] = {}
        self.body_text: str = ""
        self.body_html: str = ""
        self.received_raw: List[str] = []
        self.received_hops_detailed: List[Dict[str, Any]] = []
        self.attachments: List[Dict[str, Any]] = []
        self.links: List[str] = []
        self.link_details: List[Dict[str, Any]] = []
        self.header_anomalies: List[str] = []
        self.enrichment_results: List[Dict[str, Any]] = []
        self.iocs: Dict[str, Any] = {
            "ips": [],
            "domains": [],
            "external_unverified_domains": [],
            "urls": [],
            "hashes": [],
            "suspicious_filenames": [],
            "email_addresses": [],
            "ip_sources": {},
            "domain_sources": {},
        }
        self.risk_assessment: Dict[str, Any] = {}
        self.detection: Dict[str, Any] = {}
        self.attack_mapping: List[Dict[str, Any]] = []
        self.recommendations: List[str] = []
        self.limitations: List[str] = []
        self._body_analysis: Dict[str, Any] = {}

    def parse(self) -> None:
        """Validate, hash raw evidence, parse MIME/headers/URLs/attachments, and score threats."""
        if not os.path.exists(self.eml_path):
            raise FileNotFoundError(f"Email file not found: {self.eml_path}")
        if os.path.islink(self.eml_path):
            raise ValueError(f"Refusing to parse symlink directly: {self.eml_path}")
        if not os.path.isfile(self.eml_path):
            raise ValueError(f"Not a regular file: {self.eml_path}")

        with open(self.eml_path, "rb") as fp:
            raw_bytes = fp.read(self.max_bytes + 1)

        if len(raw_bytes) > self.max_bytes:
            raise ValueError(
                f"File exceeds size limit ({len(raw_bytes)} > {self.max_bytes} bytes): {self.eml_path}"
            )

        eml_sha256 = hashlib.sha256(raw_bytes).hexdigest()
        self.evidence = {
            "filename": os.path.basename(self.eml_path),
            "sha256": eml_sha256,
            "size_bytes": len(raw_bytes),
            "ingested_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "parser_version": PARSER_VERSION,
        }

        self.msg = BytesParser(policy=policy.default).parsebytes(raw_bytes)
        self.log.debug(f"Opened: {self.evidence['filename']} ({len(raw_bytes)} bytes, sha256={eml_sha256[:12]}...)")

        org_profile = self.config.get("org_profile", {})
        limits = self.config.get("limits", {})
        internal_domains = {d.lower() for d in org_profile.get("internal_domains", [])}
        vendor_domains = {d.lower() for d in org_profile.get("verified_vendor_domains", [])}
        known_good_domains = internal_domains | vendor_domains
        protected_brands = {b.lower() for b in org_profile.get("protected_brands", [])}
        trusted_authserv = {a.lower() for a in org_profile.get("trusted_authserv_ids", [])}
        shorteners = {s.lower() for s in org_profile.get("url_shorteners", [])}

        header_info = analyze_headers(
            self.msg,
            trusted_authserv_ids=trusted_authserv or None,
            internal_domains=internal_domains,
        )
        self.headers = header_info["headers"]
        self.headers_all = header_info["headers_all"]
        self.headers_raw_ordered = header_info["headers_raw_ordered"]
        self.authentication = header_info["authentication"]
        self.received_raw = header_info["received_raw"]
        self.received_hops_detailed = header_info["received_hops"]

        mime_info = extract_mime_parts(
            self.msg,
            max_depth=int(limits.get("max_mime_depth", 32)),
            max_parts=int(limits.get("max_mime_parts", 256)),
            max_attachments=int(limits.get("max_attachments", 64)),
        )
        for warn in mime_info["warnings"]:
            self.log.warning(f"  {warn}")

        self.body_text = mime_info["body_text"]
        self.body_html = mime_info["body_html"]
        self._body_analysis = {
            "has_text": bool(self.body_text.strip()),
            "has_html": bool(self.body_html.strip()),
            "text_length": len(self.body_text),
            "html_length": len(self.body_html),
            "part_count": mime_info["part_count"],
            "mime_warnings": mime_info["warnings"],
            "mime_limits_exceeded": mime_info["limits_exceeded"],
        }

        self.attachments = [
            inspect_attachment(raw_att, limits=limits)
            for raw_att in mime_info["raw_attachments"]
        ]

        link_info = extract_links_from_bodies(
            self.body_text,
            self.body_html,
            shorteners=shorteners or None,
        )
        if link_info.get("html_parse_warning"):
            self.log.warning(f"  HTML link parse fallback: {link_info['html_parse_warning']}")

        self.links = link_info["links"]
        self.link_details = link_info["link_details"]

        self.iocs = extract_iocs(
            header_info=header_info,
            mime_info=mime_info,
            link_info=link_info,
            known_good_domains=known_good_domains,
            attachments=self.attachments,
        )

        # Lookalike detection across all extracted domains
        from_domains = sorted(header_info.get("from_domains", set()))
        primary_from_domain = from_domains[0] if from_domains else ""
        lookalikes: List[str] = []
        for dom in self.iocs["domains"]:
            lookalikes.extend(
                detect_lookalike_domain(
                    dom,
                    claimed_sender_domain=primary_from_domain,
                    known_good_domains=known_good_domains,
                    protected_brands=protected_brands,
                )
            )
        lookalikes = list(dict.fromkeys(lookalikes))

        combined_anomalies = (
            list(header_info["anomalies"])
            + list(link_info["anomalies"])
            + list(mime_info["limits_exceeded"])
            + lookalikes
        )
        for att in self.attachments:
            for sf in att.get("static_findings", []):
                combined_anomalies.append(f"attachment_static:{sf}")
        self.header_anomalies = list(dict.fromkeys(combined_anomalies))

        if self.enrichment_hub is not None:
            self.enrichment_results = self.enrichment_hub.enrich_iocs(self.iocs)

        eval_out = evaluate_risk(
            header_info=header_info,
            effective_text=mime_info["effective_text"],
            link_info=link_info,
            attachments=self.attachments,
            lookalikes=lookalikes,
            mime_limits_exceeded=mime_info["limits_exceeded"],
            enrichment_results=self.enrichment_results,
            config=self.config,
        )
        self.detection = eval_out["detection"]
        self.risk_assessment = eval_out["risk_assessment"]
        self.attack_mapping = eval_out["attack_mapping"]
        self.recommendations = eval_out["recommendations"]
        self.limitations = eval_out["limitations"]

    def generate_report(self) -> Dict[str, Any]:
        """Build schema v2.0 report preserving all legacy keys for dashboard/test compatibility."""
        iocs_out = {
            "ips": list(self.iocs["ips"]),
            "domains": list(self.iocs["domains"]),
            "external_unverified_domains": list(self.iocs["external_unverified_domains"]),
            "urls": list(self.iocs["urls"]),
            "hashes": list(self.iocs["hashes"]),
            "suspicious_filenames": list(self.iocs["suspicious_filenames"]),
            "email_addresses": list(self.iocs["email_addresses"]),
            "ip_sources": dict(self.iocs.get("ip_sources", {})),
            "domain_sources": dict(self.iocs.get("domain_sources", {})),
        }
        links_out = list(self.links)

        if self.defang:
            iocs_out["domains"] = [defang_ioc(d, "domain") for d in iocs_out["domains"]]
            iocs_out["external_unverified_domains"] = [
                defang_ioc(d, "domain") for d in iocs_out["external_unverified_domains"]
            ]
            iocs_out["urls"] = [defang_ioc(u, "url") for u in iocs_out["urls"]]
            iocs_out["email_addresses"] = [defang_ioc(e, "email address") for e in iocs_out["email_addresses"]]
            links_out = [defang_ioc(u, "url") for u in links_out]

        legacy_headers = {k: v for k, v in self.headers.items() if k != "Received"}
        multi_headers = {k: v for k, v in self.headers_all.items() if len(v) > 1}
        sha_prefix = self.evidence.get("sha256", "0" * 16)[:16]

        return {
            "schema_version": "2.0",
            "analysis_id": f"ETI-{sha_prefix}",
            "case_id": None,
            "file": os.path.basename(self.eml_path),
            "evidence": dict(self.evidence),
            "headers": legacy_headers,
            "headers_all": multi_headers,
            "authentication": self.authentication,
            "header_anomalies": self.header_anomalies,
            "received_hops": self.received_raw,
            "attachments": self.attachments,
            "extracted_links": links_out,
            "link_details": self.link_details,
            "risk_assessment": self.risk_assessment,
            "iocs": iocs_out,
            "email": {
                "headers": legacy_headers,
                "headers_all": self.headers_all,
                "headers_raw_ordered": self.headers_raw_ordered,
                "authentication": self.authentication,
                "received_hops": self.received_hops_detailed,
                "body_analysis": self._body_analysis,
                "urls": self.link_details,
                "attachments": self.attachments,
            },
            "enrichment": self.enrichment_results,
            "detection": self.detection,
            "attack_mapping": self.attack_mapping,
            "recommendations": self.recommendations,
            "limitations": self.limitations,
        }


def analyze_directory(
    directory_path: str,
    logger: logging.Logger,
    max_bytes: Optional[int] = None,
    config: Optional[Dict[str, Any]] = None,
    enrichment_hub: Optional[EnrichmentHub] = None,
    defang: bool = False,
) -> List[Dict[str, Any]]:
    """Parse all .eml files in a directory with per-file error isolation."""
    if not os.path.isdir(directory_path):
        raise FileNotFoundError(f"Directory not found: {directory_path}")

    resolved_config = config if config is not None else load_detection_config()
    results: List[Dict[str, Any]] = []
    eml_files = sorted(f for f in os.listdir(directory_path) if f.lower().endswith(".eml"))
    logger.info(f"Found {len(eml_files)} .eml file(s) in '{directory_path}'")

    for filename in eml_files:
        eml_path = os.path.join(directory_path, filename)
        logger.info(f"  Parsing: {filename}")
        try:
            parser = SOCEmailParser(
                eml_path,
                logger,
                max_bytes=max_bytes,
                config=resolved_config,
                enrichment_hub=enrichment_hub,
                defang=defang,
            )
            parser.parse()
            results.append(parser.generate_report())
        except Exception as exc:
            logger.error(f"  Failed to parse '{filename}': {exc}")
            results.append({
                "schema_version": "2.0",
                "analysis_id": f"ETI-ERR-{filename}",
                "case_id": None,
                "file": filename,
                "error": str(exc),
                "headers": {},
                "authentication": {"spf": "unknown", "dkim": "unknown", "dmarc": "unknown"},
                "header_anomalies": ["parse_error"],
                "received_hops": [],
                "attachments": [],
                "extracted_links": [],
                "link_details": [],
                "risk_assessment": {
                    "classification": "ERROR",
                    "score": 0,
                    "severity": "INFO",
                    "confidence": "LOW",
                    "reasons": [str(exc)],
                },
                "detection": {
                    "classification": "NEEDS_REVIEW",
                    "legacy_classification": "ERROR",
                    "severity": "INFO",
                    "confidence": "LOW",
                    "score": 0,
                    "severity_score": 0,
                    "review_required": True,
                    "evidence_count": 0,
                    "rule_version": str(resolved_config.get("scoring", {}).get("rule_version", "2.0")),
                    "dimensions": {},
                    "evidence": [],
                },
                "iocs": {
                    "ips": [],
                    "domains": [],
                    "external_unverified_domains": [],
                    "urls": [],
                    "hashes": [],
                    "suspicious_filenames": [],
                    "email_addresses": [],
                },
                "enrichment": [],
                "attack_mapping": [],
                "recommendations": ["Inspect malformed or oversized artifact manually in an isolated environment."],
                "limitations": [str(exc)],
            })

    return results
