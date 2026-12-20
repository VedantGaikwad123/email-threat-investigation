"""Threat-intelligence provider adapters built strictly with Python stdlib."""

import base64
import json
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import quote

from .base import BaseEnrichmentProvider


class VirusTotalProvider(BaseEnrichmentProvider):
    """VirusTotal v3 lookup adapter (domain, ip, url, sha256)."""

    name = "virustotal"
    supported_types = ("domain", "ip", "url", "sha256")
    api_key_env = "VT_API_KEY"
    default_ttl_seconds = 3600.0

    def _query(self, indicator: str, ioc_type: str, api_key: Optional[str]) -> Dict[str, Any]:
        if ioc_type == "domain":
            endpoint = f"https://www.virustotal.com/api/v3/domains/{quote(indicator, safe='')}"
            ref = f"https://www.virustotal.com/gui/domain/{quote(indicator, safe='')}"
        elif ioc_type == "ip":
            endpoint = f"https://www.virustotal.com/api/v3/ip_addresses/{quote(indicator, safe='')}"
            ref = f"https://www.virustotal.com/gui/ip-address/{quote(indicator, safe='')}"
        elif ioc_type == "url":
            url_id = base64.urlsafe_b64encode(indicator.encode("utf-8")).decode("ascii").rstrip("=")
            endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"
            ref = f"https://www.virustotal.com/gui/url/{url_id}"
        else:
            endpoint = f"https://www.virustotal.com/api/v3/files/{quote(indicator, safe='')}"
            ref = f"https://www.virustotal.com/gui/file/{quote(indicator, safe='')}"

        status, body = self._http_fetch(
            endpoint,
            headers={"x-apikey": api_key or "", "Accept": "application/json"},
            timeout=self.timeout_seconds,
            max_bytes=self.max_response_bytes,
        )
        if status == 404:
            return self.normalized_result(
                indicator, ioc_type, verdict="UNKNOWN", confidence="LOW", source_status="NOT_FOUND", source_reference=ref
            )
        payload = json.loads(body.decode("utf-8"))
        stats = payload.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        if not isinstance(stats, dict) or not stats:
            return self.normalized_result(
                indicator, ioc_type, verdict="UNKNOWN", confidence="LOW", source_status="EMPTY_RESULT", source_reference=ref
            )

        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))
        harmless = int(stats.get("harmless", 0))
        if malicious >= 3:
            verdict, conf = "MALICIOUS", "HIGH"
        elif malicious >= 1 or suspicious >= 2:
            verdict, conf = "SUSPICIOUS", "MEDIUM"
        elif harmless > 0:
            verdict, conf = "CLEAN", "MEDIUM"
        else:
            verdict, conf = "UNKNOWN", "LOW"

        return self.normalized_result(
            indicator,
            ioc_type,
            verdict=verdict,
            confidence=conf,
            detections={"malicious": malicious, "suspicious": suspicious, "harmless": harmless},
            source_status="SUCCESS",
            source_reference=ref,
        )


class AbuseIPDBProvider(BaseEnrichmentProvider):
    """AbuseIPDB v2 check adapter (IPv4/IPv6)."""

    name = "abuseipdb"
    supported_types = ("ip",)
    api_key_env = "ABUSEIPDB_API_KEY"
    default_ttl_seconds = 3600.0

    def _query(self, indicator: str, ioc_type: str, api_key: Optional[str]) -> Dict[str, Any]:
        endpoint = f"https://api.abuseipdb.com/api/v2/check?ipAddress={quote(indicator, safe='')}&maxAgeInDays=90"
        _, body = self._http_fetch(
            endpoint,
            headers={"Key": api_key or "", "Accept": "application/json"},
            timeout=self.timeout_seconds,
            max_bytes=self.max_response_bytes,
        )
        data = json.loads(body.decode("utf-8")).get("data", {})
        if not isinstance(data, dict) or "abuseConfidenceScore" not in data:
            return self.normalized_result(indicator, ioc_type, verdict="UNKNOWN", source_status="EMPTY_RESULT")

        score = int(data.get("abuseConfidenceScore", 0))
        reports = int(data.get("totalReports", 0))
        if score >= 75:
            verdict, conf = "MALICIOUS", "HIGH"
        elif score >= 25:
            verdict, conf = "SUSPICIOUS", "MEDIUM"
        elif reports == 0 and score == 0:
            verdict, conf = "UNKNOWN", "LOW"
        else:
            verdict, conf = "CLEAN", "LOW"

        return self.normalized_result(
            indicator,
            ioc_type,
            verdict=verdict,
            confidence=conf,
            detections={"abuseConfidenceScore": score, "totalReports": reports},
            source_status="SUCCESS",
            source_reference=f"https://www.abuseipdb.com/check/{quote(indicator, safe='')}",
        )


class UrlscanProvider(BaseEnrichmentProvider):
    """urlscan.io passive search adapter (never submits internal URLs for live scanning)."""

    name = "urlscan"
    supported_types = ("domain", "ip", "url")
    api_key_env = "URLSCAN_API_KEY"
    default_ttl_seconds = 3600.0

    def _query(self, indicator: str, ioc_type: str, api_key: Optional[str]) -> Dict[str, Any]:
        field = "page.domain" if ioc_type == "domain" else ("page.ip" if ioc_type == "ip" else "page.url")
        q = quote(f'{field}:"{indicator}"', safe="")
        endpoint = f"https://urlscan.io/api/v1/search/?q={q}&size=5"
        _, body = self._http_fetch(
            endpoint,
            headers={"API-Key": api_key or "", "Accept": "application/json"},
            timeout=self.timeout_seconds,
            max_bytes=self.max_response_bytes,
        )
        results = json.loads(body.decode("utf-8")).get("results", [])
        if not results:
            return self.normalized_result(indicator, ioc_type, verdict="UNKNOWN", source_status="NOT_FOUND")

        mal_hits = sum(1 for r in results if r.get("verdicts", {}).get("overall", {}).get("malicious"))
        verdict = "MALICIOUS" if mal_hits >= 1 else "UNKNOWN"
        conf = "HIGH" if mal_hits >= 1 else "LOW"
        ref = results[0].get("result")
        return self.normalized_result(
            indicator,
            ioc_type,
            verdict=verdict,
            confidence=conf,
            detections={"hits": len(results), "malicious_hits": mal_hits},
            source_status="SUCCESS",
            source_reference=ref,
        )


class AlienVaultOTXProvider(BaseEnrichmentProvider):
    """AlienVault OTX indicator pulse lookup adapter."""

    name = "otx"
    supported_types = ("domain", "ip", "sha256")
    api_key_env = "OTX_API_KEY"
    default_ttl_seconds = 3600.0

    def _query(self, indicator: str, ioc_type: str, api_key: Optional[str]) -> Dict[str, Any]:
        section = "IPv4" if (ioc_type == "ip" and ":" not in indicator) else (
            "IPv6" if ioc_type == "ip" else ("file" if ioc_type == "sha256" else "domain")
        )
        endpoint = f"https://otx.alienvault.com/api/v1/indicators/{section}/{quote(indicator, safe='')}/general"
        _, body = self._http_fetch(
            endpoint,
            headers={"X-OTX-API-KEY": api_key or "", "Accept": "application/json"},
            timeout=self.timeout_seconds,
            max_bytes=self.max_response_bytes,
        )
        data = json.loads(body.decode("utf-8"))
        pulse_count = int(data.get("pulse_info", {}).get("count", 0))
        if pulse_count >= 3:
            verdict, conf = "MALICIOUS", "MEDIUM"
        elif pulse_count >= 1:
            verdict, conf = "SUSPICIOUS", "LOW"
        else:
            verdict, conf = "UNKNOWN", "LOW"

        return self.normalized_result(
            indicator,
            ioc_type,
            verdict=verdict,
            confidence=conf,
            detections={"pulse_count": pulse_count},
            source_status="SUCCESS",
            source_reference=f"https://otx.alienvault.com/indicator/{section}/{quote(indicator, safe='')}",
        )


class GoogleSafeBrowsingProvider(BaseEnrichmentProvider):
    """Google Safe Browsing v4 ThreatMatches lookup adapter (URL)."""

    name = "gsb"
    supported_types = ("url",)
    api_key_env = "GSB_API_KEY"
    default_ttl_seconds = 1800.0

    def _query(self, indicator: str, ioc_type: str, api_key: Optional[str]) -> Dict[str, Any]:
        endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={quote(api_key or '', safe='')}"
        req_body = json.dumps({
            "client": {"clientId": "soc-email-threat-intel", "clientVersion": "2.0"},
            "threatInfo": {
                "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": indicator}],
            },
        }).encode("utf-8")
        _, body = self._http_fetch(
            endpoint,
            headers={"Content-Type": "application/json"},
            method="POST",
            body=req_body,
            timeout=self.timeout_seconds,
            max_bytes=self.max_response_bytes,
        )
        matches = json.loads(body.decode("utf-8")).get("matches", [])
        if matches:
            return self.normalized_result(
                indicator,
                ioc_type,
                verdict="MALICIOUS",
                confidence="HIGH",
                detections={"matches": len(matches), "threatType": matches[0].get("threatType")},
                source_status="SUCCESS",
            )
        return self.normalized_result(
            indicator,
            ioc_type,
            verdict="UNKNOWN",
            confidence="LOW",
            detections={"matches": 0},
            source_status="SUCCESS",
        )


class DNSOverHTTPSProvider(BaseEnrichmentProvider):
    """Cloudflare DNS-over-HTTPS JSON resolver for domain DNS context (opt-in, no API key)."""

    name = "doh"
    supported_types = ("domain",)
    api_key_env = None
    default_ttl_seconds = 1800.0

    def _query(self, indicator: str, ioc_type: str, api_key: Optional[str]) -> Dict[str, Any]:
        endpoint = f"https://cloudflare-dns.com/dns-query?name={quote(indicator, safe='')}&type=A"
        _, body = self._http_fetch(
            endpoint,
            headers={"Accept": "application/dns-json"},
            timeout=self.timeout_seconds,
            max_bytes=self.max_response_bytes,
        )
        data = json.loads(body.decode("utf-8"))
        status_code = int(data.get("Status", 0))
        answers = [a.get("data") for a in data.get("Answer", []) if isinstance(a, dict)]
        return self.normalized_result(
            indicator,
            ioc_type,
            verdict="UNKNOWN",
            confidence="LOW",
            detections={"dns_status": status_code, "answers": answers[:10]},
            source_status="SUCCESS" if status_code == 0 else f"DNS_RCODE_{status_code}",
        )


class RDAPProvider(BaseEnrichmentProvider):
    """RDAP registration lookup adapter for domains and IPs (opt-in, no API key)."""

    name = "rdap"
    supported_types = ("domain", "ip")
    api_key_env = None
    default_ttl_seconds = 86400.0

    def _query(self, indicator: str, ioc_type: str, api_key: Optional[str]) -> Dict[str, Any]:
        path = "domain" if ioc_type == "domain" else "ip"
        endpoint = f"https://rdap.org/{path}/{quote(indicator, safe='')}"
        _, body = self._http_fetch(
            endpoint,
            headers={"Accept": "application/rdap+json, application/json"},
            timeout=self.timeout_seconds,
            max_bytes=self.max_response_bytes,
        )
        data = json.loads(body.decode("utf-8"))
        events = {e.get("eventAction"): e.get("eventDate") for e in data.get("events", []) if isinstance(e, dict)}
        return self.normalized_result(
            indicator,
            ioc_type,
            verdict="UNKNOWN",
            confidence="LOW",
            detections={"registered": events.get("registration"), "last_changed": events.get("last changed")},
            source_status="SUCCESS",
            source_reference=endpoint,
        )


PROVIDER_REGISTRY = {
    "virustotal": VirusTotalProvider,
    "abuseipdb": AbuseIPDBProvider,
    "urlscan": UrlscanProvider,
    "otx": AlienVaultOTXProvider,
    "gsb": GoogleSafeBrowsingProvider,
    "doh": DNSOverHTTPSProvider,
    "rdap": RDAPProvider,
}


def build_providers(
    names: Optional[List[str]],
    enrichment_config: Dict[str, Any],
    http_fetch: Optional[Callable[..., Tuple[int, bytes]]] = None,
) -> List[BaseEnrichmentProvider]:
    """Instantiate configured enrichment provider adapters."""
    selected = names or ["virustotal", "abuseipdb", "otx", "doh"]
    timeout = float(enrichment_config.get("timeout_seconds", 5.0))
    max_bytes = int(enrichment_config.get("max_response_bytes", 1048576))
    rate_limits = enrichment_config.get("rate_limits_per_minute", {})

    providers: List[BaseEnrichmentProvider] = []
    for raw_name in selected:
        key = raw_name.strip().lower()
        cls = PROVIDER_REGISTRY.get(key)
        if cls is None:
            continue
        rpm = int(rate_limits.get(key, 30))
        providers.append(
            cls(
                timeout_seconds=timeout,
                max_response_bytes=max_bytes,
                rate_limit_per_minute=rpm,
                http_fetch=http_fetch,
            )
        )
    return providers
