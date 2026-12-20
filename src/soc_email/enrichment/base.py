"""Base provider interfaces, rate limiting, and enrichment hub orchestration."""

import ipaddress
import json
import os
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from .cache import EnrichmentCache

RESERVED_SUFFIXES = (".invalid", ".example", ".test", ".localhost", ".local", ".internal")
RESERVED_DOMAINS = {"example.com", "example.net", "example.org", "localhost"}

VALID_VERDICTS = {"MALICIOUS", "SUSPICIOUS", "CLEAN", "UNKNOWN", "ERROR"}
VALID_CONFIDENCE = {"LOW", "MEDIUM", "HIGH"}


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def is_enrichable_indicator(indicator: str, ioc_type: str) -> bool:
    """Return False for private/non-global IPs or RFC 2606/6761 reserved domains."""
    val = (indicator or "").strip().lower()
    if not val:
        return False
    t = ioc_type.lower()
    if t == "ip":
        try:
            return ipaddress.ip_address(val).is_global
        except ValueError:
            return False
    if t == "domain":
        if val in RESERVED_DOMAINS or any(val.endswith(sfx) for sfx in RESERVED_SUFFIXES):
            return False
        return "." in val
    if t == "url":
        try:
            parsed = urlparse(val)
            if parsed.scheme not in ("http", "https") or not parsed.hostname:
                return False
            host = parsed.hostname.lower().rstrip(".")
            if host in RESERVED_DOMAINS or any(host.endswith(sfx) for sfx in RESERVED_SUFFIXES):
                return False
            try:
                return ipaddress.ip_address(host).is_global
            except ValueError:
                return "." in host
        except ValueError:
            return False
    if t == "sha256":
        return len(val) == 64 and all(c in "0123456789abcdef" for c in val)
    if t == "email":
        return "@" in val and "." in val.rsplit("@", 1)[-1]
    return False


class RateLimiter:
    """Per-provider sliding-window rate limiter supporting deterministic clock injection."""

    def __init__(self, max_per_minute: int = 30, clock: Callable[[], float] = time.time) -> None:
        self.max_per_minute = max(1, int(max_per_minute))
        self._clock = clock
        self._timestamps: List[float] = []

    def try_acquire(self) -> bool:
        """Consume one request slot if within the 60s budget; return False if rate-limited."""
        now = self._clock()
        cutoff = now - 60.0
        self._timestamps = [ts for ts in self._timestamps if ts > cutoff]
        if len(self._timestamps) >= self.max_per_minute:
            return False
        self._timestamps.append(now)
        return True


def default_http_fetch(
    url: str,
    headers: Optional[Dict[str, str]] = None,
    method: str = "GET",
    body: Optional[bytes] = None,
    timeout: float = 5.0,
    max_bytes: int = 1048576,
) -> Tuple[int, bytes]:
    """Perform a strict HTTPS-only request with timeout and response-byte cap."""
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise ValueError("Enrichment HTTP requests must use https://")

    req = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = resp.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise ValueError(f"Enrichment response exceeded {max_bytes} byte limit")
        return int(getattr(resp, "status", 200)), data


class BaseEnrichmentProvider:
    """Base adapter for optional threat-intelligence lookups."""

    name: str = "base"
    supported_types: Tuple[str, ...] = ()
    api_key_env: Optional[str] = None
    default_ttl_seconds: float = 3600.0

    def __init__(
        self,
        timeout_seconds: float = 5.0,
        max_response_bytes: int = 1048576,
        rate_limit_per_minute: int = 30,
        http_fetch: Optional[Callable[..., Tuple[int, bytes]]] = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.timeout_seconds = float(timeout_seconds)
        self.max_response_bytes = int(max_response_bytes)
        self.rate_limiter = RateLimiter(rate_limit_per_minute, clock=clock)
        self._http_fetch = http_fetch or default_http_fetch

    def _get_api_key(self) -> Optional[str]:
        if not self.api_key_env:
            return None
        val = os.environ.get(self.api_key_env, "").strip()
        return val or None

    def normalized_result(
        self,
        indicator: str,
        ioc_type: str,
        verdict: str = "UNKNOWN",
        confidence: str = "LOW",
        detections: Any = None,
        source_status: str = "SUCCESS",
        source_reference: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Build a normalized enrichment record conforming to schema v2.0."""
        v = verdict if verdict in VALID_VERDICTS else "UNKNOWN"
        c = confidence if confidence in VALID_CONFIDENCE else "LOW"
        return {
            "indicator": indicator,
            "type": ioc_type,
            "provider": self.name,
            "verdict": v,
            "confidence": c,
            "detections": detections,
            "checked_at": utc_now_iso(),
            "source_status": source_status,
            "source_reference": source_reference,
        }

    def lookup(self, indicator: str, ioc_type: str) -> Dict[str, Any]:
        """Execute provider lookup with key, rate-limit, timeout, and error guards."""
        if ioc_type not in self.supported_types:
            return self.normalized_result(
                indicator, ioc_type, verdict="UNKNOWN", source_status="UNSUPPORTED_TYPE"
            )

        api_key = self._get_api_key()
        if self.api_key_env and not api_key:
            return self.normalized_result(
                indicator,
                ioc_type,
                verdict="UNKNOWN",
                confidence="LOW",
                source_status=f"MISSING_API_KEY:{self.api_key_env}",
            )

        if not self.rate_limiter.try_acquire():
            return self.normalized_result(
                indicator,
                ioc_type,
                verdict="ERROR",
                confidence="LOW",
                source_status="RATE_LIMITED",
            )

        try:
            return self._query(indicator, ioc_type, api_key)
        except urllib.error.HTTPError as exc:
            code = exc.code
            exc.close()
            status_tag = "RATE_LIMITED" if code == 429 else (
                "AUTH_ERROR" if code in (401, 403) else f"HTTP_{code}"
            )
            return self.normalized_result(
                indicator, ioc_type, verdict="ERROR", confidence="LOW", source_status=status_tag
            )
        except (TimeoutError, urllib.error.URLError) as exc:
            reason = str(getattr(exc, "reason", exc)).lower()
            tag = "TIMEOUT" if "timed out" in reason or isinstance(exc, TimeoutError) else "NETWORK_ERROR"
            return self.normalized_result(
                indicator, ioc_type, verdict="ERROR", confidence="LOW", source_status=tag
            )
        except (json.JSONDecodeError, ValueError, KeyError, TypeError):
            return self.normalized_result(
                indicator, ioc_type, verdict="ERROR", confidence="LOW", source_status="PARSE_ERROR"
            )

    def _query(self, indicator: str, ioc_type: str, api_key: Optional[str]) -> Dict[str, Any]:
        raise NotImplementedError


class EnrichmentHub:
    """Coordinate optional provider enrichment with caching, privacy filtering, and graceful errors."""

    def __init__(
        self,
        providers: Optional[List[BaseEnrichmentProvider]] = None,
        cache: Optional[EnrichmentCache] = None,
    ) -> None:
        self.providers = providers or []
        self.cache = cache or EnrichmentCache()

    def enrich_iocs(self, iocs: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Enrich extracted indicators without transmitting email content or reserved targets."""
        if not self.providers:
            return []

        candidates: List[Tuple[str, str]] = []
        for dom in iocs.get("external_unverified_domains", []):
            candidates.append((dom, "domain"))
        for ip_val in iocs.get("ips", []):
            candidates.append((ip_val, "ip"))
        for url_val in iocs.get("urls", []):
            candidates.append((url_val, "url"))
        for h_val in iocs.get("hashes", []):
            candidates.append((h_val, "sha256"))

        results: List[Dict[str, Any]] = []
        for indicator, ioc_type in candidates:
            if not is_enrichable_indicator(indicator, ioc_type):
                continue
            for provider in self.providers:
                if ioc_type not in provider.supported_types:
                    continue
                cached = self.cache.get(provider.name, ioc_type, indicator)
                if cached is not None:
                    results.append(cached)
                    continue
                res = provider.lookup(indicator, ioc_type)
                self.cache.set(
                    provider.name,
                    ioc_type,
                    indicator,
                    res,
                    ttl_seconds=provider.default_ttl_seconds,
                )
                results.append(res)

        self.cache.save()
        return results
