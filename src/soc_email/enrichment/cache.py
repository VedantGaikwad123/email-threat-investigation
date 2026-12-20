"""TTL-bounded cache for threat-intelligence enrichment responses."""

import json
import os
import time
from typing import Any, Callable, Dict, Optional

MAX_CACHE_FILE_BYTES = 10 * 1024 * 1024


class EnrichmentCache:
    """In-memory and optional JSON-file cache with per-entry TTL expiration."""

    def __init__(
        self,
        cache_file: Optional[str] = None,
        default_ttl_seconds: float = 3600.0,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.cache_file = cache_file
        self.default_ttl_seconds = max(1.0, float(default_ttl_seconds))
        self._clock = clock
        self._entries: Dict[str, Dict[str, Any]] = {}
        if self.cache_file and os.path.isfile(self.cache_file):
            self._load_file()

    @staticmethod
    def _make_key(provider: str, ioc_type: str, indicator: str) -> str:
        return f"{provider.lower()}::{ioc_type.lower()}::{indicator}"

    def _load_file(self) -> None:
        try:
            if os.path.getsize(self.cache_file) > MAX_CACHE_FILE_BYTES:
                return
            with open(self.cache_file, "r", encoding="utf-8") as fp:
                loaded = json.load(fp)
            if isinstance(loaded, dict):
                self._entries = loaded
        except (OSError, json.JSONDecodeError, ValueError):
            self._entries = {}

    def get(self, provider: str, ioc_type: str, indicator: str) -> Optional[Dict[str, Any]]:
        """Return cached enrichment result if present and unexpired, else None."""
        key = self._make_key(provider, ioc_type, indicator)
        entry = self._entries.get(key)
        if not isinstance(entry, dict):
            return None
        expires_at = float(entry.get("expires_at", 0.0))
        if self._clock() >= expires_at:
            self._entries.pop(key, None)
            return None
        result = dict(entry.get("result", {}))
        result["cached"] = True
        return result

    def set(
        self,
        provider: str,
        ioc_type: str,
        indicator: str,
        result: Dict[str, Any],
        ttl_seconds: Optional[float] = None,
    ) -> None:
        """Store successful/known enrichment result with TTL; skip transient errors."""
        if result.get("verdict") == "ERROR":
            return
        ttl = self.default_ttl_seconds if ttl_seconds is None else max(1.0, float(ttl_seconds))
        key = self._make_key(provider, ioc_type, indicator)
        stored = dict(result)
        stored.pop("cached", None)
        self._entries[key] = {
            "expires_at": self._clock() + ttl,
            "result": stored,
        }

    def save(self) -> None:
        """Persist unexpired cache entries to cache_file if configured."""
        if not self.cache_file:
            return
        now = self._clock()
        pruned = {
            k: v
            for k, v in self._entries.items()
            if isinstance(v, dict) and float(v.get("expires_at", 0.0)) > now
        }
        parent = os.path.dirname(os.path.abspath(self.cache_file))
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(self.cache_file, "w", encoding="utf-8") as fp:
            json.dump(pruned, fp, indent=2)
