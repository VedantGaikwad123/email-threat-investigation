import io
import json
import os
import tempfile
import unittest
import urllib.error

from soc_email_parser import SOCEmailParser, load_detection_config, setup_logger
from soc_email.enrichment import (
    AbuseIPDBProvider,
    AlienVaultOTXProvider,
    DNSOverHTTPSProvider,
    EnrichmentCache,
    EnrichmentHub,
    GoogleSafeBrowsingProvider,
    RDAPProvider,
    UrlscanProvider,
    VirusTotalProvider,
    is_enrichable_indicator,
)


class TestEnrichmentAndSchema(unittest.TestCase):
    def setUp(self):
        self.logger = setup_logger(verbose=False)

    def test_reserved_indicators_skipped_before_enrichment(self):
        self.assertFalse(is_enrichable_indicator("192.168.1.10", "ip"))
        self.assertFalse(is_enrichable_indicator("203.0.113.44", "ip"))
        self.assertFalse(is_enrichable_indicator("example.invalid", "domain"))
        self.assertFalse(is_enrichable_indicator("https://login.example.invalid/x", "url"))
        self.assertTrue(is_enrichable_indicator("45.137.22.9", "ip"))
        self.assertTrue(is_enrichable_indicator("gmail-corpmail.com", "domain"))

    def test_cache_ttl_expiration_and_skips_errors(self):
        now = [1000.0]

        def fake_clock():
            return now[0]

        with tempfile.TemporaryDirectory() as tmpdir:
            cache_path = os.path.join(tmpdir, "ti_cache.json")
            cache = EnrichmentCache(cache_file=cache_path, default_ttl_seconds=60.0, clock=fake_clock)
            cache.set("virustotal", "domain", "bad.org", {"verdict": "MALICIOUS", "confidence": "HIGH"})
            cache.set("virustotal", "domain", "err.org", {"verdict": "ERROR", "confidence": "LOW"})
            cache.save()

            self.assertIsNotNone(cache.get("virustotal", "domain", "bad.org"))
            self.assertIsNone(cache.get("virustotal", "domain", "err.org"))

            # Reload from disk before TTL expiry
            reloaded = EnrichmentCache(cache_file=cache_path, default_ttl_seconds=60.0, clock=fake_clock)
            hit = reloaded.get("virustotal", "domain", "bad.org")
            self.assertEqual(hit["verdict"], "MALICIOUS")
            self.assertTrue(hit["cached"])

            # Advance clock past TTL
            now[0] += 61.0
            self.assertIsNone(reloaded.get("virustotal", "domain", "bad.org"))

    def test_providers_handle_malicious_timeout_ratelimit_and_auth_errors(self):
        old_vt = os.environ.get("VT_API_KEY")
        old_ab = os.environ.get("ABUSEIPDB_API_KEY")
        old_otx = os.environ.get("OTX_API_KEY")
        old_us = os.environ.get("URLSCAN_API_KEY")
        old_gsb = os.environ.get("GSB_API_KEY")
        try:
            os.environ["VT_API_KEY"] = "dummy-vt-key"
            os.environ["ABUSEIPDB_API_KEY"] = "dummy-ab-key"
            os.environ["OTX_API_KEY"] = "dummy-otx-key"
            os.environ["URLSCAN_API_KEY"] = "dummy-us-key"
            os.environ["GSB_API_KEY"] = "dummy-gsb-key"

            def vt_malicious(url, **kwargs):
                return 200, json.dumps({
                    "data": {"attributes": {"last_analysis_stats": {"malicious": 12, "suspicious": 1, "harmless": 50}}}
                }).encode("utf-8")

            vt = VirusTotalProvider(rate_limit_per_minute=2, http_fetch=vt_malicious)
            res = vt.lookup("evil-phish.org", "domain")
            self.assertEqual(res["verdict"], "MALICIOUS")
            self.assertEqual(res["confidence"], "HIGH")
            self.assertEqual(res["source_status"], "SUCCESS")

            # Exceed local rate limit (2/min)
            self.assertEqual(vt.lookup("evil2.org", "domain")["verdict"], "MALICIOUS")
            limited = vt.lookup("evil3.org", "domain")
            self.assertEqual(limited["verdict"], "ERROR")
            self.assertEqual(limited["source_status"], "RATE_LIMITED")

            # Timeout handling
            def timeout_fetch(url, **kwargs):
                raise TimeoutError("timed out")

            ab = AbuseIPDBProvider(http_fetch=timeout_fetch)
            self.assertEqual(ab.lookup("45.137.22.9", "ip")["source_status"], "TIMEOUT")

            # HTTP 401 invalid API key handling
            def auth_err_fetch(url, **kwargs):
                fp = io.BytesIO(b"unauthorized")
                try:
                    raise urllib.error.HTTPError(url, 401, "Unauthorized", {}, fp)
                finally:
                    fp.close()

            otx = AlienVaultOTXProvider(http_fetch=auth_err_fetch)
            self.assertEqual(otx.lookup("45.137.22.9", "ip")["source_status"], "AUTH_ERROR")

            # GSB, Urlscan, DoH, RDAP mocked responses
            gsb = GoogleSafeBrowsingProvider(
                http_fetch=lambda url, **kw: (200, json.dumps({"matches": [{"threatType": "SOCIAL_ENGINEERING"}]}).encode())
            )
            self.assertEqual(gsb.lookup("http://phish.org/login", "url")["verdict"], "MALICIOUS")

            us = UrlscanProvider(
                http_fetch=lambda url, **kw: (200, json.dumps({"results": []}).encode())
            )
            self.assertEqual(us.lookup("phish.org", "domain")["source_status"], "NOT_FOUND")

            doh = DNSOverHTTPSProvider(
                http_fetch=lambda url, **kw: (200, json.dumps({"Status": 0, "Answer": [{"data": "1.2.3.4"}]}).encode())
            )
            self.assertEqual(doh.lookup("phish.org", "domain")["detections"]["answers"], ["1.2.3.4"])

            rdap = RDAPProvider(
                http_fetch=lambda url, **kw: (200, json.dumps({"events": [{"eventAction": "registration", "eventDate": "2026-07-01T00:00:00Z"}]}).encode())
            )
            self.assertEqual(rdap.lookup("phish.org", "domain")["detections"]["registered"], "2026-07-01T00:00:00Z")
        finally:
            for k, v in (
                ("VT_API_KEY", old_vt),
                ("ABUSEIPDB_API_KEY", old_ab),
                ("OTX_API_KEY", old_otx),
                ("URLSCAN_API_KEY", old_us),
                ("GSB_API_KEY", old_gsb),
            ):
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

    def test_missing_api_key_returns_unknown_without_raising(self):
        old_vt = os.environ.pop("VT_API_KEY", None)
        try:
            vt = VirusTotalProvider(http_fetch=lambda *a, **kw: self.fail("Should not call network without key"))
            res = vt.lookup("evil-phish.org", "domain")
            self.assertEqual(res["verdict"], "UNKNOWN")
            self.assertEqual(res["source_status"], "MISSING_API_KEY:VT_API_KEY")
        finally:
            if old_vt is not None:
                os.environ["VT_API_KEY"] = old_vt

    def test_enrichment_hub_integrates_into_v2_report_and_evidence(self):
        old_vt = os.environ.get("VT_API_KEY")
        try:
            os.environ["VT_API_KEY"] = "dummy"
            vt = VirusTotalProvider(
                http_fetch=lambda url, **kw: (
                    200,
                    json.dumps({"data": {"attributes": {"last_analysis_stats": {"malicious": 5, "suspicious": 0, "harmless": 10}}}}).encode(),
                )
            )
            hub = EnrichmentHub(providers=[vt])
            with tempfile.TemporaryDirectory() as tmpdir:
                eml_path = os.path.join(tmpdir, "sample.eml")
                with open(eml_path, "w", encoding="utf-8") as fp:
                    fp.write(
                        "From: Sender <user@external-vendor.org>\n"
                        "To: aditya.rao@solvexindustries.com\n"
                        "Subject: Check\n"
                        "Authentication-Results: spf=pass; dkim=pass; dmarc=pass\n"
                        "MIME-Version: 1.0\nContent-Type: text/plain\n\n"
                        "Visit https://bad-vendor-portal.org/auth\n"
                    )
                parser = SOCEmailParser(eml_path, self.logger, config=load_detection_config(), enrichment_hub=hub)
                parser.parse()
                rep = parser.generate_report()

                self.assertEqual(rep["schema_version"], "2.0")
                self.assertTrue(rep["analysis_id"].startswith("ETI-"))
                self.assertEqual(len(rep["evidence"]["sha256"]), 64)
                self.assertTrue(any(e["rule_id"] == "TI-001" for e in rep["detection"]["evidence"]))
                self.assertGreater(len(rep["enrichment"]), 0)
        finally:
            if old_vt is None:
                os.environ.pop("VT_API_KEY", None)
            else:
                os.environ["VT_API_KEY"] = old_vt


if __name__ == "__main__":
    unittest.main()
