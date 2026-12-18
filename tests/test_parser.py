import csv
import hashlib
import os
import tempfile
import unittest

from soc_email_parser import (
    SOCEmailParser,
    analyze_directory,
    export_iocs_csv,
    is_double_extension,
    sanitize_csv_cell,
    setup_logger,
)

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLE_DIR = os.path.join(REPO_ROOT, "sample_emails")
FIXTURES_DIR = os.path.join(REPO_ROOT, "tests", "fixtures")


class TestSOCEmailParser(unittest.TestCase):
    def setUp(self):
        self.logger = setup_logger(verbose=False)

    def _parse(self, path):
        parser = SOCEmailParser(path, self.logger)
        parser.parse()
        return parser.generate_report()

    def test_sample_emails_classifications_and_iocs(self):
        reports = analyze_directory(SAMPLE_DIR, self.logger)
        self.assertEqual(len(reports), 13)

        by_file = {r["file"]: r for r in reports}
        expected_tiers = {
            "Email_01.eml": "SAFE",
            "Email_02.eml": "SUSPICIOUS",
            "Email_03.eml": "MEDIUM RISK",
            "Email_04.eml": "SAFE",
            "Email_05.eml": "SUSPICIOUS",
            "Email_06.eml": "SAFE",
            "Email_07.eml": "SUSPICIOUS",
            "Email_08.eml": "MEDIUM RISK",
            "Email_09.eml": "SAFE",
            "Email_10.eml": "SUSPICIOUS",
            "Email_11.eml": "SUSPICIOUS",
            "Email_12.eml": "SAFE",
            "Email_13.eml": "SUSPICIOUS",
        }
        for fname, tier in expected_tiers.items():
            self.assertEqual(
                by_file[fname]["risk_assessment"]["classification"],
                tier,
                f"Unexpected risk classification for {fname}: {by_file[fname]['risk_assessment']}",
            )

        # Verify sender/Reply-To IOC extraction for emails without body URLs
        self.assertIn("gmail-corpmail.com", by_file["Email_05.eml"]["iocs"]["external_unverified_domains"])
        self.assertIn("apexsteel-billing.com", by_file["Email_03.eml"]["iocs"]["external_unverified_domains"])
        self.assertIn("s.iyer.cfo.travel@outlook.com", by_file["Email_11.eml"]["iocs"]["email_addresses"])
        self.assertIn("internal_sender_external_reply_to_hijack", by_file["Email_11.eml"]["header_anomalies"])

        # Verify mock attachment SHA-256 hashes are preserved
        self.assertIn(
            hashlib.sha256(b"MOCK_ZIP_JOB_DESCRIPTION_ATTACHMENT").hexdigest(),
            by_file["Email_08.eml"]["iocs"]["hashes"],
        )
        self.assertIn(
            hashlib.sha256(b"MOCK_DOCM_VBA_MACRO_PAYLOAD").hexdigest(),
            by_file["Email_13.eml"]["iocs"]["hashes"],
        )

    def test_userinfo_url_bypass_defeated(self):
        report = self._parse(os.path.join(FIXTURES_DIR, "userinfo_bypass.eml"))
        domains = report["iocs"]["domains"]
        ext_domains = report["iocs"]["external_unverified_domains"]
        self.assertIn("evil-attacker.com", domains)
        self.assertIn("evil-attacker.com", ext_domains)
        self.assertNotIn("microsoft.com", domains)
        self.assertTrue(any(a.startswith("url_userinfo_obfuscation:") for a in report["header_anomalies"]))

    def test_www_url_and_html_anchor_mismatch(self):
        report = self._parse(os.path.join(FIXTURES_DIR, "www_and_html_mismatch.eml"))
        self.assertIn("www.phishing-portal.net", report["iocs"]["domains"])
        self.assertIn("evil-redirect.org", report["iocs"]["domains"])
        self.assertIn("https://evil-redirect.org/login?a=1&b=2", report["iocs"]["urls"])
        self.assertTrue(any(a.startswith("anchor_text_url_mismatch:") for a in report["header_anomalies"]))

    def test_csv_formula_injection_neutralized_and_rtlo_detected(self):
        report = self._parse(os.path.join(FIXTURES_DIR, "csv_formula_rtlo.eml"))
        self.assertEqual(len(report["attachments"]), 2)
        self.assertTrue(report["attachments"][0]["suspicious"])
        self.assertTrue(report["attachments"][1]["rtlo_detected"])
        self.assertTrue(report["attachments"][1]["suspicious"])

        with tempfile.TemporaryDirectory() as tmpdir:
            csv_path = os.path.join(tmpdir, "out.csv")
            export_iocs_csv([report, report], csv_path, self.logger)
            with open(csv_path, newline="", encoding="utf-8") as f:
                rows = list(csv.DictReader(f))

            fname_rows = [r for r in rows if r["type"] == "Filename"]
            indicators = [r["indicator"] for r in fname_rows]
            self.assertIn("'=cmd|'/C calc'!A0.exe", indicators)
            # Duplicate reports must deduplicate to a single occurrence per unique file
            for row in rows:
                self.assertEqual(row["occurrences"], "1")

    def test_duplicate_headers_flagged_and_worst_auth_preserved(self):
        report = self._parse(os.path.join(FIXTURES_DIR, "duplicate_headers.eml"))
        self.assertIn("duplicate_from_header", report["header_anomalies"])
        self.assertIn("duplicate_authentication_results_header", report["header_anomalies"])
        self.assertEqual(report["authentication"]["spf"], "fail")
        self.assertEqual(report["risk_assessment"]["classification"], "SUSPICIOUS")

    def test_singlepart_attachment_and_double_extension_accuracy(self):
        report = self._parse(os.path.join(FIXTURES_DIR, "singlepart_attachment.eml"))
        self.assertEqual(len(report["attachments"]), 1)
        att = report["attachments"][0]
        self.assertEqual(att["filename"], "Report.v2.pdf")
        self.assertFalse(att["double_extension"])
        self.assertFalse(att["suspicious"])
        self.assertEqual(att["size_bytes"], len(b"PDF_DOT_VERSION"))

        self.assertFalse(is_double_extension("Q1.Vendor.Report.pdf"))
        self.assertTrue(is_double_extension("Invoice_2024.pdf.exe"))
        self.assertTrue(is_double_extension("Scan_Doc.zip.scr"))

    def test_nested_rfc822_attachment_isolated_and_hashed(self):
        report = self._parse(os.path.join(FIXTURES_DIR, "nested_rfc822.eml"))
        self.assertEqual(len(report["attachments"]), 1)
        att = report["attachments"][0]
        self.assertEqual(att["filename"], "forwarded.eml")
        self.assertGreater(att["size_bytes"], 0)
        self.assertNotIn("nested-evil.org", report["iocs"]["domains"])

    def test_malformed_charset_fallback(self):
        report = self._parse(os.path.join(FIXTURES_DIR, "malformed_charset.eml"))
        self.assertIn("fallback-domain.org", report["iocs"]["domains"])

    def test_saas_domains_not_suppressed_and_csv_dedup_across_files(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            e1 = os.path.join(tmpdir, "a.eml")
            e2 = os.path.join(tmpdir, "b.eml")
            raw = (
                "From: Spoof <bad@phish-host.net>\n"
                "To: u@solvexindustries.com\n"
                "Subject: Verify\n"
                "Authentication-Results: spf=fail; dkim=fail; dmarc=fail\n"
                "Received: from relay.phish-host.net (198.51.100.44)\n"
                "MIME-Version: 1.0\n"
                "Content-Type: text/plain\n\n"
                "Login at https://sites.google.com/view/fake-sso\n"
            )
            # Use a public IP (not RFC 5737 TEST-NET-2 198.51.100.0/24) to confirm public IPv4 extraction
            raw = raw.replace("198.51.100.44", "45.137.22.9")
            with open(e1, "w", encoding="utf-8") as f:
                f.write(raw)
            with open(e2, "w", encoding="utf-8") as f:
                f.write(raw)

            reports = analyze_directory(tmpdir, self.logger)
            self.assertEqual(len(reports), 2)
            self.assertIn("sites.google.com", reports[0]["iocs"]["external_unverified_domains"])
            self.assertIn("45.137.22.9", reports[0]["iocs"]["ips"])

            csv_path = os.path.join(tmpdir, "dedup.csv")
            export_iocs_csv(reports, csv_path, self.logger)
            with open(csv_path, newline="", encoding="utf-8") as f:
                rows = list(csv.DictReader(f))
            dom_rows = [r for r in rows if r["type"] == "Domain" and r["indicator"] == "sites.google.com"]
            self.assertEqual(len(dom_rows), 1)
            self.assertEqual(dom_rows[0]["occurrences"], "2")
            self.assertEqual(dom_rows[0]["source_email"], "a.eml; b.eml")

    def test_sanitize_csv_cell_and_logger_idempotency(self):
        self.assertEqual(sanitize_csv_cell("=1+1"), "'=1+1")
        self.assertEqual(sanitize_csv_cell(" +cmd"), "' +cmd")
        self.assertEqual(sanitize_csv_cell("normal.com"), "normal.com")

        handler_count_before = len(setup_logger(False).handlers)
        handler_count_after = len(setup_logger(True).handlers)
        self.assertEqual(handler_count_before, handler_count_after)

    def test_oversized_file_isolated_in_directory_scan(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            big = os.path.join(tmpdir, "BIG.EML")
            with open(big, "w", encoding="utf-8") as f:
                f.write("Subject: Big\n\n" + ("A" * 2048))
            reports = analyze_directory(tmpdir, self.logger, max_bytes=512)
            self.assertEqual(len(reports), 1)
            self.assertEqual(reports[0]["risk_assessment"]["classification"], "ERROR")


if __name__ == "__main__":
    unittest.main()
