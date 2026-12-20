import csv
import os
import tempfile
import unittest

from soc_email_parser import (
    SOCEmailParser,
    detect_lookalike_domain,
    export_iocs_csv,
    parse_auth_results,
    sanitize_csv_cell,
    setup_logger,
)


class TestSecurityAndHardening(unittest.TestCase):
    def setUp(self):
        self.logger = setup_logger(verbose=False)

    def _parse_bytes(self, raw_bytes: bytes, filename: str = "test.eml", **kwargs):
        with tempfile.TemporaryDirectory() as tmpdir:
            path = os.path.join(tmpdir, filename)
            with open(path, "wb") as fp:
                fp.write(raw_bytes)
            parser = SOCEmailParser(path, self.logger, **kwargs)
            parser.parse()
            return parser.generate_report()

    def test_missing_auth_header_never_claims_valid_auth_and_marks_needs_review(self):
        raw = (
            b"From: External <sender@unknown-sender.org>\n"
            b"To: aditya.rao@solvexindustries.com\n"
            b"Subject: Quick update\n"
            b"MIME-Version: 1.0\n"
            b"Content-Type: text/plain\n\n"
            b"Please confirm receipt.\n"
        )
        rep = self._parse_bytes(raw)
        self.assertEqual(rep["detection"]["classification"], "NEEDS_REVIEW")
        self.assertEqual(rep["detection"]["confidence"], "LOW")
        self.assertTrue(rep["detection"]["review_required"])
        self.assertNotEqual(rep["risk_assessment"]["classification"], "SAFE")
        self.assertTrue(any("Authentication-Results" in lim for lim in rep["limitations"]))

    def test_single_spf_fail_does_not_mark_malicious(self):
        raw = (
            b"From: Partner <news@trusted-newsletter.org>\n"
            b"To: aditya.rao@solvexindustries.com\n"
            b"Subject: Weekly summary\n"
            b"Authentication-Results: mx.solvexindustries.com; spf=fail; dkim=pass; dmarc=pass\n"
            b"MIME-Version: 1.0\n"
            b"Content-Type: text/plain\n\n"
            b"Here is this week's benign digest.\n"
        )
        rep = self._parse_bytes(raw)
        self.assertEqual(rep["detection"]["severity"], "LOW")
        self.assertNotEqual(rep["detection"]["classification"], "HIGH_RISK")
        self.assertNotEqual(rep["risk_assessment"]["classification"], "SUSPICIOUS")

    def test_auth_results_comment_injection_and_trusted_authserv(self):
        parsed = parse_auth_results(
            ["evil-mx.net; spf=fail (comment spf=pass) smtp.mailfrom=bad@evil.net; dkim=pass header.d=evil.net"],
            trusted_authserv_ids={"mx.solvexindustries.com"},
        )
        self.assertEqual(parsed["spf"], "fail")
        self.assertIn("evil-mx.net", parsed["untrusted_authserv_ids"])
        self.assertEqual(parsed["dkim_domains"], ["evil.net"])

    def test_multi_address_reply_to_cannot_mask_external_hijack(self):
        raw = (
            b"From: Suresh Iyer <suresh.iyer@solvexindustries.com>\n"
            b"Reply-To: suresh.iyer@solvexindustries.com, attacker@evil-drop.org\n"
            b"To: aditya.rao@solvexindustries.com\n"
            b"Subject: Urgent check\n"
            b"Authentication-Results: spf=pass; dkim=pass; dmarc=pass\n"
            b"MIME-Version: 1.0\n"
            b"Content-Type: text/plain\n\n"
            b"Reply to me right away.\n"
        )
        rep = self._parse_bytes(raw)
        self.assertIn("internal_sender_external_reply_to_hijack", rep["header_anomalies"])
        self.assertEqual(rep["risk_assessment"]["classification"], "SUSPICIOUS")

    def test_control_char_nul_and_trailing_dot_attachment_bypasses_fixed(self):
        raw = (
            b"From: Sender <sender@external-docs.org>\n"
            b"To: user@solvexindustries.com\n"
            b"Subject: Files\n"
            b"Authentication-Results: spf=pass; dkim=pass; dmarc=pass\n"
            b"MIME-Version: 1.0\n"
            b"Content-Type: multipart/mixed; boundary=\"b\"\n\n"
            b"--b\nContent-Type: application/octet-stream\n"
            b"Content-Disposition: attachment; filename=\"payload.exe\x00.pdf\"\n\nDATA1\n"
            b"--b\nContent-Type: application/octet-stream\n"
            b"Content-Disposition: attachment; filename=\"payload.exe.\"\n\nDATA2\n--b--\n"
        )
        rep = self._parse_bytes(raw)
        self.assertEqual(len(rep["attachments"]), 2)
        self.assertTrue(rep["attachments"][0]["control_chars_detected"])
        self.assertTrue(rep["attachments"][0]["suspicious"])
        self.assertTrue(rep["attachments"][1]["trailing_ws_or_dot"])
        self.assertEqual(rep["attachments"][1]["extension"], ".exe")
        self.assertTrue(rep["attachments"][1]["critical_risk_extension"])
        self.assertEqual(rep["risk_assessment"]["classification"], "SUSPICIOUS")

    def test_whatwg_backslash_url_differential_defeated(self):
        raw = (
            b"From: Notice <alert@vendor-check.org>\n"
            b"To: user@solvexindustries.com\n"
            b"Subject: Action\n"
            b"Authentication-Results: spf=pass; dkim=pass; dmarc=pass\n"
            b"MIME-Version: 1.0\n"
            b"Content-Type: text/plain\n\n"
            b"Sign in at https://evil-attacker.com\\@microsoft.com/login\n"
        )
        rep = self._parse_bytes(raw)
        self.assertIn("evil-attacker.com", rep["iocs"]["domains"])
        self.assertIn("evil-attacker.com", rep["iocs"]["external_unverified_domains"])
        self.assertTrue(any(a.startswith("url_backslash_differential:") for a in rep["header_anomalies"]))

    def test_unicode_idn_multipart_tld_and_short_brand_lookalikes(self):
        # Raw Cyrillic homograph
        cyr = detect_lookalike_domain("m\u0456\u0441r\u043es\u043eft.com")
        self.assertTrue(any(x.startswith("non_ascii_idn:") for x in cyr))
        self.assertTrue(any(x.startswith("punycode_idn:") for x in cyr))
        # Multi-part ccTLD typosquat
        uk = detect_lookalike_domain("microsft.co.uk")
        self.assertTrue(any("microsoft" in x for x in uk))
        # 5-character brand (apple)
        short = detect_lookalike_domain("aple.com")
        self.assertTrue(any("apple" in x for x in short))

    def test_compressed_ipv6_extracted_and_hops_chronological(self):
        raw = (
            b"From: Sender <s@external.org>\n"
            b"To: user@solvexindustries.com\n"
            b"Subject: IPv6 test\n"
            b"Authentication-Results: spf=pass; dkim=pass; dmarc=pass\n"
            b"Received: from mx.solvexindustries.com (192.168.1.5) by inbox.solvexindustries.com; Fri, 03 Jul 2026 10:15:00 +0530\n"
            b"Received: from mail-pj1-x102a.google.com (2607:f8b0:4005:80b::200e) by mx.solvexindustries.com; Fri, 03 Jul 2026 10:14:00 +0530\n"
            b"MIME-Version: 1.0\nContent-Type: text/plain\n\nHello.\n"
        )
        rep = self._parse_bytes(raw)
        self.assertIn("2607:f8b0:4005:80b::200e", rep["iocs"]["ips"])
        hops = rep["email"]["received_hops"]
        self.assertEqual(len(hops), 2)
        self.assertEqual(hops[0]["hop"], 1)
        self.assertIn("2607:f8b0:4005:80b::200e", hops[0]["ips"])

    def test_html_only_email_and_filename_anchor_no_false_positive(self):
        raw = (
            b"From: Drive <drive-shares-noreply@google.com>\n"
            b"To: aditya.rao@solvexindustries.com\n"
            b"Subject: File shared\n"
            b"Authentication-Results: spf=pass; dkim=pass; dmarc=pass\n"
            b"MIME-Version: 1.0\nContent-Type: text/html; charset=\"utf-8\"\n\n"
            b"<html><body><a href=\"https://docs.google.com/spreadsheets/d/123\">Q1.Vendor.Report.xlsx</a></body></html>\n"
        )
        rep = self._parse_bytes(raw)
        self.assertFalse(any(a.startswith("anchor_text_url_mismatch:") for a in rep["header_anomalies"]))
        self.assertEqual(rep["risk_assessment"]["classification"], "SAFE")

    def test_repeated_url_second_anchor_mismatch_and_dangerous_scheme(self):
        raw = (
            b"From: Test <a@vendor.org>\n"
            b"To: u@solvexindustries.com\n"
            b"Subject: Links\n"
            b"Authentication-Results: spf=pass; dkim=pass; dmarc=pass\n"
            b"MIME-Version: 1.0\nContent-Type: text/html; charset=\"utf-8\"\n\n"
            b"<html><body>"
            b"<a href=\"https://evil-steal.org/login\">Click here</a> "
            b"<a href=\"https://evil-steal.org/login\">https://login.microsoft.com</a> "
            b"<a href=\"javascript:alert(1)\">Help</a>"
            b"</body></html>\n"
        )
        rep = self._parse_bytes(raw)
        self.assertTrue(any(a.startswith("anchor_text_url_mismatch:") for a in rep["header_anomalies"]))
        self.assertIn("dangerous_uri_scheme:javascript", rep["header_anomalies"])

    def test_unnamed_text_html_attachment_isolated_from_body(self):
        raw = (
            b"From: Sender <s@vendor.org>\n"
            b"To: u@solvexindustries.com\n"
            b"Subject: Attachment test\n"
            b"Authentication-Results: spf=pass; dkim=pass; dmarc=pass\n"
            b"MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=\"m\"\n\n"
            b"--m\nContent-Type: text/plain\n\nNormal body.\n"
            b"--m\nContent-Type: text/html\nContent-Disposition: attachment\n\n"
            b"<html><form><input type=\"password\"></form><script>x=1</script></html>\n"
            b"--m--\n"
        )
        rep = self._parse_bytes(raw)
        self.assertEqual(len(rep["attachments"]), 1)
        self.assertEqual(rep["attachments"][0]["filename"], "unnamed_text_html")
        self.assertIn("html_attachment_password_input", rep["attachments"][0]["static_findings"])
        self.assertIn("html_attachment_active_script", rep["attachments"][0]["static_findings"])

    def test_csv_empty_export_overwrites_stale_file_and_defang(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            csv_path = os.path.join(tmpdir, "sub", "iocs.csv")
            os.makedirs(os.path.dirname(csv_path), exist_ok=True)
            with open(csv_path, "w", encoding="utf-8") as fp:
                fp.write("stale,old,data\n")

            safe_rep = {
                "file": "safe.eml",
                "risk_assessment": {"classification": "SAFE"},
                "iocs": {"ips": ["45.137.22.9"], "external_unverified_domains": [], "urls": [], "email_addresses": [], "hashes": [], "suspicious_filenames": []},
            }
            export_iocs_csv([safe_rep], csv_path, self.logger)
            with open(csv_path, newline="", encoding="utf-8") as fp:
                rows = list(csv.DictReader(fp))
            self.assertEqual(rows, [])

            # Defanged export test
            bad_rep = {
                "file": "bad.eml",
                "risk_assessment": {"classification": "SUSPICIOUS"},
                "iocs": {
                    "ips": [],
                    "external_unverified_domains": ["evil.org"],
                    "urls": ["https://evil.org/phish"],
                    "email_addresses": [],
                    "hashes": [],
                    "suspicious_filenames": [],
                },
            }
            export_iocs_csv([bad_rep], csv_path, self.logger, defang=True)
            with open(csv_path, newline="", encoding="utf-8") as fp:
                rows = list(csv.DictReader(fp))
            indicators = {r["type"]: r["indicator"] for r in rows}
            self.assertEqual(indicators["Domain"], "evil[.]org")
            self.assertEqual(indicators["URL"], "hxxps://evil[.]org/phish")
            self.assertEqual(sanitize_csv_cell("\n=1+1"), "'\n=1+1")

    def test_html_form_meta_refresh_shortener_and_mime_depth_cap(self):
        raw_html = (
            b"From: Alert <a@vendor.org>\n"
            b"To: u@solvexindustries.com\n"
            b"Subject: Update\n"
            b"Authentication-Results: spf=pass; dkim=pass; dmarc=pass\n"
            b"MIME-Version: 1.0\nContent-Type: text/html; charset=\"utf-8\"\n\n"
            b"<html><head><meta http-equiv=\"refresh\" content=\"0;url=https://bit.ly/3xPhish\"></head>"
            b"<body><form action=\"https://evil-form.net/submit?next=https://target.org\"></form></body></html>\n"
        )
        rep = self._parse_bytes(raw_html)
        self.assertIn("bit.ly", rep["iocs"]["domains"])
        self.assertIn("evil-form.net", rep["iocs"]["domains"])
        self.assertTrue(any(a.startswith("url_shortener:") for a in rep["header_anomalies"]))
        self.assertTrue(any(a.startswith("open_redirect_param:") for a in rep["header_anomalies"]))

        # Deeply nested MIME (> 32 levels) stops cleanly via max_mime_depth instead of RecursionError
        nested = b"From: a@b.com\nTo: c@d.com\nSubject: Deep\nAuthentication-Results: spf=pass; dkim=pass; dmarc=pass\nMIME-Version: 1.0\n"
        for i in range(40):
            nested += f"Content-Type: multipart/mixed; boundary=\"b{i}\"\n\n--b{i}\n".encode("ascii")
        nested += b"Content-Type: text/plain\n\nDeep body\n"
        for i in reversed(range(40)):
            nested += f"--b{i}--\n".encode("ascii")
        rep_deep = self._parse_bytes(nested)
        self.assertIn("max_mime_depth_exceeded", rep_deep["header_anomalies"])


if __name__ == "__main__":
    unittest.main()
