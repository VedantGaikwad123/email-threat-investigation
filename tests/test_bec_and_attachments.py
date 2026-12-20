import io
import os
import tempfile
import unittest
import zipfile

from soc_email_parser import SOCEmailParser, setup_logger


class TestBECAndStaticAttachments(unittest.TestCase):
    def setUp(self):
        self.logger = setup_logger(verbose=False)

    def _parse_bytes(self, raw_bytes: bytes, filename: str = "case.eml"):
        with tempfile.TemporaryDirectory() as tmpdir:
            path = os.path.join(tmpdir, filename)
            with open(path, "wb") as fp:
                fp.write(raw_bytes)
            parser = SOCEmailParser(path, self.logger)
            parser.parse()
            return parser.generate_report()

    def _build_eml(self, from_hdr: str, subject: str, body: str, reply_to: str = "", auth: str = "spf=pass; dkim=pass; dmarc=pass") -> bytes:
        lines = [
            f"From: {from_hdr}",
            "To: aditya.rao@solvexindustries.com",
            f"Subject: {subject}",
            f"Authentication-Results: {auth}",
        ]
        if reply_to:
            lines.append(f"Reply-To: {reply_to}")
        lines.extend(["MIME-Version: 1.0", "Content-Type: text/plain; charset=\"utf-8\"", "", body])
        return "\n".join(lines).encode("utf-8")

    # ── 10 BEC & Benign Near-Miss Variants ────────────────────────────────
    def test_bec_variants_and_benign_near_misses(self):
        # 1. VIP display name from free webmail even with passing SPF/DKIM/DMARC
        rep1 = self._parse_bytes(self._build_eml(
            "Rajeev Malhotra <rajeev.md.personal@gmail.com>",
            "Urgent wire transfer",
            "Please process an urgent wire transfer of USD 12,000 and keep this confidential.",
        ))
        rule_ids1 = {e["rule_id"] for e in rep1["detection"]["evidence"]}
        self.assertIn("BEC-001", rule_ids1)
        self.assertIn("BEC-003", rule_ids1)
        self.assertIn("BEC-006", rule_ids1)
        self.assertEqual(rep1["detection"]["classification"], "HIGH_RISK")

        # 2. Payroll / direct-deposit diversion with secrecy
        rep2 = self._parse_bytes(self._build_eml(
            "Suresh Iyer <hr-payroll@external-portal.net>",
            "Direct deposit update",
            "Please update my payroll direct deposit bank account today and bypass approval.",
        ))
        rule_ids2 = {e["rule_id"] for e in rep2["detection"]["evidence"]}
        self.assertIn("BEC-001", rule_ids2)
        self.assertIn("BEC-005", rule_ids2)
        self.assertIn("BEC-004", rule_ids2)
        self.assertEqual(rep2["detection"]["classification"], "HIGH_RISK")

        # 3. Trusted vendor display-name spoofing + lookalike domain
        rep3 = self._parse_bytes(self._build_eml(
            "Tally Solutions Billing <billing@tallys0lutions-pay.com>",
            "Updated bank details for renewal",
            "Kindly remit future payments to our new bank account with updated routing number.",
        ))
        rule_ids3 = {e["rule_id"] for e in rep3["detection"]["evidence"]}
        self.assertIn("BEC-007", rule_ids3)
        self.assertIn("BEC-002", rule_ids3)
        self.assertIn("URL-003", rule_ids3)  # tallysolutions homoglyph lookalike
        self.assertEqual(rep3["detection"]["classification"], "HIGH_RISK")

        # 4. Gift card request from external lookalike domain
        rep4 = self._parse_bytes(self._build_eml(
            "Suresh Iyer CFO <suresh@solvex-corp.com>",
            "Quick task",
            "Buy 4 Amazon gift cards while I am in a board meeting and don't call me.",
        ))
        rule_ids4 = {e["rule_id"] for e in rep4["detection"]["evidence"]}
        self.assertIn("BEC-001", rule_ids4)
        self.assertIn("BEC-003", rule_ids4)
        self.assertIn("BEC-004", rule_ids4)

        # 5. Benign near-miss: official VIP email from official address
        rep5 = self._parse_bytes(self._build_eml(
            "Rajeev Malhotra <rajeev.malhotra@solvexindustries.com>",
            "Q3 Board Deck Review",
            "Hi Aditya, please review the attached revenue summary before Friday's board meeting.",
            reply_to="rajeev.malhotra@solvexindustries.com",
        ))
        self.assertEqual(rep5["detection"]["classification"], "SAFE")
        self.assertEqual(rep5["risk_assessment"]["classification"], "SAFE")

        # 6. Benign near-miss: official vendor explicitly saying bank details have NOT changed
        rep6 = self._parse_bytes(self._build_eml(
            "Tally Solutions Billing <billing@tallysolutions.com>",
            "Annual Subscription Renewal",
            "Please renew via your existing registered payment method. No bank details have changed.",
            reply_to="billing@tallysolutions.com",
        ))
        self.assertEqual(rep6["detection"]["classification"], "SAFE")

        # 7. Vendor payment redirection with Reply-To mismatch
        rep7 = self._parse_bytes(self._build_eml(
            "Ramesh Kulkarni <ramesh.kulkarni@apex-steeltraders.co>",
            "Updated bank details",
            "Please use our new bank account for future payments.",
            reply_to="payments@apexsteel-billing.com",
        ))
        self.assertEqual(rep7["detection"]["classification"], "MEDIUM_RISK")
        self.assertTrue(any("out-of-band" in r.lower() or "independently known" in r.lower() for r in rep7["recommendations"]))

    # ── Static Attachment Inspection Tests ────────────────────────────────
    def _build_eml_with_attachment(self, fname: str, content: bytes, ctype: str = "application/octet-stream") -> bytes:
        import base64
        b64 = base64.b64encode(content).decode("ascii")
        return (
            "From: Vendor <sender@external-docs.org>\n"
            "To: aditya.rao@solvexindustries.com\n"
            "Subject: Document\n"
            "Authentication-Results: spf=pass; dkim=pass; dmarc=pass\n"
            "MIME-Version: 1.0\n"
            "Content-Type: multipart/mixed; boundary=\"bnd\"\n\n"
            "--bnd\nContent-Type: text/plain\n\nSee attached.\n"
            f"--bnd\nContent-Type: {ctype}\nContent-Transfer-Encoding: base64\n"
            f"Content-Disposition: attachment; filename=\"{fname}\"\n\n{b64}\n--bnd--\n"
        ).encode("utf-8")

    def test_magic_byte_masquerade_pe_disguised_as_pdf(self):
        fake_pdf = b"MZ\x90\x00\x03\x00\x00\x00This program cannot be run in DOS mode"
        rep = self._parse_bytes(self._build_eml_with_attachment("Invoice.pdf", fake_pdf, "application/pdf"))
        att = rep["attachments"][0]
        self.assertEqual(att["magic_type"], "PE_EXECUTABLE")
        self.assertTrue(att["signature_mismatch"])
        self.assertTrue(att["suspicious"])
        self.assertIn("extension_magic_mismatch:.pdf->PE_EXECUTABLE", att["static_findings"])
        self.assertEqual(rep["detection"]["classification"], "HIGH_RISK")

    def test_zip_containing_executable_and_path_traversal(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("../../evil.bat", b"@echo off\n")
        rep = self._parse_bytes(self._build_eml_with_attachment("docs.zip", buf.getvalue(), "application/zip"))
        att = rep["attachments"][0]
        self.assertEqual(att["magic_type"], "ZIP_CONTAINER")
        self.assertTrue(any("archive_path_traversal_entry:" in f for f in att["static_findings"]))
        self.assertTrue(any("archive_contains_high_risk_file:" in f for f in att["static_findings"]))
        self.assertTrue(att["suspicious"])

    def test_ooxml_vba_macro_and_external_relationship(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("[Content_Types].xml", b"<Types/>")
            zf.writestr("word/vbaProject.bin", b"FAKE_VBA_STREAM")
            zf.writestr(
                "word/_rels/document.xml.rels",
                b'<Relationships><Relationship Target="https://evil-template.org/t.dotm" TargetMode="External"/></Relationships>',
            )
        rep = self._parse_bytes(self._build_eml_with_attachment("Report.docx", buf.getvalue()))
        att = rep["attachments"][0]
        self.assertTrue(att["archive_summary"]["is_ooxml"])
        self.assertTrue(att["archive_summary"]["has_vba_macro"])
        self.assertTrue(att["archive_summary"]["has_external_rel"])
        self.assertIn("https://evil-template.org/t.dotm", rep["iocs"]["urls"])
        self.assertIn("evil-template.org", rep["iocs"]["external_unverified_domains"])

    def test_static_pdf_javascript_and_uri_extraction(self):
        pdf_bytes = b"%PDF-1.7\n1 0 obj << /OpenAction 2 0 R /JS (app.alert(1)) /URI (http://pdf-stage.evil.org/drop) >> endobj\n"
        rep = self._parse_bytes(self._build_eml_with_attachment("Statement.pdf", pdf_bytes, "application/pdf"))
        att = rep["attachments"][0]
        self.assertEqual(att["magic_type"], "PDF")
        self.assertIn("pdf_js_action", att["static_findings"])
        self.assertIn("pdf_open_action", att["static_findings"])
        self.assertIn("http://pdf-stage.evil.org/drop", rep["iocs"]["urls"])
        self.assertTrue(any(m["technique_id"] == "T1566.001" for m in rep["attack_mapping"]))

    def test_zip_decompression_ratio_limit_enforced(self):
        buf = io.BytesIO()
        # Highly compressible 1 MiB zero payload triggers ratio > 50 zip-bomb guard without hitting disk
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("zeros.txt", b"\x00" * (1024 * 1024))
        rep = self._parse_bytes(self._build_eml_with_attachment("bomb.zip", buf.getvalue(), "application/zip"))
        att = rep["attachments"][0]
        self.assertEqual(att["inspection_status"], "PARTIALLY_ANALYZED")
        self.assertIn("archive_decompression_limit_exceeded", att["static_findings"])
        self.assertTrue(rep["detection"]["review_required"])


if __name__ == "__main__":
    unittest.main()
