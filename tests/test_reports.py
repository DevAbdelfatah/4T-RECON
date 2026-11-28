"""
Unit Tests for Report Generation (HTML, JSON, CSV).
PROGRAMMER BY : ABDELFATTAH ABDELHAMED - DEBO
"""

import json
import unittest

from ttrecon.models import Finding, ScanResult, Severity
from ttrecon.reports.html import generate_html_report
from ttrecon.reports.json_csv import export_csv_report, export_json_report


class TestReports(unittest.TestCase):
    def setUp(self):
        self.finding = Finding(
            id="TEST-HTML-INJECTION",
            title="<script>alert(1)</script>",
            category="Security",
            severity=Severity.HIGH,
            asset="test.com",
            evidence="<b>Malicious looking evidence & symbols</b>",
            detection_method="Regex check",
            remediation="Sanitize input: <test>",
        )
        self.scan = ScanResult(
            target="example.com",
            scan_type="audit",
            findings=[self.finding],
        )

    def test_html_report_escapes_xss_and_contains_attribution(self):
        html_out = generate_html_report(self.scan)
        # Check mandatory attribution
        self.assertIn("ABDELFATTAH ABDELHAMED - DEBO", html_out)
        self.assertIn("4T-RECON", html_out)

        # Check that HTML special characters are escaped
        self.assertNotIn("<script>alert(1)</script>", html_out)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html_out)
        self.assertIn("&lt;b&gt;Malicious looking evidence &amp; symbols&lt;/b&gt;", html_out)

    def test_json_report_structure(self):
        json_out = export_json_report(self.scan)
        data = json.loads(json_out)
        self.assertEqual(data["programmer"], "PROGRAMMER BY : ABDELFATTAH ABDELHAMED - DEBO")
        self.assertEqual(data["target"], "example.com")
        self.assertEqual(len(data["findings"]), 1)
        self.assertEqual(data["findings"][0]["severity"], "High")

    def test_csv_report_structure(self):
        csv_out = export_csv_report(self.scan)
        self.assertIn("Finding_ID,Severity,Title,Category,Asset", csv_out)
        self.assertIn("ABDELFATTAH ABDELHAMED - DEBO", csv_out)
        self.assertIn("TEST-HTML-INJECTION", csv_out)


if __name__ == "__main__":
    unittest.main()
