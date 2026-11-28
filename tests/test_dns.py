"""
Unit Tests for DNS Reconnaissance and Email Security Analysis.
PROGRAMMER BY : ABDELFATTAH ABDELHAMED - DEBO
"""

import unittest

from ttrecon.models import DnsRecord, Severity
from ttrecon.scanners.dns import analyze_dns_findings


class TestDnsAnalysis(unittest.TestCase):
    def test_missing_spf_generates_medium_finding(self):
        records = [
            DnsRecord(record_type="A", value="93.184.216.34", status="present"),
            DnsRecord(record_type="TXT", value="some other text", status="present"),
        ]
        findings = analyze_dns_findings("example.com", records)
        spf_finding = next((f for f in findings if f.id == "DNS-SPF-MISSING"), None)
        self.assertIsNotNone(spf_finding)
        self.assertEqual(spf_finding.severity, Severity.MEDIUM)

    def test_permissive_spf_plus_all_generates_high_finding(self):
        records = [
            DnsRecord(record_type="TXT", value="v=spf1 +all", status="present"),
        ]
        findings = analyze_dns_findings("example.com", records)
        plus_all = next((f for f in findings if f.id == "DNS-SPF-PERMISSIVE-PLUS-ALL"), None)
        self.assertIsNotNone(plus_all)
        self.assertEqual(plus_all.severity, Severity.HIGH)

    def test_missing_dmarc_generates_medium_finding(self):
        records = [
            DnsRecord(record_type="A", value="93.184.216.34", status="present"),
        ]
        findings = analyze_dns_findings("example.com", records)
        dmarc_finding = next((f for f in findings if f.id == "DNS-DMARC-MISSING"), None)
        self.assertIsNotNone(dmarc_finding)
        self.assertEqual(dmarc_finding.severity, Severity.MEDIUM)

    def test_dmarc_p_none_generates_low_finding(self):
        records = [
            DnsRecord(record_type="DMARC", value="v=DMARC1; p=none", status="present"),
        ]
        findings = analyze_dns_findings("example.com", records)
        p_none = next((f for f in findings if f.id == "DNS-DMARC-P-NONE"), None)
        self.assertIsNotNone(p_none)
        self.assertEqual(p_none.severity, Severity.LOW)

    def test_dkim_informational_selector_boundary(self):
        records = []
        findings = analyze_dns_findings("example.com", records)
        dkim_note = next((f for f in findings if f.id == "DNS-DKIM-SELECTOR-NOTE"), None)
        self.assertIsNotNone(dkim_note)
        self.assertEqual(dkim_note.severity, Severity.INFORMATIONAL)
        self.assertIn("selector", dkim_note.evidence.lower())


if __name__ == "__main__":
    unittest.main()
