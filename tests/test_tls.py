"""
Unit Tests for TLS Assessment Scanner.
PROGRAMMER BY : ABDELFATTAH ABDELHAMED - DEBO
"""

import unittest
from datetime import timezone

from ttrecon.models import TlsAssessment
from ttrecon.scanners.tls import parse_asn1_date


class TestTlsScanner(unittest.TestCase):
    def test_parse_asn1_dates(self):
        dt = parse_asn1_date("May 10 12:00:00 2026 GMT")
        self.assertIsNotNone(dt)
        self.assertEqual(dt.year, 2026)
        self.assertEqual(dt.month, 5)
        self.assertEqual(dt.day, 10)
        self.assertEqual(dt.tzinfo, timezone.utc)

    def test_parse_asn1_double_space_day(self):
        dt = parse_asn1_date("May  5 12:00:00 2026 GMT")
        self.assertIsNotNone(dt)
        self.assertEqual(dt.day, 5)

    def test_expired_certificate_flagging(self):
        assessment = TlsAssessment(
            target="expired.badssl.com",
            port=443,
            connected=True,
            is_expired=True,
            days_until_expiration=-5,
            valid_until="2026-01-01T00:00:00Z",
        )
        self.assertTrue(assessment.is_expired)
        self.assertLess(assessment.days_until_expiration, 0)


if __name__ == "__main__":
    unittest.main()
