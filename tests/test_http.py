"""
Unit Tests for HTTP Security Header Auditor.
PROGRAMMER BY : ABDELFATTAH ABDELHAMED - DEBO
"""

import unittest

from ttrecon.models import Severity
from ttrecon.scanners.http import SECURITY_HEADERS, _find_header_case_insensitive


class TestHttpAuditor(unittest.TestCase):
    def test_case_insensitive_header_lookup(self):
        headers = {
            "Content-Type": "text/html",
            "strict-transport-security": "max-age=31536000",
            "X-Frame-Options": "DENY",
        }
        self.assertEqual(
            _find_header_case_insensitive(headers, "Strict-Transport-Security"),
            "max-age=31536000",
        )
        self.assertEqual(
            _find_header_case_insensitive(headers, "x-frame-options"),
            "DENY",
        )
        self.assertIsNone(_find_header_case_insensitive(headers, "Content-Security-Policy"))

    def test_missing_header_never_critical(self):
        # Module F requirement: A missing header must NEVER be classified as Critical
        for name, meta in SECURITY_HEADERS.items():
            self.assertNotEqual(
                meta["severity"],
                Severity.CRITICAL,
                f"Header {name} has inflated Critical severity!",
            )


if __name__ == "__main__":
    unittest.main()
