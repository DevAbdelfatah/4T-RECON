"""
Unit Tests for Safety and Network Guardrails.
PROGRAMMER BY : ABDELFATTAH ABDELHAMED - DEBO
"""

import unittest

from ttrecon.safety import (
    AuthorizationRequiredError,
    SecurityValidationError,
    is_ip_safe,
    normalize_and_validate_domain,
    redact_sensitive_data,
    validate_ports_list,
    verify_authorization,
)


class TestSafetyGuardrails(unittest.TestCase):
    def test_normalize_valid_domains(self):
        self.assertEqual(normalize_and_validate_domain("example.com"), "example.com")
        self.assertEqual(normalize_and_validate_domain("sub.domain.co.uk"), "sub.domain.co.uk")
        self.assertEqual(normalize_and_validate_domain("https://example.com/path"), "example.com")
        self.assertEqual(normalize_and_validate_domain("http://example.com:8080/"), "example.com")

    def test_reject_embedded_credentials(self):
        with self.assertRaises(SecurityValidationError):
            normalize_and_validate_domain("http://user:pass@evil.com/")

    def test_reject_cloud_metadata_domain(self):
        with self.assertRaises(SecurityValidationError):
            normalize_and_validate_domain("metadata.google.internal")

    def test_reject_invalid_schemes(self):
        with self.assertRaises(SecurityValidationError):
            normalize_and_validate_domain("ftp://example.com")
        with self.assertRaises(SecurityValidationError):
            normalize_and_validate_domain("file:///etc/passwd")

    def test_reject_malformed_domains(self):
        with self.assertRaises(SecurityValidationError):
            normalize_and_validate_domain("invalid..domain")
        with self.assertRaises(SecurityValidationError):
            normalize_and_validate_domain("example;rm -rf /")

    def test_anti_ssrf_ip_filtering(self):
        # Loopback
        safe, _ = is_ip_safe("127.0.0.1")
        self.assertFalse(safe)
        safe, _ = is_ip_safe("::1")
        self.assertFalse(safe)

        # Cloud Metadata
        safe, _ = is_ip_safe("169.254.169.254")
        self.assertFalse(safe)

        # RFC 1918 Private
        safe, _ = is_ip_safe("192.168.1.1", allow_private_lab=False)
        self.assertFalse(safe)
        safe_lab, _ = is_ip_safe("192.168.1.1", allow_private_lab=True)
        self.assertTrue(safe_lab)

        # Loopback is still blocked even with allow_private_lab
        safe_loopback_lab, _ = is_ip_safe("127.0.0.1", allow_private_lab=True)
        self.assertFalse(safe_loopback_lab)

        # Public IP
        safe_pub, _ = is_ip_safe("8.8.8.8")
        self.assertTrue(safe_pub)

    def test_validate_ports(self):
        ports = validate_ports_list("80,443,8080-8082", max_allowed=10)
        self.assertEqual(ports, [80, 443, 8080, 8081, 8082])

        with self.assertRaises(SecurityValidationError):
            validate_ports_list("80,443,8080", max_allowed=2)  # Exceeds max

        with self.assertRaises(SecurityValidationError):
            validate_ports_list("99999")  # Invalid port number

    def test_authorization_check(self):
        with self.assertRaises(AuthorizationRequiredError):
            verify_authorization(False, "example.com")
        # Should not raise if authorized
        verify_authorization(True, "example.com")

    def test_redact_sensitive_data(self):
        raw = "User token is Bearer secret_token_1234567890"
        redacted = redact_sensitive_data(raw)
        self.assertNotIn("secret_token_1234567890", redacted)
        self.assertIn("[REDACTED]", redacted)


if __name__ == "__main__":
    unittest.main()
