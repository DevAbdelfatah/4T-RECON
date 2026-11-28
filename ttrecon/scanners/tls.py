"""
Module B: TLS and Certificate Assessment.
PROGRAMMER BY : ABDELFATTAH ABDELHAMED - DEBO

Conducts real TLS connections with certificate verification enabled.
Analyzes protocol negotiation, expiration, cipher security, and trust chains.
Never silently disables certificate verification.
"""

import socket
import ssl
from datetime import datetime, timezone

from ..models import Finding, Severity, TlsAssessment


def parse_asn1_date(date_str: str) -> datetime | None:
    """Parse standard SSL date string format: 'May 10 12:00:00 2026 GMT'."""
    formats = [
        "%b %d %H:%M:%S %Y %Z",
        "%b  %d %H:%M:%S %Y %Z",
        "%Y%m%d%H%M%SZ",
    ]
    for fmt in formats:
        try:
            dt = datetime.strptime(date_str, fmt)
            return dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def run_tls_assessment(
    host: str,
    port: int = 443,
    timeout: float = 6.0
) -> tuple[TlsAssessment, list[Finding]]:
    """
    Perform a genuine TLS handshake with strict certificate verification.
    If validation fails, records the exact verification error without muting it.
    """
    findings: list[Finding] = []
    assessment = TlsAssessment(target=host, port=port, connected=False)

    # 1. Create strict default context (certificate verification, hostname check ON)
    strict_context = ssl.create_default_context()

    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with strict_context.wrap_socket(sock, server_hostname=host) as ssock:
                assessment.connected = True
                assessment.trust_verified = True
                assessment.hostname_valid = True
                assessment.negotiated_protocol = ssock.version()
                cipher = ssock.cipher()
                if cipher:
                    assessment.cipher_suite = f"{cipher[0]} ({cipher[1]}, {cipher[2]} bits)"

                cert = ssock.getpeercert()
                if cert:
                    _extract_cert_details(cert, assessment)

    except ssl.SSLCertVerificationError as e:
        assessment.connected = True
        assessment.trust_verified = False
        err_msg = str(e)
        assessment.errors.append(f"Certificate Verification Error: {err_msg}")

        # Distinguish expired, self-signed, or hostname mismatch
        if "certificate has expired" in err_msg.lower():
            assessment.is_expired = True
            findings.append(
                Finding(
                    id="TLS-CERT-EXPIRED",
                    title="TLS Certificate Has Expired",
                    category="TLS / Cryptography",
                    severity=Severity.CRITICAL,
                    asset=f"{host}:{port}",
                    evidence=f"Verification failed: {err_msg}",
                    detection_method="Direct TLS Handshake with CA Verification",
                    remediation="Renew and install a valid TLS certificate immediately.",
                    references=["https://datatracker.ietf.org/doc/html/rfc5280"],
                )
            )
        elif "self-signed" in err_msg.lower():
            assessment.is_self_signed = True
            findings.append(
                Finding(
                    id="TLS-CERT-SELF-SIGNED",
                    title="Self-Signed Certificate in Production Chain",
                    category="TLS / Cryptography",
                    severity=Severity.HIGH,
                    asset=f"{host}:{port}",
                    evidence=f"Certificate chain contains an untrusted self-signed certificate: {err_msg}",
                    detection_method="X.509 Certificate Chain Validation",
                    remediation="Deploy a certificate issued by a recognized public Certificate Authority.",
                    references=["https://datatracker.ietf.org/doc/html/rfc5280"],
                )
            )
        elif "hostname" in err_msg.lower():
            assessment.hostname_valid = False
            findings.append(
                Finding(
                    id="TLS-CERT-HOSTNAME-MISMATCH",
                    title="Certificate Subject Alternative Name Mismatch",
                    category="TLS / Cryptography",
                    severity=Severity.HIGH,
                    asset=f"{host}:{port}",
                    evidence=f"Certificate hostname validation failed for target '{host}': {err_msg}",
                    detection_method="RFC 6125 Hostname Verification",
                    remediation="Reissue certificate to include the domain in the Subject Alternative Name (SAN) extension.",
                    references=["https://datatracker.ietf.org/doc/html/rfc6125"],
                )
            )
        else:
            findings.append(
                Finding(
                    id="TLS-CERT-UNTRUSTED",
                    title="TLS Certificate Chain Trust Verification Failure",
                    category="TLS / Cryptography",
                    severity=Severity.HIGH,
                    asset=f"{host}:{port}",
                    evidence=f"Certificate trust check failed: {err_msg}",
                    detection_method="X.509 Path Building and Trust Store Verification",
                    remediation="Ensure the complete intermediate CA chain is installed on the web server.",
                    references=["https://datatracker.ietf.org/doc/html/rfc5280"],
                )
            )

    except ssl.SSLError as e:
        assessment.connected = False
        assessment.errors.append(f"TLS Protocol Error: {e!s}")
        findings.append(
            Finding(
                id="TLS-HANDSHAKE-FAILED",
                title="TLS Handshake Protocol Failure",
                category="TLS / Cryptography",
                severity=Severity.MEDIUM,
                asset=f"{host}:{port}",
                evidence=f"TLS handshake could not be completed: {e!s}",
                detection_method="TLS Handshake Negotiation",
                remediation="Verify supported TLS versions and cipher suites on the server.",
                references=["https://datatracker.ietf.org/doc/html/rfc8446"],
            )
        )

    except TimeoutError:
        assessment.connected = False
        assessment.errors.append(f"TLS connection to {host}:{port} timed out after {timeout}s.")

    except (ConnectionRefusedError, OSError) as e:
        assessment.connected = False
        assessment.errors.append(f"TCP connection to {host}:{port} failed: {e!s}")

    # 2. Evaluate Protocol Version & Expiration Window if connected
    if assessment.connected and assessment.trust_verified:
        # Evaluate Protocol
        proto = assessment.negotiated_protocol or ""
        if proto in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"):
            findings.append(
                Finding(
                    id="TLS-DEPRECATED-PROTOCOL",
                    title=f"Deprecated TLS Protocol Negotiated ({proto})",
                    category="TLS / Cryptography",
                    severity=Severity.HIGH,
                    asset=f"{host}:{port}",
                    evidence=f"Server negotiated obsolete and insecure protocol {proto}.",
                    detection_method="TLS Protocol Version Inspection",
                    remediation="Disable TLS 1.0 and TLS 1.1 on the server; enforce TLS 1.2 and TLS 1.3.",
                    references=["https://datatracker.ietf.org/doc/html/rfc8996"],
                )
            )

        # Evaluate Expiration Window
        if assessment.days_until_expiration is not None:
            days = assessment.days_until_expiration
            if days < 0:
                assessment.is_expired = True
                findings.append(
                    Finding(
                        id="TLS-CERT-EXPIRED",
                        title="TLS Certificate Is Expired",
                        category="TLS / Cryptography",
                        severity=Severity.CRITICAL,
                        asset=f"{host}:{port}",
                        evidence=f"Certificate expired {abs(days)} day(s) ago (expired on {assessment.valid_until}).",
                        detection_method="X.509 Validity Date Comparison",
                        remediation="Renew certificate immediately to restore user security.",
                        references=["https://datatracker.ietf.org/doc/html/rfc5280"],
                    )
                )
            elif days <= 7:
                findings.append(
                    Finding(
                        id="TLS-CERT-EXPIRING-IMMINENT",
                        title=f"TLS Certificate Expiring Imminently ({days} Days Remaining)",
                        category="TLS / Cryptography",
                        severity=Severity.HIGH,
                        asset=f"{host}:{port}",
                        evidence=f"Certificate expires in {days} day(s) on {assessment.valid_until}.",
                        detection_method="X.509 Validity Date Comparison",
                        remediation="Renew certificate immediately or verify automated renewal (e.g. Certbot/ACME).",
                        references=["https://datatracker.ietf.org/doc/html/rfc5280"],
                    )
                )
            elif days <= 30:
                findings.append(
                    Finding(
                        id="TLS-CERT-EXPIRING-SOON",
                        title=f"TLS Certificate Expiring Soon ({days} Days Remaining)",
                        category="TLS / Cryptography",
                        severity=Severity.MEDIUM,
                        asset=f"{host}:{port}",
                        evidence=f"Certificate valid until {assessment.valid_until} ({days} days left).",
                        detection_method="X.509 Validity Date Comparison",
                        remediation="Schedule certificate renewal before service disruption occurs.",
                        references=["https://datatracker.ietf.org/doc/html/rfc5280"],
                    )
                )

    return assessment, findings


def _extract_cert_details(cert: dict, assessment: TlsAssessment) -> None:
    """Extract standard subject, issuer, and date bounds from decoded peer cert."""
    subject_dict = {}
    for entry in cert.get("subject", ()):
        for k, v in entry:
            subject_dict[k] = v
    assessment.subject = subject_dict

    issuer_dict = {}
    for entry in cert.get("issuer", ()):
        for k, v in entry:
            issuer_dict[k] = v
    assessment.issuer = issuer_dict

    not_before_str = cert.get("notBefore")
    not_after_str = cert.get("notAfter")

    if not_before_str:
        dt_before = parse_asn1_date(not_before_str)
        if dt_before:
            assessment.valid_from = dt_before.isoformat()

    if not_after_str:
        dt_after = parse_asn1_date(not_after_str)
        if dt_after:
            assessment.valid_until = dt_after.isoformat()
            now = datetime.now(timezone.utc)
            delta = dt_after - now
            assessment.days_until_expiration = delta.days
            if delta.total_seconds() < 0:
                assessment.is_expired = True
