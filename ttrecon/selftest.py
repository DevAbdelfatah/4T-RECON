"""
Self-Test Verification Engine for 4T-RECON.
PROGRAMMER BY : ABDELFATTAH ABDELHAMED - DEBO

Executes non-destructive offline unit and integration checks against safe fixtures.
Validates safety guardrails, SSRF defense, risk engine, database, and reports.
"""

from pathlib import Path

from .analyzer import calculate_risk_score, count_findings_by_severity, sort_findings
from .models import Finding, ScanResult, Severity
from .reports.html import generate_html_report
from .reports.json_csv import export_csv_report, export_json_report
from .safety import (
    SecurityValidationError,
    is_ip_safe,
    normalize_and_validate_domain,
    validate_ports_list,
)
from .storage import ScanStorage


def run_selftest() -> tuple[bool, list[tuple[str, bool, str]]]:
    """Execute all built-in non-destructive offline checks."""
    results = []

    # 1. Target Validation & Normalization
    try:
        norm = normalize_and_validate_domain("HTTPS://EXAMPLE.COM:443/")
        assert norm == "example.com", f"Expected example.com, got {norm}"
        results.append(("Domain Normalization", True, f"Sanitized to '{norm}'"))
    except Exception as e:
        results.append(("Domain Normalization", False, str(e)))

    # 2. SSRF Protection - Reject Embedded Credentials
    try:
        normalize_and_validate_domain("http://admin:secret@malicious.com")
        results.append(("Reject Embedded Credentials", False, "Failed to reject credentials"))
    except SecurityValidationError:
        results.append(("Reject Embedded Credentials", True, "Successfully blocked URL with user:pass"))
    except Exception as e:
        results.append(("Reject Embedded Credentials", False, str(e)))

    # 3. SSRF Protection - Reject Loopback & Cloud Metadata
    try:
        safe_loopback, _ = is_ip_safe("127.0.0.1")
        safe_meta, _ = is_ip_safe("169.254.169.254")
        safe_priv, _ = is_ip_safe("10.0.0.1", allow_private_lab=False)
        safe_pub, _ = is_ip_safe("93.184.216.34")

        assert not safe_loopback, "Failed to block 127.0.0.1"
        assert not safe_meta, "Failed to block 169.254.169.254"
        assert not safe_priv, "Failed to block 10.0.0.1 without lab override"
        assert safe_pub, "Failed to permit public IP"
        results.append(("Anti-SSRF IP Validation", True, "Blocked loopback, cloud metadata, and RFC 1918"))
    except Exception as e:
        results.append(("Anti-SSRF IP Validation", False, str(e)))

    # 4. Port Validation & Boundaries
    try:
        ports = validate_ports_list("80,443,8080-8082", max_allowed=20)
        assert ports == [80, 443, 8080, 8081, 8082]
        results.append(("Port Parsing & Boundaries", True, f"Parsed {len(ports)} ports cleanly"))
    except Exception as e:
        results.append(("Port Parsing & Boundaries", False, str(e)))

    # 5. Risk Engine & Metric Normalization
    try:
        findings = [
            Finding(
                id="TEST-1",
                title="Expired TLS Certificate",
                category="TLS",
                severity=Severity.CRITICAL,
                asset="test.com:443",
                evidence="Expired cert",
                detection_method="TLS Check",
                remediation="Renew cert",
            ),
            Finding(
                id="TEST-2",
                title="Missing HSTS Header",
                category="HTTP",
                severity=Severity.MEDIUM,
                asset="test.com",
                evidence="No HSTS",
                detection_method="HTTP Audit",
                remediation="Add HSTS",
            ),
        ]
        sorted_f = sort_findings(findings)
        assert sorted_f[0].severity == Severity.CRITICAL
        score = calculate_risk_score(findings)
        counts = count_findings_by_severity(findings)
        assert counts["Critical"] == 1
        assert counts["Medium"] == 1
        results.append(("Risk Scoring & Ordering", True, f"Risk index={score}/100 with accurate sorting"))
    except Exception as e:
        results.append(("Risk Scoring & Ordering", False, str(e)))

    # 6. SQLite Storage & Change Detection
    test_db_path = "4trecon_selftest_tmp.db"
    try:
        storage = ScanStorage(test_db_path)
        scan1 = ScanResult(
            target="example.com",
            scan_type="audit",
            resolved_ips=["93.184.216.34"],
            findings=[findings[0]],
        )
        id1 = storage.save_scan(scan1)
        scan2 = ScanResult(
            target="example.com",
            scan_type="audit",
            resolved_ips=["93.184.216.35"],
            findings=[findings[1]],
        )
        id2 = storage.save_scan(scan2)

        diff = storage.compare_scans(id1, id2)
        assert len(diff["new_findings"]) == 1
        assert len(diff["resolved_findings"]) == 1
        assert "93.184.216.35" in diff["ip_changes"]["added_ips"]
        results.append(("SQLite Persistence & Diff Engine", True, f"Scans #{id1} & #{id2} diff verified"))
    except Exception as e:
        results.append(("SQLite Persistence & Diff Engine", False, str(e)))
    finally:
        Path(test_db_path).unlink(missing_ok=True)

    # 7. Safe HTML & JSON Report Generation
    try:
        scan_mock = ScanResult(
            target="example.com",
            scan_type="audit",
            findings=[findings[0]],
        )
        html_doc = generate_html_report(scan_mock)
        assert "ABDELFATTAH ABDELHAMED - DEBO" in html_doc
        assert "4T-RECON" in html_doc

        json_doc = export_json_report(scan_mock)
        assert "ABDELFATTAH ABDELHAMED - DEBO" in json_doc

        csv_doc = export_csv_report(scan_mock)
        assert "Finding_ID" in csv_doc
        results.append(("Report Generation & Attribution", True, "HTML, JSON, and CSV exported with attribution"))
    except Exception as e:
        results.append(("Report Generation & Attribution", False, str(e)))

    all_passed = all(status for _, status, _ in results)
    return all_passed, results
