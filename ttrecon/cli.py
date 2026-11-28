"""
Main Command Line Interface (CLI) for 4T-RECON.
PROGRAMMER BY : ABDELFATTAH ABDELHAMED - DEBO

CLI command: 4trecon
Supported commands:
- recon <target>
- audit <target>
- subdomains <target>
- ports <target> --ports <list>
- findings [--target <domain>] [--severity <level>]
- diff <target> [--scan-a <id>] [--scan-b <id>]
- report --scan-id <id> --format <html|json|csv> --output <path>
- config
- doctor
- self-test
- --about, --version, --help
"""

import argparse
import json
import sys

from .banner import ATTRIBUTION, VERSION, display_banner
from .config import load_config
from .doctor import run_doctor
from .models import Finding, ScanResult
from .reports.html import generate_html_report
from .reports.json_csv import export_csv_report, export_json_report
from .safety import (
    AuthorizationRequiredError,
    SecurityValidationError,
    normalize_and_validate_domain,
    resolve_and_validate_target,
    validate_ports_list,
    verify_authorization,
)
from .scanners.dns import run_dns_recon
from .scanners.http import run_http_audit
from .scanners.ports import run_port_checks
from .scanners.subdomains import run_subdomain_discovery
from .scanners.tls import run_tls_assessment
from .selftest import run_selftest
from .storage import ScanStorage


def print_about() -> None:
    display_banner(quiet=False)
    about_text = f"""
  PROJECT IDENTITY & ARCHITECTURE
  ──────────────────────────────────────────────────────────────────
  Tool Name    : 4T-RECON (CLI: 4trecon)
  Version      : {VERSION}
  Category     : Defensive Cybersecurity / Attack Surface Intelligence
  Author       : {ATTRIBUTION}
  License      : MIT License
  Repository   : https://github.com/DevAbdelfatah/4T-RECON

  DEFENSIVE SCOPE & CAPABILITIES
  ──────────────────────────────────────────────────────────────────
  [+] DNS Reconnaissance    : A, AAAA, MX, NS, TXT, CAA, SOA, SPF, DMARC
  [+] TLS & PKI Audit       : Protocol versions, CA trust, expiration dates
  [+] HTTP Posture Audit    : HSTS, CSP, X-Content-Type, Cookies, Server info
  [+] Passive CT Intel      : Certificate Transparency log discovery (crt.sh)
  [+] Limited Port Checks   : Opt-in, non-stealth handshake validation
  [+] Local History & Diff  : SQLite persistence and temporal change detection
  [+] Multi-Format Reports  : Self-contained HTML, JSON, and CSV exports

  SAFETY CONTROLS & ETHICS
  ──────────────────────────────────────────────────────────────────
  [!] Authorization Required: Strict enforcement via '--i-have-authorization'
  [!] Anti-SSRF Protection  : Refuses loopback, RFC 1918, link-local, metadata
  [!] Non-Destructive       : No exploits, no bruteforce, no DoS, no evasions
"""
    print(about_text)


def print_version() -> None:
    print(f"4T-RECON {VERSION}")
    print(f"{ATTRIBUTION}")


def run_recon_cmd(
    target: str,
    authorized: bool,
    allow_private_lab: bool,
    quiet: bool,
    output_report: str | None = None
) -> int:
    display_banner(quiet=quiet)
    try:
        verify_authorization(authorized, target)
        clean_target = normalize_and_validate_domain(target)
        if not quiet:
            print(f"[*] Validating target destinations for '{clean_target}'...")
        ips = resolve_and_validate_target(clean_target, allow_private_lab=allow_private_lab)

        if not quiet:
            print(f"[+] Target validated. Public IPs: {', '.join(ips)}")
            print("[*] Querying DNS records (A, AAAA, MX, NS, TXT, CAA, SOA, SPF, DMARC)...")

        records, findings, errors = run_dns_recon(clean_target)

        scan = ScanResult(
            target=clean_target,
            scan_type="recon",
            resolved_ips=ips,
            dns_records=[{"type": r.record_type, "value": r.value, "status": r.status} for r in records],
            findings=findings,
            errors=errors,
        )

        storage = ScanStorage()
        scan_id = storage.save_scan(scan)

        if not quiet:
            print(f"\n[+] DNS Records Retrieved ({len(records)} entries):")
            for r in records:
                print(f"    - {r.record_type:<7}: {r.value}")

            print(f"\n[+] Security Findings Identified ({len(findings)}):")
            for f in findings:
                print(f"    [{f.severity.value.upper()}] {f.title} ({f.id})")
                print(f"      Remediation: {f.remediation}\n")

            print(f"[+] Scan #{scan_id} saved to local history (4trecon.db).")

        if output_report:
            if output_report.endswith(".json"):
                export_json_report(scan, output_report)
            elif output_report.endswith(".csv"):
                export_csv_report(scan, output_report)
            else:
                generate_html_report(scan, output_report)
            if not quiet:
                print(f"[+] Report exported to: {output_report}")

        return 0

    except (SecurityValidationError, AuthorizationRequiredError) as e:
        print(f"\n[!] Safety Error: {e!s}", file=sys.stderr)
        return 2
    except Exception as e:
        print(f"\n[!] Reconnaissance Error: {e!s}", file=sys.stderr)
        return 1


def run_audit_cmd(
    target: str,
    authorized: bool,
    allow_private_lab: bool,
    quiet: bool,
    output_report: str | None = None
) -> int:
    display_banner(quiet=quiet)
    try:
        verify_authorization(authorized, target)
        clean_target = normalize_and_validate_domain(target)
        if not quiet:
            print(f"[*] Starting defensive security audit on '{clean_target}'...")

        ips = resolve_and_validate_target(clean_target, allow_private_lab=allow_private_lab)
        all_findings: list[Finding] = []
        all_errors: list[str] = []

        # 1. DNS Recon
        if not quiet:
            print("[*] Module A: Resolving DNS records and email security policies...")
        dns_recs, dns_finds, dns_errs = run_dns_recon(clean_target)
        all_findings.extend(dns_finds)
        all_errors.extend(dns_errs)

        # 2. TLS Assessment
        if not quiet:
            print("[*] Module B: Conducting verified TLS handshake on port 443...")
        tls_res, tls_finds = run_tls_assessment(clean_target, port=443)
        all_findings.extend(tls_finds)
        all_errors.extend(tls_res.errors)

        # 3. HTTP Security Audit
        if not quiet:
            print("[*] Module C: Auditing HTTP response headers and transport policies...")
        http_res, http_finds = run_http_audit(clean_target)
        all_findings.extend(http_finds)
        all_errors.extend(http_res.errors)

        scan = ScanResult(
            target=clean_target,
            scan_type="audit",
            resolved_ips=ips,
            dns_records=[{"type": r.record_type, "value": r.value, "status": r.status} for r in dns_recs],
            tls_data={
                "connected": tls_res.connected,
                "negotiated_protocol": tls_res.negotiated_protocol,
                "cipher_suite": tls_res.cipher_suite,
                "valid_until": tls_res.valid_until,
                "days_until_expiration": tls_res.days_until_expiration,
                "trust_verified": tls_res.trust_verified,
            },
            http_data={
                "status_code": http_res.status_code,
                "https_enforced": http_res.https_enforced,
                "security_headers_present": http_res.security_headers_present,
                "security_headers_missing": http_res.security_headers_missing,
            },
            findings=all_findings,
            errors=all_errors,
        )

        storage = ScanStorage()
        scan_id = storage.save_scan(scan)

        if not quiet:
            print(f"\n[+] Audit Completed for {clean_target} (Scan #{scan_id})")
            print(f"    - TLS Protocol : {tls_res.negotiated_protocol or 'Failed'} (Verified: {tls_res.trust_verified})")
            print(f"    - Cert Expires : {tls_res.valid_until} ({tls_res.days_until_expiration} days left)")
            print(f"    - HTTP Status  : {http_res.status_code} (HTTPS Enforced: {http_res.https_enforced})")
            print(f"    - Total Findings: {len(all_findings)}")
            for f in all_findings:
                print(f"      * [{f.severity.value}] {f.title}")

        # Default report if not specified or specified
        report_file = output_report or f"report_{clean_target}.html"
        generate_html_report(scan, report_file)
        if not quiet:
            print(f"\n[+] Interactive HTML Report generated: {report_file}")
            print(f"[+] {ATTRIBUTION}")

        return 0

    except (SecurityValidationError, AuthorizationRequiredError) as e:
        print(f"\n[!] Safety Error: {e!s}", file=sys.stderr)
        return 2
    except Exception as e:
        print(f"\n[!] Audit Execution Error: {e!s}", file=sys.stderr)
        return 1


def run_subdomains_cmd(
    target: str,
    authorized: bool,
    max_count: int,
    quiet: bool,
    output_file: str | None = None
) -> int:
    display_banner(quiet=quiet)
    try:
        verify_authorization(authorized, target)
        clean_target = normalize_and_validate_domain(target)
        if not quiet:
            print(f"[*] Module D: Querying public Certificate Transparency logs for '{clean_target}'...")

        subs, findings, errors = run_subdomain_discovery(clean_target, max_results=max_count)

        if not quiet:
            print(f"[+] Found {len(subs)} historical hostnames in CT logs:")
            for s in subs[:30]:
                print(f"    - {s}")
            if len(subs) > 30:
                print(f"    ... and {len(subs) - 30} more subdomains.")

        scan = ScanResult(
            target=clean_target,
            scan_type="subdomains",
            subdomains_data=subs,
            findings=findings,
            errors=errors,
        )
        storage = ScanStorage()
        storage.save_scan(scan)

        if output_file:
            with open(output_file, "w", encoding="utf-8") as f:
                for s in subs:
                    f.write(s + "\n")
            if not quiet:
                print(f"[+] Subdomains written to: {output_file}")

        return 0
    except Exception as e:
        print(f"\n[!] Subdomains Query Error: {e!s}", file=sys.stderr)
        return 1


def run_ports_cmd(
    target: str,
    ports_str: str,
    authorized: bool,
    allow_private_lab: bool,
    quiet: bool
) -> int:
    display_banner(quiet=quiet)
    try:
        verify_authorization(authorized, target)
        clean_target = normalize_and_validate_domain(target)
        ports = validate_ports_list(ports_str, max_allowed=20)
        resolve_and_validate_target(clean_target, allow_private_lab=allow_private_lab)

        if not quiet:
            print(f"[*] Module E: Performing connection checks on {len(ports)} ports for {clean_target}...")

        results, findings = run_port_checks(clean_target, ports)

        if not quiet:
            print("\n  PORT   STATE     SERVICE HINT                 LATENCY")
            print("  " + "─" * 56)
            for r in results:
                lat = f"{r.latency_ms}ms" if r.latency_ms is not None else "N/A"
                print(f"  {r.port:<6} {r.state:<9} {r.service_hint:<28} {lat}")

        scan = ScanResult(
            target=clean_target,
            scan_type="ports",
            ports_data=[{"port": r.port, "state": r.state, "service": r.service_hint} for r in results],
            findings=findings,
        )
        storage = ScanStorage()
        storage.save_scan(scan)
        return 0
    except Exception as e:
        print(f"\n[!] Port Check Error: {e!s}", file=sys.stderr)
        return 1


def run_findings_cmd(target: str | None = None, severity: str | None = None) -> int:
    storage = ScanStorage()
    findings = storage.list_findings(target=target, severity=severity)
    print(f"\n[+] Stored Findings Database ({len(findings)} records):")
    print(f"{'ID':<6} {'SEV':<8} {'ASSET':<24} {'TITLE':<36}")
    print("─" * 76)
    for f in findings:
        print(f"{f['id']:<6} {f['severity']:<8} {f['asset'][:22]:<24} {f['title'][:34]:<36}")
    return 0


def run_diff_cmd(target: str, scan_a: int | None = None, scan_b: int | None = None) -> int:
    storage = ScanStorage()
    clean_target = normalize_and_validate_domain(target)
    if scan_a and scan_b:
        id1, id2 = scan_a, scan_b
    else:
        # Retrieve two latest scans for target
        scans = storage.list_scans(target=clean_target, limit=2)
        if len(scans) < 2:
            print(f"[!] Target '{clean_target}' requires at least 2 historical scans to compare. Found {len(scans)}.")
            return 1
        id1, id2 = scans[1]["id"], scans[0]["id"]

    diff = storage.compare_scans(id1, id2)
    print(f"\n[+] Scan Comparison Diff for {diff['target']}")
    print(f"    Older Scan #{diff['scan_older_id']} ({diff['older_timestamp']})")
    print(f"    Newer Scan #{diff['scan_newer_id']} ({diff['newer_timestamp']})")
    print("─" * 68)

    print(f"\n[+] Newly Observed Findings: {len(diff['new_findings'])}")
    for f in diff["new_findings"]:
        print(f"    + [{f['severity']}] {f['title']} ({f['asset']})")

    print(f"\n[-] Resolved Findings: {len(diff['resolved_findings'])}")
    for f in diff["resolved_findings"]:
        print(f"    - [{f['severity']}] {f['title']} ({f['asset']})")

    if diff["inconclusive_notes"]:
        for n in diff["inconclusive_notes"]:
            print(f"    [!] Note: {n}")

    if diff["ip_changes"]["added_ips"] or diff["ip_changes"]["removed_ips"]:
        print("\n[*] IP Address Changes:")
        for ip in diff["ip_changes"]["added_ips"]:
            print(f"    + Added IP: {ip}")
        for ip in diff["ip_changes"]["removed_ips"]:
            print(f"    - Removed IP: {ip}")

    if diff["tls_changes"]:
        print("\n[*] TLS Changes:")
        for tc in diff["tls_changes"]:
            print(f"    ~ {tc}")

    return 0


def run_report_cmd(scan_id: int, fmt: str, output: str) -> int:
    storage = ScanStorage()
    scan = storage.get_scan(scan_id)
    if not scan:
        print(f"[!] Error: Scan ID #{scan_id} not found in database.", file=sys.stderr)
        return 1

    fmt_lower = fmt.lower()
    if fmt_lower == "html":
        generate_html_report(scan, output)
    elif fmt_lower == "json":
        export_json_report(scan, output)
    elif fmt_lower == "csv":
        export_csv_report(scan, output)
    else:
        print(f"[!] Error: Unsupported format '{fmt}'. Choose 'html', 'json', or 'csv'.", file=sys.stderr)
        return 2

    print(f"[+] Scan #{scan_id} exported to {output} in {fmt_lower.upper()} format.")
    print(f"[+] {ATTRIBUTION}")
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="4trecon",
        description=f"4T-RECON — Defensive Attack Surface Intelligence Tool\n{ATTRIBUTION}",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="store_true", help="Display tool version and attribution")
    parser.add_argument("--about", action="store_true", help="Display project capabilities and attribution")

    subparsers = parser.add_subparsers(dest="command", help="Available subcommands")

    # recon
    p_recon = subparsers.add_parser("recon", help="Perform DNS reconnaissance on target")
    p_recon.add_argument("target", help="Target domain (e.g., example.com)")
    p_recon.add_argument("--i-have-authorization", "-y", action="store_true", help="Confirm authorization")
    p_recon.add_argument("--allow-private-lab", action="store_true", help="Allow private lab IP testing")
    p_recon.add_argument("--quiet", "-q", action="store_true", help="Quiet output")
    p_recon.add_argument("--output", "-o", help="Report output file")

    # audit
    p_audit = subparsers.add_parser("audit", help="Run DNS, TLS, and HTTP security-configuration assessment")
    p_audit.add_argument("target", help="Target domain or host")
    p_audit.add_argument("--i-have-authorization", "-y", action="store_true", help="Confirm authorization")
    p_audit.add_argument("--allow-private-lab", action="store_true", help="Allow private lab IP testing")
    p_audit.add_argument("--quiet", "-q", action="store_true", help="Quiet output")
    p_audit.add_argument("--output", "-o", help="HTML report output path")

    # subdomains
    p_subs = subparsers.add_parser("subdomains", help="Perform passive subdomain discovery via CT logs")
    p_subs.add_argument("target", help="Target domain")
    p_subs.add_argument("--i-have-authorization", "-y", action="store_true", help="Confirm authorization")
    p_subs.add_argument("--limit", type=int, default=100, help="Max subdomains to return")
    p_subs.add_argument("--quiet", "-q", action="store_true", help="Quiet output")
    p_subs.add_argument("--output", "-o", help="Text output file for subdomains")

    # ports
    p_ports = subparsers.add_parser("ports", help="Perform limited TCP connection checks")
    p_ports.add_argument("target", help="Target host")
    p_ports.add_argument("--ports", "-p", required=True, help="Ports to test (e.g., 80,443)")
    p_ports.add_argument("--i-have-authorization", "-y", action="store_true", help="Confirm authorization")
    p_ports.add_argument("--allow-private-lab", action="store_true", help="Allow private lab IP testing")
    p_ports.add_argument("--quiet", "-q", action="store_true", help="Quiet output")

    # findings
    p_find = subparsers.add_parser("findings", help="List persisted findings with optional filtering")
    p_find.add_argument("--target", "-t", help="Filter by target domain")
    p_find.add_argument("--severity", "-s", help="Filter by severity (Critical, High, Medium, Low, Informational)")

    # diff
    p_diff = subparsers.add_parser("diff", help="Compare scans for target")
    p_diff.add_argument("target", help="Target domain")
    p_diff.add_argument("--scan-a", type=int, help="Older scan ID")
    p_diff.add_argument("--scan-b", type=int, help="Newer scan ID")

    # report
    p_rep = subparsers.add_parser("report", help="Export existing scan report")
    p_rep.add_argument("--scan-id", type=int, required=True, help="Scan ID to export")
    p_rep.add_argument("--format", "-f", default="html", choices=["html", "json", "csv"], help="Format")
    p_rep.add_argument("--output", "-o", required=True, help="Output destination file")

    # config
    subparsers.add_parser("config", help="Show effective configuration with secrets redacted")

    # doctor
    subparsers.add_parser("doctor", help="Check local runtime and environment")

    # self-test
    subparsers.add_parser("self-test", help="Run offline non-destructive test suite")

    args = parser.parse_args()

    if args.version:
        print_version()
        sys.exit(0)

    if args.about:
        print_about()
        sys.exit(0)

    if not args.command:
        parser.print_help()
        sys.exit(0)

    if args.command == "recon":
        sys.exit(run_recon_cmd(args.target, args.i_have_authorization, args.allow_private_lab, args.quiet, args.output))
    elif args.command == "audit":
        sys.exit(run_audit_cmd(args.target, args.i_have_authorization, args.allow_private_lab, args.quiet, args.output))
    elif args.command == "subdomains":
        sys.exit(run_subdomains_cmd(args.target, args.i_have_authorization, args.limit, args.quiet, args.output))
    elif args.command == "ports":
        sys.exit(run_ports_cmd(args.target, args.ports, args.i_have_authorization, args.allow_private_lab, args.quiet))
    elif args.command == "findings":
        sys.exit(run_findings_cmd(args.target, args.severity))
    elif args.command == "diff":
        sys.exit(run_diff_cmd(args.target, args.scan_a, args.scan_b))
    elif args.command == "report":
        sys.exit(run_report_cmd(args.scan_id, args.format, args.output))
    elif args.command == "config":
        display_banner(quiet=False)
        cfg = load_config()
        print(json.dumps(cfg, indent=2))
        sys.exit(0)
    elif args.command == "doctor":
        display_banner(quiet=False)
        ok, checks = run_doctor()
        print("[+] Environment & Diagnostics Checks:")
        for c in checks:
            status_tag = f"[{c['status']}]"
            print(f"  {status_tag:<8} {c['name']:<30} : {c['detail']}")
        print(f"\nOverall Doctor Status: {'HEALTHY' if ok else 'ATTENTION NEEDED'}")
        sys.exit(0 if ok else 1)
    elif args.command == "self-test":
        display_banner(quiet=False)
        ok, results = run_selftest()
        print("[+] Offline Non-Destructive Self-Test Results:")
        for name, passed, detail in results:
            tag = "[PASS]" if passed else "[FAIL]"
            print(f"  {tag:<8} {name:<35} : {detail}")
        print(f"\nFinal Self-Test Result: {'ALL TESTS PASSED' if ok else 'FAILURES DETECTED'}")
        print(f"{ATTRIBUTION}")
        sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
