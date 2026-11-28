"""
Module E: Limited TCP Service Checks.
PROGRAMMER BY : ABDELFATTAH ABDELHAMED - DEBO

Conducts opt-in, non-stealth, connection-level checks on a small set of TCP ports.
Reports factual socket observations (e.g. TCP SYN/ACK connection established)
without fabricating deep service fingerprints or simulated exploit findings.
Strict hard limits on port counts and bounded concurrency.
"""

import errno
import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

from ..models import Finding, PortCheckResult, Severity

# Common port service hints (for human context only; strictly labeled as hints)
COMMON_PORT_HINTS: dict[int, str] = {
    21: "FTP (File Transfer Protocol)",
    22: "SSH (Secure Shell)",
    23: "Telnet (Unencrypted remote terminal)",
    25: "SMTP (Simple Mail Transfer)",
    53: "DNS (Domain Name System)",
    80: "HTTP (Cleartext Web)",
    110: "POP3 (Post Office Protocol v3)",
    143: "IMAP (Internet Message Access Protocol)",
    443: "HTTPS (Encrypted Web / TLS)",
    465: "SMTPS (Secure Mail / TLS)",
    587: "SMTP Submission (Mail)",
    993: "IMAPS (Secure IMAP / TLS)",
    995: "POP3S (Secure POP3 / TLS)",
    3306: "MySQL Database",
    3389: "RDP (Remote Desktop Protocol)",
    5432: "PostgreSQL Database",
    8080: "HTTP Alternate",
    8443: "HTTPS Alternate",
}


def check_single_port(host: str, port: int, timeout: float = 1.5) -> PortCheckResult:
    """
    Attempt a standard non-invasive TCP three-way handshake.
    Reports connection-level status without evasive packet manipulation.
    """
    hint = COMMON_PORT_HINTS.get(port, f"TCP Port {port}")
    start_time = time.perf_counter()

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            result = sock.connect_ex((host, port))
            elapsed_ms = (time.perf_counter() - start_time) * 1000.0

            if result == 0:
                return PortCheckResult(
                    port=port,
                    state="open",
                    service_hint=hint,
                    latency_ms=round(elapsed_ms, 2),
                    observation_detail="TCP handshake succeeded (SYN/ACK received).",
                )
            elif result in (getattr(errno, 'ECONNREFUSED', 111), 111, 10061, 61):  # Linux 111, Windows WSAECONNREFUSED 10061, macOS 61
                return PortCheckResult(
                    port=port,
                    state="closed",
                    service_hint=hint,
                    latency_ms=round(elapsed_ms, 2),
                    observation_detail="Connection refused by host (RST packet received).",
                )
            elif result in (getattr(errno, 'ETIMEDOUT', 110), 110, 10060, 60):  # Linux 110, Windows WSAETIMEDOUT 10060, macOS 60
                return PortCheckResult(
                    port=port,
                    state="filtered",
                    service_hint=hint,
                    latency_ms=round(elapsed_ms, 2),
                    observation_detail="Connection timed out (likely filtered by firewall).",
                )
            else:
                return PortCheckResult(
                    port=port,
                    state="filtered",
                    service_hint=hint,
                    latency_ms=round(elapsed_ms, 2),
                    observation_detail=f"Connection attempt did not complete (errno {result}).",
                )
    except TimeoutError:
        elapsed_ms = (time.perf_counter() - start_time) * 1000.0
        return PortCheckResult(
            port=port,
            state="filtered",
            service_hint=hint,
            latency_ms=round(elapsed_ms, 2),
            observation_detail="No response within timeout window (likely filtered by firewall).",
        )
    except Exception as e:
        return PortCheckResult(
            port=port,
            state="error",
            service_hint=hint,
            observation_detail=f"Socket error: {e!s}",
        )


def run_port_checks(
    host: str,
    ports: list[int],
    timeout: float = 1.5,
    max_workers: int = 5
) -> tuple[list[PortCheckResult], list[Finding]]:
    """
    Execute bounded, concurrent TCP service checks against an authorized destination.
    Generates findings for open ports of interest (e.g. unencrypted Telnet/FTP or database exposure).
    """
    results: list[PortCheckResult] = []
    findings: list[Finding] = []

    # Bounded concurrency to maintain safe defensive footprint
    workers = min(len(ports), max_workers)

    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = {executor.submit(check_single_port, host, p, timeout): p for p in ports}
        for future in as_completed(futures):
            results.append(future.result())

    results.sort(key=lambda r: r.port)

    # Evaluate risk of observed open ports
    for res in results:
        if res.state == "open":
            if res.port == 23:
                findings.append(
                    Finding(
                        id="PORT-TELNET-OPEN",
                        title="Unencrypted Telnet Service Exposed (Port 23)",
                        category="Network / Insecure Protocol",
                        severity=Severity.HIGH,
                        asset=f"{host}:23",
                        evidence="TCP port 23 completed handshake. Telnet transmits authentication and data in cleartext.",
                        detection_method="Direct TCP Handshake Verification",
                        remediation="Disable the Telnet daemon and replace with SSHv2 for all remote administration.",
                        references=["https://datatracker.ietf.org/doc/html/rfc854"],
                    )
                )
            elif res.port == 21:
                findings.append(
                    Finding(
                        id="PORT-FTP-OPEN",
                        title="Unencrypted FTP Service Observed (Port 21)",
                        category="Network / Legacy Protocol",
                        severity=Severity.MEDIUM,
                        asset=f"{host}:21",
                        evidence="TCP port 21 is open. Standard FTP transmits credentials unencrypted.",
                        detection_method="Direct TCP Handshake Verification",
                        remediation="Migrate to SFTP (over SSH) or FTPS (FTP over TLS) and restrict access by IP.",
                        references=["https://datatracker.ietf.org/doc/html/rfc959"],
                    )
                )
            elif res.port in (3306, 5432):
                db_name = "MySQL" if res.port == 3306 else "PostgreSQL"
                findings.append(
                    Finding(
                        id=f"PORT-{db_name.upper()}-PUBLIC",
                        title=f"{db_name} Database Port ({res.port}) Exposed Publicly",
                        category="Network / Attack Surface Exposure",
                        severity=Severity.HIGH,
                        asset=f"{host}:{res.port}",
                        evidence=f"TCP port {res.port} ({db_name}) accepted connection from public network.",
                        detection_method="Direct TCP Handshake Verification",
                        remediation="Place database instances inside a private VPC subnet or behind firewall whitelists and VPNs.",
                        references=["https://cheatsheetseries.owasp.org/cheatsheets/Database_Security_Cheat_Sheet.html"],
                    )
                )
            elif res.port == 3389:
                findings.append(
                    Finding(
                        id="PORT-RDP-EXPOSED",
                        title="Remote Desktop Protocol (RDP / Port 3389) Exposed",
                        category="Network / Remote Access",
                        severity=Severity.MEDIUM,
                        asset=f"{host}:3389",
                        evidence="TCP port 3389 accepted connection. Exposed RDP endpoints are frequent brute-force targets.",
                        detection_method="Direct TCP Handshake Verification",
                        remediation="Require VPN or Zero-Trust gateway access for RDP; enforce Network Level Authentication (NLA).",
                        references=["https://www.cisa.gov/news-events/alerts/2018/03/27/russian-government-cyber-activity-targeting-energy-and-other-critical"],
                    )
                )
            else:
                findings.append(
                    Finding(
                        id=f"PORT-{res.port}-OPEN",
                        title=f"Port {res.port} Open ({res.service_hint})",
                        category="Network / Service Inventory",
                        severity=Severity.INFORMATIONAL,
                        asset=f"{host}:{res.port}",
                        evidence=f"TCP connection established in {res.latency_ms}ms.",
                        detection_method="Direct TCP Handshake Verification",
                        remediation="Confirm whether this port is required for external service operation; restrict if unnecessary.",
                        references=[],
                    )
                )

    return results, findings
