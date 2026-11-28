"""
Module A: DNS Reconnaissance and Email Security Configuration Analyzer.
PROGRAMMER BY : ABDELFATTAH ABDELHAMED - DEBO
"""

import socket

from ..models import DnsRecord, Finding, Severity

# Standard query types
RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CAA", "SOA"]


def query_dns_records(domain: str, timeout: float = 5.0) -> tuple[list[DnsRecord], list[str]]:
    """
    Perform DNS queries for A, AAAA, MX, NS, TXT, CAA, SOA.
    Distinguishes missing records (NXDOMAIN or NoAnswer) from lookup failures or timeouts.
    """
    records: list[DnsRecord] = []
    errors: list[str] = []

    try:
        import dns.exception
        import dns.resolver

        resolver = dns.resolver.Resolver()
        resolver.lifetime = timeout
        resolver.timeout = timeout

        for rtype in RECORD_TYPES:
            try:
                answers = resolver.resolve(domain, rtype)
                for rdata in answers:
                    records.append(
                        DnsRecord(
                            record_type=rtype,
                            value=str(rdata),
                            ttl=answers.ttl,
                            status="present",
                        )
                    )
            except dns.resolver.NoAnswer:
                records.append(
                    DnsRecord(
                        record_type=rtype,
                        value="No record published",
                        status="missing",
                    )
                )
            except dns.resolver.NXDOMAIN:
                records.append(
                    DnsRecord(
                        record_type=rtype,
                        value="Domain does not exist (NXDOMAIN)",
                        status="nxdomain",
                    )
                )
                errors.append(f"Domain '{domain}' does not exist (NXDOMAIN).")
                break
            except dns.exception.Timeout:
                records.append(
                    DnsRecord(
                        record_type=rtype,
                        value="Query timed out",
                        status="timeout",
                    )
                )
                errors.append(f"DNS query for {rtype} record timed out after {timeout}s.")
            except Exception as e:
                records.append(
                    DnsRecord(
                        record_type=rtype,
                        value=f"Lookup error: {e!s}",
                        status="query_error",
                    )
                )
                errors.append(f"DNS lookup error on {rtype}: {e!s}")

        # Also query DMARC record at _dmarc.<domain>
        dmarc_domain = f"_dmarc.{domain}"
        try:
            dmarc_answers = resolver.resolve(dmarc_domain, "TXT")
            for rdata in dmarc_answers:
                val = str(rdata).strip('"')
                if "v=DMARC1" in val:
                    records.append(
                        DnsRecord(
                            record_type="DMARC",
                            value=val,
                            ttl=dmarc_answers.ttl,
                            status="present",
                        )
                    )
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            records.append(
                DnsRecord(
                    record_type="DMARC",
                    value="No DMARC record found at _dmarc." + domain,
                    status="missing",
                )
            )
        except Exception as e:
            records.append(
                DnsRecord(
                    record_type="DMARC",
                    value=f"Query error: {e!s}",
                    status="query_error",
                )
            )

    except ImportError:
        # Graceful fallback to socket library if dnspython is not installed
        errors.append("dnspython not installed. Basic standard library DNS fallback utilized.")
        try:
            addr_info = socket.getaddrinfo(domain, None)
            seen_ips = set()
            for item in addr_info:
                ip = item[4][0]
                if ip not in seen_ips:
                    seen_ips.add(ip)
                    rtype = "AAAA" if ":" in ip else "A"
                    records.append(DnsRecord(record_type=rtype, value=ip, status="present"))
        except Exception as e:
            errors.append(f"Standard library resolution failed: {e}")

    return records, errors


def analyze_dns_findings(domain: str, records: list[DnsRecord]) -> list[Finding]:
    """
    Evaluate DNS observations against defensive best practices.
    Email security (SPF, DMARC), CAA, and DNS resilience.
    """
    findings: list[Finding] = []

    txt_records = [r.value.strip('"') for r in records if r.record_type == "TXT" and r.status == "present"]
    caa_records = [r for r in records if r.record_type == "CAA" and r.status == "present"]
    dmarc_record = next((r for r in records if r.record_type == "DMARC" and r.status == "present"), None)

    # 1. SPF Inspection
    spf_records = [t for t in txt_records if t.startswith("v=spf1")]
    if not spf_records:
        findings.append(
            Finding(
                id="DNS-SPF-MISSING",
                title="Missing Sender Policy Framework (SPF) Record",
                category="DNS / Email Security",
                severity=Severity.MEDIUM,
                asset=domain,
                evidence=f"No TXT record starting with 'v=spf1' was detected among {len(txt_records)} TXT records.",
                detection_method="DNS TXT Query Analysis",
                remediation=(
                    "Publish a valid SPF record (e.g., 'v=spf1 include:_spf.example.com -all') "
                    "specifying authorized mail senders and a hard-fail or soft-fail policy."
                ),
                references=["https://datatracker.ietf.org/doc/html/rfc7208"],
            )
        )
    elif len(spf_records) > 1:
        findings.append(
            Finding(
                id="DNS-SPF-MULTIPLE",
                title="Multiple Conflicting SPF Records Detected",
                category="DNS / Email Security",
                severity=Severity.HIGH,
                asset=domain,
                evidence=f"Found {len(spf_records)} SPF records: {', '.join(spf_records)}",
                detection_method="DNS TXT Query Analysis",
                remediation=(
                    "RFC 7208 Section 3.2 specifies that a domain MUST NOT publish multiple SPF records. "
                    "Consolidate all mechanisms into a single SPF record."
                ),
                references=["https://datatracker.ietf.org/doc/html/rfc7208#section-3.2"],
            )
        )
    else:
        spf_val = spf_records[0]
        if "+all" in spf_val:
            findings.append(
                Finding(
                    id="DNS-SPF-PERMISSIVE-PLUS-ALL",
                    title="Dangerously Permissive SPF (+all) Mechanism",
                    category="DNS / Email Security",
                    severity=Severity.HIGH,
                    asset=domain,
                    evidence=f"SPF record '{spf_val}' includes '+all', authorizing any IP to spoof email for this domain.",
                    detection_method="SPF Policy Syntax Parsing",
                    remediation="Change '+all' to '~all' (SoftFail) or '-all' (HardFail) to restrict spoofing.",
                    references=["https://datatracker.ietf.org/doc/html/rfc7208"],
                )
            )
        elif "?all" in spf_val:
            findings.append(
                Finding(
                    id="DNS-SPF-NEUTRAL",
                    title="Neutral SPF Policy (?all) Offers Weak Protection",
                    category="DNS / Email Security",
                    severity=Severity.LOW,
                    asset=domain,
                    evidence=f"SPF record '{spf_val}' ends with '?all' (Neutral policy).",
                    detection_method="SPF Policy Syntax Parsing",
                    remediation="Transition SPF from '?all' to '~all' or '-all' once legitimate senders are cataloged.",
                    references=["https://datatracker.ietf.org/doc/html/rfc7208"],
                )
            )

    # 2. DMARC Inspection
    if not dmarc_record:
        findings.append(
            Finding(
                id="DNS-DMARC-MISSING",
                title="Missing DMARC Policy Record",
                category="DNS / Email Security",
                severity=Severity.MEDIUM,
                asset=f"_dmarc.{domain}",
                evidence=f"No TXT record found at _dmarc.{domain}.",
                detection_method="DNS DMARC Subdomain Query",
                remediation=(
                    "Implement a DMARC policy by creating a TXT record at '_dmarc." + domain + "' "
                    "with initial monitoring (p=none) and aggregate reporting (rua=mailto:dmarc@" + domain + ")."
                ),
                references=["https://datatracker.ietf.org/doc/html/rfc7489"],
            )
        )
    else:
        dmarc_val = dmarc_record.value
        if "p=none" in dmarc_val:
            findings.append(
                Finding(
                    id="DNS-DMARC-P-NONE",
                    title="DMARC Policy in Monitoring Mode (p=none)",
                    category="DNS / Email Security",
                    severity=Severity.LOW,
                    asset=f"_dmarc.{domain}",
                    evidence=f"DMARC policy is currently set to monitoring only: '{dmarc_val}'.",
                    detection_method="DMARC Policy Syntax Parsing",
                    remediation="Progress policy from 'p=none' to 'p=quarantine' and ultimately 'p=reject' to stop spoofed email.",
                    references=["https://datatracker.ietf.org/doc/html/rfc7489"],
                )
            )

    # DKIM Notice: Never claim DKIM is properly configured or missing without known selector
    findings.append(
        Finding(
            id="DNS-DKIM-SELECTOR-NOTE",
            title="DKIM Requires Selector Information for Direct Verification",
            category="DNS / Email Security",
            severity=Severity.INFORMATIONAL,
            asset=domain,
            evidence="DKIM records are published at '<selector>._domainkey.<domain>'. Without a known selector from email headers, DKIM cannot be evaluated.",
            detection_method="Defensive Protocol Scope Boundary",
            remediation="Ensure your email provider's published DKIM selector keys match public DNS entries.",
            references=["https://datatracker.ietf.org/doc/html/rfc6376"],
        )
    )

    # 3. CAA Record Inspection
    if not caa_records:
        findings.append(
            Finding(
                id="DNS-CAA-MISSING",
                title="Missing Certification Authority Authorization (CAA) Record",
                category="DNS / Public Key Infrastructure",
                severity=Severity.LOW,
                asset=domain,
                evidence=f"No CAA records were published for '{domain}'.",
                detection_method="DNS CAA Query Analysis",
                remediation=(
                    "Publish a CAA record to specify which Certificate Authorities (e.g., 'letsencrypt.org', 'digicert.com') "
                    "are permitted to issue certificates for your domain."
                ),
                references=["https://datatracker.ietf.org/doc/html/rfc8659"],
            )
        )

    return findings


def run_dns_recon(domain: str, timeout: float = 5.0) -> tuple[list[DnsRecord], list[Finding], list[str]]:
    """Execute complete DNS reconnaissance and risk assessment."""
    records, errors = query_dns_records(domain, timeout=timeout)
    findings = analyze_dns_findings(domain, records)
    return records, findings, errors
