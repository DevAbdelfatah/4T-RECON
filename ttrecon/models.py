"""
Data Models and Structured Schemas for 4T-RECON.
PROGRAMMER BY : ABDELFATTAH ABDELHAMED - DEBO
"""

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class Severity(str, Enum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFORMATIONAL = "Informational"


@dataclass
class Finding:
    """
    Standardized, deterministic security observation or risk finding.
    Does NOT fabricate CVEs or CVSS scores without factual evidence.
    """
    id: str
    title: str
    category: str
    severity: Severity
    asset: str
    evidence: str
    detection_method: str
    remediation: str
    timestamp: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    verification_status: str = "Verified Observation"
    references: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        return data


@dataclass
class DnsRecord:
    record_type: str
    value: str
    ttl: int | None = None
    status: str = "present"  # present, missing, query_error, timeout


@dataclass
class TlsAssessment:
    target: str
    port: int
    connected: bool
    negotiated_protocol: str | None = None
    cipher_suite: str | None = None
    subject: dict[str, str] = field(default_factory=dict)
    issuer: dict[str, str] = field(default_factory=dict)
    valid_from: str | None = None
    valid_until: str | None = None
    days_until_expiration: int | None = None
    is_expired: bool = False
    is_self_signed: bool = False
    hostname_valid: bool = False
    trust_verified: bool = False
    errors: list[str] = field(default_factory=list)


@dataclass
class HttpAudit:
    target_url: str
    status_code: int | None = None
    final_url: str | None = None
    https_enforced: bool = False
    headers: dict[str, str] = field(default_factory=dict)
    security_headers_present: list[str] = field(default_factory=list)
    security_headers_missing: list[str] = field(default_factory=list)
    cookie_issues: list[str] = field(default_factory=list)
    server_header: str | None = None
    errors: list[str] = field(default_factory=list)


@dataclass
class PortCheckResult:
    port: int
    state: str  # "open", "closed", "filtered"
    service_hint: str
    latency_ms: float | None = None
    observation_detail: str = ""


@dataclass
class ScanResult:
    """
    Encapsulates a complete scan run for persistence, diffing, and reporting.
    """
    scan_id: int | None = None
    target: str = ""
    scan_type: str = "audit"  # recon, audit, subdomains, ports
    started_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    completed_at: str | None = None
    scanner_version: str = "1.0.0"
    programmer: str = "PROGRAMMER BY : ABDELFATTAH ABDELHAMED - DEBO"
    scope_profile: str = "Defensive Assessment (Authorized)"
    resolved_ips: list[str] = field(default_factory=list)
    dns_records: list[dict[str, Any]] = field(default_factory=list)
    tls_data: dict[str, Any] | None = None
    http_data: dict[str, Any] | None = None
    ports_data: list[dict[str, Any]] = field(default_factory=list)
    subdomains_data: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "scan_id": self.scan_id,
            "target": self.target,
            "scan_type": self.scan_type,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "scanner_version": self.scanner_version,
            "programmer": self.programmer,
            "scope_profile": self.scope_profile,
            "resolved_ips": self.resolved_ips,
            "dns_records": self.dns_records,
            "tls_data": self.tls_data,
            "http_data": self.http_data,
            "ports_data": self.ports_data,
            "subdomains_data": self.subdomains_data,
            "findings": [f.to_dict() for f in self.findings],
            "errors": self.errors,
            "limitations": self.limitations,
        }
