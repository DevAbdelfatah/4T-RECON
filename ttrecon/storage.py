"""
Module G: Local History and Change Detection using SQLite.
PROGRAMMER BY : ABDELFATTAH ABDELHAMED - DEBO

Persists scans, findings, and technical observations locally.
Provides automated diffing and change detection across time for target assets.
"""

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .models import Finding, ScanResult, Severity


class StorageError(Exception):
    pass


class ScanStorage:
    def __init__(self, db_path: str = "4trecon.db"):
        self.db_path = Path(db_path)
        self.init_db()

    def _get_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def init_db(self) -> None:
        """Create database tables if they do not exist."""
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(
                    """
                    CREATE TABLE IF NOT EXISTS scans (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        target TEXT NOT NULL,
                        scan_type TEXT NOT NULL,
                        started_at TEXT NOT NULL,
                        completed_at TEXT,
                        scanner_version TEXT NOT NULL,
                        programmer TEXT NOT NULL,
                        scope_profile TEXT NOT NULL,
                        resolved_ips TEXT,
                        dns_records TEXT,
                        tls_data TEXT,
                        http_data TEXT,
                        ports_data TEXT,
                        subdomains_data TEXT,
                        errors TEXT,
                        limitations TEXT
                    )
                    """
                )
                cursor.execute(
                    """
                    CREATE TABLE IF NOT EXISTS findings (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        scan_id INTEGER NOT NULL,
                        finding_id TEXT NOT NULL,
                        title TEXT NOT NULL,
                        category TEXT NOT NULL,
                        severity TEXT NOT NULL,
                        asset TEXT NOT NULL,
                        evidence TEXT NOT NULL,
                        detection_method TEXT NOT NULL,
                        remediation TEXT NOT NULL,
                        timestamp TEXT NOT NULL,
                        verification_status TEXT NOT NULL,
                        reference_links TEXT,
                        FOREIGN KEY (scan_id) REFERENCES scans (id) ON DELETE CASCADE
                    )
                    """
                )
                cursor.execute(
                    "CREATE INDEX IF NOT EXISTS idx_scans_target ON scans(target)"
                )
                cursor.execute(
                    "CREATE INDEX IF NOT EXISTS idx_findings_scan_id ON findings(scan_id)"
                )
                cursor.execute(
                    "CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity)"
                )
                conn.commit()
        except sqlite3.Error as e:
            raise StorageError(f"Database initialization error: {e}")

    def save_scan(self, result: ScanResult) -> int:
        """Persist a completed scan and its findings."""
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(
                    """
                    INSERT INTO scans (
                        target, scan_type, started_at, completed_at, scanner_version,
                        programmer, scope_profile, resolved_ips, dns_records,
                        tls_data, http_data, ports_data, subdomains_data, errors, limitations
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        result.target,
                        result.scan_type,
                        result.started_at,
                        result.completed_at or datetime.now(timezone.utc).isoformat(),
                        result.scanner_version,
                        result.programmer,
                        result.scope_profile,
                        json.dumps(result.resolved_ips),
                        json.dumps(result.dns_records),
                        json.dumps(result.tls_data) if result.tls_data else None,
                        json.dumps(result.http_data) if result.http_data else None,
                        json.dumps(result.ports_data),
                        json.dumps(result.subdomains_data),
                        json.dumps(result.errors),
                        json.dumps(result.limitations),
                    ),
                )
                scan_id = cursor.lastrowid
                result.scan_id = scan_id

                for f in result.findings:
                    cursor.execute(
                        """
                        INSERT INTO findings (
                            scan_id, finding_id, title, category, severity,
                            asset, evidence, detection_method, remediation,
                            timestamp, verification_status, reference_links
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            scan_id,
                            f.id,
                            f.title,
                            f.category,
                            f.severity.value if isinstance(f.severity, Severity) else str(f.severity),
                            f.asset,
                            f.evidence,
                            f.detection_method,
                            f.remediation,
                            f.timestamp,
                            f.verification_status,
                            json.dumps(f.references),
                        ),
                    )

                conn.commit()
                return scan_id
        except sqlite3.Error as e:
            raise StorageError(f"Failed to persist scan record: {e}")

    def get_scan(self, scan_id: int) -> ScanResult | None:
        """Retrieve a specific scan by ID with all findings."""
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute("SELECT * FROM scans WHERE id = ?", (scan_id,))
                row = cursor.fetchone()
                if not row:
                    return None

                cursor.execute("SELECT * FROM findings WHERE scan_id = ?", (scan_id,))
                finding_rows = cursor.fetchall()

                findings = []
                for f_row in finding_rows:
                    refs = json.loads(f_row["reference_links"]) if f_row["reference_links"] else []
                    findings.append(
                        Finding(
                            id=f_row["finding_id"],
                            title=f_row["title"],
                            category=f_row["category"],
                            severity=Severity(f_row["severity"]),
                            asset=f_row["asset"],
                            evidence=f_row["evidence"],
                            detection_method=f_row["detection_method"],
                            remediation=f_row["remediation"],
                            timestamp=f_row["timestamp"],
                            verification_status=f_row["verification_status"],
                            references=refs,
                        )
                    )

                return ScanResult(
                    scan_id=row["id"],
                    target=row["target"],
                    scan_type=row["scan_type"],
                    started_at=row["started_at"],
                    completed_at=row["completed_at"],
                    scanner_version=row["scanner_version"],
                    programmer=row["programmer"],
                    scope_profile=row["scope_profile"],
                    resolved_ips=json.loads(row["resolved_ips"] or "[]"),
                    dns_records=json.loads(row["dns_records"] or "[]"),
                    tls_data=json.loads(row["tls_data"]) if row["tls_data"] else None,
                    http_data=json.loads(row["http_data"]) if row["http_data"] else None,
                    ports_data=json.loads(row["ports_data"] or "[]"),
                    subdomains_data=json.loads(row["subdomains_data"] or "[]"),
                    findings=findings,
                    errors=json.loads(row["errors"] or "[]"),
                    limitations=json.loads(row["limitations"] or "[]"),
                )
        except sqlite3.Error as e:
            raise StorageError(f"Database read failure: {e}")

    def list_scans(self, target: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        """List historical scan records."""
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                if target:
                    cursor.execute(
                        """
                        SELECT s.id, s.target, s.scan_type, s.started_at, s.completed_at,
                               COUNT(f.id) as finding_count
                        FROM scans s
                        LEFT JOIN findings f ON s.id = f.scan_id
                        WHERE s.target = ?
                        GROUP BY s.id
                        ORDER BY s.id DESC
                        LIMIT ?
                        """,
                        (target, limit),
                    )
                else:
                    cursor.execute(
                        """
                        SELECT s.id, s.target, s.scan_type, s.started_at, s.completed_at,
                               COUNT(f.id) as finding_count
                        FROM scans s
                        LEFT JOIN findings f ON s.id = f.scan_id
                        GROUP BY s.id
                        ORDER BY s.id DESC
                        LIMIT ?
                        """,
                        (limit,),
                    )
                rows = cursor.fetchall()
                return [dict(row) for row in rows]
        except sqlite3.Error as e:
            raise StorageError(f"Failed to query scans: {e}")

    def list_findings(
        self, target: str | None = None, severity: str | None = None, limit: int = 100
    ) -> list[dict[str, Any]]:
        """Query findings with optional target and severity filters."""
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                query = """
                    SELECT f.*, s.target as scan_target, s.scan_type, s.completed_at as scan_date
                    FROM findings f
                    JOIN scans s ON f.scan_id = s.id
                    WHERE 1=1
                """
                params = []
                if target:
                    query += " AND s.target = ?"
                    params.append(target)
                if severity:
                    query += " AND f.severity = ?"
                    params.append(severity)
                query += " ORDER BY f.id DESC LIMIT ?"
                params.append(limit)

                cursor.execute(query, tuple(params))
                return [dict(row) for row in cursor.fetchall()]
        except sqlite3.Error as e:
            raise StorageError(f"Failed to list findings: {e}")

    def compare_scans(self, scan_id_1: int, scan_id_2: int) -> dict[str, Any]:
        """
        Compare two scans for the same target to detect:
        - Newly observed findings
        - Resolved findings (in older scan, absent in newer scan)
        - Unchanged findings
        - IP address changes
        - TLS certificate changes
        """
        scan1 = self.get_scan(scan_id_1)
        scan2 = self.get_scan(scan_id_2)

        if not scan1 or not scan2:
            raise StorageError(f"One or both scan IDs ({scan_id_1}, {scan_id_2}) could not be found.")

        # Ensure chronological order: scan1 = older, scan2 = newer
        if scan1.scan_id and scan2.scan_id and scan1.scan_id > scan2.scan_id:
            scan1, scan2 = scan2, scan1

        # Check if newer scan had fatal execution errors
        is_newer_inconclusive = bool(scan2.errors and not scan2.dns_records and not scan2.http_data)

        findings1_map = {(f.id, f.asset): f for f in scan1.findings}
        findings2_map = {(f.id, f.asset): f for f in scan2.findings}

        new_findings = [f for key, f in findings2_map.items() if key not in findings1_map]
        unchanged_findings = [f for key, f in findings2_map.items() if key in findings1_map]

        # Distinguish genuine resolution from inconclusive scan
        resolved_findings = []
        inconclusive_notes = []
        if is_newer_inconclusive:
            inconclusive_notes.append(
                f"Scan #{scan2.scan_id} experienced scanner errors. "
                "Findings are NOT marked as resolved because the scan was incomplete."
            )
        else:
            resolved_findings = [f for key, f in findings1_map.items() if key not in findings2_map]

        # IP changes
        ips1 = set(scan1.resolved_ips)
        ips2 = set(scan2.resolved_ips)
        ip_changes = {
            "added_ips": list(ips2 - ips1),
            "removed_ips": list(ips1 - ips2),
            "current_ips": list(ips2),
        }

        # TLS changes
        tls_changes = []
        if scan1.tls_data and scan2.tls_data:
            cert1_exp = scan1.tls_data.get("valid_until")
            cert2_exp = scan2.tls_data.get("valid_until")
            if cert1_exp != cert2_exp:
                tls_changes.append(
                    f"Certificate expiration updated from '{cert1_exp}' to '{cert2_exp}'"
                )
            proto1 = scan1.tls_data.get("negotiated_protocol")
            proto2 = scan2.tls_data.get("negotiated_protocol")
            if proto1 != proto2:
                tls_changes.append(f"Negotiated TLS protocol changed from '{proto1}' to '{proto2}'")

        return {
            "scan_older_id": scan1.scan_id,
            "scan_newer_id": scan2.scan_id,
            "target": scan2.target,
            "older_timestamp": scan1.completed_at,
            "newer_timestamp": scan2.completed_at,
            "new_findings": [f.to_dict() for f in new_findings],
            "resolved_findings": [f.to_dict() for f in resolved_findings],
            "unchanged_findings": [f.to_dict() for f in unchanged_findings],
            "ip_changes": ip_changes,
            "tls_changes": tls_changes,
            "inconclusive_notes": inconclusive_notes,
        }
