"""
Unit Tests for SQLite Storage and Change Detection Diff Engine.
PROGRAMMER BY : ABDELFATTAH ABDELHAMED - DEBO
"""

import unittest
from pathlib import Path

from ttrecon.models import Finding, ScanResult, Severity
from ttrecon.storage import ScanStorage


class TestStorageAndDiff(unittest.TestCase):
    def setUp(self):
        self.db_path = "test_4trecon_storage.db"
        self.storage = ScanStorage(self.db_path)

    def tearDown(self):
        Path(self.db_path).unlink(missing_ok=True)

    def test_save_and_retrieve_scan(self):
        finding = Finding(
            id="TEST-FINDING-1",
            title="Insecure Transport",
            category="Transport",
            severity=Severity.HIGH,
            asset="test.local:443",
            evidence="TLSv1.0 active",
            detection_method="Direct TLS",
            remediation="Upgrade to TLS 1.3",
        )
        scan = ScanResult(
            target="test.local",
            scan_type="audit",
            resolved_ips=["1.2.3.4"],
            findings=[finding],
        )

        scan_id = self.storage.save_scan(scan)
        self.assertIsNotNone(scan_id)

        retrieved = self.storage.get_scan(scan_id)
        self.assertIsNotNone(retrieved)
        self.assertEqual(retrieved.target, "test.local")
        self.assertEqual(len(retrieved.findings), 1)
        self.assertEqual(retrieved.findings[0].id, "TEST-FINDING-1")

    def test_diff_engine_detects_new_and_resolved_findings(self):
        f_old = Finding(
            id="OLD-ISSUE",
            title="Old Issue",
            category="Test",
            severity=Severity.LOW,
            asset="test.local",
            evidence="Old evidence",
            detection_method="Test",
            remediation="Fix it",
        )
        f_common = Finding(
            id="COMMON-ISSUE",
            title="Common Issue",
            category="Test",
            severity=Severity.MEDIUM,
            asset="test.local",
            evidence="Ongoing evidence",
            detection_method="Test",
            remediation="Fix it",
        )
        f_new = Finding(
            id="NEW-ISSUE",
            title="New Issue",
            category="Test",
            severity=Severity.HIGH,
            asset="test.local",
            evidence="New evidence",
            detection_method="Test",
            remediation="Fix it",
        )

        scan1 = ScanResult(
            target="test.local",
            scan_type="audit",
            resolved_ips=["1.2.3.4"],
            findings=[f_old, f_common],
        )
        scan2 = ScanResult(
            target="test.local",
            scan_type="audit",
            resolved_ips=["1.2.3.4", "1.2.3.5"],
            findings=[f_common, f_new],
        )

        id1 = self.storage.save_scan(scan1)
        id2 = self.storage.save_scan(scan2)

        diff = self.storage.compare_scans(id1, id2)

        # Check newly observed finding
        new_ids = [f["id"] for f in diff["new_findings"]]
        self.assertIn("NEW-ISSUE", new_ids)
        self.assertEqual(len(diff["new_findings"]), 1)

        # Check resolved finding
        res_ids = [f["id"] for f in diff["resolved_findings"]]
        self.assertIn("OLD-ISSUE", res_ids)
        self.assertEqual(len(diff["resolved_findings"]), 1)

        # Check unchanged finding
        unc_ids = [f["id"] for f in diff["unchanged_findings"]]
        self.assertIn("COMMON-ISSUE", unc_ids)

        # Check IP changes
        self.assertIn("1.2.3.5", diff["ip_changes"]["added_ips"])


if __name__ == "__main__":
    unittest.main()
