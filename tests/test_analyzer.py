"""
Unit Tests for Risk Analysis Engine.
PROGRAMMER BY : ABDELFATTAH ABDELHAMED - DEBO
"""

import unittest

from ttrecon.analyzer import (
    calculate_risk_score,
    deduplicate_findings,
    get_posture_label,
    sort_findings,
)
from ttrecon.models import Finding, Severity


class TestAnalyzer(unittest.TestCase):
    def test_sort_findings_by_severity(self):
        f_low = Finding("1", "Low Finding", "Cat", Severity.LOW, "asset", "ev", "det", "rem")
        f_crit = Finding("2", "Critical Finding", "Cat", Severity.CRITICAL, "asset", "ev", "det", "rem")
        f_med = Finding("3", "Medium Finding", "Cat", Severity.MEDIUM, "asset", "ev", "det", "rem")

        sorted_f = sort_findings([f_low, f_crit, f_med])
        self.assertEqual(sorted_f[0].severity, Severity.CRITICAL)
        self.assertEqual(sorted_f[1].severity, Severity.MEDIUM)
        self.assertEqual(sorted_f[2].severity, Severity.LOW)

    def test_risk_score_calculation(self):
        # Empty findings = 0.0 risk
        self.assertEqual(calculate_risk_score([]), 0.0)
        self.assertEqual(get_posture_label(0.0), "Excellent (No Anomalies Detected)")

        # Critical finding increases score
        f_crit = Finding("2", "Critical", "Cat", Severity.CRITICAL, "asset", "ev", "det", "rem")
        score = calculate_risk_score([f_crit])
        self.assertGreater(score, 30.0)

    def test_deduplicate_findings(self):
        f1 = Finding("ID-1", "T", "C", Severity.LOW, "host1", "e", "d", "r")
        f2 = Finding("ID-1", "T", "C", Severity.LOW, "host1", "e", "d", "r")
        f3 = Finding("ID-1", "T", "C", Severity.LOW, "host2", "e", "d", "r")

        deduped = deduplicate_findings([f1, f2, f3])
        self.assertEqual(len(deduped), 2)


if __name__ == "__main__":
    unittest.main()
