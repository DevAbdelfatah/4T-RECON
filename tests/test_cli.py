"""
Unit Tests for Command Line Interface Arguments and Exit Codes.
PROGRAMMER BY : ABDELFATTAH ABDELHAMED - DEBO
"""

import subprocess
import sys
import unittest


class TestCliInterface(unittest.TestCase):
    def test_cli_version_output(self):
        res = subprocess.run(
            [sys.executable, "-m", "ttrecon.cli", "--version"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0)
        self.assertIn("4T-RECON", res.stdout)
        self.assertIn("ABDELFATTAH ABDELHAMED - DEBO", res.stdout)

    def test_cli_about_output(self):
        res = subprocess.run(
            [sys.executable, "-m", "ttrecon.cli", "--about"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0)
        self.assertIn("ABDELFATTAH ABDELHAMED - DEBO", res.stdout)
        self.assertIn("DEFENSIVE SCOPE & CAPABILITIES", res.stdout)

    def test_cli_doctor_runs_cleanly(self):
        res = subprocess.run(
            [sys.executable, "-m", "ttrecon.cli", "doctor"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0)
        self.assertIn("Overall Doctor Status: HEALTHY", res.stdout)

    def test_cli_selftest_runs_cleanly(self):
        res = subprocess.run(
            [sys.executable, "-m", "ttrecon.cli", "self-test"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0)
        self.assertIn("Final Self-Test Result: ALL TESTS PASSED", res.stdout)

    def test_cli_requires_authorization(self):
        # Without authorization flag, recon must fail with exit code 2
        res = subprocess.run(
            [sys.executable, "-m", "ttrecon.cli", "recon", "example.com"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 2)
        self.assertIn("Authorization required", res.stderr)


if __name__ == "__main__":
    unittest.main()
