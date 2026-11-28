"""
Doctor Diagnostics Command for 4T-RECON.
PROGRAMMER BY : ABDELFATTAH ABDELHAMED - DEBO

Verifies local environment, Python runtime, standard library features,
database writability, and optional packages without touching external targets.
"""

import sqlite3
import sys
from pathlib import Path


def run_doctor() -> tuple[bool, list[dict[str, str]]]:
    checks = []
    overall_ok = True

    # 1. Python Version Check (requires >= 3.10)
    py_ver = sys.version_info
    py_str = f"{py_ver.major}.{py_ver.minor}.{py_ver.micro}"
    if py_ver >= (3, 10):
        checks.append({"name": "Python Runtime", "status": "PASS", "detail": f"Python {py_str} (>= 3.10 compatible)"})
    else:
        checks.append({"name": "Python Runtime", "status": "FAIL", "detail": f"Python {py_str} (< 3.10 is unsupported)"})
        overall_ok = False

    # 2. Critical Standard Library Modules
    stdlib_modules = ["ssl", "socket", "ipaddress", "sqlite3", "urllib.request", "dataclasses", "html", "json"]
    for mod in stdlib_modules:
        try:
            __import__(mod)
            checks.append({"name": f"Stdlib '{mod}'", "status": "PASS", "detail": "Available"})
        except ImportError as e:
            checks.append({"name": f"Stdlib '{mod}'", "status": "FAIL", "detail": str(e)})
            overall_ok = False

    # 3. Local SQLite Storage Writability
    test_db = Path("4trecon_doctor_test.db")
    try:
        conn = sqlite3.connect(test_db)
        cursor = conn.cursor()
        cursor.execute("CREATE TABLE _test (id INT)")
        cursor.execute("INSERT INTO _test VALUES (42)")
        conn.commit()
        conn.close()
        test_db.unlink(missing_ok=True)
        checks.append({"name": "SQLite Database Writability", "status": "PASS", "detail": "RW verified successfully"})
    except Exception as e:
        checks.append({"name": "SQLite Database Writability", "status": "FAIL", "detail": str(e)})
        overall_ok = False
        test_db.unlink(missing_ok=True)

    # 4. Optional Package Integrations
    optional_pkgs = [
        ("rich", "Enhanced terminal tables, colors, and progress spinners"),
        ("typer", "CLI command routing and options validation"),
        ("dns", "dnspython for advanced record types (CAA, SOA, MX)"),
        ("requests", "HTTP client library"),
    ]
    for pkg_name, purpose in optional_pkgs:
        try:
            __import__(pkg_name)
            checks.append({"name": f"Package '{pkg_name}'", "status": "PASS", "detail": f"Installed ({purpose})"})
        except ImportError:
            checks.append({"name": f"Package '{pkg_name}'", "status": "OPTIONAL", "detail": f"Not installed; built-in fallback active ({purpose})"})

    return overall_ok, checks
