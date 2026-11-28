# Contributing to 4T-RECON

**PROGRAMMER BY : ABDELFATTAH ABDELHAMED - DEBO**

Thank you for contributing to 4T-RECON! We welcome defensive security enhancements, bug fixes, scanner precision improvements, and test coverage expansions.

## Guidelines
1. **Defensive Focus**: 4T-RECON will never incorporate offensive exploitation tools, password bruteforcing, or stealth evasion capabilities.
2. **Quality & Standards**: All code must conform to PEP 8, pass `ruff check`, and have unit tests in `tests/`.
3. **Deterministic Findings**: Scanners must produce structured, reproducible findings with evidence, severity ratings, and remediation steps. Never invent CVEs or CVSS ratings without verifiable data.
4. **Attribution**: Preserve the mandatory project attribution: `PROGRAMMER BY : ABDELFATTAH ABDELHAMED - DEBO`.

## Development Workflow
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e '.[dev]'
pytest
ruff check .
```
