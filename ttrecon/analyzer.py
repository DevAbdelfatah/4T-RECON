"""
Module F: Risk Analysis Engine.
PROGRAMMER BY : ABDELFATTAH ABDELHAMED - DEBO

Provides deterministic, reproducible risk classification and metrics computation.
Severity Levels: Critical, High, Medium, Low, Informational.
Never fabricates CVEs or inflates missing security headers to Critical severity.
"""


from .models import Finding, Severity

SEVERITY_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFORMATIONAL: 4,
}

SEVERITY_WEIGHTS = {
    Severity.CRITICAL: 10.0,
    Severity.HIGH: 6.0,
    Severity.MEDIUM: 3.0,
    Severity.LOW: 1.0,
    Severity.INFORMATIONAL: 0.0,
}


def sort_findings(findings: list[Finding]) -> list[Finding]:
    """Sort findings deterministically by severity hierarchy, then title."""
    return sorted(findings, key=lambda f: (SEVERITY_ORDER.get(f.severity, 99), f.title))


def count_findings_by_severity(findings: list[Finding]) -> dict[str, int]:
    """Return count distribution of findings across all severity bands."""
    counts = {
        Severity.CRITICAL.value: 0,
        Severity.HIGH.value: 0,
        Severity.MEDIUM.value: 0,
        Severity.LOW.value: 0,
        Severity.INFORMATIONAL.value: 0,
    }
    for f in findings:
        sev = f.severity.value if isinstance(f.severity, Severity) else str(f.severity)
        if sev in counts:
            counts[sev] += 1
    return counts


def calculate_risk_score(findings: list[Finding]) -> float:
    """
    Calculate an overall defensive posture risk score on a scale from 0.0 (clean) to 100.0 (high risk).
    """
    if not findings:
        return 0.0

    raw_sum = 0.0
    for f in findings:
        raw_sum += SEVERITY_WEIGHTS.get(f.severity, 0.0)

    # Normalize to 0-100 range using asymptotic curve
    score = (raw_sum / (raw_sum + 20.0)) * 100.0
    return round(score, 1)


def get_posture_label(risk_score: float) -> str:
    """Return human-readable defensive posture grade."""
    if risk_score >= 75.0:
        return "Poor (Action Required)"
    elif risk_score >= 50.0:
        return "Fair (Review Recommended)"
    elif risk_score >= 25.0:
        return "Moderate (Hardening Suggested)"
    elif risk_score > 0.0:
        return "Good (Minor Hardening Opportunities)"
    return "Excellent (No Anomalies Detected)"


def deduplicate_findings(findings: list[Finding]) -> list[Finding]:
    """Deduplicate findings based on ID and asset."""
    seen = set()
    deduped = []
    for f in findings:
        key = (f.id, f.asset)
        if key not in seen:
            seen.add(key)
            deduped.append(f)
    return deduped
