"""
HTML Report Generator for 4T-RECON.
PROGRAMMER BY : ABDELFATTAH ABDELHAMED - DEBO

Produces self-contained, responsive, offline-ready security assessment reports.
Strictly escapes untrusted input to defend against stored XSS in report viewers.
Includes executive summary, severity matrix, technical evidence, and remediations.
"""

import html
from pathlib import Path

from ..analyzer import (
    calculate_risk_score,
    count_findings_by_severity,
    get_posture_label,
    sort_findings,
)
from ..models import ScanResult, Severity


def escape_txt(val: str | None) -> str:
    if val is None:
        return ""
    return html.escape(str(val))


def generate_html_report(scan: ScanResult, output_path: str | None = None) -> str:
    """
    Generate an HTML report document for a ScanResult.
    """
    sorted_findings = sort_findings(scan.findings)
    counts = count_findings_by_severity(scan.findings)
    risk_score = calculate_risk_score(scan.findings)
    posture = get_posture_label(risk_score)

    # Color mapping for severities
    badge_colors = {
        "Critical": "background:#ef4444; color:#ffffff;",
        "High": "background:#f97316; color:#ffffff;",
        "Medium": "background:#eab308; color:#0f172a;",
        "Low": "background:#3b82f6; color:#ffffff;",
        "Informational": "background:#64748b; color:#ffffff;",
    }

    # Render finding cards
    findings_html_cards = []
    if not sorted_findings:
        findings_html_cards.append(
            """
            <div style="background:#1e293b; padding:24px; border-radius:8px; border:1px solid #334155; text-align:center;">
                <p style="color:#10b981; font-weight:600; font-size:16px; margin:0;">
                    OK No security risks or anomalies observed for this target asset.
                </p>
            </div>
            """
        )
    else:
        for idx, f in enumerate(sorted_findings, start=1):
            sev_val = f.severity.value if isinstance(f.severity, Severity) else str(f.severity)
            badge_style = badge_colors.get(sev_val, "background:#64748b; color:#fff;")
            ref_links = ""
            if f.references:
                ref_items = "".join(
                    f'<li><a href="{escape_txt(r)}" target="_blank" rel="noopener noreferrer" style="color:#38bdf8;">{escape_txt(r)}</a></li>'
                    for r in f.references
                )
                ref_links = f"""
                <div style="margin-top:10px;">
                    <strong style="color:#94a3b8; font-size:12px; text-transform:uppercase;">References:</strong>
                    <ul style="margin:4px 0 0 18px; padding:0; font-size:13px;">{ref_items}</ul>
                </div>
                """

            card = f"""
            <div style="background:#1e293b; border-radius:8px; border:1px solid #334155; padding:20px; margin-bottom:16px;">
                <div style="display:flex; justify-content:space-between; align-items:flex-start; flex-wrap:wrap; gap:10px;">
                    <div style="display:flex; align-items:center; gap:10px;">
                        <span style="display:inline-block; padding:4px 10px; border-radius:4px; font-weight:700; font-size:12px; {badge_style}">
                            {escape_txt(sev_val.upper())}
                        </span>
                        <h3 style="margin:0; font-size:17px; color:#f8fafc;">#{idx}. {escape_txt(f.title)}</h3>
                    </div>
                    <span style="font-family:monospace; font-size:12px; color:#94a3b8; background:#0f172a; padding:3px 8px; border-radius:4px; border:1px solid #334155;">
                        ID: {escape_txt(f.id)}
                    </span>
                </div>

                <div style="display:grid; grid-template-columns:repeat(auto-fit, minmax(220px, 1fr)); gap:12px; margin:16px 0; font-size:13px; color:#cbd5e1; background:#0f172a; padding:12px; border-radius:6px;">
                    <div><strong style="color:#64748b;">Target Asset:</strong> <code style="color:#38bdf8;">{escape_txt(f.asset)}</code></div>
                    <div><strong style="color:#64748b;">Category:</strong> {escape_txt(f.category)}</div>
                    <div><strong style="color:#64748b;">Detection:</strong> {escape_txt(f.detection_method)}</div>
                    <div><strong style="color:#64748b;">Status:</strong> {escape_txt(f.verification_status)}</div>
                </div>

                <div style="margin-top:12px;">
                    <h4 style="margin:0 0 6px 0; font-size:13px; color:#94a3b8; text-transform:uppercase; letter-spacing:0.5px;">Technical Evidence:</h4>
                    <pre style="background:#090d16; color:#a5f3fc; padding:12px; border-radius:6px; font-family:Consolas, monospace; font-size:13px; overflow-x:auto; margin:0; border:1px solid #1e293b; white-space:pre-wrap;">{escape_txt(f.evidence)}</pre>
                </div>

                <div style="margin-top:14px; background:rgba(30, 58, 138, 0.25); border-left:4px solid #38bdf8; padding:12px 16px; border-radius:0 6px 6px 0;">
                    <h4 style="margin:0 0 4px 0; font-size:13px; color:#38bdf8; text-transform:uppercase; letter-spacing:0.5px;">Remediation Recommendation:</h4>
                    <p style="margin:0; font-size:13px; color:#e2e8f0; line-height:1.5;">{escape_txt(f.remediation)}</p>
                </div>
                {ref_links}
            </div>
            """
            findings_html_cards.append(card)

    rendered_cards = "\n".join(findings_html_cards)

    # Render Errors & Limitations section
    errors_html = ""
    if scan.errors or scan.limitations:
        err_items = "".join(f"<li>{escape_txt(e)}</li>" for e in scan.errors)
        limit_items = "".join(f"<li>{escape_txt(lim)}</li>" for lim in scan.limitations)
        errors_html = f"""
        <div style="background:#1e293b; border-radius:8px; border:1px solid #475569; padding:20px; margin-top:24px;">
            <h3 style="margin-top:0; color:#fbbf24; font-size:16px;">Assessment Scope Limitations & Observation Notes</h3>
            {"<ul style='color:#f87171; font-size:13px; margin:4px 0 12px 20px;'>" + err_items + "</ul>" if err_items else ""}
            {"<ul style='color:#94a3b8; font-size:13px; margin:4px 0 0 20px;'>" + limit_items + "</ul>" if limit_items else ""}
        </div>
        """

    full_html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>4T-RECON Security Report — {escape_txt(scan.target)}</title>
    <style>
        body {{
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
            background-color: #0b1120;
            color: #f1f5f9;
            margin: 0;
            padding: 32px 16px;
            line-height: 1.5;
        }}
        .container {{
            max-width: 1040px;
            margin: 0 auto;
        }}
        .header {{
            background: linear-gradient(135deg, #0f172a 0%, #1e293b 100%);
            border: 1px solid #334155;
            border-radius: 12px;
            padding: 28px;
            margin-bottom: 24px;
            box-shadow: 0 10px 25px -5px rgba(0, 0, 0, 0.5);
        }}
        .attribution-banner {{
            display: inline-block;
            background: #1e3a8a;
            color: #fbbf24;
            font-weight: 700;
            font-size: 13px;
            letter-spacing: 0.8px;
            padding: 6px 14px;
            border-radius: 6px;
            margin-top: 14px;
            border: 1px solid #3b82f6;
        }}
        .stat-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
            gap: 12px;
            margin: 20px 0;
        }}
        .stat-card {{
            background: #0f172a;
            border: 1px solid #1e293b;
            border-radius: 8px;
            padding: 14px;
            text-align: center;
        }}
        .stat-num {{
            font-size: 26px;
            font-weight: 800;
            margin: 4px 0 0 0;
        }}
        .disclaimer {{
            background: #0f172a;
            border-left: 4px solid #64748b;
            padding: 14px;
            margin-top: 32px;
            border-radius: 0 8px 8px 0;
            font-size: 12px;
            color: #94a3b8;
        }}
    </style>
</head>
<body>
    <div class="container">
        <!-- Header -->
        <div class="header">
            <div style="display:flex; justify-content:space-between; align-items:flex-start; flex-wrap:wrap; gap:16px;">
                <div>
                    <h1 style="margin:0; font-size:26px; color:#38bdf8; display:flex; align-items:center; gap:8px;">
                        <span>4T-RECON</span>
                        <span style="font-size:14px; background:#334155; color:#cbd5e1; padding:2px 8px; border-radius:4px;">v{escape_txt(scan.scanner_version)}</span>
                    </h1>
                    <p style="margin:6px 0 0 0; color:#94a3b8; font-size:14px;">
                        Defensive Cybersecurity & Attack Surface Intelligence Report
                    </p>
                    <div class="attribution-banner">
                        * {escape_txt(scan.programmer)} *
                    </div>
                </div>
                <div style="text-align:right; font-size:13px; color:#cbd5e1;">
                    <div><strong>Target:</strong> <code style="color:#38bdf8; font-size:14px;">{escape_txt(scan.target)}</code></div>
                    <div><strong>Scan Profile:</strong> {escape_txt(scan.scope_profile)}</div>
                    <div><strong>Scan Date (UTC):</strong> {escape_txt(scan.completed_at or scan.started_at)}</div>
                    <div><strong>Scan ID:</strong> #{escape_txt(str(scan.scan_id) if scan.scan_id else 'Direct')}</div>
                </div>
            </div>

            <!-- Executive Summary -->
            <div style="margin-top:24px; padding-top:20px; border-top:1px solid #334155;">
                <h2 style="font-size:18px; margin:0 0 12px 0; color:#f8fafc;">Executive Summary & Posture Rating</h2>
                <div style="display:flex; align-items:center; gap:16px; flex-wrap:wrap;">
                    <div style="background:#0f172a; border:1px solid #38bdf8; border-radius:8px; padding:12px 20px;">
                        <span style="font-size:12px; color:#94a3b8; text-transform:uppercase;">Defensive Posture</span>
                        <div style="font-size:18px; font-weight:700; color:#38bdf8;">{escape_txt(posture)}</div>
                    </div>
                    <div style="background:#0f172a; border:1px solid #334155; border-radius:8px; padding:12px 20px;">
                        <span style="font-size:12px; color:#94a3b8; text-transform:uppercase;">Calculated Risk Index</span>
                        <div style="font-size:18px; font-weight:700; color:#f8fafc;">{risk_score} / 100</div>
                    </div>
                </div>

                <!-- Stats Matrix -->
                <div class="stat-grid">
                    <div class="stat-card" style="border-top:3px solid #ef4444;">
                        <div style="color:#ef4444; font-size:12px; font-weight:700; text-transform:uppercase;">Critical</div>
                        <div class="stat-num" style="color:#ef4444;">{counts.get('Critical', 0)}</div>
                    </div>
                    <div class="stat-card" style="border-top:3px solid #f97316;">
                        <div style="color:#f97316; font-size:12px; font-weight:700; text-transform:uppercase;">High</div>
                        <div class="stat-num" style="color:#f97316;">{counts.get('High', 0)}</div>
                    </div>
                    <div class="stat-card" style="border-top:3px solid #eab308;">
                        <div style="color:#eab308; font-size:12px; font-weight:700; text-transform:uppercase;">Medium</div>
                        <div class="stat-num" style="color:#eab308;">{counts.get('Medium', 0)}</div>
                    </div>
                    <div class="stat-card" style="border-top:3px solid #3b82f6;">
                        <div style="color:#3b82f6; font-size:12px; font-weight:700; text-transform:uppercase;">Low</div>
                        <div class="stat-num" style="color:#3b82f6;">{counts.get('Low', 0)}</div>
                    </div>
                    <div class="stat-card" style="border-top:3px solid #64748b;">
                        <div style="color:#94a3b8; font-size:12px; font-weight:700; text-transform:uppercase;">Informational</div>
                        <div class="stat-num" style="color:#cbd5e1;">{counts.get('Informational', 0)}</div>
                    </div>
                </div>
            </div>
        </div>

        <!-- Findings Section -->
        <h2 style="font-size:20px; color:#f8fafc; margin-bottom:16px; border-left:4px solid #38bdf8; padding-left:12px;">
            Detailed Security Observations ({len(sorted_findings)})
        </h2>

        {rendered_cards}

        {errors_html}

        <!-- Disclaimer -->
        <div class="disclaimer">
            <strong>Defensive Assessment Disclaimer:</strong>
            This report represents a limited, non-invasive assessment of public DNS records, TLS certificates, and HTTP response headers
            conducted on behalf of the authorized operator. It cannot guarantee the absence of undetected vulnerabilities or misconfigurations.
            This tool does not conduct intrusive exploitation, denial-of-service, or state alterations.
            <div style="margin-top:8px; font-weight:600; color:#cbd5e1;">
                {escape_txt(scan.programmer)}
            </div>
        </div>
    </div>
</body>
</html>
"""

    if output_path:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        with open(out, "w", encoding="utf-8") as f:
            f.write(full_html)

    return full_html
