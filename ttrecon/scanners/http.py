"""
Module C: HTTP Security Configuration Audit.
PROGRAMMER BY : ABDELFATTAH ABDELHAMED - DEBO

Inspects HTTP response headers, cookie flags, and transport policies.
Enforces bounded timeouts and response limits.
Never performs website crawling, form submissions, or invasive state changes.
Missing headers are evaluated with accurate contextual risk rather than inflated severity.
"""

import socket
import urllib.error
import urllib.request

from ..models import Finding, HttpAudit, Severity

# Key defensive security headers to audit
SECURITY_HEADERS = {
    "Strict-Transport-Security": {
        "severity": Severity.MEDIUM,
        "title": "Missing HTTP Strict Transport Security (HSTS)",
        "remediation": "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains; preload' to prevent protocol downgrade attacks.",
        "ref": "https://datatracker.ietf.org/doc/html/rfc6797",
    },
    "Content-Security-Policy": {
        "severity": Severity.LOW,
        "title": "Missing Content-Security-Policy (CSP)",
        "remediation": "Deploy a Content-Security-Policy header to restrict content origins and mitigate Cross-Site Scripting (XSS) risks.",
        "ref": "https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP",
    },
    "X-Content-Type-Options": {
        "severity": Severity.LOW,
        "title": "Missing X-Content-Type-Options Header",
        "remediation": "Set 'X-Content-Type-Options: nosniff' to instruct browsers not to override the declared MIME type.",
        "ref": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options",
    },
    "X-Frame-Options": {
        "severity": Severity.LOW,
        "title": "Missing X-Frame-Options or frame-ancestors CSP",
        "remediation": "Set 'X-Frame-Options: DENY' or use CSP 'frame-ancestors' directive to defend against Clickjacking.",
        "ref": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options",
    },
    "Referrer-Policy": {
        "severity": Severity.INFORMATIONAL,
        "title": "Missing Referrer-Policy Header",
        "remediation": "Configure 'Referrer-Policy: strict-origin-when-cross-origin' or 'no-referrer' to limit URL leakage in Referer headers.",
        "ref": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy",
    },
    "Permissions-Policy": {
        "severity": Severity.INFORMATIONAL,
        "title": "Missing Permissions-Policy (Feature Policy)",
        "remediation": "Define 'Permissions-Policy' to restrict browser device APIs (camera, microphone, geolocation) to authorized origins.",
        "ref": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Permissions-Policy",
    },
}


def run_http_audit(
    target: str,
    timeout: float = 6.0,
    max_redirects: int = 5
) -> tuple[HttpAudit, list[Finding]]:
    """
    Perform a bounded defensive inspection of HTTP/HTTPS response headers and policies.
    """
    findings: list[Finding] = []
    base_url = target if target.startswith("http") else f"https://{target}"
    audit = HttpAudit(target_url=base_url)

    req = urllib.request.Request(
        base_url,
        headers={
            "User-Agent": "4T-RECON/1.0.0 (+Defensive Security Audit by ABDELFATTAH ABDELHAMED - DEBO)",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Encoding": "identity",
        },
        method="GET"
    )

    try:
        # Create opener with redirect handling
        handler = urllib.request.HTTPRedirectHandler()
        opener = urllib.request.build_opener(handler)

        with opener.open(req, timeout=timeout) as response:
            audit.status_code = response.status
            audit.final_url = response.url
            audit.https_enforced = audit.final_url.startswith("https://")

            # Extract headers (case-insensitive mapping)
            headers_dict = {}
            for k, v in response.headers.items():
                headers_dict[k] = v
            audit.headers = headers_dict

            # Inspect Server and technology headers
            server_hdr = response.headers.get("Server")
            x_powered_by = response.headers.get("X-Powered-By")
            if server_hdr:
                audit.server_header = server_hdr
                findings.append(
                    Finding(
                        id="HTTP-SERVER-DISCLOSURE",
                        title=f"Server Banner Information Disclosure ({server_hdr})",
                        category="HTTP / Information Disclosure",
                        severity=Severity.INFORMATIONAL,
                        asset=base_url,
                        evidence=f"Server header responded with '{server_hdr}'.",
                        detection_method="HTTP Response Header Inspection",
                        remediation="Configure the web server or reverse proxy to suppress or generalize the Server header banner.",
                        references=["https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html"],
                    )
                )

            if x_powered_by:
                findings.append(
                    Finding(
                        id="HTTP-POWERED-BY-DISCLOSURE",
                        title=f"Technology Stack Disclosure via X-Powered-By ({x_powered_by})",
                        category="HTTP / Information Disclosure",
                        severity=Severity.INFORMATIONAL,
                        asset=base_url,
                        evidence=f"X-Powered-By header disclosed: '{x_powered_by}'.",
                        detection_method="HTTP Response Header Inspection",
                        remediation="Disable X-Powered-By headers in framework configuration (e.g. app.disable('x-powered-by') in Express).",
                        references=["https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html"],
                    )
                )

            # Inspect Security Headers
            for header_name, meta in SECURITY_HEADERS.items():
                header_val = _find_header_case_insensitive(headers_dict, header_name)
                if header_val:
                    audit.security_headers_present.append(f"{header_name}: {header_val}")
                    # Specific check for HSTS max-age
                    if header_name == "Strict-Transport-Security" and "max-age" in header_val.lower():
                        # Validate if max-age is adequate
                        try:
                            parts = header_val.lower().split(";")
                            for p in parts:
                                p = p.strip()
                                if p.startswith("max-age="):
                                    age = int(p.split("=")[1])
                                    if age < 15552000:  # < 180 days
                                        findings.append(
                                            Finding(
                                                id="HTTP-HSTS-SHORT-MAX-AGE",
                                                title="HSTS Max-Age Duration Is Low",
                                                category="HTTP / Transport Security",
                                                severity=Severity.LOW,
                                                asset=base_url,
                                                evidence=f"HSTS header specifies max-age={age} (recommended minimum is 31536000).",
                                                detection_method="HSTS Directive Parsing",
                                                remediation="Increase HSTS max-age to 31536000 (1 year) once rollout is tested.",
                                                references=["https://datatracker.ietf.org/doc/html/rfc6797"],
                                            )
                                        )
                        except Exception:
                            pass
                else:
                    audit.security_headers_missing.append(header_name)
                    findings.append(
                        Finding(
                            id=f"HTTP-{header_name.upper().replace('-', '_')}-MISSING",
                            title=meta["title"],
                            category="HTTP / Security Headers",
                            severity=meta["severity"],
                            asset=base_url,
                            evidence=f"Header '{header_name}' was not present in the HTTP response.",
                            detection_method="HTTP Header Audit",
                            remediation=meta["remediation"],
                            references=[meta["ref"]],
                        )
                    )

            # Inspect Set-Cookie flags
            cookie_headers = response.headers.get_all("Set-Cookie") or []
            for cookie in cookie_headers:
                cookie_lower = cookie.lower()
                name = cookie.split("=")[0].strip()
                if "secure" not in cookie_lower:
                    audit.cookie_issues.append(f"Cookie '{name}' lacks Secure flag")
                    findings.append(
                        Finding(
                            id="HTTP-COOKIE-MISSING-SECURE",
                            title=f"Cookie '{name}' Missing Secure Flag",
                            category="HTTP / Session Security",
                            severity=Severity.LOW,
                            asset=base_url,
                            evidence=f"Set-Cookie: {cookie}",
                            detection_method="HTTP Cookie Attribute Parsing",
                            remediation="Set the 'Secure' attribute on sensitive cookies to ensure transmission only via HTTPS.",
                            references=["https://datatracker.ietf.org/doc/html/rfc6265#section-5.2.5"],
                        )
                    )
                if "httponly" not in cookie_lower:
                    audit.cookie_issues.append(f"Cookie '{name}' lacks HttpOnly flag")
                    findings.append(
                        Finding(
                            id="HTTP-COOKIE-MISSING-HTTPONLY",
                            title=f"Cookie '{name}' Missing HttpOnly Flag",
                            category="HTTP / Session Security",
                            severity=Severity.LOW,
                            asset=base_url,
                            evidence=f"Set-Cookie: {cookie}",
                            detection_method="HTTP Cookie Attribute Parsing",
                            remediation="Set the 'HttpOnly' attribute to prevent cookie access via JavaScript document.cookie.",
                            references=["https://datatracker.ietf.org/doc/html/rfc6265#section-5.2.6"],
                        )
                    )

    except urllib.error.HTTPError as e:
        audit.status_code = e.code
        audit.errors.append(f"HTTP response returned error status: {e.code} {e.reason}")
    except (urllib.error.URLError, TimeoutError, socket.timeout) as e:
        audit.errors.append(f"HTTP connection to '{base_url}' failed or timed out: {e!s}")
    except Exception as e:
        audit.errors.append(f"Unexpected HTTP audit error: {e!s}")

    return audit, findings


def _find_header_case_insensitive(headers: dict[str, str], target: str) -> str | None:
    target_lower = target.lower()
    for k, v in headers.items():
        if k.lower() == target_lower:
            return v
    return None
