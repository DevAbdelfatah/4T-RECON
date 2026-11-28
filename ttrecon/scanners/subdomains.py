"""
Module D: Passive Subdomain Intelligence via Public Certificate Transparency.
PROGRAMMER BY : ABDELFATTAH ABDELHAMED - DEBO

Queries public Certificate Transparency (CT) logs via crt.sh without brute forcing.
Deduplicates and normalizes hostnames.
Explicitly clarifies that CT logs represent historical certificate issuances,
and does NOT claim discovered hostnames are actively responding without verification.
Handles timeouts, HTTP 429 rate limits, and service outages gracefully.
"""

import json
import urllib.error
import urllib.parse
import urllib.request

from ..models import Finding, Severity
from ..safety import DOMAIN_REGEX


def run_subdomain_discovery(
    domain: str,
    timeout: float = 8.0,
    max_results: int = 100,
    verify_live_dns: bool = False
) -> tuple[list[str], list[Finding], list[str]]:
    """
    Perform passive subdomain intelligence query against public Certificate Transparency logs.
    """
    discovered_subdomains: list[str] = []
    findings: list[Finding] = []
    errors: list[str] = []

    # Source identifier
    source_name = "crt.sh (Certificate Transparency Log Indexer)"
    query_url = f"https://crt.sh/?q=%25.{urllib.parse.quote(domain)}&output=json"

    req = urllib.request.Request(
        query_url,
        headers={
            "User-Agent": "4T-RECON/1.0.0 (+Defensive Passive CT Intelligence by ABDELFATTAH ABDELHAMED - DEBO)",
            "Accept": "application/json",
        }
    )

    try:
        with urllib.request.urlopen(req, timeout=timeout) as response:
            if response.status == 200:
                # Read with bound (max 2MB)
                raw_bytes = response.read(2 * 1024 * 1024)
                data = json.loads(raw_bytes.decode("utf-8", errors="replace"))

                seen = set()
                domain_clean = domain.lower().strip()

                for entry in data:
                    name_value = entry.get("name_value", "")
                    # crt.sh may return multiple lines per entry
                    for raw_name in name_value.split("\n"):
                        clean_name = raw_name.strip().lower()
                        # Strip wildcards (*.example.com -> example.com)
                        clean_name = clean_name.removeprefix("*.")
                        clean_name = clean_name.rstrip(".")

                        if not clean_name:
                            continue

                        # Ensure it is a valid domain and ends with target domain
                        if clean_name.endswith(f".{domain_clean}") or clean_name == domain_clean:
                            if DOMAIN_REGEX.match(clean_name) and clean_name not in seen:
                                seen.add(clean_name)
                                discovered_subdomains.append(clean_name)
                                if len(discovered_subdomains) >= max_results:
                                    break
                    if len(discovered_subdomains) >= max_results:
                        break

                discovered_subdomains.sort()

                findings.append(
                    Finding(
                        id="CT-SUBDOMAINS-DISCOVERED",
                        title=f"Passive Subdomain Intelligence ({len(discovered_subdomains)} Unique Hostnames)",
                        category="Passive Intelligence / Attack Surface",
                        severity=Severity.INFORMATIONAL,
                        asset=domain,
                        evidence=(
                            f"Retrieved {len(discovered_subdomains)} historical certificate hostnames from {source_name}. "
                            f"Sample: {', '.join(discovered_subdomains[:5])}"
                        ),
                        detection_method=f"Passive CT Query via {source_name}",
                        remediation=(
                            "Review all discovered subdomains to ensure dormant, unmonitored, or orphaned "
                            "DNS records are decommissioned to prevent subdomain takeover."
                        ),
                        references=["https://certificate.transparency.dev/"],
                    )
                )

    except urllib.error.HTTPError as e:
        if e.code == 429:
            err = f"{source_name} returned HTTP 429 (Rate Limit). Try again shortly."
        elif e.code == 503:
            err = f"{source_name} is temporarily overloaded (HTTP 503 Service Unavailable)."
        else:
            err = f"{source_name} returned HTTP {e.code}: {e.reason}"
        errors.append(err)
    except (urllib.error.URLError, TimeoutError) as e:
        errors.append(f"Passive CT discovery service unreachable ({e!s}). Scanner continues safely.")
    except Exception as e:
        errors.append(f"Error parsing passive CT results: {e!s}")

    return discovered_subdomains, findings, errors
