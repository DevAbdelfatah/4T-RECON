"""
Safety and Network Protection Guardrails for 4T-RECON.
PROGRAMMER BY : ABDELFATTAH ABDELHAMED - DEBO

Enforces strict defense-in-depth safety controls:
- Explicit user authorization validation
- Hostname, domain, and URL validation
- Anti-SSRF protection (blocking loopback, private, link-local, multicast, cloud metadata)
- Anti-DNS rebinding verification
- Bounded timeouts, size limits, and safe redirect validation
"""

import ipaddress
import re
import socket
from urllib.parse import urlparse

# Prohibited Cloud Metadata Endpoints and hostnames
CLOUD_METADATA_HOSTS = {
    "169.254.169.254",
    "metadata.google.internal",
    "metadata.internal",
    "100.100.100.200",  # Alibaba cloud
    "fd00:ec2::254",    # AWS IPv6 metadata
}

# Regex for valid RFC 1123 domain name
DOMAIN_REGEX = re.compile(
    r"^(?![0-9]+$)(?!-)[a-zA-Z0-9-]{1,63}(?<!-)(\.[a-zA-Z0-9-]{1,63})*\.[a-zA-Z]{2,63}$"
)


class SecurityValidationError(ValueError):
    """Raised when an asset or network operation violates safety policies."""


class AuthorizationRequiredError(PermissionError):
    """Raised when an active assessment is attempted without explicit authorization flag."""


def verify_authorization(authorized: bool, target: str) -> None:
    """
    Ensure the operator has explicitly acknowledged legal authorization to test the asset.
    """
    if not authorized:
        raise AuthorizationRequiredError(
            f"Authorization required: Network assessment of '{target}' aborted.\n"
            f"You must confirm explicit authorization using '--i-have-authorization' (or '-y').\n"
            f"4T-RECON is strictly for systems you own or have explicit written permission to assess.\n"
            f"[PROGRAMMER BY : ABDELFATTAH ABDELHAMED - DEBO]"
        )


def normalize_and_validate_domain(target: str) -> str:
    """
    Sanitize and strictly validate a target domain or IP.
    Rejects malformed input, path traversal, credentials, or injection attempts.
    """
    if not target or not isinstance(target, str):
        raise SecurityValidationError("Target must be a non-empty string.")

    cleaned = target.strip().lower()

    # If user provided a URL scheme, parse it and extract hostname
    if "://" in cleaned:
        parsed = urlparse(cleaned)
        if parsed.scheme not in ("http", "https"):
            raise SecurityValidationError(
                f"Unsupported URL scheme '{parsed.scheme}'. Only 'http' and 'https' are allowed."
            )
        if parsed.username or parsed.password:
            raise SecurityValidationError(
                "Embedded URL credentials (user:password@host) are strictly rejected for security."
            )
        cleaned = parsed.hostname or ""

    # Remove trailing dots or ports if present
    if ":" in cleaned and not cleaned.startswith("["):
        # Could be host:port
        host_part, _, port_part = cleaned.partition(":")
        if port_part.isdigit():
            cleaned = host_part
        else:
            raise SecurityValidationError(f"Invalid host:port specification in '{target}'.")

    cleaned = cleaned.rstrip(".")

    if not cleaned:
        raise SecurityValidationError(f"Target '{target}' resolved to an empty hostname.")

    if len(cleaned) > 253:
        raise SecurityValidationError(f"Target '{cleaned}' exceeds maximum RFC length of 253 characters.")

    # Check for cloud metadata hostnames directly
    if cleaned in CLOUD_METADATA_HOSTS:
        raise SecurityValidationError(
            f"Access to cloud metadata host '{cleaned}' is strictly prohibited."
        )

    # Check if it is a raw IP address
    try:
        ipaddress.ip_address(cleaned)
        return cleaned
    except ValueError:
        pass

    # Check domain name format
    if not DOMAIN_REGEX.match(cleaned):
        raise SecurityValidationError(
            f"Invalid domain format '{cleaned}'. Target must be a valid RFC 1123 domain or IP."
        )

    return cleaned


def is_ip_safe(ip_str: str, allow_private_lab: bool = False) -> tuple[bool, str]:
    """
    Evaluate whether an IP address is safe for defensive scanning.
    Rejects:
    - Loopback (127.0.0.0/8, ::1)
    - Private networks (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, fc00::/7) unless allow_private_lab=True
    - Link-local (169.254.0.0/16, fe80::/10)
    - Multicast (224.0.0.0/4, ff00::/8)
    - Reserved/unspecified (0.0.0.0/8, ::/128)
    - Cloud Metadata (169.254.169.254)
    - Carrier-grade NAT (100.64.0.0/10)
    """
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False, f"Invalid IP address format: {ip_str}"

    if ip_str in CLOUD_METADATA_HOSTS:
        return False, f"Prohibited cloud metadata address: {ip_str}"

    if ip.is_loopback:
        return False, f"Prohibited loopback address ({ip_str}). Localhost scanning is forbidden."

    if ip.is_link_local:
        return False, f"Prohibited link-local address ({ip_str})."

    if ip.is_multicast:
        return False, f"Prohibited multicast address ({ip_str})."

    if ip.is_reserved:
        return False, f"Prohibited reserved address space ({ip_str})."

    if ip.is_unspecified:
        return False, f"Prohibited unspecified address ({ip_str})."

    # Carrier-grade NAT check for IPv4
    if isinstance(ip, ipaddress.IPv4Address):
        cgnat_net = ipaddress.ip_network("100.64.0.0/10")
        if ip in cgnat_net:
            return False, f"Prohibited carrier-grade NAT address ({ip_str})."

    if ip.is_private:
        if allow_private_lab:
            return True, f"Private address permitted under explicit lab override: {ip_str}"
        return False, (
            f"Prohibited private RFC 1918 address ({ip_str}).\n"
            f"If testing in an isolated local lab, supply '--allow-private-lab' with authorization."
        )

    return True, "IP address is in public routable space."


def resolve_and_validate_target(target: str, allow_private_lab: bool = False) -> list[str]:
    """
    Resolve DNS for target and strictly validate every returned IP address.
    Guards against DNS rebinding and internal network pivot attempts.
    """
    clean_target = normalize_and_validate_domain(target)

    # If it's already an IP address, validate directly
    try:
        ipaddress.ip_address(clean_target)
        is_safe, reason = is_ip_safe(clean_target, allow_private_lab)
        if not is_safe:
            raise SecurityValidationError(f"Target blocked by safety rules: {reason}")
        return [clean_target]
    except ValueError:
        pass

    # Resolve domain to all IPv4 and IPv6 addresses
    resolved_ips: list[str] = []
    try:
        addr_info = socket.getaddrinfo(clean_target, None)
        for item in addr_info:
            sockaddr = item[4]
            ip = sockaddr[0]
            if ip not in resolved_ips:
                resolved_ips.append(ip)
    except socket.gaierror as e:
        raise SecurityValidationError(f"DNS resolution failed for '{clean_target}': {e}")

    if not resolved_ips:
        raise SecurityValidationError(f"No IP addresses could be resolved for '{clean_target}'.")

    # Anti-SSRF: verify every single resolved IP
    for ip in resolved_ips:
        is_safe, reason = is_ip_safe(ip, allow_private_lab)
        if not is_safe:
            raise SecurityValidationError(
                f"DNS resolution for '{clean_target}' returned prohibited destination ({ip}).\n"
                f"Safety violation: {reason}"
            )

    return resolved_ips


def validate_ports_list(ports_raw: str, max_allowed: int = 20) -> list[int]:
    """
    Parse and validate a comma-separated list or ranges of TCP ports.
    Enforces a strict upper boundary to prevent accidental port flooding.
    """
    if not ports_raw:
        raise SecurityValidationError("No ports specified. Example: --ports 80,443")

    ports: list[int] = []
    tokens = [t.strip() for t in ports_raw.split(",") if t.strip()]

    for token in tokens:
        if "-" in token:
            parts = token.split("-", 1)
            if not parts[0].isdigit() or not parts[1].isdigit():
                raise SecurityValidationError(f"Invalid port range format: '{token}'")
            start, end = int(parts[0]), int(parts[1])
            if start > end:
                raise SecurityValidationError(f"Port range start ({start}) cannot exceed end ({end})")
            for p in range(start, end + 1):
                if p not in ports:
                    ports.append(p)
        elif token.isdigit():
            p = int(token)
            if p not in ports:
                ports.append(p)
        else:
            raise SecurityValidationError(f"Invalid port specification: '{token}'")

    for p in ports:
        if p < 1 or p > 65535:
            raise SecurityValidationError(f"Port {p} is outside valid TCP range [1-65535].")

    if len(ports) > max_allowed:
        raise SecurityValidationError(
            f"Requested {len(ports)} ports, which exceeds defensive safety limit of {max_allowed} ports.\n"
            f"4T-RECON is designed for targeted verification, not mass port scans."
        )

    return sorted(ports)


def redact_sensitive_data(text: str) -> str:
    """Redact tokens, passwords, and sensitive strings from logs or output."""
    if not text:
        return text
    # Redact Authorization Bearer tokens
    text = re.sub(r"(Bearer\s+)[A-Za-z0-9_\-\.]{10,}", r"\1[REDACTED]", text, flags=re.IGNORECASE)
    # Redact URL passwords
    text = re.sub(r"://([^:]+):([^@]+)@", r"://\1:[REDACTED]@", text)
    return text
