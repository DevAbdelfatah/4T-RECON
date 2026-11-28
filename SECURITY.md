# Security Policy — 4T-RECON

**PROGRAMMER BY : ABDELFATTAH ABDELHAMED - DEBO**

## Defensive Security Mission
4T-RECON is designed exclusively for defensive cybersecurity auditing, authorized attack surface reconnaissance, and proactive posture assessment. It does not contain exploit payloads, credential attacks, persistence mechanisms, or denial-of-service routines.

## Scope of Responsible Use
- Users must only run network assessments against domains, IP addresses, and assets they explicitly own or have written legal authorization to assess.
- The `--i-have-authorization` flag enforces conscious consent prior to initiating assessment tasks.
- Non-public IP ranges (RFC 1918 private subnets, loopbacks, link-local, and cloud metadata services like 169.254.169.254) are rejected by default.

## Reporting Vulnerabilities
If you identify a security issue, vulnerability, or potential safety bypass in 4T-RECON itself:
1. Use GitHub private vulnerability reporting (Security tab, "Report a vulnerability") or open an issue without exploit details.
2. Provide a reproduction script or network fixture.
3. Allow up to 48 hours for an acknowledgment and coordinate responsible disclosure.
