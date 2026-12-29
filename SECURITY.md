# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability, exposed credential, or compliance bypass in **VGS-004 Corporate Release Gate** or any VEKLOM repository, please report it privately to:

- **Email:** `security@veklom.com`
- **Organization:** Veklom Inc. (Canada, CBCA)

Please do **not** open public GitHub issues for suspected security vulnerabilities, exposed secrets, or authentication flaws.

## Disclosure Guidelines

Include:
1. Affected repository, branch, and commit SHA.
2. Steps to reproduce or the specific VGS-004 control bypassed.
3. Redacted proof only — never attach live credentials, private keys, or customer data.

Veklom Inc. reviews responsible disclosure reports on a best-effort basis and coordinates remediation and advisories privately before public disclosure.

## Scope & Boundaries

- Public availability of this specification is for evaluation and discovery only (`LICENSE`).
- Passing `validate_vgs004.py` does **not** constitute regulatory certification, cryptographic certification (e.g., FIPS-140-3), third-party security audit sign-off, or Government of Canada endorsement.
