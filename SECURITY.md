# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in **Citadel**, please **do not** open a public GitHub issue.

Instead, report it privately via **GitHub Security Advisories** ("Report a vulnerability" under the Security tab of this repository) with:
- A clear description of the issue and affected endpoint or component
- Reproduction steps or proof-of-concept
- Potential impact and any suggested remediation

We will acknowledge receipt and work on a fix promptly before coordinated disclosure.

## Production Hardening Checklist

When deploying Citadel in production:

1. **TLS & Reverse Proxy**: Always serve Citadel behind HTTPS (e.g., Nginx + TLS or Cloudflare Tunnel) and ensure `/internal/` is blocked at the public edge (`deploy/nginx/citadel-gateway.conf`).
2. **Client IP Header**: Set `CITADEL_TRUSTED_IP_HEADER=CF-Connecting-IP` only when all traffic arrives via Cloudflare. Otherwise leave it unset so Citadel trusts `X-Real-IP` / rightmost `X-Forwarded-For` from loopback/private reverse proxies only.
3. **Strong Cryptographic Secrets**: Generate independent 32-byte random hex secrets for `CITADEL_MASTER_KEY`, `SESSION_SECRET`, `CITADEL_INTERNAL_SECRET`, and `CITADEL_HEADER_HMAC_SECRET`, and store environment files with `0640` permissions.
4. **Least-Privilege Database Role**: Run `citadeld` with a dedicated PostgreSQL role owning only the `citadel` schema (`search_path = citadel`).
5. **Enable MFA / Passkeys**: Enroll TOTP or WebAuthn Passkeys for all `super_admin` and `admin` accounts (self-service email password reset is intentionally blocked for privileged roles and TOTP-enabled accounts).
