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

1. **TLS & Reverse Proxy**: Always serve Citadel behind HTTPS (e.g., Nginx + TLS or Cloudflare Tunnel), enforce `CITADEL_PUBLIC_URL=https://...`, and ensure `/internal/` is blocked at the public edge (`deploy/nginx/citadel-gateway.conf`). Under HTTPS, Citadel automatically uses the `__Host-citadel_sid` cookie prefix (`Secure; HttpOnly; SameSite=Lax; Path=/`).
2. **ForwardAuth v2 & Internal Secret**: Require `X-Citadel-Internal-Secret` on `GET /internal/v1/auth/verify` (via a `0600 root:root` Nginx include) and `Authorization: Bearer <CITADEL_INTERNAL_SECRET>` on all `/internal/v1/*` endpoints including `/internal/v1/oauth/token`. Downstream backends must verify ForwardAuth **v2** (`v2=<hex>` HMAC-SHA256 signing `Timestamp`, `AppID`, `UserID`, `Email`, `Name`, `GlobalRole`, `AppRole`, `AllowAdmin`, and `Permissions`), enforce `X-Citadel-Allow-Admin: true` on admin routes, and Nginx drop-ins must strip `Cookie` (`proxy_set_header Cookie "";`) so Citadel session cookies never reach downstream apps.
3. **Client IP & Trusted Proxies**: Set `CITADEL_TRUSTED_PROXIES` (default `127.0.0.1/32,::1/128`) strictly to your reverse proxy CIDR(s). Set `CITADEL_TRUSTED_IP_HEADER=CF-Connecting-IP` only when all traffic arrives via Cloudflare through a trusted proxy.
4. **Default-Closed Exposure**: Leave `CITADEL_ALLOW_REGISTRATION=false`, `CITADEL_ALLOW_STANDALONE_REGISTRATION=false`, and `CITADEL_AUTO_DOCKER_BRIDGE=false` unless explicitly required.
5. **Strong Cryptographic Secrets**: Generate independent 32-byte random hex secrets for `CITADEL_MASTER_KEY`, `SESSION_SECRET`, `CITADEL_INTERNAL_SECRET`, and `CITADEL_HEADER_HMAC_SECRET`, and store environment files with `0640` permissions.
6. **Least-Privilege Database Role & Systemd Isolation**: Run `citadeld` with a dedicated PostgreSQL role owning only the `citadel` schema (`search_path = citadel`) and use the hardened unit settings in `deploy/citadeld.service`.
7. **Enable MFA / Passkeys**: Enroll TOTP or User-Verified WebAuthn Passkeys for all `super_admin` and `admin` accounts. Sensitive credential mutations require step-up password verification (and TOTP/recovery code for disabling TOTP or regenerating recovery codes), and password resets, demotions, or account disables revoke all active sessions, OAuth tokens, authorization codes, PATs, and pending MFA challenges.
