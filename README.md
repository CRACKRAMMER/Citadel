# Citadel

Self-hosted unified Identity Provider (IdP), Application IAM Permission Matrix, OAuth2 + PKCE Server, and Nginx ForwardAuth Gateway — written in Go with an embedded React + TypeScript console.

## Architecture & Ports

| Component | Default Bind | Purpose |
| :--- | :--- | :--- |
| `citadeld` | `127.0.0.1:8082` (opt-in Docker bridge `:8082`) | Single static Go binary hosting Admin SPA, OAuth2 + PKCE endpoints, public branding/catalog APIs, and `/internal/v1/*` APIs |
| Nginx Gateway | `127.0.0.1:8090` | Unified public gateway terminating `auth.example.com` and mounting `/etc/nginx/citadel-apps.d/*.conf` with `auth_request` |
| PostgreSQL (`citadel` schema) | `127.0.0.1:5432` | Dedicated schema `citadel` owned by a least-privilege role (`search_path = citadel`) |

## Core Capabilities

- **Password + TOTP + Recovery Codes + WebAuthn Passkeys**:
  - Argon2id PHC password hashing with bounded input length and rate-limited login/MFA/Passkey flows.
  - AES-256-GCM encrypted TOTP secrets, hashed single-use recovery codes, per-challenge MFA attempt limits, and configurable WebAuthn Passkeys (`CITADEL_WEBAUTHN_RPID`).
- **Nginx ForwardAuth v2 (`/internal/v1/auth/verify`)**:
  - Authenticated unconditionally via `X-Citadel-Internal-Secret` and enforces per-app `allow_login` / `allow_admin` grants and `super_admin` access (blocking foreground OAuth `cit_at_*` tokens from admin routes).
  - Issues HMAC-SHA256 `v2=` signed `X-Citadel-*` headers (binding `Timestamp`, `AppID`, `UserID`, `Email`, `Name`, `GlobalRole`, `AppRole`, `AllowAdmin`, and `Permissions`) with 60-second anti-replay timestamps.
- **OAuth2 Authorization Code + PKCE (`S256`), Revocation & Introspection**:
  - Enforces 3-state per-app `login_policy` (`open`, `grant_required`, `disabled`) and 2-state `registration_policy` (`open`, `disabled`).
  - Supports public PKCE clients (`/oauth/token`), RFC 7009 revocation (`/oauth/revoke`), confidential backend exchange (`/internal/v1/oauth/token`), userinfo (`/api/v1/oauth/userinfo`), Personal Access Tokens (`cit_pat_*`) introspection (`/internal/v1/auth/introspect`), and Tauri desktop WebView CORS.
- **Public Portal Catalog & Branding APIs**:
  - `GET /api/v1/public/branding` and `GET /api/v1/public/apps` expose sanitized branding and public application listings (with bilingual titles, tags, descriptions, accents, visibility toggle, and sort order editable in `/apps`), powering standalone edge portals such as [Waypost](https://github.com/CRACKRAMMER/Waypost).

## Branding & White-Labeling

Out of the box, Citadel renders with its default identity (`Citadel`, Orbital Ring SVG emblem, `Single Sign-On Gate`) with built-in Chinese/English (`zh-CN` / `en`) localization, 3-state appearance (`System` / `Light` / `Dark`), and 5 built-in zero-external-asset background presets.

Self-hosted deployments can rebrand the entire authentication experience at runtime via environment variables (see [`deploy/citadel.env.example`](./deploy/citadel.env.example)) — **without modifying source code or maintaining a fork**:

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `CITADEL_PUBLIC_URL` | `http://localhost:8082` | Canonical public URL of your Citadel instance (e.g., `https://auth.example.com`) |
| `CITADEL_WEBAUTHN_RPID` | hostname of `CITADEL_PUBLIC_URL` | WebAuthn Relying Party ID (set to root domain e.g. `example.com` for cross-subdomain Passkeys) |
| `CITADEL_TRUSTED_PROXIES` | `127.0.0.1/32,::1/128` | Comma-separated proxy CIDRs allowed to supply forwarded client-IP headers |
| `CITADEL_TRUSTED_IP_HEADER` | _(empty)_ | Optional client-IP header trusted only when peer matches `CITADEL_TRUSTED_PROXIES` (e.g., `CF-Connecting-IP` behind Cloudflare) |
| `CITADEL_BRAND_NAME` | `Citadel` | Brand name rendered across auth screens, `<title>`, OAuth errors, TOTP `Issuer`, and WebAuthn `RPDisplayName` |
| `CITADEL_BRAND_MARK` | _(empty)_ | Optional short symbol/monogram badge; leave empty to use the built-in Orbital Ring icon |
| `CITADEL_BRAND_LOGO_URL` | _(empty)_ | Optional custom logo URL (`https://`, `http://`, or `/...`) |
| `CITADEL_BRAND_FAVICON_URL` | `/favicon.svg` | Optional custom favicon URL overriding the adaptive light/dark SVG favicon |
| `CITADEL_DEFAULT_BACKGROUND` | `minimal` | Default background preset (`minimal`, `orbital`, `aurora`, `dotgrid`, `mesh`, `custom`) |
| `CITADEL_BRAND_BG_URL` | _(empty)_ | Optional custom wallpaper URL enabling the `custom` background option |
| `CITADEL_BRAND_SUBTITLE` | `Single Sign-On Gate` | Secondary caption shown on sign-in pages |
| `CITADEL_MAIL_BRAND_NAME` | `CITADEL_BRAND_NAME` | Brand label used in outbound OTP email subjects and bodies |
| `CITADEL_MAIL_FROM` | `<brand> <noreply@example.com>` | RFC 5322 `From` header for outbound OTP emails |
| `CITADEL_DEFAULT_APP_LOGIN_POLICY` | `grant_required` | Fallback default login policy (`grant_required`, `open`, `disabled`) applied when a brand-new app registers (overridable at runtime in `/apps`) |
| `CITADEL_DEFAULT_APP_REGISTRATION_POLICY` | `disabled` | Fallback default self-registration policy (`disabled`, `open`) applied when a brand-new app registers (overridable at runtime in `/apps`) |

## Local Development & Verification

```bash
# Frontend
npm --prefix web ci
npm --prefix web run typecheck
npm --prefix web run build

# Backend tests & static binary
go vet ./...
go test -race -v ./...
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o bin/citadeld ./cmd/citadeld
```

## Subcommands

- `citadeld serve` — Run schema migrations, optionally load `*.manifest.json` from `CITADEL_MANIFESTS_DIR`, auto-bootstrap an initial `super_admin` if configured, and start HTTP listener(s).
- `citadeld migrate` — Apply SQL migrations in `internal/store/migrations/`.
- `citadeld init-admin -email <email> [-name <name>] [-password <pw> | -password-stdin] [-force-reset]` — Create or promote a `super_admin` account with a custom or auto-generated password.

## Security & License

- See [SECURITY.md](./SECURITY.md) for vulnerability reporting and production hardening guidance.
- Licensed under the [MIT License](./LICENSE).
