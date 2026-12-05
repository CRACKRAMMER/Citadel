-- 004_security_hardening.sql: Persistent monotonic TOTP replay tracking, OAuth refresh token
-- family reuse detection, and non-partial cleanup indexes.
-- Every statement is idempotent and scoped strictly to schema `citadel`.

ALTER TABLE citadel.totp_secrets
    ADD COLUMN IF NOT EXISTS last_used_step bigint NOT NULL DEFAULT 0;

ALTER TABLE citadel.oauth_tokens
    ADD COLUMN IF NOT EXISTS family_id uuid,
    ADD COLUMN IF NOT EXISTS family_expires_at timestamptz;

CREATE INDEX IF NOT EXISTS citadel_oauth_tokens_family_id_idx
    ON citadel.oauth_tokens (family_id)
    WHERE family_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS citadel_oauth_tokens_expires_at_idx
    ON citadel.oauth_tokens (expires_at);

CREATE INDEX IF NOT EXISTS citadel_oauth_tokens_refresh_expires_idx
    ON citadel.oauth_tokens (refresh_expires_at);

CREATE INDEX IF NOT EXISTS citadel_oauth_tokens_revoked_at_idx
    ON citadel.oauth_tokens (revoked_at)
    WHERE revoked_at IS NOT NULL;

CREATE INDEX IF NOT EXISTS citadel_email_codes_expires_all_idx
    ON citadel.email_verification_codes (expires_at);

CREATE INDEX IF NOT EXISTS citadel_pats_revoked_expires_idx
    ON citadel.personal_access_tokens (revoked_at, expires_at);
