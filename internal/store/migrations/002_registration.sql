-- 002_registration.sql: Self-registration, email verification OTP codes, and per-app registration policy.
-- Every statement is idempotent and scoped strictly to schema `citadel`.

ALTER TABLE citadel.users
    ADD COLUMN IF NOT EXISTS email_verified_at TIMESTAMPTZ;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM information_schema.columns
        WHERE table_schema = 'citadel'
          AND table_name = 'apps'
          AND column_name = 'registration_policy'
    ) THEN
        ALTER TABLE citadel.apps
            ADD COLUMN registration_policy TEXT NOT NULL DEFAULT 'disabled'
            CHECK (registration_policy IN ('open', 'disabled'));
        UPDATE citadel.apps
            SET registration_policy = 'open'
            WHERE app_id = 'inkplay' AND login_policy = 'open';
    END IF;
END
$$;

CREATE TABLE IF NOT EXISTS citadel.email_verification_codes (
    id           UUID PRIMARY KEY,
    email        TEXT NOT NULL,
    purpose      TEXT NOT NULL CHECK (purpose IN ('register', 'reset_password')),
    code_hash    TEXT NOT NULL,
    attempts     INT NOT NULL DEFAULT 0,
    max_attempts INT NOT NULL DEFAULT 5,
    ip_hash      TEXT NOT NULL DEFAULT '',
    expires_at   TIMESTAMPTZ NOT NULL,
    consumed_at  TIMESTAMPTZ,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_email_verification_codes_lookup
    ON citadel.email_verification_codes (email, purpose, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_email_verification_codes_expires
    ON citadel.email_verification_codes (expires_at)
    WHERE consumed_at IS NULL;
