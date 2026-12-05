DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM information_schema.schemata WHERE schema_name = 'citadel') THEN
        CREATE SCHEMA citadel;
    END IF;
END
$$;

CREATE TABLE IF NOT EXISTS citadel.users (
    id uuid PRIMARY KEY,
    email text UNIQUE NOT NULL,
    name text NOT NULL,
    password_hash text NOT NULL,
    global_role text NOT NULL CHECK (global_role IN ('super_admin', 'admin', 'user')),
    avatar_url text,
    disabled boolean NOT NULL DEFAULT false,
    legacy_source text,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS citadel_users_email_lower_idx
    ON citadel.users (lower(email));

CREATE TABLE IF NOT EXISTS citadel.sessions (
    id uuid PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES citadel.users(id) ON DELETE CASCADE,
    token_hash text UNIQUE NOT NULL,
    csrf_secret text NOT NULL,
    ip_hash text,
    user_agent text,
    mfa_verified boolean NOT NULL DEFAULT false,
    expires_at timestamptz NOT NULL,
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS citadel_sessions_user_id_idx
    ON citadel.sessions (user_id);

CREATE INDEX IF NOT EXISTS citadel_sessions_expires_at_idx
    ON citadel.sessions (expires_at);

CREATE TABLE IF NOT EXISTS citadel.totp_secrets (
    user_id uuid PRIMARY KEY REFERENCES citadel.users(id) ON DELETE CASCADE,
    encrypted_secret bytea NOT NULL,
    recovery_code_hashes text[] NOT NULL DEFAULT '{}',
    enabled boolean NOT NULL DEFAULT false,
    verified_at timestamptz
);

CREATE TABLE IF NOT EXISTS citadel.passkey_credentials (
    id uuid PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES citadel.users(id) ON DELETE CASCADE,
    label text,
    credential_id bytea UNIQUE NOT NULL,
    credential_json bytea NOT NULL,
    sign_count bigint NOT NULL DEFAULT 0,
    last_used_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS citadel_passkey_credentials_user_id_idx
    ON citadel.passkey_credentials (user_id);

CREATE TABLE IF NOT EXISTS citadel.apps (
    app_id text PRIMARY KEY,
    name text NOT NULL,
    description text,
    icon_url text,
    public_url text,
    api_origin text,
    admin_path text,
    upstream_url text NOT NULL,
    health_url text,
    login_policy text NOT NULL DEFAULT 'open' CHECK (login_policy IN ('open', 'grant_required', 'disabled')),
    legacy_token_passthrough boolean NOT NULL DEFAULT false,
    oauth_client_id text UNIQUE NOT NULL,
    oauth_redirect_uris jsonb NOT NULL DEFAULT '[]'::jsonb,
    defined_roles jsonb NOT NULL DEFAULT '[]'::jsonb,
    last_registered_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS citadel.user_app_grants (
    user_id uuid NOT NULL REFERENCES citadel.users(id) ON DELETE CASCADE,
    app_id text NOT NULL REFERENCES citadel.apps(app_id) ON DELETE CASCADE,
    allow_login boolean NOT NULL DEFAULT true,
    allow_admin boolean NOT NULL DEFAULT false,
    app_role text NOT NULL DEFAULT 'viewer',
    custom_permissions jsonb NOT NULL DEFAULT '[]'::jsonb,
    granted_by uuid,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, app_id)
);

CREATE INDEX IF NOT EXISTS citadel_user_app_grants_app_id_idx
    ON citadel.user_app_grants (app_id);

CREATE TABLE IF NOT EXISTS citadel.oauth_codes (
    code_hash text PRIMARY KEY,
    client_id text NOT NULL,
    user_id uuid NOT NULL REFERENCES citadel.users(id) ON DELETE CASCADE,
    redirect_uri text NOT NULL,
    scope text NOT NULL,
    code_challenge text NOT NULL,
    code_challenge_method text NOT NULL,
    expires_at timestamptz NOT NULL,
    used_at timestamptz
);

CREATE INDEX IF NOT EXISTS citadel_oauth_codes_user_id_idx
    ON citadel.oauth_codes (user_id);

CREATE INDEX IF NOT EXISTS citadel_oauth_codes_expires_at_idx
    ON citadel.oauth_codes (expires_at);

CREATE TABLE IF NOT EXISTS citadel.oauth_tokens (
    id uuid PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES citadel.users(id) ON DELETE CASCADE,
    app_id text NOT NULL REFERENCES citadel.apps(app_id) ON DELETE CASCADE,
    access_token_hash text UNIQUE NOT NULL,
    refresh_token_hash text UNIQUE,
    scopes text[] NOT NULL DEFAULT '{}',
    expires_at timestamptz NOT NULL,
    refresh_expires_at timestamptz,
    revoked_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS citadel_oauth_tokens_user_id_idx
    ON citadel.oauth_tokens (user_id);

CREATE INDEX IF NOT EXISTS citadel_oauth_tokens_app_id_idx
    ON citadel.oauth_tokens (app_id);

CREATE INDEX IF NOT EXISTS citadel_oauth_tokens_active_access_idx
    ON citadel.oauth_tokens (access_token_hash)
    WHERE revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS citadel.personal_access_tokens (
    id uuid PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES citadel.users(id) ON DELETE CASCADE,
    name text NOT NULL,
    token_prefix text NOT NULL,
    token_hash text UNIQUE NOT NULL,
    allowed_apps text[] NOT NULL DEFAULT '{}',
    scopes text[] NOT NULL DEFAULT '{}',
    expires_at timestamptz,
    last_used_at timestamptz,
    revoked_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS citadel_pats_user_id_idx
    ON citadel.personal_access_tokens (user_id);

CREATE INDEX IF NOT EXISTS citadel_pats_active_hash_idx
    ON citadel.personal_access_tokens (token_hash)
    WHERE revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS citadel.audit_logs (
    id uuid PRIMARY KEY,
    actor_id uuid,
    actor_email text,
    action text NOT NULL,
    target_app_id text,
    target_user_id uuid,
    ip_hash text,
    metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS citadel_audit_logs_created_at_idx
    ON citadel.audit_logs (created_at DESC);

CREATE INDEX IF NOT EXISTS citadel_audit_logs_action_idx
    ON citadel.audit_logs (action, created_at DESC);

CREATE INDEX IF NOT EXISTS citadel_audit_logs_actor_id_idx
    ON citadel.audit_logs (actor_id, created_at DESC);
