-- System-wide key-value settings editable by super_admins via the Citadel console
-- (e.g., default login_policy and registration_policy applied to newly registered apps).

CREATE TABLE IF NOT EXISTS citadel.system_settings (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
