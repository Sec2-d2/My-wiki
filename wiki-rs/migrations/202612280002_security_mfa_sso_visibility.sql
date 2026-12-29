CREATE TABLE app_settings (
    id                      SMALLINT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    guest_visibility        TEXT NOT NULL DEFAULT 'closed' CHECK (guest_visibility IN ('closed', 'public_only')),
    require_mfa_for_admins  BOOLEAN NOT NULL DEFAULT TRUE,
    setup_completed         BOOLEAN NOT NULL DEFAULT FALSE,
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO app_settings (id, guest_visibility, require_mfa_for_admins, setup_completed)
VALUES (1, 'closed', TRUE, FALSE)
ON CONFLICT (id) DO NOTHING;

-- Extend users for MFA (TOTP encrypted at rest) and optional SSO (OIDC)
ALTER TABLE users
    ADD COLUMN mfa_enabled         BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN mfa_secret_enc      TEXT,
    ADD COLUMN mfa_recovery_hashes JSONB NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN auth_provider       TEXT NOT NULL DEFAULT 'local' CHECK (auth_provider IN ('local', 'oidc')),
    ADD COLUMN oidc_subject        TEXT UNIQUE;

-- Page-level visibility for guest access restriction
ALTER TABLE pages
    ADD COLUMN visibility TEXT NOT NULL DEFAULT 'internal' CHECK (visibility IN ('public', 'internal', 'restricted'));

CREATE INDEX idx_pages_visibility_active ON pages (visibility) WHERE deleted_at IS NULL;
