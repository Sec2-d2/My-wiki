-- Migration 003: SIEM-ready audit events, tamper-evident SHA-256 hash chain,
-- immutable content-change log, brute-force account lockout, and global session revocation.
-- Aligns with CIS Controls v8: 3.11, 4.1, 5.2, 6.2, 6.8, 8.2, 8.3, 8.5, 8.9, 8.11, 16.11.

-- 1. Extend audit_logs with ECS/SIEM fields and SHA-256 hash chain
ALTER TABLE audit_logs
    ADD COLUMN event_id    UUID NOT NULL DEFAULT gen_random_uuid(),
    ADD COLUMN event_time  TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    ADD COLUMN severity    TEXT NOT NULL DEFAULT 'info'
        CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    ADD COLUMN category    TEXT NOT NULL DEFAULT 'system'
        CHECK (category IN ('authentication', 'iam', 'configuration', 'web', 'file', 'content', 'security', 'system')),
    ADD COLUMN outcome     TEXT NOT NULL DEFAULT 'success'
        CHECK (outcome IN ('success', 'failure', 'denied', 'conflict', 'degraded')),
    ADD COLUMN cis_control TEXT,
    ADD COLUMN request_id  TEXT,
    ADD COLUMN user_agent  TEXT,
    ADD COLUMN actor_role  TEXT,
    ADD COLUMN prev_hash   TEXT NOT NULL DEFAULT repeat('0', 64),
    ADD COLUMN entry_hash  TEXT NOT NULL DEFAULT repeat('0', 64);

CREATE INDEX idx_audit_event_time ON audit_logs (event_time DESC);
CREATE INDEX idx_audit_severity_cat ON audit_logs (severity, category, event_time DESC);
CREATE INDEX idx_audit_cis_control ON audit_logs (cis_control) WHERE cis_control IS NOT NULL;
CREATE INDEX idx_audit_request_id ON audit_logs (request_id) WHERE request_id IS NOT NULL;

-- 2. Immutable text/content change log with before/after SHA-256 and bounded unified diff
CREATE TABLE content_change_logs (
    id                 BIGSERIAL PRIMARY KEY,
    event_id           UUID NOT NULL DEFAULT gen_random_uuid(),
    event_time         TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    page_id            UUID REFERENCES pages(id) ON DELETE SET NULL,
    page_slug          TEXT NOT NULL CHECK (length(page_slug) <= 180),
    page_title         TEXT NOT NULL CHECK (length(page_title) <= 200),
    from_version       INTEGER CHECK (from_version IS NULL OR from_version >= 1),
    to_version         INTEGER NOT NULL CHECK (to_version >= 1),
    actor_id           UUID REFERENCES users(id) ON DELETE SET NULL,
    actor_name         TEXT NOT NULL,
    actor_role         TEXT NOT NULL,
    change_type        TEXT NOT NULL CHECK (change_type IN ('create', 'update', 'rollback', 'soft_delete', 'visibility_change')),
    summary            TEXT NOT NULL DEFAULT '' CHECK (length(summary) <= 240),
    lines_added        INTEGER NOT NULL DEFAULT 0 CHECK (lines_added >= 0),
    lines_removed      INTEGER NOT NULL DEFAULT 0 CHECK (lines_removed >= 0),
    sha256_before      TEXT CHECK (sha256_before IS NULL OR sha256_before ~ '^[0-9a-f]{64}$'),
    sha256_after       TEXT NOT NULL CHECK (sha256_after ~ '^[0-9a-f]{64}$'),
    visibility_before  TEXT CHECK (visibility_before IS NULL OR visibility_before IN ('public', 'internal', 'restricted')),
    visibility_after   TEXT CHECK (visibility_after IS NULL OR visibility_after IN ('public', 'internal', 'restricted')),
    diff_excerpt       TEXT NOT NULL DEFAULT '' CHECK (octet_length(diff_excerpt) <= 32768),
    ip_addr            TEXT,
    request_id         TEXT,
    prev_hash          TEXT NOT NULL CHECK (prev_hash ~ '^[0-9a-f]{64}$'),
    entry_hash         TEXT NOT NULL CHECK (entry_hash ~ '^[0-9a-f]{64}$')
);

CREATE INDEX idx_content_changes_time ON content_change_logs (event_time DESC);
CREATE INDEX idx_content_changes_slug ON content_change_logs (page_slug, event_time DESC);
CREATE INDEX idx_content_changes_actor ON content_change_logs (actor_name, event_time DESC);

-- 3. Enforce append-only immutability at PostgreSQL layer (CIS Control 8.3 / 8.9)
CREATE OR REPLACE FUNCTION prevent_audit_log_mutation()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'Audit table % is append-only; % is prohibited', TG_TABLE_NAME, TG_OP
        USING ERRCODE = '55000';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_audit_logs_immutable
    BEFORE UPDATE OR DELETE ON audit_logs
    FOR EACH ROW EXECUTE FUNCTION prevent_audit_log_mutation();

CREATE TRIGGER trg_content_change_logs_immutable
    BEFORE UPDATE OR DELETE ON content_change_logs
    FOR EACH ROW EXECUTE FUNCTION prevent_audit_log_mutation();

-- 4. Brute-force account lockout & instant global session revocation (CIS Controls 5.2, 6.2)
ALTER TABLE users
    ADD COLUMN failed_login_attempts INTEGER NOT NULL DEFAULT 0 CHECK (failed_login_attempts >= 0),
    ADD COLUMN locked_until          TIMESTAMPTZ,
    ADD COLUMN sessions_valid_after  TIMESTAMPTZ NOT NULL DEFAULT to_timestamp(0);

-- 5. Security policy knobs in app_settings (CIS Controls 4.1, 5.2, 8.3, 8.10)
ALTER TABLE app_settings
    ADD COLUMN max_failed_logins     INTEGER NOT NULL DEFAULT 5 CHECK (max_failed_logins BETWEEN 3 AND 20),
    ADD COLUMN lockout_minutes       INTEGER NOT NULL DEFAULT 15 CHECK (lockout_minutes BETWEEN 5 AND 1440),
    ADD COLUMN audit_retention_days  INTEGER NOT NULL DEFAULT 365 CHECK (audit_retention_days BETWEEN 30 AND 3650),
    ADD COLUMN siem_format           TEXT NOT NULL DEFAULT 'ecs_json' CHECK (siem_format IN ('ecs_json', 'cef'));
