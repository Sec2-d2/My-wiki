-- Migration 004: GOST R 34.11-2012 (Streebog-512) hash chains, post-quantum profile metadata,
-- and tamper-evident one-click article transfer audit table.

ALTER TABLE audit_logs
    ALTER COLUMN prev_hash TYPE VARCHAR(128),
    ALTER COLUMN entry_hash TYPE VARCHAR(128),
    ADD COLUMN IF NOT EXISTS hash_algorithm VARCHAR(40) NOT NULL DEFAULT 'GOST_R_34_11_2012_512';

ALTER TABLE content_change_logs
    ALTER COLUMN sha256_before TYPE VARCHAR(128),
    ALTER COLUMN sha256_after TYPE VARCHAR(128),
    ALTER COLUMN prev_hash TYPE VARCHAR(128),
    ALTER COLUMN entry_hash TYPE VARCHAR(128),
    ADD COLUMN IF NOT EXISTS hash_algorithm VARCHAR(40) NOT NULL DEFAULT 'GOST_R_34_11_2012_512';

ALTER TABLE app_settings
    ADD COLUMN IF NOT EXISTS pq_profile VARCHAR(120) NOT NULL
        DEFAULT 'GOST R 34.11-2012 (Streebog-512) + Kuznyechik-MGM + TK 26 hybrid PQ',
    ADD COLUMN IF NOT EXISTS require_malware_scan_on_transfer BOOLEAN NOT NULL DEFAULT TRUE,
    ADD COLUMN IF NOT EXISTS deny_guest_mutations BOOLEAN NOT NULL DEFAULT TRUE;

CREATE TABLE IF NOT EXISTS page_transfers (
    id BIGSERIAL PRIMARY KEY,
    event_id UUID NOT NULL,
    event_time TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    page_id UUID REFERENCES pages(id) ON DELETE SET NULL,
    page_slug VARCHAR(180) NOT NULL,
    direction VARCHAR(16) NOT NULL CHECK (direction IN ('export', 'import', 'move')),
    actor_id UUID REFERENCES users(id) ON DELETE SET NULL,
    actor_name VARCHAR(64) NOT NULL,
    actor_role VARCHAR(24) NOT NULL,
    scan_clean BOOLEAN NOT NULL,
    scan_engine VARCHAR(80) NOT NULL,
    findings_count INTEGER NOT NULL DEFAULT 0,
    hash_algorithm VARCHAR(40) NOT NULL DEFAULT 'GOST_R_34_11_2012_512',
    content_digest VARCHAR(128) NOT NULL,
    package_digest VARCHAR(128) NOT NULL,
    ip_addr VARCHAR(64),
    request_id VARCHAR(64)
);

CREATE INDEX IF NOT EXISTS idx_page_transfers_slug ON page_transfers (page_slug, event_time DESC);

-- Append-only enforcement on page_transfers
CREATE TRIGGER trg_page_transfers_append_only
BEFORE UPDATE OR DELETE ON page_transfers
FOR EACH ROW EXECUTE FUNCTION prevent_audit_log_mutation();
