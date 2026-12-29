CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- Users and roles (RBAC enforced server-side)
CREATE TABLE users (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    username      TEXT NOT NULL UNIQUE CHECK (username ~ '^[a-z0-9][a-z0-9._-]{2,31}$'),
    email         TEXT NOT NULL UNIQUE CHECK (length(email) <= 254),
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL CHECK (role IN ('reader', 'editor', 'admin')),
    is_active     BOOLEAN NOT NULL DEFAULT TRUE,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Pages (hierarchical sections, soft delete, optimistic locking via version)
CREATE TABLE pages (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    parent_id       UUID REFERENCES pages(id) ON DELETE RESTRICT,
    slug            TEXT NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9]+(?:-[a-z0-9]+)*(?:/[a-z0-9]+(?:-[a-z0-9]+)*)*$' AND length(slug) <= 180),
    title           TEXT NOT NULL CHECK (length(btrim(title)) BETWEEN 1 AND 200),
    body_md         TEXT NOT NULL CHECK (octet_length(body_md) <= 262144),
    body_html       TEXT NOT NULL,
    section         TEXT NOT NULL DEFAULT 'general' CHECK (section ~ '^[a-z0-9-]{1,48}$'),
    version         INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
    view_count      BIGINT NOT NULL DEFAULT 0 CHECK (view_count >= 0),
    created_by      UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    updated_by      UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    deleted_at      TIMESTAMPTZ,
    search_vector   TSVECTOR GENERATED ALWAYS AS (
        setweight(to_tsvector('russian', coalesce(title, '')), 'A') ||
        setweight(to_tsvector('russian', coalesce(body_md, '')), 'B') ||
        setweight(to_tsvector('simple', replace(coalesce(slug, ''), '-', ' ')), 'C')
    ) STORED
);

CREATE INDEX idx_pages_parent_active ON pages (parent_id) WHERE deleted_at IS NULL;
CREATE INDEX idx_pages_section_active ON pages (section) WHERE deleted_at IS NULL;
CREATE INDEX idx_pages_updated_active ON pages (updated_at DESC) WHERE deleted_at IS NULL;
CREATE INDEX idx_pages_popular_active ON pages (view_count DESC, updated_at DESC) WHERE deleted_at IS NULL;
CREATE INDEX idx_pages_search_gin ON pages USING GIN (search_vector) WHERE deleted_at IS NULL;

-- Immutable revisions history (cascade delete only on hard purge)
CREATE TABLE page_revisions (
    id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    page_id        UUID NOT NULL REFERENCES pages(id) ON DELETE CASCADE,
    version        INTEGER NOT NULL CHECK (version >= 1),
    title          TEXT NOT NULL,
    body_md        TEXT NOT NULL,
    summary        TEXT NOT NULL DEFAULT '' CHECK (length(summary) <= 240),
    author_id      UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (page_id, version)
);

CREATE INDEX idx_revisions_page_version ON page_revisions (page_id, version DESC);

-- Tags and M:N mapping
CREATE TABLE tags (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name        TEXT NOT NULL UNIQUE CHECK (name ~ '^[a-z0-9][a-z0-9-]{0,39}$'),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE page_tags (
    page_id  UUID NOT NULL REFERENCES pages(id) ON DELETE CASCADE,
    tag_id   UUID NOT NULL REFERENCES tags(id) ON DELETE CASCADE,
    PRIMARY KEY (page_id, tag_id)
);

CREATE INDEX idx_page_tags_tag ON page_tags (tag_id);

-- Wiki-link graph: preserves target_slug so broken links are detectable before target exists
CREATE TABLE page_links (
    source_page_id UUID NOT NULL REFERENCES pages(id) ON DELETE CASCADE,
    target_slug    TEXT NOT NULL CHECK (length(target_slug) <= 180),
    target_page_id UUID REFERENCES pages(id) ON DELETE SET NULL,
    PRIMARY KEY (source_page_id, target_slug)
);

CREATE INDEX idx_page_links_target_page ON page_links (target_page_id);
CREATE INDEX idx_page_links_broken ON page_links (target_slug) WHERE target_page_id IS NULL;

-- Attachment metadata (binary blobs stored on disk outside webroot or in S3-compatible bucket)
CREATE TABLE attachments (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    page_id         UUID NOT NULL REFERENCES pages(id) ON DELETE CASCADE,
    storage_key     TEXT NOT NULL UNIQUE CHECK (storage_key ~ '^[0-9a-f]{64}$'),
    original_name   TEXT NOT NULL CHECK (length(original_name) <= 180),
    detected_mime   TEXT NOT NULL CHECK (detected_mime IN ('image/png', 'image/jpeg', 'image/webp', 'image/gif', 'application/pdf', 'text/plain')),
    size_bytes      BIGINT NOT NULL CHECK (size_bytes > 0 AND size_bytes <= 10485760),
    sha256_hex      TEXT NOT NULL CHECK (sha256_hex ~ '^[0-9a-f]{64}$'),
    uploaded_by     UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_attachments_page ON attachments (page_id, created_at DESC);

-- Append-only audit log (PostgreSQL is the single source of truth)
CREATE TABLE audit_logs (
    id           BIGSERIAL PRIMARY KEY,
    actor_id     UUID REFERENCES users(id) ON DELETE SET NULL,
    actor_name   TEXT NOT NULL,
    action       TEXT NOT NULL CHECK (length(action) <= 64),
    entity_type  TEXT NOT NULL CHECK (length(entity_type) <= 48),
    entity_id    TEXT NOT NULL CHECK (length(entity_id) <= 128),
    ip_addr      TEXT,
    details      JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_audit_created_at ON audit_logs (created_at DESC);
CREATE INDEX idx_audit_entity ON audit_logs (entity_type, entity_id);
