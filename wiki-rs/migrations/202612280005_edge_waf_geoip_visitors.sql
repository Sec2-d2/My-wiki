-- Миграция 005: Anti-DDoS, open-source WAF (OWASP CRS), GeoIP-блокировка и журнал посетителей/устройств

CREATE TABLE IF NOT EXISTS edge_security_settings (
    id                      SMALLINT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    -- Anti-DDoS
    ddos_enabled            BOOLEAN NOT NULL DEFAULT TRUE,
    ddos_rps_limit          INTEGER NOT NULL DEFAULT 25 CHECK (ddos_rps_limit BETWEEN 1 AND 1000),
    ddos_burst              INTEGER NOT NULL DEFAULT 50 CHECK (ddos_burst BETWEEN 1 AND 5000),
    ddos_max_concurrent     INTEGER NOT NULL DEFAULT 20 CHECK (ddos_max_concurrent BETWEEN 1 AND 500),
    ddos_ban_minutes        INTEGER NOT NULL DEFAULT 15 CHECK (ddos_ban_minutes BETWEEN 1 AND 1440),
    -- WAF (OWASP ModSecurity CRS + встроенная инспекция Axum)
    waf_enabled             BOOLEAN NOT NULL DEFAULT TRUE,
    waf_mode                VARCHAR(16) NOT NULL DEFAULT 'blocking'
                            CHECK (waf_mode IN ('off', 'detection', 'blocking')),
    waf_paranoia_level      SMALLINT NOT NULL DEFAULT 2 CHECK (waf_paranoia_level BETWEEN 1 AND 4),
    waf_auto_update_crs     BOOLEAN NOT NULL DEFAULT TRUE,
    waf_block_sqli          BOOLEAN NOT NULL DEFAULT TRUE,
    waf_block_xss           BOOLEAN NOT NULL DEFAULT TRUE,
    waf_block_traversal     BOOLEAN NOT NULL DEFAULT TRUE,
    waf_block_rce           BOOLEAN NOT NULL DEFAULT TRUE,
    waf_block_bad_bots      BOOLEAN NOT NULL DEFAULT TRUE,
    -- GeoIP blocking (ISO 3166-1 alpha-2)
    geoip_enabled           BOOLEAN NOT NULL DEFAULT FALSE,
    geoip_mode              VARCHAR(16) NOT NULL DEFAULT 'denylist'
                            CHECK (geoip_mode IN ('allowlist', 'denylist')),
    geoip_countries         TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    geoip_unknown_action    VARCHAR(16) NOT NULL DEFAULT 'allow'
                            CHECK (geoip_unknown_action IN ('allow', 'block')),
    -- Посетители и устройства
    visitor_log_enabled     BOOLEAN NOT NULL DEFAULT TRUE,
    visitor_retention_days  INTEGER NOT NULL DEFAULT 90 CHECK (visitor_retention_days BETWEEN 7 AND 3650),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO edge_security_settings (id) VALUES (1)
ON CONFLICT (id) DO NOTHING;

CREATE TABLE IF NOT EXISTS ip_bans (
    ip_addr     INET PRIMARY KEY,
    reason      VARCHAR(128) NOT NULL,
    source      VARCHAR(32) NOT NULL CHECK (source IN ('ddos', 'waf', 'geoip', 'admin')),
    banned_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at  TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS visitors_log (
    id              BIGSERIAL PRIMARY KEY,
    event_time      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    ip_addr         INET NOT NULL,
    country_code    CHAR(2) NOT NULL DEFAULT 'ZZ',
    device_type     VARCHAR(16) NOT NULL CHECK (device_type IN ('desktop', 'mobile', 'tablet', 'bot')),
    os_name         VARCHAR(64) NOT NULL,
    browser_name    VARCHAR(64) NOT NULL,
    user_agent      TEXT NOT NULL,
    method          VARCHAR(10) NOT NULL,
    path            VARCHAR(512) NOT NULL,
    status_code     SMALLINT NOT NULL,
    edge_action     VARCHAR(32) NOT NULL
                    CHECK (edge_action IN ('allow', 'waf_detected', 'waf_blocked', 'ddos_banned', 'geoip_blocked', 'ip_banned')),
    rule_id         VARCHAR(64)
);

CREATE INDEX IF NOT EXISTS idx_visitors_log_time ON visitors_log (event_time DESC);
CREATE INDEX IF NOT EXISTS idx_visitors_log_country ON visitors_log (country_code);
CREATE INDEX IF NOT EXISTS idx_visitors_log_action ON visitors_log (edge_action);
CREATE INDEX IF NOT EXISTS idx_visitors_log_ip ON visitors_log (ip_addr);
