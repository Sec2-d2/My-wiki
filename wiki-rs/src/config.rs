#![forbid(unsafe_code)]

use std::env;
use std::fmt;
use std::path::PathBuf;

use thiserror::Error;

/// Optional OpenID Connect SSO configuration.
#[derive(Clone)]
pub struct SsoConfig {
    pub enabled: bool,
    pub issuer_url: String,
    pub client_id: String,
    pub client_secret: String,
    pub redirect_uri: String,
}

impl fmt::Debug for SsoConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SsoConfig")
            .field("enabled", &self.enabled)
            .field("issuer_url", &self.issuer_url)
            .field("client_id", &self.client_id)
            .field("client_secret", &"[REDACTED]")
            .field("redirect_uri", &self.redirect_uri)
            .finish()
    }
}

/// Validated runtime configuration loaded strictly from environment variables.
/// Custom `Debug` omits secrets so credentials can never leak into structured logs.
#[derive(Clone)]
pub struct AppConfig {
    pub bind_addr: String,
    pub database_url: String,
    pub redis_url: String,
    pub cookie_secure: bool,
    pub trust_proxy_headers: bool,
    pub session_ttl_seconds: u64,
    pub allowed_origin: String,
    pub mfa_master_key: [u8; 32],
    pub sso: SsoConfig,
    pub upload_dir: PathBuf,
    pub max_upload_bytes: usize,
    pub max_page_bytes: usize,
    pub max_request_body_bytes: usize,
    pub rate_limit_login_per_min: u64,
    pub rate_limit_mutation_per_min: u64,
    pub rate_limit_read_per_min: u64,
}

impl fmt::Debug for AppConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppConfig")
            .field("bind_addr", &self.bind_addr)
            .field("database_url", &"[REDACTED]")
            .field("redis_url", &"[REDACTED]")
            .field("cookie_secure", &self.cookie_secure)
            .field("trust_proxy_headers", &self.trust_proxy_headers)
            .field("session_ttl_seconds", &self.session_ttl_seconds)
            .field("allowed_origin", &self.allowed_origin)
            .field("mfa_master_key", &"[REDACTED]")
            .field("sso", &self.sso)
            .field("upload_dir", &self.upload_dir)
            .field("max_upload_bytes", &self.max_upload_bytes)
            .field("max_page_bytes", &self.max_page_bytes)
            .finish()
    }
}

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("missing required environment variable: {0}")]
    Missing(&'static str),
    #[error("invalid value for {name}: {reason}")]
    Invalid { name: &'static str, reason: String },
}

impl AppConfig {
    pub fn from_env() -> Result<Self, ConfigError> {
        let database_url = required("DATABASE_URL")?;
        let redis_url = required("REDIS_URL")?;
        let mfa_master_key = parse_hex_key_32(&required("MFA_MASTER_KEY_HEX")?)?;

        let sso_enabled = optional_bool("SSO_ENABLED", false)?;
        let sso = if sso_enabled {
            SsoConfig {
                enabled: true,
                issuer_url: required("OIDC_ISSUER_URL")?,
                client_id: required("OIDC_CLIENT_ID")?,
                client_secret: required("OIDC_CLIENT_SECRET")?,
                redirect_uri: required("OIDC_REDIRECT_URI")?,
            }
        } else {
            SsoConfig {
                enabled: false,
                issuer_url: String::new(),
                client_id: String::new(),
                client_secret: String::new(),
                redirect_uri: String::new(),
            }
        };

        Ok(Self {
            bind_addr: optional_str("BIND_ADDR", "127.0.0.1:8080"),
            database_url,
            redis_url,
            cookie_secure: optional_bool("COOKIE_SECURE", true)?,
            trust_proxy_headers: optional_bool("TRUST_PROXY_HEADERS", true)?,
            session_ttl_seconds: optional_u64("SESSION_TTL_SECONDS", 28_800)?,
            allowed_origin: optional_str("ALLOWED_ORIGIN", "http://localhost:8080"),
            mfa_master_key,
            sso,
            upload_dir: PathBuf::from(optional_str("UPLOAD_DIR", "/var/lib/oplot/uploads")),
            max_upload_bytes: optional_usize("MAX_UPLOAD_BYTES", 10 * 1024 * 1024)?,
            max_page_bytes: optional_usize("MAX_PAGE_BYTES", 256 * 1024)?,
            max_request_body_bytes: optional_usize("MAX_REQUEST_BODY_BYTES", 12 * 1024 * 1024)?,
            rate_limit_login_per_min: optional_u64("RATE_LIMIT_LOGIN_PER_MIN", 10)?,
            rate_limit_mutation_per_min: optional_u64("RATE_LIMIT_MUTATION_PER_MIN", 60)?,
            rate_limit_read_per_min: optional_u64("RATE_LIMIT_READ_PER_MIN", 300)?,
        })
    }
}

fn parse_hex_key_32(raw: &str) -> Result<[u8; 32], ConfigError> {
    let bytes = hex::decode(raw.trim()).map_err(|e| ConfigError::Invalid {
        name: "MFA_MASTER_KEY_HEX",
        reason: e.to_string(),
    })?;
    bytes.try_into().map_err(|_| ConfigError::Invalid {
        name: "MFA_MASTER_KEY_HEX",
        reason: "must be exactly 64 hex characters (32 bytes)".to_owned(),
    })
}

fn required(name: &'static str) -> Result<String, ConfigError> {
    let val = env::var(name).map_err(|_| ConfigError::Missing(name))?;
    if val.trim().is_empty() {
        return Err(ConfigError::Missing(name));
    }
    Ok(val)
}

fn optional_str(name: &'static str, default: &str) -> String {
    env::var(name)
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| default.to_owned())
}

fn optional_bool(name: &'static str, default: bool) -> Result<bool, ConfigError> {
    match env::var(name) {
        Ok(v) if !v.trim().is_empty() => v.parse::<bool>().map_err(|e| ConfigError::Invalid {
            name,
            reason: e.to_string(),
        }),
        _ => Ok(default),
    }
}

fn optional_u64(name: &'static str, default: u64) -> Result<u64, ConfigError> {
    match env::var(name) {
        Ok(v) if !v.trim().is_empty() => v.parse::<u64>().map_err(|e| ConfigError::Invalid {
            name,
            reason: e.to_string(),
        }),
        _ => Ok(default),
    }
}

fn optional_usize(name: &'static str, default: usize) -> Result<usize, ConfigError> {
    match env::var(name) {
        Ok(v) if !v.trim().is_empty() => v.parse::<usize>().map_err(|e| ConfigError::Invalid {
            name,
            reason: e.to_string(),
        }),
        _ => Ok(default),
    }
}
