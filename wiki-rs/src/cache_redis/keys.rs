#![forbid(unsafe_code)]

use crate::domain::types::Slug;

pub const KEY_PREFIX: &str = "wiki:v1:";

/// Validated Redis key wrapper. Prevents untrusted user input from injecting key separators
/// or colliding across namespaces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedisKey(String);

impl RedisKey {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Type: String (JSON), TTL: SESSION_TTL_SECONDS (default 8h)
    pub fn session(token_sha256_hex: &str) -> Self {
        Self(format!("{KEY_PREFIX}session:{token_sha256_hex}"))
    }

    /// Type: String (JSON), TTL: 300s (pending second-factor verification)
    pub fn mfa_challenge(token_sha256_hex: &str) -> Self {
        Self(format!("{KEY_PREFIX}mfa:challenge:{token_sha256_hex}"))
    }

    /// Type: String (counter), TTL: 90s (prevents TOTP replay within ±1 window)
    pub fn mfa_used_step(user_id: &str, step: u64) -> Self {
        Self(format!("{KEY_PREFIX}mfa:used:{user_id}:{step}"))
    }

    /// Type: String (JSON), TTL: 300s (OIDC PKCE verifier + nonce bound to state)
    pub fn sso_state(state_sha256_hex: &str) -> Self {
        Self(format!("{KEY_PREFIX}sso:state:{state_sha256_hex}"))
    }

    /// Type: String (JSON), TTL: 300s
    pub fn page(slug: &Slug) -> Self {
        Self(format!("{KEY_PREFIX}page:{}", slug.as_str()))
    }

    /// Type: String (JSON), TTL: 600s
    pub fn tree() -> Self {
        Self(format!("{KEY_PREFIX}tree:all"))
    }

    /// Type: String (JSON), TTL: 120s
    pub fn recent_pages() -> Self {
        Self(format!("{KEY_PREFIX}list:recent"))
    }

    /// Type: String (JSON), TTL: 180s
    pub fn popular_pages() -> Self {
        Self(format!("{KEY_PREFIX}list:popular"))
    }

    /// Type: String (counter), TTL: 120s
    pub fn rate_limit(bucket: &str, subject_hash: &str, window_minute: i64) -> Self {
        Self(format!("{KEY_PREFIX}rl:{bucket}:{subject_hash}:{window_minute}"))
    }

    /// Type: List (FIFO queue), TTL: none (transient jobs, rebuilt on demand from PG)
    pub fn reindex_queue() -> Self {
        Self(format!("{KEY_PREFIX}jobs:reindex"))
    }
}
