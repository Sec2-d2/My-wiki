#![forbid(unsafe_code)]

use axum_extra::extract::cookie::{Cookie, SameSite};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::Duration;

use crate::cache_redis::{keys::RedisKey, RedisCache};
use crate::domain::types::{Role, UserId};
use crate::error::AppError;

pub const SESSION_COOKIE_NAME: &str = "oplot_session";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionData {
    pub user_id: UserId,
    pub username: String,
    pub role: Role,
    pub csrf_token: String,
    pub issued_at: i64,
}

pub struct CreatedSession {
    pub raw_token: String,
    pub data: SessionData,
}

/// Creates a CSPRNG 256-bit session token and stores only its SHA-256 digest in Redis.
/// Even if Redis memory is dumped, active session cookies cannot be reconstructed.
pub async fn create_session(
    redis: &RedisCache,
    ttl_seconds: u64,
    user_id: UserId,
    username: String,
    role: Role,
) -> Result<CreatedSession, AppError> {
    let raw_token = random_token_hex_32();
    let csrf_token = random_token_hex_32();
    let data = SessionData {
        user_id,
        username,
        role,
        csrf_token,
        issued_at: chrono::Utc::now().timestamp(),
    };
    let key = RedisKey::session(&hash_token(&raw_token));
    redis
        .set_json(&key, &data, ttl_seconds)
        .await
        .map_err(|_| AppError::SessionStoreUnavailable)?;

    Ok(CreatedSession { raw_token, data })
}

/// Rotates an existing session (deletes old token key, issues new token).
pub async fn rotate_session(
    redis: &RedisCache,
    ttl_seconds: u64,
    old_raw_token: Option<&str>,
    user_id: UserId,
    username: String,
    role: Role,
) -> Result<CreatedSession, AppError> {
    if let Some(old) = old_raw_token {
        let _ = destroy_session(redis, old).await;
    }
    create_session(redis, ttl_seconds, user_id, username, role).await
}

pub async fn load_session(
    redis: &RedisCache,
    raw_token: &str,
) -> Result<Option<SessionData>, AppError> {
    if raw_token.len() != 64 || !raw_token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(None);
    }
    let key = RedisKey::session(&hash_token(raw_token));
    Ok(redis.get_json(&key).await)
}

pub async fn destroy_session(redis: &RedisCache, raw_token: &str) -> Result<(), AppError> {
    if raw_token.len() == 64 && raw_token.bytes().all(|b| b.is_ascii_hexdigit()) {
        let key = RedisKey::session(&hash_token(raw_token));
        redis.del(&[key]).await;
    }
    Ok(())
}

pub fn build_session_cookie(raw_token: String, secure: bool, ttl_seconds: u64) -> Cookie<'static> {
    let clamped = i64::try_from(ttl_seconds).unwrap_or(28_800);
    Cookie::build((SESSION_COOKIE_NAME, raw_token))
        .http_only(true)
        .secure(secure)
        .same_site(SameSite::Strict)
        .path("/")
        .max_age(Duration::seconds(clamped))
        .build()
}

pub fn clear_session_cookie(secure: bool) -> Cookie<'static> {
    Cookie::build((SESSION_COOKIE_NAME, ""))
        .http_only(true)
        .secure(secure)
        .same_site(SameSite::Strict)
        .path("/")
        .max_age(Duration::ZERO)
        .build()
}

fn random_token_hex_32() -> String {
    let mut bytes = [0u8; 32]; // 256 bits of CSPRNG entropy
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn hash_token(raw: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(raw.as_bytes());
    hex::encode(hasher.finalize())
}
