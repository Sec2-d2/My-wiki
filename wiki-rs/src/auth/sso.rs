#![forbid(unsafe_code)]

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::cache_redis::{keys::RedisKey, RedisCache};
use crate::config::SsoConfig;
use crate::error::AppError;

const SSO_STATE_TTL_SECONDS: u64 = 300;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingSsoAuth {
    pub pkce_verifier: String,
    pub nonce: String,
}

#[derive(Debug, Deserialize)]
struct OidcDiscovery {
    authorization_endpoint: String,
    token_endpoint: String,
    userinfo_endpoint: String,
}

#[derive(Debug, Deserialize)]
struct TokenResponse {
    access_token: String,
}

#[derive(Debug, Deserialize)]
pub struct OidcUserInfo {
    pub sub: String,
    pub email: String,
    #[serde(default)]
    pub preferred_username: Option<String>,
    #[serde(default)]
    pub email_verified: Option<bool>,
}

/// Initiates an optional OpenID Connect Authorization Code + PKCE (S256) flow.
/// Stores `pkce_verifier` and `nonce` in Redis bound to a SHA-256 hash of `state`.
pub async fn begin_oidc_login(cfg: &SsoConfig, redis: &RedisCache) -> Result<String, AppError> {
    if !cfg.enabled {
        return Err(AppError::NotFound("SSO is disabled".to_owned()));
    }
    let discovery = fetch_discovery(cfg).await?;

    let state = random_url_token(32);
    let nonce = random_url_token(24);
    let pkce_verifier = random_url_token(48);
    let challenge = pkce_s256(&pkce_verifier);

    let key = RedisKey::sso_state(&sha256_hex(&state));
    redis
        .set_json(
            &key,
            &PendingSsoAuth {
                pkce_verifier,
                nonce: nonce.clone(),
            },
            SSO_STATE_TTL_SECONDS,
        )
        .await
        .map_err(|_| AppError::SessionStoreUnavailable)?;

    let url = format!(
        "{}?response_type=code&client_id={}&redirect_uri={}&scope=openid%20email%20profile&state={}&nonce={}&code_challenge={}&code_challenge_method=S256",
        discovery.authorization_endpoint,
        url_encode(&cfg.client_id),
        url_encode(&cfg.redirect_uri),
        url_encode(&state),
        url_encode(&nonce),
        url_encode(&challenge),
    );
    Ok(url)
}

/// Exchanges OIDC authorization code using stored PKCE verifier and returns verified identity.
pub async fn complete_oidc_callback(
    cfg: &SsoConfig,
    redis: &RedisCache,
    state: &str,
    code: &str,
) -> Result<OidcUserInfo, AppError> {
    if !cfg.enabled {
        return Err(AppError::NotFound("SSO is disabled".to_owned()));
    }
    if state.len() < 16 || code.is_empty() {
        return Err(AppError::Validation("invalid sso callback parameters".to_owned()));
    }

    let key = RedisKey::sso_state(&sha256_hex(state));
    let pending: PendingSsoAuth = redis
        .get_json(&key)
        .await
        .ok_or(AppError::Unauthorized)?;
    // Single-use state: delete immediately
    redis.del(&[key]).await;

    let discovery = fetch_discovery(cfg).await?;
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(8))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| AppError::Internal(format!("oidc http client error: {e}")))?;

    let token: TokenResponse = client
        .post(&discovery.token_endpoint)
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", &cfg.redirect_uri),
            ("client_id", &cfg.client_id),
            ("client_secret", &cfg.client_secret),
            ("code_verifier", &pending.pkce_verifier),
        ])
        .send()
        .await
        .map_err(|_| AppError::Unauthorized)?
        .error_for_status()
        .map_err(|_| AppError::Unauthorized)?
        .json()
        .await
        .map_err(|_| AppError::Unauthorized)?;

    let userinfo: OidcUserInfo = client
        .get(&discovery.userinfo_endpoint)
        .bearer_auth(&token.access_token)
        .send()
        .await
        .map_err(|_| AppError::Unauthorized)?
        .error_for_status()
        .map_err(|_| AppError::Unauthorized)?
        .json()
        .await
        .map_err(|_| AppError::Unauthorized)?;

    if userinfo.email_verified == Some(false) {
        return Err(AppError::Forbidden);
    }

    Ok(userinfo)
}

async fn fetch_discovery(cfg: &SsoConfig) -> Result<OidcDiscovery, AppError> {
    let base = cfg.issuer_url.trim_end_matches('/');
    if !base.starts_with("https://") {
        return Err(AppError::Internal("OIDC issuer must use HTTPS".to_owned()));
    }
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| AppError::Internal(format!("oidc client error: {e}")))?;
    client
        .get(format!("{base}/.well-known/openid-configuration"))
        .send()
        .await
        .map_err(|_| AppError::Internal("oidc discovery unreachable".to_owned()))?
        .error_for_status()
        .map_err(|_| AppError::Internal("oidc discovery error".to_owned()))?
        .json()
        .await
        .map_err(|_| AppError::Internal("invalid oidc discovery document".to_owned()))
}

fn random_url_token(bytes_len: usize) -> String {
    let mut buf = vec![0u8; bytes_len];
    OsRng.fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

fn pkce_s256(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

fn sha256_hex(raw: &str) -> String {
    hex::encode(Sha256::digest(raw.as_bytes()))
}

fn url_encode(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}
