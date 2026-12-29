#![forbid(unsafe_code)]

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Query, State};
use axum::http::HeaderMap;
use axum::response::Redirect;
use axum::Json;
use axum_extra::extract::CookieJar;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use utoipa::ToSchema;

use crate::auth::extractor::RequireAuth;
use crate::auth::mfa::{
    build_otpauth_uri, decrypt_secret, encrypt_secret, generate_recovery_codes,
    generate_totp_secret, match_recovery_code, verify_totp_with_step,
};
use crate::auth::password::{dummy_verify, hash_password, verify_password};
use crate::auth::session::{
    build_session_cookie, clear_session_cookie, destroy_session, rotate_session,
    SESSION_COOKIE_NAME,
};
use crate::auth::sso::{begin_oidc_login, complete_oidc_callback};
use crate::cache_redis::keys::RedisKey;
use crate::domain::types::{Role, UserId, Username};
use crate::error::AppError;
use crate::security::csrf::verify_origin_only;
use crate::security::rate_limit::RateBucket;
use crate::AppState;

#[derive(Debug, Deserialize, ToSchema)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct LoginResponse {
    pub mfa_required: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub challenge_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<MeResponse>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct MeResponse {
    pub user_id: UserId,
    pub username: String,
    pub role: Role,
    pub csrf_token: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct MfaChallenge {
    user_id: UserId,
    username: String,
    role: Role,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct MfaVerifyRequest {
    pub challenge_token: String,
    pub code: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct MfaSetupResponse {
    pub otpauth_uri: String,
    pub secret_base32: String,
    pub recovery_codes: Vec<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct MfaConfirmRequest {
    pub secret_base32: String,
    pub code: String,
}

#[derive(Debug, Deserialize)]
pub struct SsoCallbackQuery {
    pub state: String,
    pub code: String,
}

#[utoipa::path(post, path = "/api/v1/auth/login", request_body = LoginRequest, responses((status = 200, body = LoginResponse), (status = 401), (status = 429)))]
pub async fn login(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    jar: CookieJar,
    Json(payload): Json<LoginRequest>,
) -> Result<(CookieJar, Json<LoginResponse>), AppError> {
    verify_origin_only(&headers, &state.config.allowed_origin)?;

    let ip = addr.ip().to_string();
    state.rate_limiter.check(RateBucket::Login, &ip).await?;

    let username = Username::parse(&payload.username).map_err(|_| AppError::Unauthorized)?;
    if payload.password.is_empty() || payload.password.len() > 256 {
        dummy_verify();
        return Err(AppError::Unauthorized);
    }

    let user = state.pg.find_user_by_username(&username).await?;
    let Some(user) = user.filter(|u| u.is_active && u.auth_provider == "local") else {
        dummy_verify();
        state
            .pg
            .record_audit(None, username.as_str(), "auth.login_failed", "user", username.as_str(), Some(&ip), json!({"reason": "unknown_or_inactive"}))
            .await;
        return Err(AppError::Unauthorized);
    };

    // Check temporary brute-force lockout (CIS Controls 5.2, 6.2)
    if let Some(until) = user.locked_until {
        if until > chrono::Utc::now() {
            state
                .pg
                .record_audit(
                    Some(user.id),
                    &user.username,
                    "auth.account_locked",
                    "user",
                    &user.username,
                    Some(&ip),
                    json!({ "locked_until": until.to_rfc3339() }),
                )
                .await;
            return Err(AppError::AccountLocked);
        }
    }

    if !verify_password(&payload.password, &user.password_hash) {
        let settings = state.pg.get_app_settings().await?;
        let (attempts, locked_until) = state
            .pg
            .record_failed_login(user.id, settings.max_failed_logins, settings.lockout_minutes)
            .await?;
        let action = if locked_until.is_some() && attempts >= settings.max_failed_logins {
            "auth.account_locked"
        } else {
            "auth.login_failed"
        };
        state
            .pg
            .record_audit(
                Some(user.id),
                &user.username,
                action,
                "user",
                &user.username,
                Some(&ip),
                json!({
                    "reason": "bad_password",
                    "failed_attempts": attempts,
                    "locked_until": locked_until.map(|t| t.to_rfc3339())
                }),
            )
            .await;
        return if action == "auth.account_locked" {
            Err(AppError::AccountLocked)
        } else {
            Err(AppError::Unauthorized)
        };
    }

    state.pg.clear_failed_logins(user.id).await?;

    // Two-step login when MFA is enabled on the account
    if user.mfa_enabled {
        let mut raw = [0u8; 32];
        OsRng.fill_bytes(&mut raw);
        let challenge_token = hex::encode(raw);
        let challenge_key = RedisKey::mfa_challenge(&sha256_hex(&challenge_token));
        state
            .redis
            .set_json(
                &challenge_key,
                &MfaChallenge {
                    user_id: user.id,
                    username: user.username.clone(),
                    role: user.role,
                },
                300,
            )
            .await
            .map_err(|_| AppError::SessionStoreUnavailable)?;

        return Ok((
            jar,
            Json(LoginResponse {
                mfa_required: true,
                challenge_token: Some(challenge_token),
                user: None,
            }),
        ));
    }

    let old_token = jar.get(SESSION_COOKIE_NAME).map(|c| c.value().to_owned());
    let created = rotate_session(
        &state.redis,
        state.config.session_ttl_seconds,
        old_token.as_deref(),
        user.id,
        user.username.clone(),
        user.role,
    )
    .await?;

    state
        .pg
        .record_audit(Some(user.id), &user.username, "auth.login_success", "user", &user.username, Some(&ip), json!({"mfa": false}))
        .await;

    let cookie = build_session_cookie(
        created.raw_token,
        state.config.cookie_secure,
        state.config.session_ttl_seconds,
    );

    Ok((
        jar.add(cookie),
        Json(LoginResponse {
            mfa_required: false,
            challenge_token: None,
            user: Some(MeResponse {
                user_id: user.id,
                username: user.username,
                role: user.role,
                csrf_token: created.data.csrf_token,
            }),
        }),
    ))
}

/// Completes step 2 of MFA login using a TOTP code (with Redis replay guard) or single-use recovery code.
#[utoipa::path(post, path = "/api/v1/auth/mfa/verify", request_body = MfaVerifyRequest, responses((status = 200, body = MeResponse), (status = 401), (status = 429)))]
pub async fn mfa_verify(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    jar: CookieJar,
    Json(req): Json<MfaVerifyRequest>,
) -> Result<(CookieJar, Json<MeResponse>), AppError> {
    state
        .rate_limiter
        .check(RateBucket::Login, &addr.ip().to_string())
        .await?;

    let challenge_key = RedisKey::mfa_challenge(&sha256_hex(&req.challenge_token));
    let challenge: MfaChallenge = state
        .redis
        .get_json(&challenge_key)
        .await
        .ok_or(AppError::Unauthorized)?;

    let user = state
        .pg
        .find_user_by_id(challenge.user_id)
        .await?
        .filter(|u| u.is_active && u.mfa_enabled)
        .ok_or(AppError::Unauthorized)?;

    let secret_enc = user.mfa_secret_enc.as_deref().ok_or(AppError::Unauthorized)?;
    let secret_b32 = decrypt_secret(&state.config.mfa_master_key, secret_enc)?;
    let now_unix = u64::try_from(chrono::Utc::now().timestamp()).unwrap_or(0);

    let verified = if let Some(step) = verify_totp_with_step(&secret_b32, &req.code, now_unix) {
        let replay_key = RedisKey::mfa_used_step(&user.id.0.to_string(), step);
        if state.redis.incr_with_ttl(&replay_key, 90).await.unwrap_or(1) > 1 {
            state
                .pg
                .record_audit(
                    Some(user.id),
                    &user.username,
                    "auth.mfa_replay_blocked",
                    "user",
                    &user.username,
                    Some(&addr.ip().to_string()),
                    json!({ "totp_step": step }),
                )
                .await;
            return Err(AppError::Unauthorized); // Replay attack blocked
        }
        true
    } else if let Some(idx) = match_recovery_code(&req.code, &user.mfa_recovery_hashes) {
        let mut remaining = user.mfa_recovery_hashes.clone();
        remaining.remove(idx);
        state.pg.consume_recovery_code(user.id, &remaining).await?;
        true
    } else {
        false
    };

    if !verified {
        state
            .pg
            .record_audit(Some(user.id), &user.username, "auth.mfa_failed", "user", &user.username, None, json!({}))
            .await;
        return Err(AppError::Unauthorized);
    }

    state.redis.del(&[challenge_key]).await;

    let created = rotate_session(
        &state.redis,
        state.config.session_ttl_seconds,
        None,
        user.id,
        user.username.clone(),
        user.role,
    )
    .await?;

    state
        .pg
        .record_audit(Some(user.id), &user.username, "auth.login_success", "user", &user.username, None, json!({"mfa": true}))
        .await;

    let cookie = build_session_cookie(
        created.raw_token,
        state.config.cookie_secure,
        state.config.session_ttl_seconds,
    );

    Ok((
        jar.add(cookie),
        Json(MeResponse {
            user_id: user.id,
            username: user.username,
            role: user.role,
            csrf_token: created.data.csrf_token,
        }),
    ))
}

#[utoipa::path(post, path = "/api/v1/auth/mfa/setup", responses((status = 200, body = MfaSetupResponse)))]
pub async fn mfa_setup(
    State(state): State<AppState>,
    auth: RequireAuth,
) -> Result<Json<MfaSetupResponse>, AppError> {
    let secret_base32 = generate_totp_secret();
    let enc = encrypt_secret(&state.config.mfa_master_key, &secret_base32)?;
    let (plain_codes, hashed_codes) = generate_recovery_codes()?;

    state
        .pg
        .save_mfa_secret(auth.session.user_id, &enc, &hashed_codes, false)
        .await?;

    Ok(Json(MfaSetupResponse {
        otpauth_uri: build_otpauth_uri("OplotWiki", &auth.session.username, &secret_base32),
        secret_base32,
        recovery_codes: plain_codes,
    }))
}

#[utoipa::path(post, path = "/api/v1/auth/mfa/confirm", request_body = MfaConfirmRequest, responses((status = 200), (status = 400)))]
pub async fn mfa_confirm(
    State(state): State<AppState>,
    auth: RequireAuth,
    Json(req): Json<MfaConfirmRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    let user = state
        .pg
        .find_user_by_id(auth.session.user_id)
        .await?
        .ok_or(AppError::Unauthorized)?;

    let secret_enc = user.mfa_secret_enc.as_deref().ok_or_else(|| {
        AppError::Validation("run /api/v1/auth/mfa/setup first".to_owned())
    })?;
    let stored_secret = decrypt_secret(&state.config.mfa_master_key, secret_enc)?;
    let now_unix = u64::try_from(chrono::Utc::now().timestamp()).unwrap_or(0);

    if verify_totp_with_step(&stored_secret, &req.code, now_unix).is_none() {
        return Err(AppError::Validation("invalid TOTP verification code".to_owned()));
    }

    state
        .pg
        .save_mfa_secret(user.id, secret_enc, &user.mfa_recovery_hashes, true)
        .await?;

    state
        .pg
        .record_audit(Some(user.id), &user.username, "auth.mfa_enabled", "user", &user.username, None, json!({}))
        .await;

    Ok(Json(json!({ "mfa_enabled": true })))
}

#[utoipa::path(post, path = "/api/v1/auth/mfa/disable", responses((status = 200)))]
pub async fn mfa_disable(
    State(state): State<AppState>,
    auth: RequireAuth,
) -> Result<Json<serde_json::Value>, AppError> {
    let settings = state.pg.get_app_settings().await?;
    if settings.require_mfa_for_admins && auth.session.role == Role::Admin {
        return Err(AppError::Forbidden);
    }
    state.pg.disable_mfa(auth.session.user_id).await?;
    state
        .pg
        .record_audit(Some(auth.session.user_id), &auth.session.username, "auth.mfa_disabled", "user", &auth.session.username, None, json!({}))
        .await;
    Ok(Json(json!({ "mfa_enabled": false })))
}

/// Optional OIDC SSO initiation endpoint (returns 404 when `SSO_ENABLED=false`).
#[utoipa::path(get, path = "/api/v1/auth/sso/login", responses((status = 307), (status = 404)))]
pub async fn sso_login(State(state): State<AppState>) -> Result<Redirect, AppError> {
    let url = begin_oidc_login(&state.config.sso, &state.redis).await?;
    Ok(Redirect::temporary(&url))
}

#[utoipa::path(get, path = "/api/v1/auth/sso/callback", responses((status = 303), (status = 401), (status = 404)))]
pub async fn sso_callback(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(q): Query<SsoCallbackQuery>,
) -> Result<(CookieJar, Redirect), AppError> {
    let identity = complete_oidc_callback(&state.config.sso, &state.redis, &q.state, &q.code).await?;

    let mut random_pw = [0u8; 32];
    OsRng.fill_bytes(&mut random_pw);
    let unusable_hash = hash_password(&hex::encode(random_pw))?;

    let user = state
        .pg
        .find_or_provision_oidc_user(
            &identity.sub,
            &identity.email,
            identity.preferred_username.as_deref(),
            &unusable_hash,
        )
        .await?;

    if !user.is_active {
        return Err(AppError::Forbidden);
    }

    let created = rotate_session(
        &state.redis,
        state.config.session_ttl_seconds,
        jar.get(SESSION_COOKIE_NAME).map(|c| c.value()),
        user.id,
        user.username.clone(),
        user.role,
    )
    .await?;

    state
        .pg
        .record_audit(Some(user.id), &user.username, "auth.sso_login", "user", &user.username, None, json!({"provider": "oidc"}))
        .await;

    let cookie = build_session_cookie(
        created.raw_token,
        state.config.cookie_secure,
        state.config.session_ttl_seconds,
    );
    Ok((jar.add(cookie), Redirect::to("/")))
}

#[utoipa::path(post, path = "/api/v1/auth/logout", responses((status = 200)))]
pub async fn logout(
    State(state): State<AppState>,
    auth: RequireAuth,
    jar: CookieJar,
) -> Result<(CookieJar, Json<serde_json::Value>), AppError> {
    destroy_session(&state.redis, &auth.raw_token).await?;
    state
        .pg
        .record_audit(Some(auth.session.user_id), &auth.session.username, "auth.logout", "user", &auth.session.username, None, json!({}))
        .await;
    Ok((jar.add(clear_session_cookie(state.config.cookie_secure)), Json(json!({ "ok": true }))))
}

#[utoipa::path(get, path = "/api/v1/auth/me", responses((status = 200, body = MeResponse), (status = 401)))]
pub async fn me(auth: RequireAuth) -> Json<MeResponse> {
    Json(MeResponse {
        user_id: auth.session.user_id,
        username: auth.session.username,
        role: auth.session.role,
        csrf_token: auth.session.csrf_token,
    })
}

fn sha256_hex(raw: &str) -> String {
    hex::encode(Sha256::digest(raw.as_bytes()))
}
