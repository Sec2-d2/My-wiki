#![forbid(unsafe_code)]

use std::future::Future;

use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum_extra::extract::CookieJar;

use crate::auth::session::{load_session, SessionData, SESSION_COOKIE_NAME};
use crate::domain::types::Role;
use crate::error::AppError;
use crate::security::csrf::verify_csrf;
use crate::AppState;

/// Deny-by-default authenticated user extractor.
/// Every protected endpoint requires this (or `RequireEditor` / `RequireAdmin`).
#[derive(Debug, Clone)]
pub struct RequireAuth {
    pub session: SessionData,
    pub raw_token: String,
}

#[derive(Debug, Clone)]
pub struct RequireEditor(pub RequireAuth);

#[derive(Debug, Clone)]
pub struct RequireAdmin(pub RequireAuth);

impl FromRequestParts<AppState> for RequireAuth {
    type Rejection = AppError;

    fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> impl Future<Output = Result<Self, Self::Rejection>> + Send {
        let state = state.clone();
        async move {
            let jar = CookieJar::from_headers(&parts.headers);
            let raw_token = jar
                .get(SESSION_COOKIE_NAME)
                .map(|c| c.value().to_owned())
                .ok_or(AppError::Unauthorized)?;

            let session = load_session(&state.redis, &raw_token)
                .await?
                .ok_or(AppError::Unauthorized)?;

            // Enforce immediate global revocation & account deactivation (CIS Controls 5.2, 6.2)
            match state.pg.get_sessions_valid_after(session.user_id).await? {
                Some(valid_after) if session.issued_at >= valid_after => {}
                _ => return Err(AppError::Unauthorized),
            }

            verify_csrf(
                &parts.method,
                &parts.headers,
                &state.config.allowed_origin,
                &session.csrf_token,
            )?;

            Ok(Self { session, raw_token })
        }
    }
}

impl FromRequestParts<AppState> for RequireEditor {
    type Rejection = AppError;

    fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> impl Future<Output = Result<Self, Self::Rejection>> + Send {
        let state = state.clone();
        async move {
            let auth = RequireAuth::from_request_parts(parts, &state).await?;
            if !auth.session.role.can_edit() {
                return Err(AppError::Forbidden);
            }
            Ok(Self(auth))
        }
    }
}

impl FromRequestParts<AppState> for RequireAdmin {
    type Rejection = AppError;

    fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> impl Future<Output = Result<Self, Self::Rejection>> + Send {
        let state = state.clone();
        async move {
            let auth = RequireAuth::from_request_parts(parts, &state).await?;
            if auth.session.role != Role::Admin {
                return Err(AppError::Forbidden);
            }
            Ok(Self(auth))
        }
    }
}

/// Optional authentication extractor for endpoints that may expose `public` pages
/// to unauthenticated guests when `app_settings.guest_visibility == 'public_only'`.
/// Fail-closed: any missing cookie, invalid token, or Redis failure downgrades to `None` (guest).
#[derive(Debug, Clone)]
pub struct MaybeAuth(pub Option<RequireAuth>);

impl FromRequestParts<AppState> for MaybeAuth {
    type Rejection = AppError;

    fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> impl Future<Output = Result<Self, Self::Rejection>> + Send {
        let state = state.clone();
        async move {
            let jar = CookieJar::from_headers(&parts.headers);
            let Some(raw_token) = jar.get(SESSION_COOKIE_NAME).map(|c| c.value().to_owned()) else {
                return Ok(Self(None));
            };

            let Ok(Some(session)) = load_session(&state.redis, &raw_token).await else {
                return Ok(Self(None));
            };

            if verify_csrf(
                &parts.method,
                &parts.headers,
                &state.config.allowed_origin,
                &session.csrf_token,
            )
            .is_err()
            {
                return Ok(Self(None));
            }

            Ok(Self(Some(RequireAuth { session, raw_token })))
        }
    }
}

/// Resolves a client identifier for rate limiting, respecting `X-Real-IP` /
/// first hop of `X-Forwarded-For` only when running behind trusted Nginx proxy.
pub fn client_key_from_headers(
    headers: &axum::http::HeaderMap,
    trust_proxy_headers: bool,
) -> String {
    if trust_proxy_headers {
        if let Some(ip) = headers
            .get("x-real-ip")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return ip.chars().take(64).collect();
        }
        if let Some(first) = headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split(',').next())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return first.chars().take(64).collect();
        }
    }
    "anonymous-guest".to_owned()
}

