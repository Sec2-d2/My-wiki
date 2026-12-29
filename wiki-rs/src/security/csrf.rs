#![forbid(unsafe_code)]

use axum::http::{header, HeaderMap, Method};
use subtle::ConstantTimeEq;

use crate::error::AppError;

pub const CSRF_HEADER: &str = "x-csrf-token";

/// Validates CSRF protection on state-changing requests (`POST`, `PUT`, `PATCH`, `DELETE`).
/// Combines strict `Origin` matching with constant-time session-bound CSRF token verification.
pub fn verify_csrf(
    method: &Method,
    headers: &HeaderMap,
    expected_origin: &str,
    session_csrf_token: &str,
) -> Result<(), AppError> {
    if matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS) {
        return Ok(());
    }

    verify_origin_only(headers, expected_origin)?;

    let provided = headers
        .get(CSRF_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .ok_or(AppError::CsrfInvalid)?;

    if provided.len() != session_csrf_token.len() {
        return Err(AppError::CsrfInvalid);
    }

    if provided.as_bytes().ct_eq(session_csrf_token.as_bytes()).into() {
        Ok(())
    } else {
        Err(AppError::CsrfInvalid)
    }
}

/// Used on pre-session login endpoint where only Origin validation applies.
pub fn verify_origin_only(headers: &HeaderMap, expected_origin: &str) -> Result<(), AppError> {
    if let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        if origin.trim() != expected_origin {
            return Err(AppError::CsrfInvalid);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn rejects_missing_csrf_and_wrong_origin() {
        let mut h = HeaderMap::new();
        h.insert(header::ORIGIN, HeaderValue::from_static("https://evil.example"));
        h.insert(CSRF_HEADER, HeaderValue::from_static("tok-123"));
        assert!(verify_csrf(&Method::POST, &h, "https://wiki.internal", "tok-123").is_err());

        h.insert(header::ORIGIN, HeaderValue::from_static("https://wiki.internal"));
        assert!(verify_csrf(&Method::POST, &h, "https://wiki.internal", "tok-123").is_ok());
        assert!(verify_csrf(&Method::POST, &h, "https://wiki.internal", "wrong").is_err());
    }
}
