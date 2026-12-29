#![forbid(unsafe_code)]

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;
use thiserror::Error;
use tracing::error;
use utoipa::ToSchema;

/// Unified public API error envelope. Internal SQL/Redis details are logged server-side only.
#[derive(Debug, Serialize, ToSchema)]
pub struct ErrorResponse {
    pub code: &'static str,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_version: Option<i32>,
}

#[derive(Debug, Error)]
pub enum AppError {
    #[error("{0}")]
    Validation(String),
    #[error("authentication required")]
    Unauthorized,
    #[error("insufficient permissions")]
    Forbidden,
    #[error("csrf verification failed")]
    CsrfInvalid,
    #[error("{0}")]
    NotFound(String),
    #[error("version conflict: expected {expected}, current is {current}")]
    Conflict { expected: i32, current: i32 },
    #[error("{0}")]
    Duplicate(String),
    #[error("payload exceeds allowed limit")]
    PayloadTooLarge,
    #[error("unsupported media type: {0}")]
    UnsupportedMediaType(String),
    #[error("rate limit exceeded")]
    RateLimited,
    #[error("account temporarily locked")]
    AccountLocked,
    #[error("session store temporarily unavailable")]
    SessionStoreUnavailable,
    #[error("database error")]
    Database(#[from] sqlx::Error),
    #[error("internal error")]
    Internal(String),
}

impl AppError {
    fn status_and_body(&self) -> (StatusCode, ErrorResponse) {
        match self {
            Self::Validation(msg) => (
                StatusCode::BAD_REQUEST,
                ErrorResponse {
                    code: "VALIDATION_ERROR",
                    message: msg.clone(),
                    current_version: None,
                },
            ),
            Self::Unauthorized => (
                StatusCode::UNAUTHORIZED,
                ErrorResponse {
                    code: "UNAUTHORIZED",
                    message: "Authentication required".to_owned(),
                    current_version: None,
                },
            ),
            Self::Forbidden => (
                StatusCode::FORBIDDEN,
                ErrorResponse {
                    code: "FORBIDDEN",
                    message: "Insufficient role permissions".to_owned(),
                    current_version: None,
                },
            ),
            Self::CsrfInvalid => (
                StatusCode::FORBIDDEN,
                ErrorResponse {
                    code: "CSRF_INVALID",
                    message: "Invalid or missing CSRF token or Origin".to_owned(),
                    current_version: None,
                },
            ),
            Self::NotFound(msg) => (
                StatusCode::NOT_FOUND,
                ErrorResponse {
                    code: "NOT_FOUND",
                    message: msg.clone(),
                    current_version: None,
                },
            ),
            Self::Conflict { expected, current } => (
                StatusCode::CONFLICT,
                ErrorResponse {
                    code: "VERSION_CONFLICT",
                    message: format!(
                        "Page was modified concurrently (expected version {expected}, current version {current}). Refresh and merge your changes."
                    ),
                    current_version: Some(*current),
                },
            ),
            Self::Duplicate(msg) => (
                StatusCode::CONFLICT,
                ErrorResponse {
                    code: "DUPLICATE",
                    message: msg.clone(),
                    current_version: None,
                },
            ),
            Self::PayloadTooLarge => (
                StatusCode::PAYLOAD_TOO_LARGE,
                ErrorResponse {
                    code: "PAYLOAD_TOO_LARGE",
                    message: "Request or file exceeds configured size limit".to_owned(),
                    current_version: None,
                },
            ),
            Self::UnsupportedMediaType(msg) => (
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                ErrorResponse {
                    code: "UNSUPPORTED_MEDIA_TYPE",
                    message: msg.clone(),
                    current_version: None,
                },
            ),
            Self::RateLimited => (
                StatusCode::TOO_MANY_REQUESTS,
                ErrorResponse {
                    code: "RATE_LIMITED",
                    message: "Too many requests. Please retry later.".to_owned(),
                    current_version: None,
                },
            ),
            Self::AccountLocked => (
                StatusCode::LOCKED,
                ErrorResponse {
                    code: "ACCOUNT_LOCKED",
                    message: "Account temporarily locked due to repeated failed sign-in attempts.".to_owned(),
                    current_version: None,
                },
            ),
            Self::SessionStoreUnavailable => (
                StatusCode::SERVICE_UNAVAILABLE,
                ErrorResponse {
                    code: "SESSION_UNAVAILABLE",
                    message: "Authentication store is temporarily unavailable".to_owned(),
                    current_version: None,
                },
            ),
            Self::Database(err) => {
                error!(error = %err, "PostgreSQL query failed");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    ErrorResponse {
                        code: "INTERNAL_ERROR",
                        message: "Internal server error".to_owned(),
                        current_version: None,
                    },
                )
            }
            Self::Internal(err) => {
                error!(error = %err, "Internal error");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    ErrorResponse {
                        code: "INTERNAL_ERROR",
                        message: "Internal server error".to_owned(),
                        current_version: None,
                    },
                )
            }
        }
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let (status, body) = self.status_and_body();
        (status, Json(body)).into_response()
    }
}
