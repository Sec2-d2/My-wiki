#![forbid(unsafe_code)]

use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::json;
use utoipa::ToSchema;

use crate::auth::password::hash_password;
use crate::domain::types::Username;
use crate::error::AppError;
use crate::AppState;

#[derive(Debug, Serialize, ToSchema)]
pub struct SetupStatusResponse {
    pub setup_required: bool,
    pub guest_visibility: String,
    pub sso_enabled: bool,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct SetupAdminRequest {
    pub username: String,
    pub email: String,
    pub password: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SetupAdminResponse {
    pub username: String,
    pub role: &'static str,
    pub setup_completed: bool,
}

/// Reports whether the instance still requires its first administrator account.
#[utoipa::path(get, path = "/api/v1/setup/status", responses((status = 200, body = SetupStatusResponse)))]
pub async fn setup_status(State(state): State<AppState>) -> Result<Json<SetupStatusResponse>, AppError> {
    let settings = state.pg.get_app_settings().await?;
    Ok(Json(SetupStatusResponse {
        setup_required: !settings.setup_completed,
        guest_visibility: settings.guest_visibility,
        sso_enabled: state.config.sso.enabled,
    }))
}

/// One-time atomic bootstrap of the first administrator account.
/// Locks itself permanently once an admin exists in PostgreSQL.
#[utoipa::path(post, path = "/api/v1/setup/admin", request_body = SetupAdminRequest, responses((status = 201, body = SetupAdminResponse), (status = 409)))]
pub async fn create_first_admin(
    State(state): State<AppState>,
    Json(req): Json<SetupAdminRequest>,
) -> Result<(StatusCode, Json<SetupAdminResponse>), AppError> {
    let username = Username::parse(&req.username)?;
    if !req.email.contains('@') || req.email.len() > 254 {
        return Err(AppError::Validation("invalid email address".to_owned()));
    }
    let password_hash = hash_password(&req.password)?;

    let user_id = state
        .pg
        .bootstrap_first_admin(&username, &req.email, &password_hash)
        .await?;

    state
        .pg
        .record_audit(
            Some(user_id),
            username.as_str(),
            "setup.first_admin_created",
            "user",
            username.as_str(),
            None,
            json!({ "role": "admin" }),
        )
        .await;

    Ok((
        StatusCode::CREATED,
        Json(SetupAdminResponse {
            username: username.as_str().to_owned(),
            role: "admin",
            setup_completed: true,
        }),
    ))
}
