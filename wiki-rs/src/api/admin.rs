#![forbid(unsafe_code)]

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::json;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::auth::extractor::RequireAdmin;
use crate::auth::password::hash_password;
use crate::domain::types::{Role, UserId, Username};
use crate::error::AppError;
use crate::storage_pg::users::{AppSettings, UserSummary};
use crate::AppState;

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateRoleRequest {
    pub role: Role,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateUserRequest {
    pub username: String,
    pub email: String,
    pub password: String,
    pub role: Role,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct CreateUserResponse {
    pub id: UserId,
    pub username: String,
    pub role: Role,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateActiveRequest {
    pub is_active: bool,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateSettingsRequest {
    pub guest_visibility: String,
    pub require_mfa_for_admins: bool,
    pub max_failed_logins: Option<i32>,
    pub lockout_minutes: Option<i32>,
    pub audit_retention_days: Option<i32>,
    pub siem_format: Option<String>,
}

#[utoipa::path(get, path = "/api/v1/admin/users", responses((status = 200, body = Vec<UserSummary>), (status = 403)))]
pub async fn list_users(
    State(state): State<AppState>,
    _admin: RequireAdmin,
) -> Result<Json<Vec<UserSummary>>, AppError> {
    Ok(Json(state.pg.list_users().await?))
}

#[utoipa::path(post, path = "/api/v1/admin/users", request_body = CreateUserRequest, responses((status = 201, body = CreateUserResponse), (status = 403), (status = 409)))]
pub async fn create_user(
    State(state): State<AppState>,
    RequireAdmin(auth): RequireAdmin,
    Json(req): Json<CreateUserRequest>,
) -> Result<(StatusCode, Json<CreateUserResponse>), AppError> {
    let username = Username::parse(&req.username)?;
    if !req.email.contains('@') || req.email.len() > 254 {
        return Err(AppError::Validation("invalid email".to_owned()));
    }
    let password_hash = hash_password(&req.password)?;
    let id = state
        .pg
        .create_user(&username, &req.email, &password_hash, req.role)
        .await?;

    state
        .pg
        .record_audit(
            Some(auth.session.user_id),
            &auth.session.username,
            "user.create",
            "user",
            username.as_str(),
            None,
            json!({ "role": req.role.as_str() }),
        )
        .await;

    Ok((
        StatusCode::CREATED,
        Json(CreateUserResponse {
            id,
            username: username.as_str().to_owned(),
            role: req.role,
        }),
    ))
}

#[utoipa::path(patch, path = "/api/v1/admin/users/{id}/role", params(("id" = Uuid, Path)), request_body = UpdateRoleRequest, responses((status = 204), (status = 400), (status = 403)))]
pub async fn update_role(
    State(state): State<AppState>,
    RequireAdmin(auth): RequireAdmin,
    Path(id): Path<Uuid>,
    Json(req): Json<UpdateRoleRequest>,
) -> Result<StatusCode, AppError> {
    state.pg.update_user_role(UserId(id), req.role).await?;
    state
        .pg
        .record_audit(
            Some(auth.session.user_id),
            &auth.session.username,
            "user.role_update",
            "user",
            &id.to_string(),
            None,
            json!({ "role": req.role.as_str() }),
        )
        .await;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(patch, path = "/api/v1/admin/users/{id}/active", params(("id" = Uuid, Path)), request_body = UpdateActiveRequest, responses((status = 204), (status = 400), (status = 403)))]
pub async fn update_active(
    State(state): State<AppState>,
    RequireAdmin(auth): RequireAdmin,
    Path(id): Path<Uuid>,
    Json(req): Json<UpdateActiveRequest>,
) -> Result<StatusCode, AppError> {
    state.pg.set_user_active(UserId(id), req.is_active).await?;
    state
        .pg
        .record_audit(
            Some(auth.session.user_id),
            &auth.session.username,
            "user.active_update",
            "user",
            &id.to_string(),
            None,
            json!({ "is_active": req.is_active }),
        )
        .await;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(post, path = "/api/v1/admin/users/{id}/revoke-sessions", params(("id" = Uuid, Path)), responses((status = 204), (status = 403), (status = 404)))]
pub async fn revoke_sessions(
    State(state): State<AppState>,
    RequireAdmin(auth): RequireAdmin,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, AppError> {
    state.pg.revoke_user_sessions(UserId(id)).await?;
    state
        .pg
        .record_audit(
            Some(auth.session.user_id),
            &auth.session.username,
            "user.sessions_revoked",
            "user",
            &id.to_string(),
            None,
            json!({ "reason": "admin_revoke_all" }),
        )
        .await;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(get, path = "/api/v1/admin/settings", responses((status = 200, body = AppSettings), (status = 403)))]
pub async fn get_settings(
    State(state): State<AppState>,
    _admin: RequireAdmin,
) -> Result<Json<AppSettings>, AppError> {
    Ok(Json(state.pg.get_app_settings().await?))
}

#[utoipa::path(patch, path = "/api/v1/admin/settings", request_body = UpdateSettingsRequest, responses((status = 200, body = AppSettings), (status = 403)))]
pub async fn update_settings(
    State(state): State<AppState>,
    RequireAdmin(auth): RequireAdmin,
    Json(req): Json<UpdateSettingsRequest>,
) -> Result<Json<AppSettings>, AppError> {
    let updated = state
        .pg
        .update_app_settings(
            &req.guest_visibility,
            req.require_mfa_for_admins,
            req.max_failed_logins,
            req.lockout_minutes,
            req.audit_retention_days,
            req.siem_format.as_deref(),
        )
        .await?;
    state
        .pg
        .record_audit(
            Some(auth.session.user_id),
            &auth.session.username,
            "settings.security_update",
            "app_settings",
            "1",
            None,
            json!({
                "guest_visibility": updated.guest_visibility,
                "require_mfa_for_admins": updated.require_mfa_for_admins,
                "max_failed_logins": updated.max_failed_logins,
                "lockout_minutes": updated.lockout_minutes,
                "audit_retention_days": updated.audit_retention_days,
                "siem_format": updated.siem_format
            }),
        )
        .await;
    Ok(Json(updated))
}
