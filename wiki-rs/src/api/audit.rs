#![forbid(unsafe_code)]

use axum::extract::{Query, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::json;

use crate::auth::extractor::RequireAdmin;
use crate::error::AppError;
use crate::security::siem::{format_cef, format_ecs_json, SiemSeverity};
use crate::storage_pg::audit::{
    AuditEntry, AuditMeta, ContentChangeEntry, FullIntegrityReport,
};
use crate::AppState;

#[derive(Debug, Deserialize)]
pub struct AuditQuery {
    pub limit: Option<i64>,
    pub severity: Option<String>,
    pub category: Option<String>,
    pub since: Option<DateTime<Utc>>,
}

#[derive(Debug, Deserialize)]
pub struct AuditExportQuery {
    pub format: Option<String>,
    pub limit: Option<i64>,
    pub severity: Option<String>,
    pub category: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ContentChangeQuery {
    pub slug: Option<String>,
    pub limit: Option<i64>,
}

#[utoipa::path(get, path = "/api/v1/audit", responses((status = 200, body = Vec<AuditEntry>), (status = 403)))]
pub async fn list_audit(
    State(state): State<AppState>,
    _admin: RequireAdmin,
    Query(q): Query<AuditQuery>,
) -> Result<Json<Vec<AuditEntry>>, AppError> {
    let logs = state
        .pg
        .list_audit_logs_filtered(
            q.limit.unwrap_or(100),
            q.severity.as_deref().filter(|s| !s.is_empty()),
            q.category.as_deref().filter(|s| !s.is_empty()),
            q.since,
        )
        .await?;
    Ok(Json(logs))
}

/// Exports audit logs in SIEM-ready Elastic Common Schema (NDJSON) or ArcSight CEF format.
/// Records its own `audit.export` event per CIS Control 8.9.
#[utoipa::path(get, path = "/api/v1/audit/export", responses((status = 200), (status = 403)))]
pub async fn export_audit(
    State(state): State<AppState>,
    RequireAdmin(admin): RequireAdmin,
    Query(q): Query<AuditExportQuery>,
) -> Result<Response, AppError> {
    let format = q.format.as_deref().unwrap_or("ecs_json");
    let use_cef = format.eq_ignore_ascii_case("cef");
    let logs = state
        .pg
        .list_audit_logs_filtered(
            q.limit.unwrap_or(250),
            q.severity.as_deref().filter(|s| !s.is_empty()),
            q.category.as_deref().filter(|s| !s.is_empty()),
            None,
        )
        .await?;

    let body = logs
        .iter()
        .map(|entry| {
            let ev = entry.to_siem_event();
            if use_cef {
                format_cef(&ev)
            } else {
                format_ecs_json(&ev)
            }
        })
        .collect::<Vec<_>>()
        .join("\n");

    state
        .pg
        .record_audit_siem(
            Some(admin.session.user_id),
            &admin.session.username,
            "audit.export",
            "audit_logs",
            if use_cef { "cef" } else { "ecs_json" },
            None,
            json!({ "format": if use_cef { "cef" } else { "ecs_json" }, "count": logs.len() }),
            AuditMeta {
                actor_role: Some(admin.session.role.as_str()),
                category: "security",
                severity: SiemSeverity::Low,
                outcome: "success",
                cis_control: "CIS 8.9",
                request_id: None,
                user_agent: None,
            },
        )
        .await;

    let mut res = (StatusCode::OK, body).into_response();
    let content_type = if use_cef {
        "text/plain; charset=utf-8"
    } else {
        "application/x-ndjson; charset=utf-8"
    };
    let disp = if use_cef {
        "attachment; filename=\"oplot-audit.cef\""
    } else {
        "attachment; filename=\"oplot-audit-ecs.ndjson\""
    };
    res.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    res.headers_mut()
        .insert(header::CONTENT_DISPOSITION, HeaderValue::from_static(disp));
    res.headers_mut()
        .insert("x-content-type-options", HeaderValue::from_static("nosniff"));
    Ok(res)
}

#[utoipa::path(get, path = "/api/v1/audit/verify", responses((status = 200, body = FullIntegrityReport), (status = 403)))]
pub async fn verify_audit(
    State(state): State<AppState>,
    RequireAdmin(admin): RequireAdmin,
) -> Result<Json<FullIntegrityReport>, AppError> {
    let report = state.pg.verify_audit_integrity().await?;
    state
        .pg
        .record_audit_siem(
            Some(admin.session.user_id),
            &admin.session.username,
            "audit.verify",
            "audit_logs",
            "hash_chain",
            None,
            json!({
                "audit_intact": report.audit_logs.intact,
                "content_intact": report.content_change_logs.intact
            }),
            AuditMeta {
                actor_role: Some(admin.session.role.as_str()),
                category: "security",
                severity: if report.audit_logs.intact && report.content_change_logs.intact {
                    SiemSeverity::Info
                } else {
                    SiemSeverity::Critical
                },
                outcome: if report.audit_logs.intact && report.content_change_logs.intact {
                    "success"
                } else {
                    "failure"
                },
                cis_control: "CIS 8.3",
                request_id: None,
                user_agent: None,
            },
        )
        .await;
    Ok(Json(report))
}

#[utoipa::path(get, path = "/api/v1/audit/content-changes", responses((status = 200, body = Vec<ContentChangeEntry>), (status = 403)))]
pub async fn list_content_changes(
    State(state): State<AppState>,
    _admin: RequireAdmin,
    Query(q): Query<ContentChangeQuery>,
) -> Result<Json<Vec<ContentChangeEntry>>, AppError> {
    let rows = state
        .pg
        .list_content_changes(
            q.limit.unwrap_or(100),
            q.slug.as_deref().filter(|s| !s.is_empty()),
        )
        .await?;
    Ok(Json(rows))
}
