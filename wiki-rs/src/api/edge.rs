#![forbid(unsafe_code)]

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::auth::extractor::RequireAdmin;
use crate::error::AppError;
use crate::security::edge::{EdgeSecuritySettings, GeoIpMode, WafMode};
use crate::AppState;

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct VisitorLogRow {
    pub id: i64,
    pub event_time: String,
    pub ip_addr: String,
    pub country_code: String,
    pub device_type: String,
    pub os_name: String,
    pub browser_name: String,
    pub method: String,
    pub path: String,
    pub status_code: i16,
    pub edge_action: String,
    pub rule_id: Option<String>,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct UpdateEdgeSettingsRequest {
    pub ddos_enabled: Option<bool>,
    pub ddos_rps_limit: Option<i32>,
    pub ddos_burst: Option<i32>,
    pub ddos_max_concurrent: Option<i32>,
    pub ddos_ban_minutes: Option<i32>,
    pub waf_enabled: Option<bool>,
    pub waf_mode: Option<WafMode>,
    pub waf_paranoia_level: Option<i16>,
    pub waf_auto_update_crs: Option<bool>,
    pub waf_block_sqli: Option<bool>,
    pub waf_block_xss: Option<bool>,
    pub waf_block_traversal: Option<bool>,
    pub waf_block_rce: Option<bool>,
    pub waf_block_bad_bots: Option<bool>,
    pub geoip_enabled: Option<bool>,
    pub geoip_mode: Option<GeoIpMode>,
    pub geoip_countries: Option<Vec<String>>,
    pub geoip_unknown_action: Option<String>,
    pub visitor_log_enabled: Option<bool>,
    pub visitor_retention_days: Option<i32>,
}

#[utoipa::path(get, path = "/api/v1/admin/edge-settings", responses((status = 200, body = EdgeSecuritySettings)))]
pub async fn get_edge_settings(
    State(state): State<AppState>,
    _admin: RequireAdmin,
) -> Result<Json<EdgeSecuritySettings>, AppError> {
    let row = sqlx::query_as::<_, (bool, i32, i32, i32, i32, bool, String, i16, bool, bool, bool, bool, bool, bool, bool, String, Vec<String>, String, bool, i32)>(
        "SELECT ddos_enabled, ddos_rps_limit, ddos_burst, ddos_max_concurrent, ddos_ban_minutes,
                waf_enabled, waf_mode, waf_paranoia_level, waf_auto_update_crs,
                waf_block_sqli, waf_block_xss, waf_block_traversal, waf_block_rce, waf_block_bad_bots,
                geoip_enabled, geoip_mode, geoip_countries, geoip_unknown_action,
                visitor_log_enabled, visitor_retention_days
         FROM edge_security_settings WHERE id = 1",
    )
    .fetch_one(state.pg.pool())
    .await?;

    let waf_mode = match row.6.as_str() {
        "off" => WafMode::Off,
        "detection" => WafMode::Detection,
        _ => WafMode::Blocking,
    };
    let geoip_mode = match row.15.as_str() {
        "allowlist" => GeoIpMode::Allowlist,
        _ => GeoIpMode::Denylist,
    };

    Ok(Json(EdgeSecuritySettings {
        ddos_enabled: row.0,
        ddos_rps_limit: row.1,
        ddos_burst: row.2,
        ddos_max_concurrent: row.3,
        ddos_ban_minutes: row.4,
        waf_enabled: row.5,
        waf_mode,
        waf_paranoia_level: row.7,
        waf_auto_update_crs: row.8,
        waf_block_sqli: row.9,
        waf_block_xss: row.10,
        waf_block_traversal: row.11,
        waf_block_rce: row.12,
        waf_block_bad_bots: row.13,
        geoip_enabled: row.14,
        geoip_mode,
        geoip_countries: row.16,
        geoip_unknown_action: row.17,
        visitor_log_enabled: row.18,
        visitor_retention_days: row.19,
    }))
}

#[utoipa::path(patch, path = "/api/v1/admin/edge-settings", request_body = UpdateEdgeSettingsRequest, responses((status = 200)))]
pub async fn update_edge_settings(
    State(state): State<AppState>,
    admin: RequireAdmin,
    Json(req): Json<UpdateEdgeSettingsRequest>,
) -> Result<StatusCode, AppError> {
    let countries = req.geoip_countries.map(|list| {
        list.into_iter()
            .map(|c| c.trim().to_ascii_uppercase())
            .filter(|c| c.len() == 2 && c.bytes().all(|b| b.is_ascii_alphabetic()))
            .collect::<Vec<_>>()
    });
    let waf_mode = req.waf_mode.map(|m| match m {
        WafMode::Off => "off",
        WafMode::Detection => "detection",
        WafMode::Blocking => "blocking",
    });
    let geoip_mode = req.geoip_mode.map(|m| match m {
        GeoIpMode::Allowlist => "allowlist",
        GeoIpMode::Denylist => "denylist",
    });

    sqlx::query(
        "UPDATE edge_security_settings SET
            ddos_enabled = COALESCE($1, ddos_enabled),
            ddos_rps_limit = COALESCE($2, ddos_rps_limit),
            ddos_burst = COALESCE($3, ddos_burst),
            ddos_max_concurrent = COALESCE($4, ddos_max_concurrent),
            ddos_ban_minutes = COALESCE($5, ddos_ban_minutes),
            waf_enabled = COALESCE($6, waf_enabled),
            waf_mode = COALESCE($7, waf_mode),
            waf_paranoia_level = COALESCE($8, waf_paranoia_level),
            waf_auto_update_crs = COALESCE($9, waf_auto_update_crs),
            waf_block_sqli = COALESCE($10, waf_block_sqli),
            waf_block_xss = COALESCE($11, waf_block_xss),
            waf_block_traversal = COALESCE($12, waf_block_traversal),
            waf_block_rce = COALESCE($13, waf_block_rce),
            waf_block_bad_bots = COALESCE($14, waf_block_bad_bots),
            geoip_enabled = COALESCE($15, geoip_enabled),
            geoip_mode = COALESCE($16, geoip_mode),
            geoip_countries = COALESCE($17, geoip_countries),
            geoip_unknown_action = COALESCE($18, geoip_unknown_action),
            visitor_log_enabled = COALESCE($19, visitor_log_enabled),
            visitor_retention_days = COALESCE($20, visitor_retention_days),
            updated_at = NOW()
         WHERE id = 1",
    )
    .bind(req.ddos_enabled)
    .bind(req.ddos_rps_limit)
    .bind(req.ddos_burst)
    .bind(req.ddos_max_concurrent)
    .bind(req.ddos_ban_minutes)
    .bind(req.waf_enabled)
    .bind(waf_mode)
    .bind(req.waf_paranoia_level)
    .bind(req.waf_auto_update_crs)
    .bind(req.waf_block_sqli)
    .bind(req.waf_block_xss)
    .bind(req.waf_block_traversal)
    .bind(req.waf_block_rce)
    .bind(req.waf_block_bad_bots)
    .bind(req.geoip_enabled)
    .bind(geoip_mode)
    .bind(countries)
    .bind(req.geoip_unknown_action)
    .bind(req.visitor_log_enabled)
    .bind(req.visitor_retention_days)
    .execute(state.pg.pool())
    .await?;

    state
        .pg
        .record_audit(
            Some(admin.user_id),
            &admin.username,
            "admin.edge_settings_update",
            "edge_security_settings",
            "global",
            "ok",
            Some("Updated Anti-DDoS / WAF / GeoIP policies via admin panel"),
        )
        .await;

    Ok(StatusCode::OK)
}

#[utoipa::path(get, path = "/api/v1/admin/visitors", responses((status = 200, body = [VisitorLogRow])))]
pub async fn list_visitors(
    State(state): State<AppState>,
    _admin: RequireAdmin,
) -> Result<Json<Vec<VisitorLogRow>>, AppError> {
    let rows = sqlx::query_as::<_, (i64, String, String, String, String, String, String, String, String, i16, String, Option<String>)>(
        "SELECT id, to_char(event_time AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"'),
                host(ip_addr), country_code, device_type, os_name, browser_name,
                method, path, status_code, edge_action, rule_id
         FROM visitors_log ORDER BY event_time DESC LIMIT 200",
    )
    .fetch_all(state.pg.pool())
    .await?;

    Ok(Json(
        rows.into_iter()
            .map(|r| VisitorLogRow {
                id: r.0,
                event_time: r.1,
                ip_addr: r.2,
                country_code: r.3,
                device_type: r.4,
                os_name: r.5,
                browser_name: r.6,
                method: r.7,
                path: r.8,
                status_code: r.9,
                edge_action: r.10,
                rule_id: r.11,
            })
            .collect(),
    ))
}

#[utoipa::path(delete, path = "/api/v1/admin/visitors/ban/{ip}", responses((status = 204)))]
pub async fn unban_ip(
    State(state): State<AppState>,
    admin: RequireAdmin,
    Path(ip): Path<String>,
) -> Result<StatusCode, AppError> {
    sqlx::query("DELETE FROM ip_bans WHERE host(ip_addr) = $1")
        .bind(&ip)
        .execute(state.pg.pool())
        .await?;
    state
        .pg
        .record_audit(
            Some(admin.user_id),
            &admin.username,
            "admin.ip_unban",
            "ip_bans",
            &ip,
            "ok",
            Some("Removed IP ban via admin panel"),
        )
        .await;
    Ok(StatusCode::NO_CONTENT)
}
