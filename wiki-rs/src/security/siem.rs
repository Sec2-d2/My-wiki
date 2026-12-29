#![forbid(unsafe_code)]

//! SIEM-compatible structured security event formatting (ECS JSON / NDJSON and ArcSight CEF),
//! UTC RFC 3339 millisecond timestamps, log-injection sanitization, and GOST R 34.11-2012
//! (Streebog-512) hash chaining. Maps directly to CIS Controls v8 8.2, 8.3, 8.5, 8.9, and 8.11.

use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::security::gost::{streebog512_hex, GOST_GENESIS_HASH, GOST_HASH_ALGORITHM_ID};

pub const GENESIS_HASH: &str = GOST_GENESIS_HASH;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SiemSeverity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl SiemSeverity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    pub fn cef_level(self) -> u8 {
        match self {
            Self::Info => 2,
            Self::Low => 4,
            Self::Medium => 6,
            Self::High => 8,
            Self::Critical => 10,
        }
    }

    pub fn parse_lossy(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "low" => Self::Low,
            "medium" => Self::Medium,
            "high" => Self::High,
            "critical" => Self::Critical,
            _ => Self::Info,
        }
    }
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct SiemEvent {
    pub event_id: Uuid,
    /// Strict UTC RFC 3339 timestamp with millisecond precision (`YYYY-MM-DDTHH:MM:SS.sssZ`).
    pub event_time: DateTime<Utc>,
    pub severity: SiemSeverity,
    pub category: String,
    pub action: String,
    pub outcome: String,
    pub cis_control: Option<String>,
    pub actor_name: String,
    pub actor_role: Option<String>,
    pub entity_type: String,
    pub entity_id: String,
    pub ip_addr: Option<String>,
    pub request_id: Option<String>,
    pub user_agent: Option<String>,
    pub details: Value,
    pub prev_hash: String,
    pub entry_hash: String,
}

/// Formats a UTC timestamp strictly as RFC 3339 with millisecond precision and trailing `Z`.
pub fn format_utc_ms(ts: DateTime<Utc>) -> String {
    ts.to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// Strips ASCII control characters (including CR/LF) and clamps length to prevent CRLF log injection.
pub fn sanitize_log_field(raw: &str, max_len: usize) -> String {
    raw.chars()
        .filter(|c| !c.is_control() || *c == ' ')
        .take(max_len)
        .collect::<String>()
        .trim()
        .to_owned()
}

/// Escapes header fields for ArcSight CEF (`|`, `\`, newlines).
fn escape_cef_header(raw: &str) -> String {
    sanitize_log_field(raw, 128)
        .replace('\\', "\\\\")
        .replace('|', "\\|")
}

/// Escapes extension values for ArcSight CEF (`\`, `=`, newlines).
fn escape_cef_ext(raw: &str) -> String {
    sanitize_log_field(raw, 512)
        .replace('\\', "\\\\")
        .replace('=', "\\=")
}

/// Computes GOST R 34.11-2012 (Streebog-512) hex digest of a payload string (128 chars).
pub fn sha256_hex(data: &str) -> String {
    streebog512_hex(data)
}

/// Computes a deterministic tamper-evident SHA-256 chain hash over an audit event.
pub fn compute_audit_chain_hash(
    prev_hash: &str,
    event_id: Uuid,
    event_time: DateTime<Utc>,
    actor_name: &str,
    action: &str,
    entity_type: &str,
    entity_id: &str,
    outcome: &str,
    severity: &str,
    details_canonical: &str,
) -> String {
    let payload = format!(
        "{prev}|{id}|{ts}|{actor}|{action}|{etype}|{eid}|{outcome}|{sev}|{details}",
        prev = prev_hash,
        id = event_id,
        ts = format_utc_ms(event_time),
        actor = actor_name,
        action = action,
        etype = entity_type,
        eid = entity_id,
        outcome = outcome,
        sev = severity,
        details = details_canonical,
    );
    sha256_hex(&payload)
}

/// Computes a deterministic tamper-evident SHA-256 chain hash over a content-change log entry.
pub fn compute_content_chain_hash(
    prev_hash: &str,
    event_id: Uuid,
    event_time: DateTime<Utc>,
    page_slug: &str,
    from_version: Option<i32>,
    to_version: i32,
    actor_name: &str,
    change_type: &str,
    sha256_before: Option<&str>,
    sha256_after: &str,
) -> String {
    let payload = format!(
        "{prev}|{id}|{ts}|{slug}|{from}|{to}|{actor}|{ctype}|{before}|{after}",
        prev = prev_hash,
        id = event_id,
        ts = format_utc_ms(event_time),
        slug = page_slug,
        from = from_version.map(|v| v.to_string()).unwrap_or_default(),
        to = to_version,
        actor = actor_name,
        ctype = change_type,
        before = sha256_before.unwrap_or(""),
        after = sha256_after,
    );
    sha256_hex(&payload)
}

/// Renders an event as an Elastic Common Schema (ECS 8.x) single-line JSON record for SIEM ingestion.
pub fn format_ecs_json(ev: &SiemEvent) -> String {
    let doc = json!({
        "@timestamp": format_utc_ms(ev.event_time),
        "ecs": { "version": "8.11.0" },
        "service": { "name": "oplot-wiki", "type": "wiki" },
        "event": {
            "id": ev.event_id,
            "kind": "event",
            "category": [sanitize_log_field(&ev.category, 48)],
            "action": sanitize_log_field(&ev.action, 64),
            "outcome": sanitize_log_field(&ev.outcome, 24),
            "severity": ev.severity.cef_level(),
            "risk_score": ev.severity.cef_level() * 10
        },
        "user": {
            "name": sanitize_log_field(&ev.actor_name, 64),
            "roles": ev.actor_role.as_ref().map(|r| vec![sanitize_log_field(r, 24)]).unwrap_or_default()
        },
        "source": {
            "ip": ev.ip_addr.as_deref().map(|ip| sanitize_log_field(ip, 64))
        },
        "http": {
            "request": { "id": ev.request_id.as_deref().map(|r| sanitize_log_field(r, 64)) }
        },
        "user_agent": {
            "original": ev.user_agent.as_deref().map(|u| sanitize_log_field(u, 200))
        },
        "resource": {
            "type": sanitize_log_field(&ev.entity_type, 48),
            "id": sanitize_log_field(&ev.entity_id, 180)
        },
        "labels": {
            "cis_control": ev.cis_control.as_deref().unwrap_or("CIS 8.2"),
            "hash_algorithm": GOST_HASH_ALGORITHM_ID,
            "prev_hash": ev.prev_hash,
            "entry_hash": ev.entry_hash
        },
        "oplot": {
            "details": ev.details
        }
    });
    serde_json::to_string(&doc).unwrap_or_else(|_| "{}".to_owned())
}

/// Renders an event as ArcSight Common Event Format (`CEF:0|...`) for Syslog/SIEM forwarders.
pub fn format_cef(ev: &SiemEvent) -> String {
    let ext = format!(
        "rt={} eventId={} cat={} act={} outcome={} suser={} src={} dhost=oplot-wiki cs1Label=entityType cs1={} cs2Label=entityId cs2={} cs3Label=cisControl cs3={} cs4Label=requestId cs4={} cs5Label=entryHash cs5={} cs6Label=hashAlg cs6={}",
        ev.event_time.timestamp_millis(),
        escape_cef_ext(&ev.event_id.to_string()),
        escape_cef_ext(&ev.category),
        escape_cef_ext(&ev.action),
        escape_cef_ext(&ev.outcome),
        escape_cef_ext(&ev.actor_name),
        escape_cef_ext(ev.ip_addr.as_deref().unwrap_or("unknown")),
        escape_cef_ext(&ev.entity_type),
        escape_cef_ext(&ev.entity_id),
        escape_cef_ext(ev.cis_control.as_deref().unwrap_or("CIS 8.2")),
        escape_cef_ext(ev.request_id.as_deref().unwrap_or("-")),
        escape_cef_ext(&ev.entry_hash),
        GOST_HASH_ALGORITHM_ID,
    );
    format!(
        "CEF:0|Oplot|Wiki|1.2.0|{}|{}|{}|{}",
        escape_cef_header(&ev.action),
        escape_cef_header(&format!("{} {}", ev.action, ev.outcome)),
        ev.severity.cef_level(),
        ext
    )
}

/// Emits the formatted SIEM event to the dedicated `siem` tracing target for stdout log shipping.
pub fn emit_siem_event(ev: &SiemEvent, format: &str) {
    let line = if format.eq_ignore_ascii_case("cef") {
        format_cef(ev)
    } else {
        format_ecs_json(ev)
    };
    tracing::info!(
        target: "siem",
        event_id = %ev.event_id,
        timestamp = %format_utc_ms(ev.event_time),
        severity = ev.severity.as_str(),
        category = %ev.category,
        action = %ev.action,
        outcome = %ev.outcome,
        cis_control = ev.cis_control.as_deref().unwrap_or("CIS 8.2"),
        siem_payload = %line,
        "siem_security_event"
    );
}
