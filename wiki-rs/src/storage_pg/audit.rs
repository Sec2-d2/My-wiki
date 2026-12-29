#![forbid(unsafe_code)]

use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use sqlx::Row;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::domain::types::UserId;
use crate::error::AppError;
use crate::security::siem::{
    compute_audit_chain_hash, compute_content_chain_hash, emit_siem_event, sanitize_log_field,
    SiemEvent, SiemSeverity, GENESIS_HASH,
};
use crate::storage_pg::PgStorage;

const AUDIT_CHAIN_LOCK_ID: i64 = 8_202_612;
const CONTENT_CHAIN_LOCK_ID: i64 = 8_202_613;

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct AuditEntry {
    pub id: i64,
    pub event_id: Uuid,
    pub actor_id: Option<UserId>,
    pub actor_name: String,
    pub actor_role: Option<String>,
    pub action: String,
    pub category: String,
    pub severity: String,
    pub outcome: String,
    pub cis_control: Option<String>,
    pub entity_type: String,
    pub entity_id: String,
    pub ip_addr: Option<String>,
    pub request_id: Option<String>,
    pub user_agent: Option<String>,
    pub details: Value,
    pub prev_hash: String,
    pub entry_hash: String,
    pub created_at: DateTime<Utc>,
}

impl AuditEntry {
    pub fn to_siem_event(&self) -> SiemEvent {
        SiemEvent {
            event_id: self.event_id,
            event_time: self.created_at,
            severity: SiemSeverity::parse_lossy(&self.severity),
            category: self.category.clone(),
            action: self.action.clone(),
            outcome: self.outcome.clone(),
            cis_control: self.cis_control.clone(),
            actor_name: self.actor_name.clone(),
            actor_role: self.actor_role.clone(),
            entity_type: self.entity_type.clone(),
            entity_id: self.entity_id.clone(),
            ip_addr: self.ip_addr.clone(),
            request_id: self.request_id.clone(),
            user_agent: self.user_agent.clone(),
            details: self.details.clone(),
            prev_hash: self.prev_hash.clone(),
            entry_hash: self.entry_hash.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ContentChangeEntry {
    pub id: i64,
    pub event_id: Uuid,
    pub event_time: DateTime<Utc>,
    pub page_id: Option<Uuid>,
    pub page_slug: String,
    pub page_title: String,
    pub from_version: Option<i32>,
    pub to_version: i32,
    pub actor_id: Option<UserId>,
    pub actor_name: String,
    pub actor_role: String,
    pub change_type: String,
    pub summary: String,
    pub lines_added: i32,
    pub lines_removed: i32,
    pub sha256_before: Option<String>,
    pub sha256_after: String,
    pub visibility_before: Option<String>,
    pub visibility_after: Option<String>,
    pub diff_excerpt: String,
    pub ip_addr: Option<String>,
    pub request_id: Option<String>,
    pub prev_hash: String,
    pub entry_hash: String,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ChainVerifyResult {
    pub intact: bool,
    pub checked_entries: usize,
    pub first_invalid_id: Option<i64>,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct FullIntegrityReport {
    pub checked_at: DateTime<Utc>,
    pub audit_logs: ChainVerifyResult,
    pub content_change_logs: ChainVerifyResult,
}

pub struct AuditMeta<'a> {
    pub actor_role: Option<&'a str>,
    pub category: &'a str,
    pub severity: SiemSeverity,
    pub outcome: &'a str,
    pub cis_control: &'a str,
    pub request_id: Option<&'a str>,
    pub user_agent: Option<&'a str>,
}

pub struct ContentChangeInput<'a> {
    pub page_id: Option<Uuid>,
    pub page_slug: &'a str,
    pub page_title: &'a str,
    pub from_version: Option<i32>,
    pub to_version: i32,
    pub actor_id: Option<UserId>,
    pub actor_name: &'a str,
    pub actor_role: &'a str,
    pub change_type: &'a str,
    pub summary: &'a str,
    pub lines_added: i32,
    pub lines_removed: i32,
    pub sha256_before: Option<&'a str>,
    pub sha256_after: &'a str,
    pub visibility_before: Option<&'a str>,
    pub visibility_after: Option<&'a str>,
    pub diff_excerpt: &'a str,
    pub ip_addr: Option<&'a str>,
    pub request_id: Option<&'a str>,
}

impl PgStorage {
    /// Backward-compatible helper that automatically classifies event metadata and chains into SIEM.
    #[allow(clippy::too_many_arguments)]
    pub async fn record_audit(
        &self,
        actor_id: Option<UserId>,
        actor_name: &str,
        action: &str,
        entity_type: &str,
        entity_id: &str,
        ip_addr: Option<&str>,
        details: Value,
    ) {
        let (category, severity, outcome, cis) = classify_action(action);
        self.record_audit_siem(
            actor_id,
            actor_name,
            action,
            entity_type,
            entity_id,
            ip_addr,
            details,
            AuditMeta {
                actor_role: None,
                category,
                severity,
                outcome,
                cis_control: cis,
                request_id: None,
                user_agent: None,
            },
        )
        .await;
    }

    /// Writes a tamper-evident hash-chained audit record inside a locked transaction
    /// and emits a matching SIEM-readable log line (`target = "siem"`).
    #[allow(clippy::too_many_arguments)]
    pub async fn record_audit_siem(
        &self,
        actor_id: Option<UserId>,
        actor_name: &str,
        action: &str,
        entity_type: &str,
        entity_id: &str,
        ip_addr: Option<&str>,
        details: Value,
        meta: AuditMeta<'_>,
    ) {
        let event_id = Uuid::new_v4();
        let event_time = Utc::now();
        let clean_actor = sanitize_log_field(actor_name, 64);
        let clean_action = sanitize_log_field(action, 64);
        let clean_etype = sanitize_log_field(entity_type, 48);
        let clean_eid = sanitize_log_field(entity_id, 128);
        let clean_ip = ip_addr.map(|ip| sanitize_log_field(ip, 64));
        let clean_req_id = meta.request_id.map(|r| sanitize_log_field(r, 64));
        let clean_ua = meta.user_agent.map(|u| sanitize_log_field(u, 200));
        let clean_role = meta.actor_role.map(|r| sanitize_log_field(r, 24));
        let details_str = serde_json::to_string(&details).unwrap_or_else(|_| "{}".to_owned());

        let Ok(mut tx) = self.pool.begin().await else {
            return;
        };

        // Advisory lock guarantees a strictly linear hash chain across concurrent writers
        if sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(AUDIT_CHAIN_LOCK_ID)
            .execute(&mut *tx)
            .await
            .is_err()
        {
            return;
        }

        let prev_hash: String = sqlx::query_scalar(
            "SELECT entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1",
        )
        .fetch_optional(&mut *tx)
        .await
        .ok()
        .flatten()
        .unwrap_or_else(|| GENESIS_HASH.to_owned());

        let entry_hash = compute_audit_chain_hash(
            &prev_hash,
            event_id,
            event_time,
            &clean_actor,
            &clean_action,
            &clean_etype,
            &clean_eid,
            meta.outcome,
            meta.severity.as_str(),
            &details_str,
        );

        let inserted = sqlx::query(
            r#"
            INSERT INTO audit_logs (
                event_id, event_time, actor_id, actor_name, actor_role, action,
                category, severity, outcome, cis_control, entity_type, entity_id,
                ip_addr, request_id, user_agent, details, prev_hash, entry_hash, created_at
            )
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$2)
            "#,
        )
        .bind(event_id)
        .bind(event_time)
        .bind(actor_id.map(|u| u.0))
        .bind(&clean_actor)
        .bind(&clean_role)
        .bind(&clean_action)
        .bind(meta.category)
        .bind(meta.severity.as_str())
        .bind(meta.outcome)
        .bind(meta.cis_control)
        .bind(&clean_etype)
        .bind(&clean_eid)
        .bind(&clean_ip)
        .bind(&clean_req_id)
        .bind(&clean_ua)
        .bind(&details)
        .bind(&prev_hash)
        .bind(&entry_hash)
        .execute(&mut *tx)
        .await;

        if inserted.is_ok() {
            let _ = tx.commit().await;
            let siem_fmt: String = sqlx::query_scalar("SELECT siem_format FROM app_settings WHERE id = 1")
                .fetch_optional(&self.pool)
                .await
                .ok()
                .flatten()
                .unwrap_or_else(|| "ecs_json".to_owned());

            emit_siem_event(
                &SiemEvent {
                    event_id,
                    event_time,
                    severity: meta.severity,
                    category: meta.category.to_owned(),
                    action: clean_action,
                    outcome: meta.outcome.to_owned(),
                    cis_control: Some(meta.cis_control.to_owned()),
                    actor_name: clean_actor,
                    actor_role: clean_role,
                    entity_type: clean_etype,
                    entity_id: clean_eid,
                    ip_addr: clean_ip,
                    request_id: clean_req_id,
                    user_agent: clean_ua,
                    details,
                    prev_hash,
                    entry_hash,
                },
                &siem_fmt,
            );
        }
    }

    /// Writes an immutable text/content change log entry with before/after SHA-256 hashes and hash chain.
    pub async fn record_content_change(&self, input: ContentChangeInput<'_>) {
        let event_id = Uuid::new_v4();
        let event_time = Utc::now();
        let clean_slug = sanitize_log_field(input.page_slug, 180);
        let clean_title = sanitize_log_field(input.page_title, 200);
        let clean_actor = sanitize_log_field(input.actor_name, 64);
        let clean_role = sanitize_log_field(input.actor_role, 24);
        let clean_summary = sanitize_log_field(input.summary, 240);
        // Clamp diff excerpt to keep audit rows bounded while preserving text audit trail
        let diff_excerpt: String = input.diff_excerpt.chars().take(16_000).collect();

        let Ok(mut tx) = self.pool.begin().await else {
            return;
        };
        if sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(CONTENT_CHAIN_LOCK_ID)
            .execute(&mut *tx)
            .await
            .is_err()
        {
            return;
        }

        let prev_hash: String = sqlx::query_scalar(
            "SELECT entry_hash FROM content_change_logs ORDER BY id DESC LIMIT 1",
        )
        .fetch_optional(&mut *tx)
        .await
        .ok()
        .flatten()
        .unwrap_or_else(|| GENESIS_HASH.to_owned());

        let entry_hash = compute_content_chain_hash(
            &prev_hash,
            event_id,
            event_time,
            &clean_slug,
            input.from_version,
            input.to_version,
            &clean_actor,
            input.change_type,
            input.sha256_before,
            input.sha256_after,
        );

        let inserted = sqlx::query(
            r#"
            INSERT INTO content_change_logs (
                event_id, event_time, page_id, page_slug, page_title,
                from_version, to_version, actor_id, actor_name, actor_role,
                change_type, summary, lines_added, lines_removed,
                sha256_before, sha256_after, visibility_before, visibility_after,
                diff_excerpt, ip_addr, request_id, prev_hash, entry_hash
            )
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23)
            "#,
        )
        .bind(event_id)
        .bind(event_time)
        .bind(input.page_id)
        .bind(&clean_slug)
        .bind(&clean_title)
        .bind(input.from_version)
        .bind(input.to_version)
        .bind(input.actor_id.map(|u| u.0))
        .bind(&clean_actor)
        .bind(&clean_role)
        .bind(input.change_type)
        .bind(&clean_summary)
        .bind(input.lines_added.max(0))
        .bind(input.lines_removed.max(0))
        .bind(input.sha256_before)
        .bind(input.sha256_after)
        .bind(input.visibility_before)
        .bind(input.visibility_after)
        .bind(&diff_excerpt)
        .bind(input.ip_addr.map(|ip| sanitize_log_field(ip, 64)))
        .bind(input.request_id.map(|r| sanitize_log_field(r, 64)))
        .bind(&prev_hash)
        .bind(&entry_hash)
        .execute(&mut *tx)
        .await;

        if inserted.is_ok() {
            let _ = tx.commit().await;
        }
    }

    pub async fn list_audit_logs(&self, limit: i64) -> Result<Vec<AuditEntry>, AppError> {
        self.list_audit_logs_filtered(limit, None, None, None).await
    }

    pub async fn list_audit_logs_filtered(
        &self,
        limit: i64,
        severity: Option<&str>,
        category: Option<&str>,
        since: Option<DateTime<Utc>>,
    ) -> Result<Vec<AuditEntry>, AppError> {
        let rows = sqlx::query(
            r#"
            SELECT id, event_id, actor_id, actor_name, actor_role, action, category, severity,
                   outcome, cis_control, entity_type, entity_id, ip_addr, request_id, user_agent,
                   details, prev_hash, entry_hash, event_time
            FROM audit_logs
            WHERE ($2::text IS NULL OR severity = $2)
              AND ($3::text IS NULL OR category = $3)
              AND ($4::timestamptz IS NULL OR event_time >= $4)
            ORDER BY id DESC
            LIMIT $1
            "#,
        )
        .bind(limit.clamp(1, 500))
        .bind(severity)
        .bind(category)
        .bind(since)
        .fetch_all(&self.pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| AuditEntry {
                id: r.get("id"),
                event_id: r.get("event_id"),
                actor_id: r.get::<Option<Uuid>, _>("actor_id").map(UserId),
                actor_name: r.get("actor_name"),
                actor_role: r.get("actor_role"),
                action: r.get("action"),
                category: r.get("category"),
                severity: r.get("severity"),
                outcome: r.get("outcome"),
                cis_control: r.get("cis_control"),
                entity_type: r.get("entity_type"),
                entity_id: r.get("entity_id"),
                ip_addr: r.get("ip_addr"),
                request_id: r.get("request_id"),
                user_agent: r.get("user_agent"),
                details: r.get("details"),
                prev_hash: r.get("prev_hash"),
                entry_hash: r.get("entry_hash"),
                created_at: r.get("event_time"),
            })
            .collect())
    }

    pub async fn list_content_changes(
        &self,
        limit: i64,
        page_slug: Option<&str>,
    ) -> Result<Vec<ContentChangeEntry>, AppError> {
        let rows = sqlx::query(
            r#"
            SELECT id, event_id, event_time, page_id, page_slug, page_title, from_version, to_version,
                   actor_id, actor_name, actor_role, change_type, summary, lines_added, lines_removed,
                   sha256_before, sha256_after, visibility_before, visibility_after, diff_excerpt,
                   ip_addr, request_id, prev_hash, entry_hash
            FROM content_change_logs
            WHERE ($2::text IS NULL OR page_slug = $2)
            ORDER BY id DESC
            LIMIT $1
            "#,
        )
        .bind(limit.clamp(1, 200))
        .bind(page_slug)
        .fetch_all(&self.pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| ContentChangeEntry {
                id: r.get("id"),
                event_id: r.get("event_id"),
                event_time: r.get("event_time"),
                page_id: r.get("page_id"),
                page_slug: r.get("page_slug"),
                page_title: r.get("page_title"),
                from_version: r.get("from_version"),
                to_version: r.get("to_version"),
                actor_id: r.get::<Option<Uuid>, _>("actor_id").map(UserId),
                actor_name: r.get("actor_name"),
                actor_role: r.get("actor_role"),
                change_type: r.get("change_type"),
                summary: r.get("summary"),
                lines_added: r.get("lines_added"),
                lines_removed: r.get("lines_removed"),
                sha256_before: r.get("sha256_before"),
                sha256_after: r.get("sha256_after"),
                visibility_before: r.get("visibility_before"),
                visibility_after: r.get("visibility_after"),
                diff_excerpt: r.get("diff_excerpt"),
                ip_addr: r.get("ip_addr"),
                request_id: r.get("request_id"),
                prev_hash: r.get("prev_hash"),
                entry_hash: r.get("entry_hash"),
            })
            .collect())
    }

    pub async fn verify_audit_integrity(&self) -> Result<FullIntegrityReport, AppError> {
        let audit_rows = sqlx::query(
            r#"
            SELECT id, event_id, event_time, actor_name, action, entity_type, entity_id,
                   outcome, severity, details, prev_hash, entry_hash
            FROM audit_logs
            ORDER BY id ASC
            "#,
        )
        .fetch_all(&self.pool)
        .await?;

        let mut expected_prev = GENESIS_HASH.to_owned();
        let mut audit_res = ChainVerifyResult {
            intact: true,
            checked_entries: audit_rows.len(),
            first_invalid_id: None,
            reason: None,
        };
        for r in &audit_rows {
            let id: i64 = r.get("id");
            let prev: String = r.get("prev_hash");
            let entry_hash: String = r.get("entry_hash");
            if prev != expected_prev {
                audit_res.intact = false;
                audit_res.first_invalid_id = Some(id);
                audit_res.reason = Some("prev_hash mismatch (broken chain link)".to_owned());
                break;
            }
            let details: Value = r.get("details");
            let details_str = serde_json::to_string(&details).unwrap_or_else(|_| "{}".to_owned());
            let recomputed = compute_audit_chain_hash(
                &prev,
                r.get("event_id"),
                r.get("event_time"),
                &r.get::<String, _>("actor_name"),
                &r.get::<String, _>("action"),
                &r.get::<String, _>("entity_type"),
                &r.get::<String, _>("entity_id"),
                &r.get::<String, _>("outcome"),
                &r.get::<String, _>("severity"),
                &details_str,
            );
            if recomputed != entry_hash {
                audit_res.intact = false;
                audit_res.first_invalid_id = Some(id);
                audit_res.reason = Some("entry_hash mismatch (payload tampered)".to_owned());
                break;
            }
            expected_prev = entry_hash;
        }

        let content_rows = sqlx::query(
            r#"
            SELECT id, event_id, event_time, page_slug, from_version, to_version,
                   actor_name, change_type, sha256_before, sha256_after, prev_hash, entry_hash
            FROM content_change_logs
            ORDER BY id ASC
            "#,
        )
        .fetch_all(&self.pool)
        .await?;

        let mut expected_c_prev = GENESIS_HASH.to_owned();
        let mut content_res = ChainVerifyResult {
            intact: true,
            checked_entries: content_rows.len(),
            first_invalid_id: None,
            reason: None,
        };
        for r in &content_rows {
            let id: i64 = r.get("id");
            let prev: String = r.get("prev_hash");
            let entry_hash: String = r.get("entry_hash");
            if prev != expected_c_prev {
                content_res.intact = false;
                content_res.first_invalid_id = Some(id);
                content_res.reason = Some("prev_hash mismatch (broken content chain)".to_owned());
                break;
            }
            let before: Option<String> = r.get("sha256_before");
            let after: String = r.get("sha256_after");
            let recomputed = compute_content_chain_hash(
                &prev,
                r.get("event_id"),
                r.get("event_time"),
                &r.get::<String, _>("page_slug"),
                r.get("from_version"),
                r.get("to_version"),
                &r.get::<String, _>("actor_name"),
                &r.get::<String, _>("change_type"),
                before.as_deref(),
                &after,
            );
            if recomputed != entry_hash {
                content_res.intact = false;
                content_res.first_invalid_id = Some(id);
                content_res.reason = Some("entry_hash mismatch (content audit tampered)".to_owned());
                break;
            }
            expected_c_prev = entry_hash;
        }

        Ok(FullIntegrityReport {
            checked_at: Utc::now(),
            audit_logs: audit_res,
            content_change_logs: content_res,
        })
    }
}

fn classify_action(action: &str) -> (&'static str, SiemSeverity, &'static str, &'static str) {
    match action {
        "auth.login_failed" | "auth.mfa_failed" => {
            ("authentication", SiemSeverity::Medium, "failure", "CIS 8.5")
        }
        "auth.account_locked" | "auth.mfa_replay_blocked" => {
            ("security", SiemSeverity::High, "denied", "CIS 5.2")
        }
        "security.malware_blocked" => ("security", SiemSeverity::Critical, "denied", "CIS 10.1"),
        "page.create_denied"
        | "page.update_denied"
        | "page.delete_denied"
        | "page.rollback_denied"
        | "page.transfer_denied"
        | "attachment.upload_denied" => ("security", SiemSeverity::High, "denied", "CIS 6.8"),
        "auth.login_success" | "auth.sso_login" | "auth.logout" => {
            ("authentication", SiemSeverity::Info, "success", "CIS 6.2")
        }
        "auth.mfa_enabled" | "auth.mfa_disabled" => {
            ("iam", SiemSeverity::Medium, "success", "CIS 6.3")
        }
        "setup.first_admin" => ("iam", SiemSeverity::High, "success", "CIS 5.4"),
        "user.create" | "user.role_update" | "user.active_update" | "user.sessions_revoked" => {
            ("iam", SiemSeverity::Medium, "success", "CIS 5.1")
        }
        "settings.visibility_update" | "settings.security_update" => {
            ("configuration", SiemSeverity::Medium, "success", "CIS 4.1")
        }
        "page.create"
        | "page.update"
        | "page.rollback"
        | "page.soft_delete"
        | "page.transfer_move"
        | "page.transfer_import" => ("content", SiemSeverity::Info, "success", "CIS 8.2"),
        "page.transfer_export" => ("content", SiemSeverity::Low, "success", "CIS 3.12"),
        "audit.export" | "audit.verify" => {
            ("security", SiemSeverity::Low, "success", "CIS 8.9")
        }
        _ => ("system", SiemSeverity::Info, "success", "CIS 8.2"),
    }
}
