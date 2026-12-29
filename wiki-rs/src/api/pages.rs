#![forbid(unsafe_code)]

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::json;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::auth::extractor::{client_key_from_headers, MaybeAuth, RequireAuth, RequireEditor};
use crate::cache_redis::keys::RedisKey;
use crate::domain::diff::{compute_line_diff, DiffKind, DiffLine};
use crate::domain::types::{PageId, Role, SectionName, Slug, TagName};
use crate::error::AppError;
use crate::security::gost::{streebog512_hex, GOST_HASH_ALGORITHM_ID, GOST_PQ_PROFILE_LABEL};
use crate::security::malware::{scan_text_static, scan_with_clamav_if_configured, MalwareScanReport};
use crate::security::rate_limit::RateBucket;
use crate::security::siem::sha256_hex;
use crate::storage_pg::audit::ContentChangeInput;
use crate::storage_pg::pages::{
    CreatePageInput, PageDetail, PageSummary, RevisionItem, UpdatePageInput,
};
use crate::AppState;

const PAGE_CACHE_TTL: u64 = 300;
const TREE_CACHE_TTL: u64 = 600;
const LIST_CACHE_TTL: u64 = 120;

fn default_visibility() -> String {
    "internal".to_owned()
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreatePageRequest {
    pub parent_id: Option<Uuid>,
    pub slug: String,
    pub title: String,
    pub body_md: String,
    pub section: String,
    #[serde(default = "default_visibility")]
    pub visibility: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub summary: String,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdatePageRequest {
    pub expected_version: i32,
    pub parent_id: Option<Uuid>,
    pub title: String,
    pub body_md: String,
    pub section: String,
    #[serde(default = "default_visibility")]
    pub visibility: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub summary: String,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct RollbackRequest {
    pub target_version: i32,
    pub expected_current_version: i32,
}

#[derive(Debug, Deserialize)]
pub struct DiffQuery {
    pub from: i32,
    pub to: i32,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct DiffResponse {
    pub from_version: i32,
    pub to_version: i32,
    pub lines: Vec<DiffLine>,
}

#[utoipa::path(get, path = "/api/v1/pages/tree", responses((status = 200, body = Vec<PageSummary>), (status = 401)))]
pub async fn list_tree(
    State(state): State<AppState>,
    MaybeAuth(auth): MaybeAuth,
) -> Result<Response, AppError> {
    let allowed = resolve_allowed_visibilities(&state, auth.as_ref()).await?;
    let use_shared_cache = matches!(auth.as_ref().map(|a| a.session.role), Some(Role::Editor | Role::Admin));
    if use_shared_cache {
        let key = RedisKey::tree();
        if let Some(cached) = state.redis.get_json::<Vec<PageSummary>>(&key).await {
            return Ok(with_cache_header(Json(cached), "HIT"));
        }
        let tree = state.pg.list_tree_filtered(allowed).await?;
        let _ = state.redis.set_json(&key, &tree, TREE_CACHE_TTL).await;
        return Ok(with_cache_header(Json(tree), if state.redis.is_available() { "MISS" } else { "BYPASS" }));
    }

    let tree = state.pg.list_tree_filtered(allowed).await?;
    Ok(with_cache_header(Json(tree), "FILTERED"))
}

#[utoipa::path(get, path = "/api/v1/pages/recent", responses((status = 200, body = Vec<PageSummary>), (status = 401)))]
pub async fn list_recent(
    State(state): State<AppState>,
    MaybeAuth(auth): MaybeAuth,
) -> Result<Response, AppError> {
    let allowed = resolve_allowed_visibilities(&state, auth.as_ref()).await?;
    let use_shared_cache = matches!(auth.as_ref().map(|a| a.session.role), Some(Role::Editor | Role::Admin));
    if use_shared_cache {
        let key = RedisKey::recent_pages();
        if let Some(cached) = state.redis.get_json::<Vec<PageSummary>>(&key).await {
            return Ok(with_cache_header(Json(cached), "HIT"));
        }
        let recent = state.pg.list_recent_filtered(10, allowed).await?;
        let _ = state.redis.set_json(&key, &recent, LIST_CACHE_TTL).await;
        return Ok(with_cache_header(Json(recent), if state.redis.is_available() { "MISS" } else { "BYPASS" }));
    }

    let recent = state.pg.list_recent_filtered(10, allowed).await?;
    Ok(with_cache_header(Json(recent), "FILTERED"))
}

#[utoipa::path(get, path = "/api/v1/pages/popular", responses((status = 200, body = Vec<PageSummary>), (status = 401)))]
pub async fn list_popular(
    State(state): State<AppState>,
    MaybeAuth(auth): MaybeAuth,
) -> Result<Response, AppError> {
    let allowed = resolve_allowed_visibilities(&state, auth.as_ref()).await?;
    let use_shared_cache = matches!(auth.as_ref().map(|a| a.session.role), Some(Role::Editor | Role::Admin));
    if use_shared_cache {
        let key = RedisKey::popular_pages();
        if let Some(cached) = state.redis.get_json::<Vec<PageSummary>>(&key).await {
            return Ok(with_cache_header(Json(cached), "HIT"));
        }
        let popular = state.pg.list_popular_filtered(10, allowed).await?;
        let _ = state.redis.set_json(&key, &popular, 180).await;
        return Ok(with_cache_header(Json(popular), if state.redis.is_available() { "MISS" } else { "BYPASS" }));
    }

    let popular = state.pg.list_popular_filtered(10, allowed).await?;
    Ok(with_cache_header(Json(popular), "FILTERED"))
}

#[utoipa::path(get, path = "/api/v1/pages/{slug}", params(("slug" = String, Path)), responses((status = 200, body = PageDetail), (status = 401), (status = 404)))]
pub async fn get_page(
    State(state): State<AppState>,
    MaybeAuth(auth): MaybeAuth,
    headers: HeaderMap,
    Path(raw_slug): Path<String>,
) -> Result<Response, AppError> {
    let allowed = resolve_allowed_visibilities(&state, auth.as_ref()).await?;
    let rate_key = auth
        .as_ref()
        .map(|a| a.session.user_id.0.to_string())
        .unwrap_or_else(|| client_key_from_headers(&headers, state.config.trust_proxy_headers));
    state.rate_limiter.check(RateBucket::Read, &rate_key).await?;

    let slug = Slug::parse(raw_slug.trim_start_matches('/'))?;
    let cache_key = RedisKey::page(&slug);

    if let Some(cached) = state.redis.get_json::<PageDetail>(&cache_key).await {
        if !allowed.contains(&cached.visibility.as_str()) {
            // Do not disclose existence of restricted/internal slugs to guests or readers
            return Err(AppError::NotFound("page not found".to_owned()));
        }
        let pg = state.pg.clone();
        let pid = cached.id;
        tokio::spawn(async move {
            pg.increment_view_count(pid).await;
        });
        return Ok(with_cache_header(Json(cached), "HIT"));
    }

    let page = state
        .pg
        .get_page_by_slug(&slug)
        .await?
        .ok_or_else(|| AppError::NotFound("page not found".to_owned()))?;

    if !allowed.contains(&page.visibility.as_str()) {
        return Err(AppError::NotFound("page not found".to_owned()));
    }

    let _ = state.redis.set_json(&cache_key, &page, PAGE_CACHE_TTL).await;
    state.pg.increment_view_count(page.id).await;
    Ok(with_cache_header(
        Json(page),
        if state.redis.is_available() { "MISS" } else { "BYPASS" },
    ))
}

#[utoipa::path(post, path = "/api/v1/pages", request_body = CreatePageRequest, responses((status = 201, body = PageDetail), (status = 403), (status = 409)))]
pub async fn create_page(
    State(state): State<AppState>,
    RequireEditor(auth): RequireEditor,
    Json(req): Json<CreatePageRequest>,
) -> Result<(StatusCode, Json<PageDetail>), AppError> {
    state
        .rate_limiter
        .check(RateBucket::Mutation, &auth.session.user_id.0.to_string())
        .await?;

    if req.body_md.len() > state.config.max_page_bytes {
        return Err(AppError::PayloadTooLarge);
    }
    let slug = Slug::parse(&req.slug)?;
    let section = SectionName::parse(&req.section)?;
    let visibility = validate_visibility(&req.visibility)?;
    let title = validate_title(&req.title)?;
    let tags = parse_tags(&req.tags)?;

    let created = state
        .pg
        .create_page(CreatePageInput {
            parent_id: req.parent_id.map(PageId),
            slug: slug.clone(),
            title,
            body_md: req.body_md,
            section,
            visibility,
            tags,
            author_id: auth.session.user_id,
            summary: clamp_summary(&req.summary, "Initial version"),
        })
        .await?;

    let sha_after = sha256_hex(&created.body_md);
    let added = i32::try_from(created.body_md.lines().count()).unwrap_or(0);
    state.invalidator.on_page_changed(created.id, &slug, None).await;
    state
        .pg
        .record_content_change(ContentChangeInput {
            page_id: Some(created.id.0),
            page_slug: slug.as_str(),
            page_title: &created.title,
            from_version: None,
            to_version: created.version,
            actor_id: Some(auth.session.user_id),
            actor_name: &auth.session.username,
            actor_role: auth.session.role.as_str(),
            change_type: "create",
            summary: &clamp_summary(&req.summary, "Initial version"),
            lines_added: added,
            lines_removed: 0,
            sha256_before: None,
            sha256_after: &sha_after,
            visibility_before: None,
            visibility_after: Some(&created.visibility),
            diff_excerpt: &format!("+ {added} lines (initial version)"),
            ip_addr: None,
            request_id: None,
        })
        .await;
    state
        .pg
        .record_audit(
            Some(auth.session.user_id),
            &auth.session.username,
            "page.create",
            "page",
            slug.as_str(),
            None,
            json!({ "version": created.version, "sha256_after": sha_after, "lines_added": added }),
        )
        .await;

    Ok((StatusCode::CREATED, Json(created)))
}

#[utoipa::path(patch, path = "/api/v1/pages/by-id/{id}", params(("id" = Uuid, Path)), request_body = UpdatePageRequest, responses((status = 200, body = PageDetail), (status = 409)))]
pub async fn update_page(
    State(state): State<AppState>,
    RequireEditor(auth): RequireEditor,
    Path(id): Path<Uuid>,
    Json(req): Json<UpdatePageRequest>,
) -> Result<Json<PageDetail>, AppError> {
    state
        .rate_limiter
        .check(RateBucket::Mutation, &auth.session.user_id.0.to_string())
        .await?;

    if req.body_md.len() > state.config.max_page_bytes {
        return Err(AppError::PayloadTooLarge);
    }
    if req.expected_version < 1 {
        return Err(AppError::Validation("expected_version must be >= 1".to_owned()));
    }

    let section = SectionName::parse(&req.section)?;
    let visibility = validate_visibility(&req.visibility)?;
    let title = validate_title(&req.title)?;
    let tags = parse_tags(&req.tags)?;

    let prev_rev = state
        .pg
        .list_revisions(PageId(id))
        .await
        .ok()
        .and_then(|revs| revs.into_iter().find(|r| r.version == req.expected_version));
    let before_body = prev_rev.as_ref().map(|r| r.body_md.as_str()).unwrap_or("");
    let diff = compute_line_diff(before_body, &req.body_md);
    let added = i32::try_from(diff.iter().filter(|d| matches!(d.kind, DiffKind::Insert)).count()).unwrap_or(0);
    let removed = i32::try_from(diff.iter().filter(|d| matches!(d.kind, DiffKind::Delete)).count()).unwrap_or(0);
    let diff_excerpt: String = diff
        .iter()
        .filter(|d| !matches!(d.kind, DiffKind::Equal))
        .take(80)
        .map(|d| match d.kind {
            DiffKind::Insert => format!("+ {}", d.content),
            DiffKind::Delete => format!("- {}", d.content),
            DiffKind::Equal => format!("  {}", d.content),
        })
        .collect::<Vec<_>>()
        .join("\n");
    let sha_before = prev_rev.as_ref().map(|r| sha256_hex(&r.body_md));
    let sha_after = sha256_hex(&req.body_md);
    let summary_clean = clamp_summary(&req.summary, "Updated page");

    let updated = state
        .pg
        .update_page(UpdatePageInput {
            page_id: PageId(id),
            expected_version: req.expected_version,
            parent_id: req.parent_id.map(PageId),
            title,
            body_md: req.body_md,
            section,
            visibility,
            tags,
            editor_id: auth.session.user_id,
            summary: summary_clean.clone(),
        })
        .await?;

    let slug = Slug::parse(&updated.slug)?;
    state.invalidator.on_page_changed(updated.id, &slug, None).await;
    state
        .pg
        .record_content_change(ContentChangeInput {
            page_id: Some(updated.id.0),
            page_slug: slug.as_str(),
            page_title: &updated.title,
            from_version: Some(req.expected_version),
            to_version: updated.version,
            actor_id: Some(auth.session.user_id),
            actor_name: &auth.session.username,
            actor_role: auth.session.role.as_str(),
            change_type: "update",
            summary: &summary_clean,
            lines_added: added,
            lines_removed: removed,
            sha256_before: sha_before.as_deref(),
            sha256_after: &sha_after,
            visibility_before: None,
            visibility_after: Some(&updated.visibility),
            diff_excerpt: &diff_excerpt,
            ip_addr: None,
            request_id: None,
        })
        .await;
    state
        .pg
        .record_audit(
            Some(auth.session.user_id),
            &auth.session.username,
            "page.update",
            "page",
            slug.as_str(),
            None,
            json!({
                "from_version": req.expected_version,
                "to_version": updated.version,
                "lines_added": added,
                "lines_removed": removed,
                "sha256_after": sha_after
            }),
        )
        .await;

    Ok(Json(updated))
}

#[utoipa::path(delete, path = "/api/v1/pages/by-id/{id}", params(("id" = Uuid, Path)), responses((status = 204), (status = 403)))]
pub async fn delete_page(
    State(state): State<AppState>,
    RequireEditor(auth): RequireEditor,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, AppError> {
    let slug = state.pg.soft_delete_page(PageId(id)).await?;
    state.invalidator.on_page_deleted(&slug).await;
    state
        .pg
        .record_content_change(ContentChangeInput {
            page_id: Some(id),
            page_slug: slug.as_str(),
            page_title: slug.as_str(),
            from_version: None,
            to_version: 1,
            actor_id: Some(auth.session.user_id),
            actor_name: &auth.session.username,
            actor_role: auth.session.role.as_str(),
            change_type: "soft_delete",
            summary: "Page soft-deleted (deleted_at set)",
            lines_added: 0,
            lines_removed: 0,
            sha256_before: None,
            sha256_after: &sha256_hex("deleted"),
            visibility_before: None,
            visibility_after: None,
            diff_excerpt: "soft_delete: page removed from active index",
            ip_addr: None,
            request_id: None,
        })
        .await;
    state
        .pg
        .record_audit(
            Some(auth.session.user_id),
            &auth.session.username,
            "page.soft_delete",
            "page",
            slug.as_str(),
            None,
            json!({ "page_id": id }),
        )
        .await;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(get, path = "/api/v1/pages/by-id/{id}/revisions", params(("id" = Uuid, Path)), responses((status = 200, body = Vec<RevisionItem>)))]
pub async fn list_revisions(
    State(state): State<AppState>,
    _auth: RequireAuth,
    Path(id): Path<Uuid>,
) -> Result<Json<Vec<RevisionItem>>, AppError> {
    let revisions = state.pg.list_revisions(PageId(id)).await?;
    Ok(Json(revisions))
}

#[utoipa::path(get, path = "/api/v1/pages/by-id/{id}/diff", params(("id" = Uuid, Path)), responses((status = 200, body = DiffResponse)))]
pub async fn diff_revisions(
    State(state): State<AppState>,
    _auth: RequireAuth,
    Path(id): Path<Uuid>,
    Query(q): Query<DiffQuery>,
) -> Result<Json<DiffResponse>, AppError> {
    let revisions = state.pg.list_revisions(PageId(id)).await?;
    let from = revisions
        .iter()
        .find(|r| r.version == q.from)
        .ok_or_else(|| AppError::NotFound("source revision not found".to_owned()))?;
    let to = revisions
        .iter()
        .find(|r| r.version == q.to)
        .ok_or_else(|| AppError::NotFound("target revision not found".to_owned()))?;

    Ok(Json(DiffResponse {
        from_version: q.from,
        to_version: q.to,
        lines: compute_line_diff(&from.body_md, &to.body_md),
    }))
}

#[utoipa::path(post, path = "/api/v1/pages/by-id/{id}/rollback", params(("id" = Uuid, Path)), request_body = RollbackRequest, responses((status = 200, body = PageDetail), (status = 409)))]
pub async fn rollback_page(
    State(state): State<AppState>,
    RequireEditor(auth): RequireEditor,
    Path(id): Path<Uuid>,
    Json(req): Json<RollbackRequest>,
) -> Result<Json<PageDetail>, AppError> {
    let prev_rev = state
        .pg
        .list_revisions(PageId(id))
        .await
        .ok()
        .and_then(|revs| revs.into_iter().find(|r| r.version == req.expected_current_version));
    let updated = state
        .pg
        .rollback_to_version(
            PageId(id),
            req.target_version,
            req.expected_current_version,
            auth.session.user_id,
        )
        .await?;

    let sha_before = prev_rev.as_ref().map(|r| sha256_hex(&r.body_md));
    let sha_after = sha256_hex(&updated.body_md);
    let diff = compute_line_diff(
        prev_rev.as_ref().map(|r| r.body_md.as_str()).unwrap_or(""),
        &updated.body_md,
    );
    let added = i32::try_from(diff.iter().filter(|d| matches!(d.kind, DiffKind::Insert)).count()).unwrap_or(0);
    let removed = i32::try_from(diff.iter().filter(|d| matches!(d.kind, DiffKind::Delete)).count()).unwrap_or(0);

    let slug = Slug::parse(&updated.slug)?;
    state.invalidator.on_page_changed(updated.id, &slug, None).await;
    state
        .pg
        .record_content_change(ContentChangeInput {
            page_id: Some(updated.id.0),
            page_slug: slug.as_str(),
            page_title: &updated.title,
            from_version: Some(req.expected_current_version),
            to_version: updated.version,
            actor_id: Some(auth.session.user_id),
            actor_name: &auth.session.username,
            actor_role: auth.session.role.as_str(),
            change_type: "rollback",
            summary: &format!("Rollback to version {}", req.target_version),
            lines_added: added,
            lines_removed: removed,
            sha256_before: sha_before.as_deref(),
            sha256_after: &sha_after,
            visibility_before: None,
            visibility_after: Some(&updated.visibility),
            diff_excerpt: &format!("rollback: v{} -> v{} (target v{})", req.expected_current_version, updated.version, req.target_version),
            ip_addr: None,
            request_id: None,
        })
        .await;
    state
        .pg
        .record_audit(
            Some(auth.session.user_id),
            &auth.session.username,
            "page.rollback",
            "page",
            slug.as_str(),
            None,
            json!({ "target_version": req.target_version, "new_version": updated.version, "sha256_after": sha_after }),
        )
        .await;

    Ok(Json(updated))
}

pub async fn resolve_allowed_visibilities(
    state: &AppState,
    auth: Option<&RequireAuth>,
) -> Result<&'static [&'static str], AppError> {
    match auth.map(|a| a.session.role) {
        Some(Role::Editor | Role::Admin) => Ok(&["public", "internal", "restricted"]),
        Some(Role::Reader) => Ok(&["public", "internal"]),
        None => {
            let settings = state.pg.get_app_settings().await?;
            if settings.guest_visibility == "public_only" {
                Ok(&["public"])
            } else {
                Err(AppError::Unauthorized)
            }
        }
    }
}

fn validate_visibility(raw: &str) -> Result<String, AppError> {
    match raw.trim() {
        "public" => Ok("public".to_owned()),
        "internal" => Ok("internal".to_owned()),
        "restricted" => Ok("restricted".to_owned()),
        _ => Err(AppError::Validation(
            "visibility must be one of: public, internal, restricted".to_owned(),
        )),
    }
}

fn validate_title(raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().count() > 200 {
        return Err(AppError::Validation("title must be 1..=200 chars".to_owned()));
    }
    Ok(trimmed.to_owned())
}

fn parse_tags(raw: &[String]) -> Result<Vec<TagName>, AppError> {
    if raw.len() > 20 {
        return Err(AppError::Validation("maximum 20 tags per page".to_owned()));
    }
    raw.iter().map(|t| TagName::parse(t)).collect()
}

fn clamp_summary(raw: &str, default: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        default.to_owned()
    } else {
        trimmed.chars().take(240).collect()
    }
}

fn with_cache_header<T: IntoResponse>(body: T, status: &'static str) -> Response {
    let mut res = body.into_response();
    res.headers_mut()
        .insert("x-cache", HeaderValue::from_static(status));
    res
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct TransferPackageResponse {
    pub format: String,
    pub hash_algorithm: String,
    pub pq_profile: String,
    pub content_digest: String,
    pub package_digest: String,
    pub scan_report: MalwareScanReport,
    pub slug: String,
    pub title: String,
    pub section: String,
    pub visibility: String,
    pub tags: Vec<String>,
    pub body_md: String,
    pub version: i32,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct ImportTransferRequest {
    pub package: TransferPackageResponse,
}

/// Strictly exports a portable article package only after passing malware scanning (static + optional ClamAV).
#[utoipa::path(post, path = "/api/v1/pages/by-id/{id}/transfer", params(("id" = Uuid, Path)), responses((status = 200, body = TransferPackageResponse), (status = 403), (status = 422)))]
pub async fn export_transfer(
    State(state): State<AppState>,
    RequireEditor(auth): RequireEditor,
    Path(id): Path<Uuid>,
) -> Result<Json<TransferPackageResponse>, AppError> {
    let revisions = state.pg.list_revisions(PageId(id)).await?;
    let latest = revisions
        .first()
        .ok_or_else(|| AppError::NotFound("page not found".to_owned()))?;
    let page_summary = state
        .pg
        .list_tree_filtered(&["public", "internal", "restricted"])
        .await?
        .into_iter()
        .find(|p| p.id.0 == id)
        .ok_or_else(|| AppError::NotFound("page not found".to_owned()))?;

    let mut report = scan_text_static(
        &latest.title,
        &page_summary.slug,
        &[],
        &latest.body_md,
    );
    if let Ok(Some(clam_finding)) = scan_with_clamav_if_configured(latest.body_md.as_bytes()).await {
        report.clean = false;
        report.findings.push(clam_finding);
    }

    if !report.clean {
        state
            .pg
            .record_audit(
                Some(auth.session.user_id),
                &auth.session.username,
                "security.malware_blocked",
                "page",
                &page_summary.slug,
                None,
                json!({ "direction": "export", "findings": report.findings.len() }),
            )
            .await;
        return Err(AppError::Validation(format!(
            "transfer blocked by malware scan ({} findings)",
            report.findings.len()
        )));
    }

    let content_digest = streebog512_hex(&latest.body_md);
    let package_digest = streebog512_hex(&format!(
        "oplot-wiki-transfer-v1|{GOST_HASH_ALGORITHM_ID}|{content_digest}|{}|{}|{}",
        page_summary.slug, latest.title, latest.body_md
    ));

    state
        .pg
        .record_audit(
            Some(auth.session.user_id),
            &auth.session.username,
            "page.transfer_export",
            "page",
            &page_summary.slug,
            None,
            json!({ "hash_algorithm": GOST_HASH_ALGORITHM_ID, "content_digest": content_digest }),
        )
        .await;

    Ok(Json(TransferPackageResponse {
        format: "oplot-wiki-transfer-v1".to_owned(),
        hash_algorithm: GOST_HASH_ALGORITHM_ID.to_owned(),
        pq_profile: GOST_PQ_PROFILE_LABEL.to_owned(),
        content_digest,
        package_digest,
        scan_report: report,
        slug: page_summary.slug,
        title: latest.title.clone(),
        section: page_summary.section,
        visibility: page_summary.visibility,
        tags: Vec::new(),
        body_md: latest.body_md.clone(),
        version: latest.version,
    }))
}

/// Imports a portable article package after verifying GOST Streebog-512 integrity AND re-running malware scan.
#[utoipa::path(post, path = "/api/v1/pages/import-transfer", request_body = ImportTransferRequest, responses((status = 201, body = PageDetail), (status = 403), (status = 400)))]
pub async fn import_transfer(
    State(state): State<AppState>,
    RequireEditor(auth): RequireEditor,
    Json(req): Json<ImportTransferRequest>,
) -> Result<(StatusCode, Json<PageDetail>), AppError> {
    let pkg = req.package;
    if pkg.format != "oplot-wiki-transfer-v1" || pkg.hash_algorithm != GOST_HASH_ALGORITHM_ID {
        return Err(AppError::Validation("unsupported transfer envelope or hash algorithm".to_owned()));
    }

    let recomputed_content = streebog512_hex(&pkg.body_md);
    if recomputed_content != pkg.content_digest {
        return Err(AppError::Validation("GOST Streebog-512 content digest mismatch".to_owned()));
    }
    let recomputed_pkg = streebog512_hex(&format!(
        "oplot-wiki-transfer-v1|{GOST_HASH_ALGORITHM_ID}|{recomputed_content}|{}|{}|{}",
        pkg.slug, pkg.title, pkg.body_md
    ));
    if recomputed_pkg != pkg.package_digest {
        return Err(AppError::Validation("GOST Streebog-512 package digest mismatch".to_owned()));
    }

    let mut report = scan_text_static(&pkg.title, &pkg.slug, &pkg.tags, &pkg.body_md);
    if let Ok(Some(clam_finding)) = scan_with_clamav_if_configured(pkg.body_md.as_bytes()).await {
        report.clean = false;
        report.findings.push(clam_finding);
    }
    if !report.clean {
        state
            .pg
            .record_audit(
                Some(auth.session.user_id),
                &auth.session.username,
                "security.malware_blocked",
                "page",
                &pkg.slug,
                None,
                json!({ "direction": "import", "findings": report.findings.len() }),
            )
            .await;
        return Err(AppError::Validation("import rejected by malware scanner".to_owned()));
    }

    let slug = Slug::parse(&pkg.slug)?;
    let section = SectionName::parse(&pkg.section)?;
    let visibility = validate_visibility(&pkg.visibility)?;
    let title = validate_title(&pkg.title)?;
    let tags = parse_tags(&pkg.tags)?;

    let created = state
        .pg
        .create_page(CreatePageInput {
            parent_id: None,
            slug: slug.clone(),
            title,
            body_md: pkg.body_md,
            section,
            visibility,
            tags,
            author_id: auth.session.user_id,
            summary: "Imported via malware-verified GOST Streebog-512 transfer package".to_owned(),
        })
        .await?;

    state.invalidator.on_page_changed(created.id, &slug, None).await;
    state
        .pg
        .record_audit(
            Some(auth.session.user_id),
            &auth.session.username,
            "page.transfer_import",
            "page",
            slug.as_str(),
            None,
            json!({ "hash_algorithm": GOST_HASH_ALGORITHM_ID, "content_digest": recomputed_content }),
        )
        .await;

    Ok((StatusCode::CREATED, Json(created)))
}
