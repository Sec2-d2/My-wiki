#![forbid(unsafe_code)]

pub mod admin;
pub mod attachments;
pub mod audit;
pub mod auth;
pub mod edge;
pub mod pages;
pub mod search;
pub mod setup;

use axum::extract::DefaultBodyLimit;
use axum::middleware;
use axum::routing::{get, patch, post};
use axum::{Json, Router};
use serde::Serialize;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::request_id::{MakeRequestUuid, PropagateRequestIdLayer, SetRequestIdLayer};
use tower_http::trace::TraceLayer;
use utoipa::OpenApi;
use utoipa_swagger_ui::SwaggerUi;

use crate::security::headers::apply_security_headers;
use crate::AppState;

#[derive(OpenApi)]
#[openapi(
    info(
        title = "Oplot Wiki API",
        version = "1.1.0",
        description = "Secure-by-design internal wiki REST API behind Nginx TLS proxy with MFA (TOTP), optional OIDC SSO, first-run admin bootstrap, and guest visibility policies."
    ),
    paths(
        setup::setup_status,
        setup::create_first_admin,
        auth::login,
        auth::mfa_verify,
        auth::mfa_setup,
        auth::mfa_confirm,
        auth::mfa_disable,
        auth::sso_login,
        auth::sso_callback,
        auth::logout,
        auth::me,
        pages::list_tree,
        pages::list_recent,
        pages::list_popular,
        pages::get_page,
        pages::create_page,
        pages::update_page,
        pages::delete_page,
        pages::list_revisions,
        pages::diff_revisions,
        pages::rollback_page,
        pages::export_transfer,
        pages::import_transfer,
        search::search_pages,
        attachments::upload_attachment,
        attachments::download_attachment,
        audit::list_audit,
        audit::export_audit,
        audit::verify_audit,
        audit::list_content_changes,
        admin::list_users,
        admin::create_user,
        admin::update_role,
        admin::update_active,
        admin::revoke_sessions,
        admin::get_settings,
        admin::update_settings,
        edge::get_edge_settings,
        edge::update_edge_settings,
        edge::list_visitors,
        edge::unban_ip,
    ),
    components(schemas(
        crate::error::ErrorResponse,
        setup::SetupStatusResponse,
        setup::SetupAdminRequest,
        setup::SetupAdminResponse,
        auth::LoginRequest,
        auth::LoginResponse,
        auth::MeResponse,
        auth::MfaVerifyRequest,
        auth::MfaSetupResponse,
        auth::MfaConfirmRequest,
        pages::CreatePageRequest,
        pages::UpdatePageRequest,
        pages::RollbackRequest,
        pages::TransferPackageResponse,
        pages::ImportTransferRequest,
        crate::security::malware::MalwareFinding,
        crate::security::malware::MalwareScanReport,
        crate::storage_pg::pages::PageDetail,
        crate::storage_pg::pages::PageSummary,
        crate::storage_pg::pages::BreadcrumbItem,
        crate::storage_pg::pages::RevisionItem,
        crate::storage_pg::users::UserSummary,
        crate::storage_pg::users::AppSettings,
        crate::domain::markdown::TocItem,
        crate::domain::diff::DiffLine,
        crate::domain::diff::DiffKind,
        crate::storage_pg::search::SearchHit,
        crate::storage_pg::search::SearchResultPage,
        crate::storage_pg::attachments::AttachmentMeta,
        crate::storage_pg::audit::AuditEntry,
        crate::storage_pg::audit::ContentChangeEntry,
        crate::storage_pg::audit::ChainVerifyResult,
        crate::storage_pg::audit::FullIntegrityReport,
        crate::security::siem::SiemEvent,
        crate::security::siem::SiemSeverity,
        admin::UpdateRoleRequest,
        admin::CreateUserRequest,
        admin::CreateUserResponse,
        admin::UpdateActiveRequest,
        admin::UpdateSettingsRequest,
        edge::VisitorLogRow,
        edge::UpdateEdgeSettingsRequest,
        crate::security::edge::EdgeSecuritySettings,
        crate::security::edge::WafMode,
        crate::security::edge::GeoIpMode,
    ))
)]
pub struct ApiDoc;

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    postgres: &'static str,
    redis: &'static str,
}

async fn health(axum::extract::State(state): axum::extract::State<AppState>) -> Json<HealthResponse> {
    let pg_ok = sqlx::query_scalar::<_, i32>("SELECT 1")
        .fetch_one(state.pg.pool())
        .await
        .is_ok();
    Json(HealthResponse {
        status: if pg_ok { "ok" } else { "degraded" },
        postgres: if pg_ok { "up" } else { "down" },
        redis: if state.redis.is_available() { "up" } else { "degraded" },
    })
}

pub fn build_router(state: AppState) -> Router {
    let max_body = state.config.max_request_body_bytes;

    let api_routes = Router::new()
        .route("/setup/status", get(setup::setup_status))
        .route("/setup/admin", post(setup::create_first_admin))
        .route("/auth/login", post(auth::login))
        .route("/auth/mfa/verify", post(auth::mfa_verify))
        .route("/auth/mfa/setup", post(auth::mfa_setup))
        .route("/auth/mfa/confirm", post(auth::mfa_confirm))
        .route("/auth/mfa/disable", post(auth::mfa_disable))
        .route("/auth/sso/login", get(auth::sso_login))
        .route("/auth/sso/callback", get(auth::sso_callback))
        .route("/auth/logout", post(auth::logout))
        .route("/auth/me", get(auth::me))
        .route("/pages/tree", get(pages::list_tree))
        .route("/pages/recent", get(pages::list_recent))
        .route("/pages/popular", get(pages::list_popular))
        .route("/pages", post(pages::create_page))
        .route("/pages/*slug", get(pages::get_page))
        .route("/pages/by-id/:id", patch(pages::update_page).delete(pages::delete_page))
        .route("/pages/by-id/:id/revisions", get(pages::list_revisions))
        .route("/pages/by-id/:id/diff", get(pages::diff_revisions))
        .route("/pages/by-id/:id/rollback", post(pages::rollback_page))
        .route("/pages/by-id/:id/transfer", post(pages::export_transfer))
        .route("/pages/import-transfer", post(pages::import_transfer))
        .route("/pages/by-id/:id/attachments", post(attachments::upload_attachment).get(attachments::list_attachments))
        .route("/attachments/:id", get(attachments::download_attachment))
        .route("/search", get(search::search_pages))
        .route("/audit", get(audit::list_audit))
        .route("/audit/export", get(audit::export_audit))
        .route("/audit/verify", get(audit::verify_audit))
        .route("/audit/content-changes", get(audit::list_content_changes))
        .route("/admin/users", get(admin::list_users).post(admin::create_user))
        .route("/admin/users/:id/role", patch(admin::update_role))
        .route("/admin/users/:id/active", patch(admin::update_active))
        .route("/admin/users/:id/revoke-sessions", post(admin::revoke_sessions))
        .route("/admin/settings", get(admin::get_settings).patch(admin::update_settings))
        .route("/admin/edge-settings", get(edge::get_edge_settings).patch(edge::update_edge_settings))
        .route("/admin/visitors", get(edge::list_visitors))
        .route("/admin/visitors/ban/:ip", axum::routing::delete(edge::unban_ip));

    Router::new()
        .route("/health", get(health))
        .nest("/api/v1", api_routes)
        .merge(SwaggerUi::new("/docs").url("/api-docs/openapi.json", ApiDoc::openapi()))
        .layer(DefaultBodyLimit::max(max_body))
        .layer(RequestBodyLimitLayer::new(max_body))
        .layer(middleware::from_fn(apply_security_headers))
        .layer(TraceLayer::new_for_http())
        .layer(SetRequestIdLayer::x_request_id(MakeRequestUuid))
        .layer(PropagateRequestIdLayer::x_request_id())
        .with_state(state)
}
