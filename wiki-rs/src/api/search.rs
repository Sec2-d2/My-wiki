#![forbid(unsafe_code)]

use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::Json;
use serde::Deserialize;

use crate::api::pages::resolve_allowed_visibilities;
use crate::auth::extractor::{client_key_from_headers, MaybeAuth};
use crate::domain::types::{SectionName, TagName};
use crate::error::AppError;
use crate::security::rate_limit::RateBucket;
use crate::storage_pg::search::SearchResultPage;
use crate::AppState;

#[derive(Debug, Deserialize)]
pub struct SearchQuery {
    #[serde(default)]
    pub q: String,
    pub section: Option<String>,
    pub tag: Option<String>,
    #[serde(default = "default_page")]
    pub page: i64,
    #[serde(default = "default_per_page")]
    pub per_page: i64,
}

fn default_page() -> i64 {
    1
}

fn default_per_page() -> i64 {
    20
}

#[utoipa::path(get, path = "/api/v1/search", responses((status = 200, body = SearchResultPage), (status = 401)))]
pub async fn search_pages(
    State(state): State<AppState>,
    MaybeAuth(auth): MaybeAuth,
    headers: HeaderMap,
    Query(params): Query<SearchQuery>,
) -> Result<Json<SearchResultPage>, AppError> {
    let allowed = resolve_allowed_visibilities(&state, auth.as_ref()).await?;
    let rate_key = auth
        .as_ref()
        .map(|a| a.session.user_id.0.to_string())
        .unwrap_or_else(|| client_key_from_headers(&headers, state.config.trust_proxy_headers));
    state.rate_limiter.check(RateBucket::Read, &rate_key).await?;

    if params.q.len() > 256 {
        return Err(AppError::Validation("search query exceeds 256 bytes".to_owned()));
    }
    let section = params
        .section
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(SectionName::parse)
        .transpose()?;
    let tag = params
        .tag
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(TagName::parse)
        .transpose()?;

    let results = state
        .pg
        .search_pages(
            &params.q,
            section.as_ref(),
            tag.as_ref(),
            allowed,
            params.page,
            params.per_page,
        )
        .await?;

    Ok(Json(results))
}
