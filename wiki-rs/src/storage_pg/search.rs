#![forbid(unsafe_code)]

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::Row;
use utoipa::ToSchema;

use crate::domain::types::{PageId, SectionName, TagName};
use crate::error::AppError;
use crate::storage_pg::PgStorage;

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct SearchHit {
    pub id: PageId,
    pub slug: String,
    pub title: String,
    pub section: String,
    pub visibility: String,
    pub snippet: String,
    pub rank: f32,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct SearchResultPage {
    pub items: Vec<SearchHit>,
    pub total: i64,
    pub page: i64,
    pub per_page: i64,
}

impl PgStorage {
    /// Full-text search powered by PostgreSQL `tsvector` + `GIN` index with safe parameterization,
    /// `websearch_to_tsquery`, snippet highlighting, section/tag/visibility filters, and pagination.
    pub async fn search_pages(
        &self,
        query: &str,
        section: Option<&SectionName>,
        tag: Option<&TagName>,
        allowed_visibilities: &[&str],
        page: i64,
        per_page: i64,
    ) -> Result<SearchResultPage, AppError> {
        let q = query.trim();
        let page = page.max(1);
        let per_page = per_page.clamp(1, 50);
        let offset = (page - 1) * per_page;

        let section_val = section.map(SectionName::as_str);
        let tag_val = tag.map(TagName::as_str);

        let total: i64 = sqlx::query_scalar(
            r#"
            SELECT COUNT(DISTINCT p.id)
            FROM pages p
            LEFT JOIN page_tags pt ON pt.page_id = p.id
            LEFT JOIN tags t ON t.id = pt.tag_id
            WHERE p.deleted_at IS NULL
              AND p.visibility = ANY($4)
              AND ($1 = '' OR p.search_vector @@ websearch_to_tsquery('russian', $1))
              AND ($2::text IS NULL OR p.section = $2)
              AND ($3::text IS NULL OR t.name = $3)
            "#,
        )
        .bind(q)
        .bind(section_val)
        .bind(tag_val)
        .bind(allowed_visibilities)
        .fetch_one(&self.pool)
        .await?;

        let rows = sqlx::query(
            r#"
            SELECT DISTINCT ON (p.id)
                p.id,
                p.slug,
                p.title,
                p.section,
                p.visibility,
                CASE
                    WHEN $1 = '' THEN left(p.body_md, 180)
                    ELSE ts_headline(
                        'russian',
                        p.body_md,
                        websearch_to_tsquery('russian', $1),
                        'MaxFragments=2, MaxWords=20, MinWords=6, StartSel=<mark>, StopSel=</mark>'
                    )
                END AS snippet,
                CASE
                    WHEN $1 = '' THEN 0.0::real
                    ELSE ts_rank_cd(p.search_vector, websearch_to_tsquery('russian', $1))::real
                END AS rank,
                p.updated_at
            FROM pages p
            LEFT JOIN page_tags pt ON pt.page_id = p.id
            LEFT JOIN tags t ON t.id = pt.tag_id
            WHERE p.deleted_at IS NULL
              AND p.visibility = ANY($6)
              AND ($1 = '' OR p.search_vector @@ websearch_to_tsquery('russian', $1))
              AND ($2::text IS NULL OR p.section = $2)
              AND ($3::text IS NULL OR t.name = $3)
            ORDER BY p.id, rank DESC, p.updated_at DESC
            LIMIT $4 OFFSET $5
            "#,
        )
        .bind(q)
        .bind(section_val)
        .bind(tag_val)
        .bind(per_page)
        .bind(offset)
        .bind(allowed_visibilities)
        .fetch_all(&self.pool)
        .await?;

        let mut items: Vec<SearchHit> = rows
            .into_iter()
            .map(|r| SearchHit {
                id: PageId(r.get("id")),
                slug: r.get("slug"),
                title: r.get("title"),
                section: r.get("section"),
                visibility: r.get("visibility"),
                snippet: r.get("snippet"),
                rank: r.get("rank"),
                updated_at: r.get("updated_at"),
            })
            .collect();

        items.sort_by(|a, b| {
            b.rank
                .partial_cmp(&a.rank)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| b.updated_at.cmp(&a.updated_at))
        });

        Ok(SearchResultPage {
            items,
            total,
            page,
            per_page,
        })
    }
}
