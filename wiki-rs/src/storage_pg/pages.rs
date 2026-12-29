#![forbid(unsafe_code)]

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::domain::markdown::{render_safe_markdown, TocItem};
use crate::domain::types::{PageId, SectionName, Slug, TagName, UserId};
use crate::error::AppError;
use crate::storage_pg::PgStorage;

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct BreadcrumbItem {
    pub id: PageId,
    pub slug: String,
    pub title: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PageSummary {
    pub id: PageId,
    pub parent_id: Option<PageId>,
    pub slug: String,
    pub title: String,
    pub section: String,
    pub visibility: String,
    pub version: i32,
    pub view_count: i64,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PageDetail {
    pub id: PageId,
    pub parent_id: Option<PageId>,
    pub slug: String,
    pub title: String,
    pub body_md: String,
    pub body_html: String,
    pub section: String,
    pub visibility: String,
    pub version: i32,
    pub view_count: i64,
    pub updated_by: UserId,
    pub updated_at: DateTime<Utc>,
    pub tags: Vec<String>,
    pub toc: Vec<TocItem>,
    pub breadcrumbs: Vec<BreadcrumbItem>,
    pub backlinks: Vec<BreadcrumbItem>,
    pub broken_links: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RevisionItem {
    pub id: Uuid,
    pub version: i32,
    pub title: String,
    pub body_md: String,
    pub summary: String,
    pub author_name: String,
    pub created_at: DateTime<Utc>,
}

pub struct CreatePageInput {
    pub parent_id: Option<PageId>,
    pub slug: Slug,
    pub title: String,
    pub body_md: String,
    pub section: SectionName,
    pub visibility: String,
    pub tags: Vec<TagName>,
    pub author_id: UserId,
    pub summary: String,
}

pub struct UpdatePageInput {
    pub page_id: PageId,
    pub expected_version: i32,
    pub parent_id: Option<PageId>,
    pub title: String,
    pub body_md: String,
    pub section: SectionName,
    pub visibility: String,
    pub tags: Vec<TagName>,
    pub editor_id: UserId,
    pub summary: String,
}

impl PgStorage {
    pub async fn create_page(&self, input: CreatePageInput) -> Result<PageDetail, AppError> {
        let rendered = render_safe_markdown(&input.body_md);
        let mut tx = self.pool.begin().await?;

        let row = sqlx::query(
            r#"
            INSERT INTO pages (parent_id, slug, title, body_md, body_html, section, visibility, created_by, updated_by)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $8)
            RETURNING id, version, updated_at
            "#,
        )
        .bind(input.parent_id.map(|p| p.0))
        .bind(input.slug.as_str())
        .bind(&input.title)
        .bind(&input.body_md)
        .bind(&rendered.html)
        .bind(input.section.as_str())
        .bind(&input.visibility)
        .bind(input.author_id.0)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_unique_violation("page with this slug already exists"))?;

        let page_id = PageId(row.get::<Uuid, _>("id"));
        let version: i32 = row.get("version");

        sqlx::query(
            r#"
            INSERT INTO page_revisions (page_id, version, title, body_md, summary, author_id)
            VALUES ($1, $2, $3, $4, $5, $6)
            "#,
        )
        .bind(page_id.0)
        .bind(version)
        .bind(&input.title)
        .bind(&input.body_md)
        .bind(&input.summary)
        .bind(input.author_id.0)
        .execute(&mut *tx)
        .await?;

        sync_tags(&mut tx, page_id, &input.tags).await?;
        sync_links(&mut tx, page_id, &rendered.wiki_links).await?;

        // Resolve any previously broken incoming links pointing to this newly created slug
        sqlx::query(
            r#"
            UPDATE page_links SET target_page_id = $1
            WHERE target_slug = $2 AND target_page_id IS NULL
            "#,
        )
        .bind(page_id.0)
        .bind(input.slug.as_str())
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        self.get_page_by_slug(&input.slug).await?.ok_or_else(|| {
            AppError::Internal("created page could not be reloaded".to_owned())
        })
    }

    /// Updates a page using strict optimistic locking (`WHERE id = $1 AND version = $expected`).
    /// Returns `409 Conflict` if another editor modified the page concurrently.
    pub async fn update_page(&self, input: UpdatePageInput) -> Result<PageDetail, AppError> {
        let rendered = render_safe_markdown(&input.body_md);
        let mut tx = self.pool.begin().await?;

        let updated = sqlx::query(
            r#"
            UPDATE pages
            SET parent_id = $2,
                title = $3,
                body_md = $4,
                body_html = $5,
                section = $6,
                visibility = $7,
                version = version + 1,
                updated_by = $8,
                updated_at = now()
            WHERE id = $1 AND version = $9 AND deleted_at IS NULL
            RETURNING slug, version
            "#,
        )
        .bind(input.page_id.0)
        .bind(input.parent_id.map(|p| p.0))
        .bind(&input.title)
        .bind(&input.body_md)
        .bind(&rendered.html)
        .bind(input.section.as_str())
        .bind(&input.visibility)
        .bind(input.editor_id.0)
        .bind(input.expected_version)
        .fetch_optional(&mut *tx)
        .await?;

        let Some(row) = updated else {
            let current: Option<i32> = sqlx::query_scalar(
                "SELECT version FROM pages WHERE id = $1 AND deleted_at IS NULL",
            )
            .bind(input.page_id.0)
            .fetch_optional(&mut *tx)
            .await?;

            return match current {
                Some(ver) => Err(AppError::Conflict {
                    expected: input.expected_version,
                    current: ver,
                }),
                None => Err(AppError::NotFound("page not found".to_owned())),
            };
        };

        let slug_str: String = row.get("slug");
        let new_version: i32 = row.get("version");

        sqlx::query(
            r#"
            INSERT INTO page_revisions (page_id, version, title, body_md, summary, author_id)
            VALUES ($1, $2, $3, $4, $5, $6)
            "#,
        )
        .bind(input.page_id.0)
        .bind(new_version)
        .bind(&input.title)
        .bind(&input.body_md)
        .bind(&input.summary)
        .bind(input.editor_id.0)
        .execute(&mut *tx)
        .await?;

        sync_tags(&mut tx, input.page_id, &input.tags).await?;
        sync_links(&mut tx, input.page_id, &rendered.wiki_links).await?;

        tx.commit().await?;
        let slug = Slug::parse(&slug_str)?;
        self.get_page_by_slug(&slug).await?.ok_or_else(|| {
            AppError::Internal("updated page could not be reloaded".to_owned())
        })
    }

    pub async fn soft_delete_page(&self, page_id: PageId) -> Result<Slug, AppError> {
        let mut tx = self.pool.begin().await?;
        let slug_opt: Option<String> = sqlx::query_scalar(
            "UPDATE pages SET deleted_at = now(), updated_at = now() WHERE id = $1 AND deleted_at IS NULL RETURNING slug",
        )
        .bind(page_id.0)
        .fetch_optional(&mut *tx)
        .await?;

        let Some(slug_str) = slug_opt else {
            return Err(AppError::NotFound("page not found".to_owned()));
        };

        sqlx::query("UPDATE page_links SET target_page_id = NULL WHERE target_page_id = $1")
            .bind(page_id.0)
            .execute(&mut *tx)
            .await?;

        tx.commit().await?;
        Slug::parse(&slug_str)
    }

    pub async fn get_page_by_slug(&self, slug: &Slug) -> Result<Option<PageDetail>, AppError> {
        let row = sqlx::query(
            r#"
            SELECT id, parent_id, slug, title, body_md, body_html, section, visibility, version, view_count, updated_by, updated_at
            FROM pages
            WHERE slug = $1 AND deleted_at IS NULL
            "#,
        )
        .bind(slug.as_str())
        .fetch_optional(&self.pool)
        .await?;

        let Some(row) = row else {
            return Ok(None);
        };

        let page_id = PageId(row.get("id"));
        let body_md: String = row.get("body_md");
        let rendered = render_safe_markdown(&body_md);

        let tags: Vec<String> = sqlx::query_scalar(
            r#"
            SELECT t.name FROM tags t
            JOIN page_tags pt ON pt.tag_id = t.id
            WHERE pt.page_id = $1
            ORDER BY t.name ASC
            "#,
        )
        .bind(page_id.0)
        .fetch_all(&self.pool)
        .await?;

        let breadcrumbs = self.fetch_breadcrumbs(page_id).await?;
        let backlinks = self.fetch_backlinks(page_id).await?;
        let broken_links: Vec<String> = sqlx::query_scalar(
            r#"
            SELECT target_slug FROM page_links
            WHERE source_page_id = $1 AND target_page_id IS NULL
            ORDER BY target_slug ASC
            "#,
        )
        .bind(page_id.0)
        .fetch_all(&self.pool)
        .await?;

        Ok(Some(PageDetail {
            id: page_id,
            parent_id: row.get::<Option<Uuid>, _>("parent_id").map(PageId),
            slug: row.get("slug"),
            title: row.get("title"),
            body_md,
            body_html: row.get("body_html"),
            section: row.get("section"),
            visibility: row.get("visibility"),
            version: row.get("version"),
            view_count: row.get("view_count"),
            updated_by: UserId(row.get("updated_by")),
            updated_at: row.get("updated_at"),
            tags,
            toc: rendered.toc,
            breadcrumbs,
            backlinks,
            broken_links,
        }))
    }

    pub async fn increment_view_count(&self, page_id: PageId) {
        let _ = sqlx::query("UPDATE pages SET view_count = view_count + 1 WHERE id = $1")
            .bind(page_id.0)
            .execute(&self.pool)
            .await;
    }

    pub async fn list_tree(&self) -> Result<Vec<PageSummary>, AppError> {
        self.list_tree_filtered(&["public", "internal", "restricted"]).await
    }

    pub async fn list_tree_filtered(
        &self,
        allowed_visibilities: &[&str],
    ) -> Result<Vec<PageSummary>, AppError> {
        let rows = sqlx::query(
            r#"
            SELECT id, parent_id, slug, title, section, visibility, version, view_count, updated_at
            FROM pages
            WHERE deleted_at IS NULL AND visibility = ANY($1)
            ORDER BY section ASC, slug ASC
            LIMIT 500
            "#,
        )
        .bind(allowed_visibilities)
        .fetch_all(&self.pool)
        .await?;

        Ok(rows.into_iter().map(row_to_summary).collect())
    }

    pub async fn list_recent(&self, limit: i64) -> Result<Vec<PageSummary>, AppError> {
        self.list_recent_filtered(limit, &["public", "internal", "restricted"]).await
    }

    pub async fn list_recent_filtered(
        &self,
        limit: i64,
        allowed_visibilities: &[&str],
    ) -> Result<Vec<PageSummary>, AppError> {
        let rows = sqlx::query(
            r#"
            SELECT id, parent_id, slug, title, section, visibility, version, view_count, updated_at
            FROM pages
            WHERE deleted_at IS NULL AND visibility = ANY($2)
            ORDER BY updated_at DESC
            LIMIT $1
            "#,
        )
        .bind(limit.clamp(1, 50))
        .bind(allowed_visibilities)
        .fetch_all(&self.pool)
        .await?;

        Ok(rows.into_iter().map(row_to_summary).collect())
    }

    pub async fn list_popular(&self, limit: i64) -> Result<Vec<PageSummary>, AppError> {
        self.list_popular_filtered(limit, &["public", "internal", "restricted"]).await
    }

    pub async fn list_popular_filtered(
        &self,
        limit: i64,
        allowed_visibilities: &[&str],
    ) -> Result<Vec<PageSummary>, AppError> {
        let rows = sqlx::query(
            r#"
            SELECT id, parent_id, slug, title, section, visibility, version, view_count, updated_at
            FROM pages
            WHERE deleted_at IS NULL AND visibility = ANY($2)
            ORDER BY view_count DESC, updated_at DESC
            LIMIT $1
            "#,
        )
        .bind(limit.clamp(1, 50))
        .bind(allowed_visibilities)
        .fetch_all(&self.pool)
        .await?;

        Ok(rows.into_iter().map(row_to_summary).collect())
    }

    pub async fn list_revisions(&self, page_id: PageId) -> Result<Vec<RevisionItem>, AppError> {
        let rows = sqlx::query(
            r#"
            SELECT r.id, r.version, r.title, r.body_md, r.summary, u.username AS author_name, r.created_at
            FROM page_revisions r
            JOIN users u ON u.id = r.author_id
            WHERE r.page_id = $1
            ORDER BY r.version DESC
            LIMIT 100
            "#,
        )
        .bind(page_id.0)
        .fetch_all(&self.pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| RevisionItem {
                id: r.get("id"),
                version: r.get("version"),
                title: r.get("title"),
                body_md: r.get("body_md"),
                summary: r.get("summary"),
                author_name: r.get("author_name"),
                created_at: r.get("created_at"),
            })
            .collect())
    }

    pub async fn rollback_to_version(
        &self,
        page_id: PageId,
        target_version: i32,
        expected_current_version: i32,
        editor_id: UserId,
    ) -> Result<PageDetail, AppError> {
        let rev = sqlx::query(
            "SELECT title, body_md FROM page_revisions WHERE page_id = $1 AND version = $2",
        )
        .bind(page_id.0)
        .bind(target_version)
        .fetch_optional(&self.pool)
        .await?
        .ok_or_else(|| AppError::NotFound("target revision not found".to_owned()))?;

        let meta = sqlx::query(
            "SELECT section, visibility FROM pages WHERE id = $1 AND deleted_at IS NULL",
        )
        .bind(page_id.0)
        .fetch_optional(&self.pool)
        .await?
        .ok_or_else(|| AppError::NotFound("page not found".to_owned()))?;
        let section_raw: String = meta.get("section");
        let visibility_raw: String = meta.get("visibility");

        let existing_tags: Vec<String> = sqlx::query_scalar(
            "SELECT t.name FROM tags t JOIN page_tags pt ON pt.tag_id = t.id WHERE pt.page_id = $1",
        )
        .bind(page_id.0)
        .fetch_all(&self.pool)
        .await?;

        let parsed_tags = existing_tags
            .into_iter()
            .filter_map(|t| TagName::parse(&t).ok())
            .collect();

        self.update_page(UpdatePageInput {
            page_id,
            expected_version: expected_current_version,
            parent_id: None,
            title: rev.get("title"),
            body_md: rev.get("body_md"),
            section: SectionName::parse(&section_raw)?,
            visibility: visibility_raw,
            tags: parsed_tags,
            editor_id,
            summary: format!("Rollback to version {target_version}"),
        })
        .await
    }

    pub async fn reconcile_backlinks_for(&self, page_id: PageId) -> Result<(), AppError> {
        sqlx::query(
            r#"
            UPDATE page_links pl
            SET target_page_id = p.id
            FROM pages p
            WHERE pl.source_page_id = $1
              AND p.slug = pl.target_slug
              AND p.deleted_at IS NULL
            "#,
        )
        .bind(page_id.0)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn fetch_breadcrumbs(&self, page_id: PageId) -> Result<Vec<BreadcrumbItem>, AppError> {
        let rows = sqlx::query(
            r#"
            WITH RECURSIVE anc AS (
                SELECT id, parent_id, slug, title, 0 AS depth
                FROM pages WHERE id = $1 AND deleted_at IS NULL
                UNION ALL
                SELECT p.id, p.parent_id, p.slug, p.title, a.depth + 1
                FROM pages p
                JOIN anc a ON p.id = a.parent_id
                WHERE p.deleted_at IS NULL AND a.depth < 12
            )
            SELECT id, slug, title FROM anc ORDER BY depth DESC
            "#,
        )
        .bind(page_id.0)
        .fetch_all(&self.pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| BreadcrumbItem {
                id: PageId(r.get("id")),
                slug: r.get("slug"),
                title: r.get("title"),
            })
            .collect())
    }

    async fn fetch_backlinks(&self, page_id: PageId) -> Result<Vec<BreadcrumbItem>, AppError> {
        let rows = sqlx::query(
            r#"
            SELECT p.id, p.slug, p.title
            FROM page_links pl
            JOIN pages p ON p.id = pl.source_page_id
            WHERE pl.target_page_id = $1 AND p.deleted_at IS NULL
            ORDER BY p.title ASC
            "#,
        )
        .bind(page_id.0)
        .fetch_all(&self.pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| BreadcrumbItem {
                id: PageId(r.get("id")),
                slug: r.get("slug"),
                title: r.get("title"),
            })
            .collect())
    }
}

async fn sync_tags(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    page_id: PageId,
    tags: &[TagName],
) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM page_tags WHERE page_id = $1")
        .bind(page_id.0)
        .execute(&mut **tx)
        .await?;

    for tag in tags {
        let tag_id: Uuid = sqlx::query_scalar(
            r#"
            INSERT INTO tags (name) VALUES ($1)
            ON CONFLICT (name) DO UPDATE SET name = EXCLUDED.name
            RETURNING id
            "#,
        )
        .bind(tag.as_str())
        .fetch_one(&mut **tx)
        .await?;

        sqlx::query(
            "INSERT INTO page_tags (page_id, tag_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
        )
        .bind(page_id.0)
        .bind(tag_id)
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}

async fn sync_links(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    source_id: PageId,
    target_slugs: &[String],
) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM page_links WHERE source_page_id = $1")
        .bind(source_id.0)
        .execute(&mut **tx)
        .await?;

    for slug in target_slugs {
        sqlx::query(
            r#"
            INSERT INTO page_links (source_page_id, target_slug, target_page_id)
            VALUES ($1, $2, (SELECT id FROM pages WHERE slug = $2 AND deleted_at IS NULL LIMIT 1))
            ON CONFLICT (source_page_id, target_slug) DO NOTHING
            "#,
        )
        .bind(source_id.0)
        .bind(slug)
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}

fn row_to_summary(row: sqlx::postgres::PgRow) -> PageSummary {
    PageSummary {
        id: PageId(row.get("id")),
        parent_id: row.get::<Option<Uuid>, _>("parent_id").map(PageId),
        slug: row.get("slug"),
        title: row.get("title"),
        section: row.get("section"),
        visibility: row.get("visibility"),
        version: row.get("version"),
        view_count: row.get("view_count"),
        updated_at: row.get("updated_at"),
    }
}

fn map_unique_violation(msg: &'static str) -> impl FnOnce(sqlx::Error) -> AppError {
    move |err| {
        if let sqlx::Error::Database(db) = &err {
            if db.code().as_deref() == Some("23505") {
                return AppError::Duplicate(msg.to_owned());
            }
        }
        AppError::Database(err)
    }
}
