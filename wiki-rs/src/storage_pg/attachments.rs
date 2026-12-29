#![forbid(unsafe_code)]

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::Row;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::domain::types::{PageId, UserId};
use crate::error::AppError;
use crate::storage_pg::PgStorage;

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct AttachmentMeta {
    pub id: Uuid,
    pub page_id: PageId,
    pub storage_key: String,
    pub original_name: String,
    pub detected_mime: String,
    pub size_bytes: i64,
    pub sha256_hex: String,
    pub uploaded_by: UserId,
    pub created_at: DateTime<Utc>,
}

impl PgStorage {
    #[allow(clippy::too_many_arguments)]
    pub async fn insert_attachment(
        &self,
        page_id: PageId,
        storage_key: &str,
        original_name: &str,
        detected_mime: &str,
        size_bytes: i64,
        sha256_hex: &str,
        uploaded_by: UserId,
    ) -> Result<AttachmentMeta, AppError> {
        let row = sqlx::query(
            r#"
            INSERT INTO attachments (page_id, storage_key, original_name, detected_mime, size_bytes, sha256_hex, uploaded_by)
            VALUES ($1, $2, $3, $4, $5, $6, $7)
            RETURNING id, page_id, storage_key, original_name, detected_mime, size_bytes, sha256_hex, uploaded_by, created_at
            "#,
        )
        .bind(page_id.0)
        .bind(storage_key)
        .bind(original_name)
        .bind(detected_mime)
        .bind(size_bytes)
        .bind(sha256_hex)
        .bind(uploaded_by.0)
        .fetch_one(&self.pool)
        .await?;

        Ok(row_to_meta(row))
    }

    pub async fn get_attachment(&self, id: Uuid) -> Result<Option<AttachmentMeta>, AppError> {
        let row = sqlx::query(
            r#"
            SELECT id, page_id, storage_key, original_name, detected_mime, size_bytes, sha256_hex, uploaded_by, created_at
            FROM attachments WHERE id = $1
            "#,
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;

        Ok(row.map(row_to_meta))
    }

    pub async fn list_attachments_for_page(
        &self,
        page_id: PageId,
    ) -> Result<Vec<AttachmentMeta>, AppError> {
        let rows = sqlx::query(
            r#"
            SELECT id, page_id, storage_key, original_name, detected_mime, size_bytes, sha256_hex, uploaded_by, created_at
            FROM attachments
            WHERE page_id = $1
            ORDER BY created_at DESC
            "#,
        )
        .bind(page_id.0)
        .fetch_all(&self.pool)
        .await?;

        Ok(rows.into_iter().map(row_to_meta).collect())
    }
}

fn row_to_meta(r: sqlx::postgres::PgRow) -> AttachmentMeta {
    AttachmentMeta {
        id: r.get("id"),
        page_id: PageId(r.get("page_id")),
        storage_key: r.get("storage_key"),
        original_name: r.get("original_name"),
        detected_mime: r.get("detected_mime"),
        size_bytes: r.get("size_bytes"),
        sha256_hex: r.get("sha256_hex"),
        uploaded_by: UserId(r.get("uploaded_by")),
        created_at: r.get("created_at"),
    }
}
