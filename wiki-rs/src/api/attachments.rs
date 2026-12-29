#![forbid(unsafe_code)]

use axum::body::Body;
use axum::extract::{Multipart, Path, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::Response;
use axum::Json;
use serde_json::json;
use tokio::io::AsyncWriteExt;
use uuid::Uuid;

use crate::auth::extractor::{RequireAuth, RequireEditor};
use crate::domain::types::PageId;
use crate::error::AppError;
use crate::security::upload::{
    content_disposition_header, resolve_storage_path, validate_upload,
};
use crate::storage_pg::attachments::AttachmentMeta;
use crate::AppState;

pub async fn list_attachments(
    State(state): State<AppState>,
    _auth: RequireAuth,
    Path(page_id): Path<Uuid>,
) -> Result<Json<Vec<AttachmentMeta>>, AppError> {
    let items = state.pg.list_attachments_for_page(PageId(page_id)).await?;
    Ok(Json(items))
}

#[utoipa::path(post, path = "/api/v1/pages/by-id/{id}/attachments", params(("id" = Uuid, Path)), responses((status = 201, body = AttachmentMeta), (status = 413), (status = 415)))]
pub async fn upload_attachment(
    State(state): State<AppState>,
    RequireEditor(auth): RequireEditor,
    Path(page_id): Path<Uuid>,
    mut multipart: Multipart,
) -> Result<(StatusCode, Json<AttachmentMeta>), AppError> {
    let Some(field) = multipart
        .next_field()
        .await
        .map_err(|_| AppError::Validation("invalid multipart payload".to_owned()))?
    else {
        return Err(AppError::Validation("missing file field".to_owned()));
    };

    let original_name = field.file_name().unwrap_or("attachment").to_owned();
    let bytes = field
        .bytes()
        .await
        .map_err(|_| AppError::PayloadTooLarge)?;

    let validated = validate_upload(&bytes, &original_name, state.config.max_upload_bytes)?;
    let storage_key = validated.sha256_hex.clone();
    let path = resolve_storage_path(&state.config.upload_dir, &storage_key)?;

    if !path.exists() {
        let mut file = tokio::fs::File::create(&path)
            .await
            .map_err(|e| AppError::Internal(format!("upload write failed: {e}")))?;
        file.write_all(&bytes)
            .await
            .map_err(|e| AppError::Internal(format!("upload flush failed: {e}")))?;
        file.flush()
            .await
            .map_err(|e| AppError::Internal(format!("upload sync failed: {e}")))?;
    }

    let size_i64 = i64::try_from(validated.size_bytes)
        .map_err(|_| AppError::PayloadTooLarge)?;

    let meta = state
        .pg
        .insert_attachment(
            PageId(page_id),
            &storage_key,
            &validated.safe_display_name,
            &validated.detected_mime,
            size_i64,
            &validated.sha256_hex,
            auth.session.user_id,
        )
        .await?;

    state
        .pg
        .record_audit(
            Some(auth.session.user_id),
            &auth.session.username,
            "attachment.upload",
            "attachment",
            &meta.id.to_string(),
            None,
            json!({ "mime": meta.detected_mime, "size": meta.size_bytes }),
        )
        .await;

    Ok((StatusCode::CREATED, Json(meta)))
}

#[utoipa::path(get, path = "/api/v1/attachments/{id}", params(("id" = Uuid, Path)), responses((status = 200), (status = 404)))]
pub async fn download_attachment(
    State(state): State<AppState>,
    _auth: RequireAuth,
    Path(id): Path<Uuid>,
) -> Result<Response, AppError> {
    let meta = state
        .pg
        .get_attachment(id)
        .await?
        .ok_or_else(|| AppError::NotFound("attachment not found".to_owned()))?;

    let path = resolve_storage_path(&state.config.upload_dir, &meta.storage_key)?;
    let bytes = tokio::fs::read(&path)
        .await
        .map_err(|_| AppError::NotFound("attachment blob missing".to_owned()))?;

    let disposition = content_disposition_header(&meta.original_name);
    let mut res = Response::new(Body::from(bytes));
    let headers = res.headers_mut();
    if let Ok(ct) = HeaderValue::from_str(&meta.detected_mime) {
        headers.insert(header::CONTENT_TYPE, ct);
    }
    if let Ok(cd) = HeaderValue::from_str(&disposition) {
        headers.insert(header::CONTENT_DISPOSITION, cd);
    }
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    Ok(res)
}
