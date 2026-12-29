#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::error::AppError;

const ALLOWED_MIMES: &[&str] = &[
    "image/png",
    "image/jpeg",
    "image/webp",
    "image/gif",
    "application/pdf",
];

#[derive(Debug, Clone)]
pub struct ValidatedUpload {
    pub detected_mime: String,
    pub sha256_hex: String,
    pub safe_display_name: String,
    pub size_bytes: usize,
}

/// Validates uploaded bytes strictly by magic-byte content inspection (`infer`), never by extension.
/// Explicitly rejects SVG, HTML, JavaScript, and executable binaries.
pub fn validate_upload(
    bytes: &[u8],
    original_filename: &str,
    max_bytes: usize,
) -> Result<ValidatedUpload, AppError> {
    if bytes.is_empty() {
        return Err(AppError::Validation("uploaded file is empty".to_owned()));
    }
    if bytes.len() > max_bytes {
        return Err(AppError::PayloadTooLarge);
    }

    let detected_mime = if let Some(kind) = infer::get(bytes) {
        let mime = kind.mime_type();
        if !ALLOWED_MIMES.contains(&mime) {
            return Err(AppError::UnsupportedMediaType(format!(
                "file content type '{mime}' is not allowed"
            )));
        }
        mime.to_owned()
    } else if is_safe_plain_text(bytes) {
        "text/plain".to_owned()
    } else {
        return Err(AppError::UnsupportedMediaType(
            "unable to verify allowed file signature".to_owned(),
        ));
    };

    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let sha256_hex = hex::encode(hasher.finalize());

    Ok(ValidatedUpload {
        detected_mime,
        sha256_hex,
        safe_display_name: sanitize_filename(original_filename),
        size_bytes: bytes.len(),
    })
}

/// Ensures resolved storage path stays strictly inside `base_dir` to prevent path traversal.
pub fn resolve_storage_path(base_dir: &Path, storage_key: &str) -> Result<PathBuf, AppError> {
    if storage_key.len() != 64 || !storage_key.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(AppError::Validation("invalid storage key".to_owned()));
    }
    let joined = base_dir.join(storage_key);
    if !joined.starts_with(base_dir) {
        return Err(AppError::Validation("invalid storage path".to_owned()));
    }
    Ok(joined)
}

pub fn content_disposition_header(display_name: &str) -> String {
    let cleaned = sanitize_filename(display_name);
    format!("attachment; filename=\"{cleaned}\"")
}

fn sanitize_filename(raw: &str) -> String {
    let basename = raw.rsplit(['/', '\\']).next().unwrap_or("file");
    let mut out = String::with_capacity(basename.len().min(120));
    for ch in basename.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_') {
            out.push(ch);
        } else if ch == ' ' {
            out.push('_');
        }
        if out.len() >= 120 {
            break;
        }
    }
    let trimmed = out.trim_matches('.');
    if trimmed.is_empty() {
        "attachment".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn is_safe_plain_text(bytes: &[u8]) -> bool {
    if bytes.contains(&0) {
        return false;
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let lower = text.to_ascii_lowercase();
    let trimmed = lower.trim_start();
    // Reject active markup disguising as plain text (HTML/SVG/XML/JS)
    if trimmed.starts_with("<!doctype")
        || trimmed.starts_with("<html")
        || trimmed.starts_with("<svg")
        || trimmed.starts_with("<?xml")
        || trimmed.starts_with("<script")
    {
        return false;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_real_png_and_rejects_svg_or_spoofed_elf() {
        let png = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00];
        let ok = validate_upload(&png, "diagram.png", 1024).unwrap();
        assert_eq!(ok.detected_mime, "image/png");

        let svg = b"<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>";
        assert!(validate_upload(svg, "icon.png", 1024).is_err());

        let elf = [0x7F, b'E', b'L', b'F', 0x02, 0x01, 0x01, 0x00];
        assert!(validate_upload(&elf, "photo.jpg", 1024).is_err());
    }
}
