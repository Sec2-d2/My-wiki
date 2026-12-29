#![forbid(unsafe_code)]

use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};

use crate::error::AppError;

///OWASP-aligned Argon2id parameters (64 MiB memory, 3 iterations, 1 lane).
fn hasher() -> Result<Argon2<'static>, AppError> {
    let params = Params::new(64 * 1024, 3, 1, None)
        .map_err(|e| AppError::Internal(format!("argon2 params error: {e}")))?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

pub fn hash_password(password: &str) -> Result<String, AppError> {
    if password.len() < 12 {
        return Err(AppError::Validation(
            "password must be at least 12 characters".to_owned(),
        ));
    }
    let salt = SaltString::generate(&mut OsRng);
    let argon2 = hasher()?;
    argon2
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| AppError::Internal(format!("password hashing failed: {e}")))
}

pub fn verify_password(password: &str, stored_hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(stored_hash) else {
        return false;
    };
    let Ok(argon2) = hasher() else {
        return false;
    };
    argon2.verify_password(password.as_bytes(), &parsed).is_ok()
}

/// Runs a constant-work Argon2id verification against a dummy hash when user lookup fails,
/// preventing username enumeration via response timing.
pub fn dummy_verify() {
    const DUMMY: &str =
        "$argon2id$v=19$m=65536,t=3,p=1$c29tZXNhbHRmb3J0aW1pbmc$8n+K8z4J9v2gN6q3p1L0yZ5xW7vU9tS3rQ2pO1nM4lK";
    let _ = verify_password("timing-protection-dummy-password", DUMMY);
}
