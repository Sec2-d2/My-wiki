#![forbid(unsafe_code)]

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::RngCore;
use sha1::Sha1;
use subtle::ConstantTimeEq;

use crate::auth::password::{hash_password, verify_password};
use crate::error::AppError;

type HmacSha1 = Hmac<Sha1>;

pub const TOTP_STEP_SECONDS: u64 = 30;
pub const TOTP_DIGITS: u32 = 6;

/// Generates a 160-bit CSPRNG TOTP secret encoded as Base32 (RFC 4648 without padding).
pub fn generate_totp_secret() -> String {
    let mut bytes = [0u8; 20];
    OsRng.fill_bytes(&mut bytes);
    BASE32_NOPAD.encode(&bytes)
}

/// Builds an `otpauth://` provisioning URI for authenticator apps.
pub fn build_otpauth_uri(issuer: &str, username: &str, base32_secret: &str) -> String {
    format!(
        "otpauth://totp/{issuer}:{username}?secret={base32_secret}&issuer={issuer}&algorithm=SHA1&digits=6&period=30"
    )
}

/// Generates 8 single-use recovery codes (plaintext returned once, Argon2id hashes stored in PG).
pub fn generate_recovery_codes() -> Result<(Vec<String>, Vec<String>), AppError> {
    let mut plain = Vec::with_capacity(8);
    let mut hashes = Vec::with_capacity(8);
    for _ in 0..8 {
        let mut raw = [0u8; 6];
        OsRng.fill_bytes(&mut raw);
        let code = format!("{}-{}", hex::encode(&raw[..3]), hex::encode(&raw[3..]));
        hashes.push(hash_password(&format!("rc-{code}-oplot"))?);
        plain.push(code);
    }
    Ok((plain, hashes))
}

/// Checks a recovery code against stored Argon2id hashes and returns the matched index.
pub fn match_recovery_code(candidate: &str, hashes: &[String]) -> Option<usize> {
    let normalized = format!("rc-{}-oplot", candidate.trim().to_ascii_lowercase());
    hashes
        .iter()
        .position(|stored| verify_password(&normalized, stored))
}

/// Encrypts a TOTP secret using AES-256-GCM before persisting in PostgreSQL.
pub fn encrypt_secret(master_key: &[u8; 32], plaintext: &str) -> Result<String, AppError> {
    let cipher = Aes256Gcm::new_from_slice(master_key)
        .map_err(|e| AppError::Internal(format!("aes init failed: {e}")))?;
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ct = cipher
        .encrypt(nonce, plaintext.as_bytes())
        .map_err(|e| AppError::Internal(format!("mfa secret encryption failed: {e}")))?;

    let mut combined = Vec::with_capacity(12 + ct.len());
    combined.extend_from_slice(&nonce_bytes);
    combined.extend_from_slice(&ct);
    Ok(B64.encode(combined))
}

/// Decrypts an AES-256-GCM encrypted TOTP secret read from PostgreSQL.
pub fn decrypt_secret(master_key: &[u8; 32], encoded: &str) -> Result<String, AppError> {
    let combined = B64
        .decode(encoded)
        .map_err(|_| AppError::Internal("corrupted mfa ciphertext".to_owned()))?;
    if combined.len() < 13 {
        return Err(AppError::Internal("mfa ciphertext too short".to_owned()));
    }
    let (nonce_bytes, ct) = combined.split_at(12);
    let cipher = Aes256Gcm::new_from_slice(master_key)
        .map_err(|e| AppError::Internal(format!("aes init failed: {e}")))?;
    let plain = cipher
        .decrypt(Nonce::from_slice(nonce_bytes), ct)
        .map_err(|_| AppError::Internal("mfa decryption failed".to_owned()))?;
    String::from_utf8(plain)
        .map_err(|_| AppError::Internal("mfa secret is not valid utf-8".to_owned()))
}

/// Computes RFC 6238 TOTP code for a given UNIX timestamp step.
pub fn compute_totp(base32_secret: &str, time_step: u64) -> Result<String, AppError> {
    let key = BASE32_NOPAD
        .decode(base32_secret.trim().to_ascii_uppercase().as_bytes())
        .map_err(|_| AppError::Validation("invalid base32 totp secret".to_owned()))?;
    let mut mac = HmacSha1::new_from_slice(&key)
        .map_err(|_| AppError::Internal("hmac init failed".to_owned()))?;
    mac.update(&time_step.to_be_bytes());
    let digest = mac.finalize().into_bytes();

    let offset = usize::from(digest[digest.len() - 1] & 0x0f);
    let binary = (u32::from(digest[offset] & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);

    let otp = binary % 10u32.pow(TOTP_DIGITS);
    Ok(format!("{otp:06}"))
}

/// Verifies a 6-digit TOTP code across `[-1, 0, +1]` clock drift windows.
/// Returns the matched time step so the caller can mark it used in Redis (replay protection).
pub fn verify_totp_with_step(base32_secret: &str, code: &str, unix_seconds: u64) -> Option<u64> {
    let candidate = code.trim();
    if candidate.len() != 6 || !candidate.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let current_step = unix_seconds / TOTP_STEP_SECONDS;
    for delta in [-1i64, 0, 1] {
        let step = if delta < 0 {
            current_step.checked_sub(delta.unsigned_abs())?
        } else {
            current_step.checked_add(delta as u64)?
        };
        if let Ok(expected) = compute_totp(base32_secret, step) {
            if candidate.as_bytes().ct_eq(expected.as_bytes()).into() {
                return Some(step);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn totp_roundtrip_and_encryption_work() {
        let secret = generate_totp_secret();
        let now = 1_766_960_000u64;
        let step = now / 30;
        let code = compute_totp(&secret, step).expect("code");
        assert_eq!(verify_totp_with_step(&secret, &code, now), Some(step));
        assert_eq!(verify_totp_with_step(&secret, "000000", now), None);

        let key = [0x42u8; 32];
        let enc = encrypt_secret(&key, &secret).expect("encrypt");
        assert_ne!(enc, secret);
        assert_eq!(decrypt_secret(&key, &enc).expect("decrypt"), secret);
    }
}
