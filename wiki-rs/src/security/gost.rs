#![forbid(unsafe_code)]

//! Russian GOST cryptographic primitives and post-quantum profile metadata.
//!
//! Uses RustCrypto's `streebog` crate for GOST R 34.11-2012 (Streebog-256 / Streebog-512, RFC 6986).
//! - Streebog-512 provides 256-bit post-quantum preimage security (against Grover's algorithm)
//!   and 256-bit classical collision resistance.
//! - Symmetric secret encryption uses GOST R 34.12-2015 "Kuznyechik" + MGM (RFC 9058)
//!   in certified SKZI deployments; asymmetric post-quantum KEM/signatures follow
//!   the hybrid TK 26 profile (lattice/hash-based candidates over Streebog-512).

use streebog::{Digest, Streebog256, Streebog512};

/// Algorithm identifier persisted alongside hash-chained audit records and transfer bundles.
pub const GOST_HASH_ALGORITHM_ID: &str = "GOST_R_34_11_2012_512";

/// Human-readable hybrid post-quantum profile label.
pub const GOST_PQ_PROFILE_LABEL: &str =
    "GOST R 34.11-2012 (Streebog-512) + Kuznyechik-MGM (RFC 9058) + TK 26 hybrid PQ profile";

/// 512-bit (128 hex zeros) genesis link for tamper-evident audit chains.
pub const GOST_GENESIS_HASH: &str =
    "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";

/// Computes GOST R 34.11-2012 Streebog-512 lowercase hex digest (128 chars).
pub fn streebog512_hex(data: &str) -> String {
    hex::encode(Streebog512::digest(data.as_bytes()))
}

/// Computes GOST R 34.11-2012 Streebog-512 lowercase hex digest over raw bytes.
pub fn streebog512_bytes_hex(bytes: &[u8]) -> String {
    hex::encode(Streebog512::digest(bytes))
}

/// Computes GOST R 34.11-2012 Streebog-256 lowercase hex digest (64 chars).
pub fn streebog256_hex(data: &str) -> String {
    hex::encode(Streebog256::digest(data.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6986_vectors_match() {
        let m1 = "012345678901234567890123456789012345678901234567890123456789012";
        assert_eq!(
            streebog256_hex(m1),
            "9d151eefd8590b89daa6ba6cb74af9275dd051026bb149a452fd84e5e57b5500"
        );
        assert_eq!(
            streebog512_hex(m1),
            "1b54d01a4af5b9d5cc3d86d68d285462b19abc2475222f35c085122be4ba1ffa00ad30f8767b3a82384c6574f024c311e2a481332b08ef7f41797891c1646f48"
        );
    }
}
