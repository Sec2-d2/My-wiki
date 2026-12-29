/**
 * Russian GOST cryptographic primitives powered by `@li0ard/gost` (pure TypeScript,
 * verified against official RFC 6986 Streebog-256 / Streebog-512 test vectors).
 *
 * Standards & Post-Quantum honesty note:
 * - GOST R 34.11-2012 (Streebog-512, RFC 6986): 512-bit digest providing 256-bit
 *   security against Grover's quantum preimage search and 256-bit classical collision
 *   resistance. Used here for audit hash chains, content digests, and transfer envelopes.
 * - GOST R 34.12-2015 "Kuznyechik" + MGM (RFC 9058): 256-bit symmetric AEAD cipher
 *   providing strong quantum-resistant symmetric confidentiality (~128-bit post-quantum
 *   security under Grover's algorithm).
 * - Asymmetric post-quantum encryption/signatures (TK 26 lattice-based candidates /
 *   hash-based signatures over Streebog-512, or ML-KEM-1024 / SLH-DSA) are configured
 *   at the deployment/SKZI boundary; in this demo environment no fake asymmetric PQ
 *   scheme is simulated.
 */

import { Kuznyechik, mgm, streebog256, streebog512 } from '@li0ard/gost';

export const GOST_HASH_ALGORITHM_ID = 'GOST_R_34_11_2012_512';
export const GOST_HASH_SHORT_LABEL = 'ГОСТ Стрибог-512';
export const GOST_PQ_PROFILE_LABEL =
  'ГОСТ Р 34.11-2012 (Стрибог-512) · Кузнечик-MGM (RFC 9058) · гибридный PQ-профиль ТК 26';
export const GOST_GENESIS_HASH = '0'.repeat(128);

const encoder = new TextEncoder();

function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

/**
 * Computes GOST R 34.11-2012 Streebog-512 hex digest (128 lowercase hex chars).
 */
export function streebog512HexSync(input: string): string {
  return bytesToHex(streebog512(encoder.encode(input)));
}

/**
 * Computes GOST R 34.11-2012 Streebog-256 hex digest (64 lowercase hex chars).
 */
export function streebog256HexSync(input: string): string {
  return bytesToHex(streebog256(encoder.encode(input)));
}

/**
 * Computes GOST R 34.11-2012 Streebog-512 digest over raw bytes (e.g. file upload verification).
 */
export function streebog512BytesHex(bytes: Uint8Array): string {
  return bytesToHex(streebog512(bytes));
}

/**
 * Encrypts plaintext bytes using GOST R 34.12-2015 "Kuznyechik" in MGM AEAD mode (RFC 9058).
 * Expects a 32-byte key and 16-byte nonce (most-significant bit cleared per RFC 9058).
 */
export function kuznyechikMgmEncrypt(
  key32: Uint8Array,
  nonce16: Uint8Array,
  plaintext: Uint8Array,
  aad?: Uint8Array
): Uint8Array {
  if (key32.length !== 32) {
    throw new Error('Kuznyechik requires a 32-byte key');
  }
  if (nonce16.length !== 16) {
    throw new Error('MGM-128 requires a 16-byte nonce');
  }
  const normalizedNonce = nonce16.slice();
  normalizedNonce[0] &= 0x7f;
  const cipher = mgm(new Kuznyechik(key32), normalizedNonce);
  return cipher.seal(plaintext, aad);
}

/**
 * Decrypts ciphertext bytes encrypted with GOST R 34.12-2015 "Kuznyechik"-MGM (RFC 9058).
 */
export function kuznyechikMgmDecrypt(
  key32: Uint8Array,
  nonce16: Uint8Array,
  ciphertext: Uint8Array,
  aad?: Uint8Array
): Uint8Array {
  if (key32.length !== 32) {
    throw new Error('Kuznyechik requires a 32-byte key');
  }
  if (nonce16.length !== 16) {
    throw new Error('MGM-128 requires a 16-byte nonce');
  }
  const normalizedNonce = nonce16.slice();
  normalizedNonce[0] &= 0x7f;
  const cipher = mgm(new Kuznyechik(key32), normalizedNonce);
  return cipher.open(ciphertext, aad);
}
