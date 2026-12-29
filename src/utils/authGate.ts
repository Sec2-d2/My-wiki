import { streebog512HexSync } from './gostCrypto.ts';
import { type EffectiveViewerRole, type ManagedUser } from './wikiLogic.ts';

export interface BootstrapInput {
  setupCompleted: boolean;
  username: string;
  fullName: string;
  password: string;
}

export type BootstrapValidationResult =
  | {
      ok: true;
      user: ManagedUser;
      fullName: string;
      passwordHash: string;
    }
  | { ok: false; status: 400 | 409; error: string };

const USERNAME_RE = /^[a-z0-9._-]{3,40}$/;
const LETTER_RE = /[a-zA-Zа-яА-ЯёЁ]/;
const DIGIT_RE = /\d/;
const HASH_ITERATIONS = 64;

function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

export function generateSaltHex(byteLength = 16): string {
  const bytes = new Uint8Array(byteLength);
  if (typeof globalThis.crypto !== 'undefined' && typeof globalThis.crypto.getRandomValues === 'function') {
    globalThis.crypto.getRandomValues(bytes);
  } else {
    throw new Error('CSPRNG недоступен в текущем окружении.');
  }
  return bytesToHex(bytes);
}

/**
 * Constant-time string comparison to avoid timing leaks on hash verification.
 */
export function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

/**
 * Salted, iterated GOST R 34.11-2012 (Streebog-512) password hash for client-side prototype storage.
 * Note: the Rust production backend (`wiki-rs/src/auth/password.rs`) uses Argon2id.
 */
export function hashPasswordStreebog(password: string, saltHex = generateSaltHex()): string {
  let digest = streebog512HexSync(`${saltHex}:${password}`);
  for (let i = 1; i < HASH_ITERATIONS; i++) {
    digest = streebog512HexSync(`${digest}:${saltHex}:${password}:${i}`);
  }
  return `streebog512-v1$${saltHex}$${digest}`;
}

export function findPasswordHash(
  passwordHashes: Record<string, string>,
  username: string
): string | undefined {
  const direct = passwordHashes[username];
  if (direct) return direct;
  const lower = username.trim().toLowerCase();
  if (passwordHashes[lower]) return passwordHashes[lower];
  for (const [k, v] of Object.entries(passwordHashes)) {
    if (k.trim().toLowerCase() === lower && v) return v;
  }
  return undefined;
}

export function verifyPasswordStreebog(password: string, storedHash: string | undefined): boolean {
  if (!storedHash || !password) return false;
  const parts = storedHash.split('$');
  if (parts.length !== 3 || parts[0] !== 'streebog512-v1') return false;
  const [, saltHex, expectedDigest] = parts;
  if (!saltHex || !expectedDigest) return false;
  const actual = hashPasswordStreebog(password, saltHex);
  const actualDigest = actual.split('$')[2] ?? '';
  return constantTimeEqual(actualDigest, expectedDigest);
}

export function validatePasswordStrength(password: string): { ok: true } | { ok: false; error: string } {
  if (password.length < 10) {
    return { ok: false, error: 'Пароль должен содержать минимум 10 символов.' };
  }
  if (!LETTER_RE.test(password) || !DIGIT_RE.test(password)) {
    return { ok: false, error: 'Пароль должен содержать буквы и цифры.' };
  }
  return { ok: true };
}

export function validateBootstrapCredentials(input: BootstrapInput): BootstrapValidationResult {
  if (input.setupCompleted) {
    return {
      ok: false,
      status: 409,
      error: 'Первоначальная настройка уже завершена и заблокирована навсегда (HTTP 409).',
    };
  }
  const username = input.username.trim().toLowerCase();
  const fullName = input.fullName.trim();
  if (!USERNAME_RE.test(username)) {
    return {
      ok: false,
      status: 400,
      error: 'Логин: от 3 до 40 символов (латинские буквы, цифры, точка, дефис или подчёркивание).',
    };
  }
  if (fullName.length < 2 || fullName.length > 80) {
    return {
      ok: false,
      status: 400,
      error: 'Укажите имя и фамилию (от 2 до 80 символов).',
    };
  }
  const pwCheck = validatePasswordStrength(input.password);
  if (!pwCheck.ok) {
    return { ok: false, status: 400, error: pwCheck.error };
  }
  const email = `${username}@internal.local`;
  return {
    ok: true,
    fullName,
    passwordHash: hashPasswordStreebog(input.password),
    user: {
      id: `u-bootstrap-${username}`,
      username,
      email,
      role: 'admin',
      isActive: true,
      mfaEnabled: false,
      authProvider: 'local',
    },
  };
}

/**
 * Strict deny-by-default authorization helpers.
 * All security settings, audit logs, and edge/Redis controls are strictly admin-only.
 */
export function canAccessSecuritySettings(role: EffectiveViewerRole): boolean {
  return role === 'admin';
}

export function canAccessAuditTab(role: EffectiveViewerRole): boolean {
  return role === 'admin';
}

export function canAccessRedisControl(role: EffectiveViewerRole): boolean {
  return role === 'admin';
}

export function roleDisplayLabelRu(role: EffectiveViewerRole): string {
  switch (role) {
    case 'admin':
      return 'Администратор';
    case 'editor':
      return 'Редактор';
    case 'reader':
      return 'Пользователь';
    case 'guest':
      return 'Гость';
  }
}
