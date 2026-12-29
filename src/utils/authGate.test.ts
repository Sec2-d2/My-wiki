import assert from 'node:assert/strict';
import test from 'node:test';
import {
  canAccessAuditTab,
  canAccessRedisControl,
  canAccessSecuritySettings,
  constantTimeEqual,
  findPasswordHash,
  hashPasswordStreebog,
  validateBootstrapCredentials,
  validatePasswordStrength,
  verifyPasswordStreebog,
} from './authGate';
import { defaultState, normalizePersistedState } from './storage';

test('validateBootstrapCredentials enforces username, full name, password rules, and permanent lock', () => {
  const locked = validateBootstrapCredentials({
    setupCompleted: true,
    username: 'ivan.petrov',
    fullName: 'Иван Петров',
    password: 'StrongPassword1',
  });
  assert.equal(locked.ok, false);
  if (!locked.ok) assert.equal(locked.status, 409);

  const badLogin = validateBootstrapCredentials({
    setupCompleted: false,
    username: 'a!',
    fullName: 'Иван Петров',
    password: 'StrongPassword1',
  });
  assert.equal(badLogin.ok, false);

  const badName = validateBootstrapCredentials({
    setupCompleted: false,
    username: 'ivan.petrov',
    fullName: 'И',
    password: 'StrongPassword1',
  });
  assert.equal(badName.ok, false);

  const shortPw = validateBootstrapCredentials({
    setupCompleted: false,
    username: 'ivan.petrov',
    fullName: 'Иван Петров',
    password: 'Abc123',
  });
  assert.equal(shortPw.ok, false);

  const lettersOnlyPw = validatePasswordStrength('OnlyLettersHere');
  assert.equal(lettersOnlyPw.ok, false);

  const digitsOnlyPw = validatePasswordStrength('123456789012');
  assert.equal(digitsOnlyPw.ok, false);

  const valid = validateBootstrapCredentials({
    setupCompleted: false,
    username: 'Ivan.Petrov',
    fullName: 'Иван Петров',
    password: 'SecurePass2026',
  });
  assert.equal(valid.ok, true);
  if (valid.ok) {
    assert.equal(valid.user.username, 'ivan.petrov');
    assert.equal(valid.user.role, 'admin');
    assert.equal(valid.fullName, 'Иван Петров');
    assert.ok(valid.passwordHash.startsWith('streebog512-v1$'));
    assert.equal(verifyPasswordStreebog('SecurePass2026', valid.passwordHash), true);
    assert.equal(verifyPasswordStreebog('WrongPass2026', valid.passwordHash), false);
  }
});

test('hashPasswordStreebog uses unique random salts and constant-time comparison', () => {
  const h1 = hashPasswordStreebog('MyPass12345');
  const h2 = hashPasswordStreebog('MyPass12345');
  assert.notEqual(h1, h2);
  assert.equal(verifyPasswordStreebog('MyPass12345', h1), true);
  assert.equal(verifyPasswordStreebog('MyPass12345', h2), true);
  assert.equal(verifyPasswordStreebog('MyPass12346', h1), false);
  assert.equal(verifyPasswordStreebog('MyPass12345', 'plain-text'), false);
  assert.equal(constantTimeEqual('abcd', 'abcd'), true);
  assert.equal(constantTimeEqual('abcd', 'abce'), false);
  assert.equal(constantTimeEqual('abcd', 'abc'), false);
  assert.equal(findPasswordHash({ AdminTest: h1 }, 'admintest'), h1);
});

test('storage defaults to public_only guest reading and unlocks legacy passwordless setupCompleted', () => {
  assert.equal(defaultState().guestVisibility, 'public_only');

  const unlocked = normalizePersistedState(
    {
      setupCompleted: true,
      guestVisibility: 'closed',
      passwordHashes: {},
    },
    { migratedFromLegacy: true }
  );
  assert.equal(unlocked.setupCompleted, false);
  assert.equal(unlocked.guestVisibility, 'public_only');

  const validHash = hashPasswordStreebog('AdminPass2026');
  const keptLocked = normalizePersistedState({
    setupCompleted: true,
    guestVisibility: 'closed',
    passwordHashes: { admintest: validHash },
  });
  assert.equal(keptLocked.setupCompleted, true);
  assert.equal(keptLocked.guestVisibility, 'closed');
});

test('security settings, audit tab, and Redis control are strictly admin-only', () => {
  assert.equal(canAccessSecuritySettings('admin'), true);
  assert.equal(canAccessSecuritySettings('editor'), false);
  assert.equal(canAccessSecuritySettings('reader'), false);
  assert.equal(canAccessSecuritySettings('guest'), false);

  assert.equal(canAccessAuditTab('admin'), true);
  assert.equal(canAccessAuditTab('editor'), false);
  assert.equal(canAccessAuditTab('reader'), false);
  assert.equal(canAccessAuditTab('guest'), false);

  assert.equal(canAccessRedisControl('admin'), true);
  assert.equal(canAccessRedisControl('editor'), false);
  assert.equal(canAccessRedisControl('reader'), false);
  assert.equal(canAccessRedisControl('guest'), false);
});
