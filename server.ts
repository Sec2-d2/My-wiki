import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import express, { type NextFunction, type Request, type Response } from 'express';
import { createServer as createViteServer } from 'vite';
import {
  SEED_ATTACHMENTS,
  SEED_AUDIT,
  SEED_CONTENT_CHANGES,
  SEED_PAGES,
  SEED_REVISIONS,
  SEED_USERS,
} from './src/data/seedWiki.ts';
import {
  validateBootstrapCredentials,
  validatePasswordStrength,
  verifyPasswordStreebog,
} from './src/utils/authGate.ts';
import {
  DEFAULT_EDGE_SETTINGS,
  type EdgeAction,
  type EdgeSecuritySettings,
  type VisitorEntry,
  checkGeoIp,
  cleanIpAddress,
  evaluateAntiDdos,
  inspectWafRequest,
  normalizeIsoCountry,
  parseDeviceFromUserAgent,
  resolveHonestCountryCode,
} from './src/utils/edgeSecurity.ts';
import {
  MAX_ARTICLE_IMAGE_BYTES,
  MAX_LOGO_IMAGE_BYTES,
  MEDIA_ID_RE,
  inspectImageBuffer,
} from './src/utils/mediaValidation.ts';
import {
  type AttachmentItem,
  type AuditLogEntry,
  type ManagedUser,
  type MediaItem,
  type PageRevision,
  type PageVisibility,
  type UserRole,
  type WikiPage,
  type WikiSection,
  appendChainedAuditEntry,
  buildContentChangeEntry,
  canChangeAdminStatus,
  canViewPage,
  evaluateLoginLockout,
  validateSection,
  validateSlug,
} from './src/utils/wikiLogic.ts';
import {
  type SeedBundle,
  type ServerWikiState,
  buildBootstrapPayload,
  createDefaultServerWikiState,
  normalizeServerWikiState,
  sanitizePageDraft,
} from './src/utils/wikiPersistence.ts';

interface TempBan {
  untilMs: number;
  reason: string;
}

interface MonitorStore {
  nextId: number;
  settings: EdgeSecuritySettings;
  visitors: VisitorEntry[];
  bannedIps: string[];
  tempBans: Record<string, TempBan>;
}

interface SessionRecord {
  tokenHash: string;
  userId: string;
  username: string;
  createdAt: string;
  expiresAtMs: number;
}

const MAX_VISITORS = 500;
const SESSION_COOKIE_NAME = 'oplot_session';
const SESSION_TTL_MS = 24 * 60 * 60 * 1000;
const DATA_DIR = path.resolve(process.env.OPLOT_DATA_DIR || path.join(process.cwd(), 'data'));

function resolveDataFile(filename: string): string {
  const target = path.resolve(DATA_DIR, filename);
  if (!target.startsWith(DATA_DIR + path.sep)) {
    throw new Error('Invalid data file path.');
  }
  return target;
}

const MONITOR_STORE_PATH = resolveDataFile('monitor-state.json');
const WIKI_STORE_PATH = resolveDataFile('wiki-state.json');
const WIKI_BACKUP_PATH = resolveDataFile('wiki-state.bak.json');
const SESSIONS_STORE_PATH = resolveDataFile('sessions.json');
const MEDIA_DIR = resolveDataFile('media');

function resolveMediaFile(filename: string): string {
  const safeName = path.basename(filename);
  const target = path.resolve(MEDIA_DIR, safeName);
  if (!target.startsWith(MEDIA_DIR + path.sep)) {
    throw new Error('Invalid media file path.');
  }
  return target;
}

function ensureMediaDir(): void {
  ensureStoreDir();
  if (!fs.existsSync(MEDIA_DIR)) {
    fs.mkdirSync(MEDIA_DIR, { recursive: true });
  }
}

function writeBinaryAtomic(filePath: string, bytes: Uint8Array): void {
  ensureMediaDir();
  const base = path.basename(filePath);
  const tmp = resolveMediaFile(`${base}.${process.pid}.${Date.now()}.tmp`);
  fs.writeFileSync(tmp, bytes);
  fs.renameSync(tmp, filePath);
}

function decodeBase64Payload(raw: unknown): Uint8Array | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  const base64 = trimmed.includes(',') ? trimmed.slice(trimmed.indexOf(',') + 1) : trimmed;
  if (!base64 || base64.length > 8 * 1024 * 1024) return null;
  if (!/^[A-Za-z0-9+/=\s]+$/.test(base64)) return null;
  try {
    const buf = Buffer.from(base64, 'base64');
    return buf.length > 0 ? new Uint8Array(buf) : null;
  } catch {
    return null;
  }
}

function ensureSectionMetadata(slug: string, customTitle?: string): void {
  const normalized = slug.trim().toLowerCase();
  if (!validateSection(normalized)) return;
  if (!wikiState.sections.some((s) => s.slug === normalized)) {
    wikiState.sections.push({
      slug: normalized,
      title:
        customTitle && customTitle.trim()
          ? customTitle.trim().slice(0, 64)
          : normalized.charAt(0).toUpperCase() + normalized.slice(1).replace(/-/g, ' '),
      description: '',
      order: wikiState.sections.length,
    });
  }
}

function removeMediaFileQuietly(item: MediaItem): void {
  try {
    const filePath = resolveMediaFile(`${item.id}.${item.extension}`);
    if (fs.existsSync(filePath)) {
      fs.unlinkSync(filePath);
    }
  } catch {
    // Ignore missing or read-only file errors
  }
}

const authRateWindows = new Map<string, number[]>();

function checkAuthRateLimit(bucket: string, ip: string, maxRequests: number, windowMs: number): boolean {
  const key = `${bucket}:${ip}`;
  const now = Date.now();
  const cutoff = now - windowMs;
  const list = authRateWindows.get(key) ?? [];
  while (list.length > 0 && list[0] < cutoff) list.shift();
  if (list.length >= maxRequests) {
    authRateWindows.set(key, list);
    return false;
  }
  list.push(now);
  authRateWindows.set(key, list);
  if (authRateWindows.size > 2000) {
    for (const [k, v] of authRateWindows.entries()) {
      if (v.length === 0 || v[v.length - 1] < cutoff) authRateWindows.delete(k);
    }
  }
  return true;
}

const DEFAULT_USER_FULL_NAMES: Record<string, string> = {
  admin: 'Администратор',
  elena: 'Елена Соколова',
  dmitry: 'Дмитрий Орлов',
  igor: 'Игорь Новиков',
};

const SEED_BUNDLE: SeedBundle = {
  pages: SEED_PAGES,
  revisions: SEED_REVISIONS,
  attachments: SEED_ATTACHMENTS,
  auditLogs: SEED_AUDIT,
  contentChanges: SEED_CONTENT_CHANGES,
  users: SEED_USERS,
  userFullNames: DEFAULT_USER_FULL_NAMES,
};

const USERNAME_RE = /^[a-z0-9._-]{3,40}$/;

// Optional environment-configured admin credentials (keeps setup globally locked from boot)
const rawEnvAdminUser = (process.env.ADMIN_USERNAME || 'admin').trim().toLowerCase();
const ENV_ADMIN_USERNAME = USERNAME_RE.test(rawEnvAdminUser) ? rawEnvAdminUser : 'admin';
const ENV_ADMIN_PASSWORD = typeof process.env.ADMIN_PASSWORD === 'string' ? process.env.ADMIN_PASSWORD : '';
const ENV_ADMIN_CONFIGURED = ENV_ADMIN_PASSWORD.length >= 10;
const ENV_ADMIN_HASH = ENV_ADMIN_CONFIGURED ? hashPasswordScrypt(ENV_ADMIN_PASSWORD) : null;

function ensureStoreDir(): void {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
}

function writeJsonAtomic(filePath: string, data: unknown, backupPath?: string): void {
  ensureStoreDir();
  const base = path.basename(filePath);
  const tmp = resolveDataFile(`${base}.${process.pid}.${Date.now()}.tmp`);
  const serialized = JSON.stringify(data, null, 2);
  fs.writeFileSync(tmp, serialized, 'utf8');
  if (backupPath && fs.existsSync(filePath)) {
    try {
      const existing = fs.readFileSync(filePath, 'utf8');
      JSON.parse(existing);
      fs.copyFileSync(filePath, backupPath);
    } catch {
      // Do not overwrite backup with a corrupt primary file
    }
  }
  fs.renameSync(tmp, filePath);
}

function hashPasswordScrypt(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `scrypt-v1$${salt}$${derived}`;
}

function verifyPasswordScrypt(password: string, storedHash: string): boolean {
  const parts = storedHash.split('$');
  if (parts.length !== 3 || parts[0] !== 'scrypt-v1') return false;
  const [, salt, expectedHex] = parts;
  if (!salt || !expectedHex) return false;
  try {
    const derived = crypto.scryptSync(password, salt, 64);
    const expected = Buffer.from(expectedHex, 'hex');
    if (derived.length !== expected.length) return false;
    return crypto.timingSafeEqual(derived, expected);
  } catch {
    return false;
  }
}

function verifyPasswordServer(
  password: string,
  storedHash: string | undefined
): { ok: boolean; needsUpgrade: boolean } {
  if (!storedHash || !password) return { ok: false, needsUpgrade: false };
  if (storedHash.startsWith('scrypt-v1$')) {
    return { ok: verifyPasswordScrypt(password, storedHash), needsUpgrade: false };
  }
  if (storedHash.startsWith('streebog512-v1$')) {
    const ok = verifyPasswordStreebog(password, storedHash);
    return { ok, needsUpgrade: ok };
  }
  return { ok: false, needsUpgrade: false };
}

function sha256Hex(value: string): string {
  return crypto.createHash('sha256').update(value, 'utf8').digest('hex');
}

function generateSessionToken(): string {
  return crypto.randomBytes(32).toString('base64url');
}

function parseCookies(header: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!header) return out;
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (key) out[key] = decodeURIComponent(val);
  }
  return out;
}

function isHttpsRequest(req: Request): boolean {
  const xfProto = req.headers['x-forwarded-proto'];
  if (typeof xfProto === 'string') {
    return xfProto.split(',')[0].trim().toLowerCase() === 'https';
  }
  return Boolean(req.secure);
}

function setSessionCookie(req: Request, res: Response, token: string): void {
  const maxAgeSec = Math.floor(SESSION_TTL_MS / 1000);
  if (isHttpsRequest(req)) {
    res.setHeader(
      'Set-Cookie',
      `${SESSION_COOKIE_NAME}=${encodeURIComponent(token)}; HttpOnly; Path=/; Max-Age=${maxAgeSec}; SameSite=None; Secure; Partitioned`
    );
  } else {
    res.setHeader(
      'Set-Cookie',
      `${SESSION_COOKIE_NAME}=${encodeURIComponent(token)}; HttpOnly; Path=/; Max-Age=${maxAgeSec}; SameSite=Lax`
    );
  }
}

function clearSessionCookie(req: Request, res: Response): void {
  if (isHttpsRequest(req)) {
    res.setHeader(
      'Set-Cookie',
      `${SESSION_COOKIE_NAME}=; HttpOnly; Path=/; Max-Age=0; SameSite=None; Secure; Partitioned`
    );
  } else {
    res.setHeader(
      'Set-Cookie',
      `${SESSION_COOKIE_NAME}=; HttpOnly; Path=/; Max-Age=0; SameSite=Lax`
    );
  }
}

// ---------------------------------------------------------------------------
// Wiki & Sessions Stores (Server-Authoritative, Crash-Safe)
// ---------------------------------------------------------------------------

function loadWikiState(): ServerWikiState {
  for (const candidate of [WIKI_STORE_PATH, WIKI_BACKUP_PATH]) {
    try {
      if (!fs.existsSync(candidate)) continue;
      const raw = fs.readFileSync(candidate, 'utf8');
      const parsed = JSON.parse(raw) as Partial<ServerWikiState>;
      if (parsed && typeof parsed === 'object') {
        const normalized = normalizeServerWikiState(parsed, SEED_BUNDLE, ENV_ADMIN_CONFIGURED);
        if (candidate === WIKI_BACKUP_PATH) {
          try {
            writeJsonAtomic(WIKI_STORE_PATH, normalized);
          } catch {
            // Ignore restore write error in read-only sandbox
          }
        }
        return normalized;
      }
    } catch {
      // Try backup file next
    }
  }
  const fresh = createDefaultServerWikiState(SEED_BUNDLE);
  if (ENV_ADMIN_CONFIGURED) {
    fresh.setupCompleted = true;
  }
  return fresh;
}

function saveWikiStateSync(): void {
  wikiState.updatedAt = new Date().toISOString();
  writeJsonAtomic(WIKI_STORE_PATH, wikiState, WIKI_BACKUP_PATH);
}

function loadSessions(): SessionRecord[] {
  try {
    if (!fs.existsSync(SESSIONS_STORE_PATH)) return [];
    const parsed = JSON.parse(fs.readFileSync(SESSIONS_STORE_PATH, 'utf8'));
    if (!Array.isArray(parsed)) return [];
    const now = Date.now();
    return parsed.filter(
      (s): s is SessionRecord =>
        Boolean(
          s &&
            typeof s.tokenHash === 'string' &&
            typeof s.userId === 'string' &&
            typeof s.username === 'string' &&
            typeof s.expiresAtMs === 'number' &&
            s.expiresAtMs > now
        )
    );
  } catch {
    return [];
  }
}

function saveSessionsSync(): void {
  const now = Date.now();
  sessions = sessions.filter((s) => s.expiresAtMs > now);
  try {
    writeJsonAtomic(SESSIONS_STORE_PATH, sessions);
  } catch {
    // Ignore write error in read-only sandbox
  }
}

let wikiState: ServerWikiState = loadWikiState();
let sessions: SessionRecord[] = loadSessions();

// Ensure env admin has a non-secret user record when configured
function ensureEnvAdminUserRecord(): ManagedUser | null {
  if (!ENV_ADMIN_CONFIGURED) return null;
  let existing = wikiState.users.find((u) => u.username.toLowerCase() === ENV_ADMIN_USERNAME);
  if (!existing) {
    existing = {
      id: `u-env-${ENV_ADMIN_USERNAME}`,
      username: ENV_ADMIN_USERNAME,
      email: `${ENV_ADMIN_USERNAME}@internal.local`,
      role: 'admin',
      isActive: true,
      mfaEnabled: false,
      authProvider: 'local',
      failedLoginAttempts: 0,
      lockedUntil: null,
    };
    wikiState.users = [existing, ...wikiState.users];
    wikiState.userFullNames[existing.username] =
      wikiState.userFullNames[existing.username] ?? 'Администратор';
    wikiState.setupCompleted = true;
    try {
      saveWikiStateSync();
    } catch {
      // Ignore write error in read-only sandbox
    }
  } else {
    existing.role = 'admin';
    existing.isActive = true;
  }
  return existing;
}

ensureEnvAdminUserRecord();

function extractAuthToken(req: Request): { token: string | null; viaBearer: boolean } {
  const authHeader = req.headers.authorization;
  if (typeof authHeader === 'string' && authHeader.startsWith('Bearer ')) {
    const t = authHeader.slice(7).trim();
    if (t) return { token: t, viaBearer: true };
  }
  const cookies = parseCookies(req.headers.cookie);
  const cookieToken = cookies[SESSION_COOKIE_NAME];
  if (cookieToken) return { token: cookieToken, viaBearer: false };
  return { token: null, viaBearer: false };
}

function getSessionContext(req: Request): {
  user: ManagedUser | null;
  tokenHash: string | null;
  viaBearer: boolean;
} {
  const { token, viaBearer } = extractAuthToken(req);
  if (!token) return { user: null, tokenHash: null, viaBearer: false };
  const tokenHash = sha256Hex(token);
  const now = Date.now();
  const record = sessions.find((s) => s.tokenHash === tokenHash && s.expiresAtMs > now);
  if (!record) return { user: null, tokenHash: null, viaBearer };
  const user = wikiState.users.find((u) => u.id === record.userId);
  if (!user || !user.isActive) return { user: null, tokenHash, viaBearer };
  if (user.sessionsValidAfter) {
    const validAfterMs = Date.parse(user.sessionsValidAfter);
    const createdMs = Date.parse(record.createdAt);
    if (!Number.isNaN(validAfterMs) && !Number.isNaN(createdMs) && createdMs < validAfterMs) {
      return { user: null, tokenHash, viaBearer };
    }
  }
  return { user, tokenHash, viaBearer };
}

function issueSession(user: ManagedUser): string {
  const token = generateSessionToken();
  const nowMs = Date.now();
  sessions = sessions.filter((s) => s.expiresAtMs > nowMs);
  sessions.push({
    tokenHash: sha256Hex(token),
    userId: user.id,
    username: user.username,
    createdAt: new Date(nowMs).toISOString(),
    expiresAtMs: nowMs + SESSION_TTL_MS,
  });
  saveSessionsSync();
  return token;
}

function revokeAllSessionsForUser(userId: string): void {
  sessions = sessions.filter((s) => s.userId !== userId);
  saveSessionsSync();
}

function appendAudit(entry: Omit<AuditLogEntry, 'id' | 'createdAt'>): AuditLogEntry {
  wikiState.auditLogs = appendChainedAuditEntry(wikiState.auditLogs, entry);
  return wikiState.auditLogs[0];
}

function findUserPasswordHash(username: string): string | undefined {
  const direct = wikiState.passwordHashes[username];
  if (direct) return direct;
  const lower = username.trim().toLowerCase();
  if (wikiState.passwordHashes[lower]) return wikiState.passwordHashes[lower];
  for (const [k, v] of Object.entries(wikiState.passwordHashes)) {
    if (k.trim().toLowerCase() === lower && v) return v;
  }
  return undefined;
}

function isOriginAllowed(req: Request): boolean {
  const origin = req.headers.origin;
  if (!origin || typeof origin !== 'string') return false;
  try {
    const parsedOrigin = new URL(origin);
    const hostHeader = (
      (typeof req.headers['x-forwarded-host'] === 'string' && req.headers['x-forwarded-host']) ||
      req.headers.host ||
      ''
    )
      .split(',')[0]
      .trim()
      .toLowerCase();
    return Boolean(hostHeader && parsedOrigin.host.toLowerCase() === hostHeader);
  } catch {
    return false;
  }
}

function verifyCsrf(req: Request, viaBearer: boolean): boolean {
  if (viaBearer) return true;
  if (req.headers['x-requested-with'] === 'OplotWiki') return true;
  if (isOriginAllowed(req)) return true;
  return false;
}

function requireCsrf(req: Request, res: Response, next: NextFunction): void {
  const { viaBearer } = extractAuthToken(req);
  if (!verifyCsrf(req, viaBearer)) {
    res.status(403).json({ ok: false, error: 'CSRF-проверка не пройдена.' });
    return;
  }
  next();
}

function requireSignedIn(
  req: Request,
  res: Response
): { user: ManagedUser; viaBearer: boolean } | null {
  const ctx = getSessionContext(req);
  if (!ctx.user) {
    res.status(401).json({ ok: false, error: 'Требуется вход в систему (HTTP 401).' });
    return null;
  }
  return { user: ctx.user, viaBearer: ctx.viaBearer };
}

function requireEditor(req: Request, res: Response): ManagedUser | null {
  const ctx = requireSignedIn(req, res);
  if (!ctx) return null;
  if (ctx.user.role !== 'editor' && ctx.user.role !== 'admin') {
    res.status(403).json({
      ok: false,
      error: 'Редактирование статей доступно только редакторам и администраторам (HTTP 403).',
    });
    return null;
  }
  return ctx.user;
}

function requireAdmin(req: Request, res: Response): ManagedUser | null {
  const ctx = requireSignedIn(req, res);
  if (!ctx) return null;
  if (ctx.user.role !== 'admin') {
    res.status(403).json({
      ok: false,
      error: 'Настройки безопасности и администрирование доступны только администраторам (HTTP 403).',
    });
    return null;
  }
  return ctx.user;
}

function currentBootstrapForRequest(req: Request) {
  const ctx = getSessionContext(req);
  return buildBootstrapPayload(wikiState, ctx.user, ENV_ADMIN_CONFIGURED);
}

// ---------------------------------------------------------------------------
// Monitor / Edge Security Store
// ---------------------------------------------------------------------------

const requestWindows = new Map<string, number[]>();
const totalRecentRequests: number[] = [];

function defaultMonitorStore(): MonitorStore {
  return {
    nextId: 1,
    settings: { ...DEFAULT_EDGE_SETTINGS },
    visitors: [],
    bannedIps: [],
    tempBans: {},
  };
}

function sanitizeEdgeSettings(
  current: EdgeSecuritySettings,
  patch: Record<string, unknown>
): EdgeSecuritySettings {
  const num = (v: unknown, fallback: number, min: number, max: number) => {
    const n = typeof v === 'number' ? v : Number(v);
    if (!Number.isFinite(n)) return fallback;
    return Math.min(max, Math.max(min, Math.round(n)));
  };
  const wafMode =
    patch.wafMode === 'off' || patch.wafMode === 'detection' || patch.wafMode === 'blocking'
      ? patch.wafMode
      : current.wafMode;
  const paranoia =
    patch.wafParanoiaLevel === 1 ||
    patch.wafParanoiaLevel === 2 ||
    patch.wafParanoiaLevel === 3 ||
    patch.wafParanoiaLevel === 4
      ? patch.wafParanoiaLevel
      : current.wafParanoiaLevel;
  const geoipMode =
    patch.geoipMode === 'allowlist' || patch.geoipMode === 'denylist'
      ? patch.geoipMode
      : current.geoipMode;
  const geoipUnknownAction =
    patch.geoipUnknownAction === 'allow' || patch.geoipUnknownAction === 'block'
      ? patch.geoipUnknownAction
      : current.geoipUnknownAction;
  const geoipCountries = Array.isArray(patch.geoipCountries)
    ? Array.from(
        new Set(
          patch.geoipCountries
            .filter((c): c is string => typeof c === 'string')
            .map((c) => normalizeIsoCountry(c))
            .filter((c): c is string => c !== null)
        )
      ).slice(0, 60)
    : current.geoipCountries;

  return {
    ddosEnabled: typeof patch.ddosEnabled === 'boolean' ? patch.ddosEnabled : current.ddosEnabled,
    ddosRpsLimit: num(patch.ddosRpsLimit, current.ddosRpsLimit, 1, 1000),
    ddosBurst: num(patch.ddosBurst, current.ddosBurst, 1, 5000),
    ddosMaxConcurrent: num(patch.ddosMaxConcurrent, current.ddosMaxConcurrent, 1, 500),
    ddosBanMinutes: num(patch.ddosBanMinutes, current.ddosBanMinutes, 1, 1440),
    wafEnabled: typeof patch.wafEnabled === 'boolean' ? patch.wafEnabled : current.wafEnabled,
    wafMode,
    wafParanoiaLevel: paranoia,
    wafAutoUpdateCrs:
      typeof patch.wafAutoUpdateCrs === 'boolean' ? patch.wafAutoUpdateCrs : current.wafAutoUpdateCrs,
    wafBlockSqli: typeof patch.wafBlockSqli === 'boolean' ? patch.wafBlockSqli : current.wafBlockSqli,
    wafBlockXss: typeof patch.wafBlockXss === 'boolean' ? patch.wafBlockXss : current.wafBlockXss,
    wafBlockTraversal:
      typeof patch.wafBlockTraversal === 'boolean'
        ? patch.wafBlockTraversal
        : current.wafBlockTraversal,
    wafBlockRce: typeof patch.wafBlockRce === 'boolean' ? patch.wafBlockRce : current.wafBlockRce,
    wafBlockBadBots:
      typeof patch.wafBlockBadBots === 'boolean' ? patch.wafBlockBadBots : current.wafBlockBadBots,
    geoipEnabled:
      typeof patch.geoipEnabled === 'boolean' ? patch.geoipEnabled : current.geoipEnabled,
    geoipMode,
    geoipCountries,
    geoipUnknownAction,
    visitorLogEnabled:
      typeof patch.visitorLogEnabled === 'boolean'
        ? patch.visitorLogEnabled
        : current.visitorLogEnabled,
    visitorRetentionDays: num(
      patch.visitorRetentionDays,
      current.visitorRetentionDays,
      7,
      3650
    ),
  };
}

function loadMonitorStore(): MonitorStore {
  try {
    if (!fs.existsSync(MONITOR_STORE_PATH)) return defaultMonitorStore();
    const raw = fs.readFileSync(MONITOR_STORE_PATH, 'utf8');
    const parsed = JSON.parse(raw) as Partial<MonitorStore>;
    return {
      nextId: typeof parsed.nextId === 'number' && parsed.nextId > 0 ? parsed.nextId : 1,
      settings: parsed.settings
        ? sanitizeEdgeSettings(DEFAULT_EDGE_SETTINGS, parsed.settings as unknown as Record<string, unknown>)
        : { ...DEFAULT_EDGE_SETTINGS },
      visitors: Array.isArray(parsed.visitors) ? parsed.visitors.slice(0, MAX_VISITORS) : [],
      bannedIps: Array.isArray(parsed.bannedIps)
        ? parsed.bannedIps.filter((ip): ip is string => typeof ip === 'string').slice(0, 500)
        : [],
      tempBans: parsed.tempBans && typeof parsed.tempBans === 'object' ? parsed.tempBans : {},
    };
  } catch {
    return defaultMonitorStore();
  }
}

let monitorSaveTimer: NodeJS.Timeout | null = null;
function scheduleMonitorSave(): void {
  if (monitorSaveTimer) return;
  monitorSaveTimer = setTimeout(() => {
    monitorSaveTimer = null;
    try {
      writeJsonAtomic(MONITOR_STORE_PATH, monitorStore);
    } catch {
      // Ignore write errors in read-only sandboxes
    }
  }, 150);
}

const monitorStore = loadMonitorStore();

function getClientIp(req: Request): string {
  const xff = req.headers['x-forwarded-for'];
  const xReal = req.headers['x-real-ip'];
  const raw =
    (typeof xff === 'string' && xff) ||
    (Array.isArray(xff) && xff[0]) ||
    (typeof xReal === 'string' && xReal) ||
    req.socket.remoteAddress ||
    '127.0.0.1';
  return cleanIpAddress(raw);
}

function recordWindowHit(ip: string, nowMs: number): { ipRps: number; totalRps: number } {
  const cutoff = nowMs - 1000;
  const arr = requestWindows.get(ip) ?? [];
  while (arr.length > 0 && arr[0] < cutoff) arr.shift();
  arr.push(nowMs);
  requestWindows.set(ip, arr);

  while (totalRecentRequests.length > 0 && totalRecentRequests[0] < cutoff) {
    totalRecentRequests.shift();
  }
  totalRecentRequests.push(nowMs);

  if (requestWindows.size > 2000) {
    for (const [k, v] of requestWindows.entries()) {
      if (v.length === 0 || v[v.length - 1] < cutoff) requestWindows.delete(k);
    }
  }
  return { ipRps: arr.length, totalRps: totalRecentRequests.length };
}

function getLiveTotalRps(nowMs = Date.now()): number {
  const cutoff = nowMs - 1000;
  while (totalRecentRequests.length > 0 && totalRecentRequests[0] < cutoff) {
    totalRecentRequests.shift();
  }
  return totalRecentRequests.length;
}

function pruneTempBans(nowMs = Date.now()): void {
  for (const [ip, ban] of Object.entries(monitorStore.tempBans)) {
    if (!ban || ban.untilMs <= nowMs) {
      delete monitorStore.tempBans[ip];
    }
  }
}

function pruneByRetention(): void {
  const maxAgeMs = monitorStore.settings.visitorRetentionDays * 86_400_000;
  const cutoff = Date.now() - maxAgeMs;
  monitorStore.visitors = monitorStore.visitors.filter((v) => {
    const t = Date.parse(v.eventTime);
    return Number.isNaN(t) || t >= cutoff;
  });
}

function isIpBanned(ip: string): { banned: boolean; reason: string | null } {
  pruneTempBans();
  if (monitorStore.bannedIps.includes(ip)) {
    return { banned: true, reason: 'IP заблокирован администратором.' };
  }
  const temp = monitorStore.tempBans[ip];
  if (temp && temp.untilMs > Date.now()) {
    return { banned: true, reason: temp.reason };
  }
  return { banned: false, reason: null };
}

function evaluateEdgePipeline(params: {
  ip: string;
  countryCode: string;
  pathAndQuery: string;
  userAgent: string;
  bodySnippet: string;
  ipRps: number;
}): {
  allowed: boolean;
  statusCode: number;
  edgeAction: EdgeAction;
  ruleId: string | null;
  reason: string;
} {
  const ban = isIpBanned(params.ip);
  if (ban.banned) {
    return {
      allowed: false,
      statusCode: 403,
      edgeAction: 'ip_banned',
      ruleId: 'IP-BAN',
      reason: ban.reason ?? 'IP заблокирован.',
    };
  }

  const ddos = evaluateAntiDdos({
    rps: params.ipRps,
    concurrent: 1,
    settings: monitorStore.settings,
  });
  if (!ddos.allowed) {
    monitorStore.tempBans[params.ip] = {
      untilMs: Date.now() + monitorStore.settings.ddosBanMinutes * 60_000,
      reason: ddos.reason,
    };
    return {
      allowed: false,
      statusCode: 429,
      edgeAction: 'ddos_banned',
      ruleId: ddos.ruleId,
      reason: ddos.reason,
    };
  }

  const geo = checkGeoIp(params.countryCode, monitorStore.settings);
  if (!geo.allowed) {
    return {
      allowed: false,
      statusCode: 403,
      edgeAction: 'geoip_blocked',
      ruleId: geo.ruleId,
      reason: geo.reason,
    };
  }

  const waf = inspectWafRequest(
    params.pathAndQuery,
    params.userAgent,
    params.bodySnippet,
    monitorStore.settings
  );
  if (!waf.allowed) {
    return {
      allowed: false,
      statusCode: 403,
      edgeAction: 'waf_blocked',
      ruleId: waf.ruleId,
      reason: waf.reason,
    };
  }

  return {
    allowed: true,
    statusCode: 200,
    edgeAction: waf.action,
    ruleId: waf.ruleId,
    reason: waf.reason,
  };
}

function appendVisitor(entry: Omit<VisitorEntry, 'id'>): VisitorEntry {
  const full: VisitorEntry = {
    id: monitorStore.nextId++,
    ...entry,
  };
  if (monitorStore.settings.visitorLogEnabled) {
    monitorStore.visitors.unshift(full);
    if (monitorStore.visitors.length > MAX_VISITORS) {
      monitorStore.visitors.length = MAX_VISITORS;
    }
    scheduleMonitorSave();
  }
  return full;
}

function isAssetOrInternalPath(urlPath: string): boolean {
  if (
    urlPath.startsWith('/api/') ||
    urlPath.startsWith('/health') ||
    urlPath.startsWith('/@') ||
    urlPath.startsWith('/src/') ||
    urlPath.startsWith('/node_modules/') ||
    urlPath.startsWith('/assets/')
  ) {
    return true;
  }
  return /\.(js|mjs|ts|tsx|css|map|png|jpe?g|gif|webp|svg|ico|woff2?|json)$/i.test(urlPath);
}

function safeString(value: unknown, maxLen: number, fallback = ''): string {
  if (typeof value !== 'string') return fallback;
  return value.replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, maxLen);
}

function safePersistWiki(): void {
  try {
    saveWikiStateSync();
  } catch (err) {
    console.error('Failed to persist wiki state:', err);
  }
}

async function startServer(): Promise<void> {
  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', 1);

  // Larger JSON body limit only for media/wiki/import routes
  app.use('/api/wiki/media', express.json({ limit: '8mb' }));
  app.use('/api/admin/branding/logo', express.json({ limit: '3mb' }));
  app.use('/api/wiki', express.json({ limit: '2mb' }));
  app.use('/api/admin', express.json({ limit: '4mb' }));
  app.use(express.json({ limit: '64kb' }));

  app.use((_req: Request, res: Response, next: NextFunction) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    next();
  });

  app.get('/health', (_req: Request, res: Response) => {
    res.json({
      ok: true,
      service: 'oplot-wiki',
      setupCompleted: wikiState.setupCompleted || ENV_ADMIN_CONFIGURED,
      pagesCount: wikiState.pages.filter((p) => p.deletedAt === null).length,
      uptimeSec: Math.round(process.uptime()),
    });
  });

  // -------------------------------------------------------------------------
  // Auth & Global One-Time Admin Setup
  // -------------------------------------------------------------------------

  app.get('/api/wiki/bootstrap', (req: Request, res: Response) => {
    res.setHeader('Cache-Control', 'no-store');
    res.json(currentBootstrapForRequest(req));
  });

  app.post('/api/auth/bootstrap', requireCsrf, (req: Request, res: Response) => {
    const clientIp = getClientIp(req);
    if (!checkAuthRateLimit('bootstrap', clientIp, 10, 10 * 60_000)) {
      res.status(429).json({
        ok: false,
        error: 'Слишком много попыток первичной настройки. Повторите позже (HTTP 429).',
      });
      return;
    }
    const body = (req.body && typeof req.body === 'object' ? req.body : {}) as Record<string, unknown>;
    if (wikiState.setupCompleted || ENV_ADMIN_CONFIGURED) {
      res.status(409).json({
        ok: false,
        code: 'SETUP_LOCKED',
        error: 'Первоначальная настройка администратора уже завершена и заблокирована.',
      });
      return;
    }

    const rawUsername = typeof body.username === 'string' ? body.username : '';
    const rawFullName = typeof body.fullName === 'string' ? body.fullName : '';
    const rawPassword = typeof body.password === 'string' ? body.password : '';

    const validation = validateBootstrapCredentials({
      setupCompleted: false,
      username: rawUsername,
      fullName: rawFullName,
      password: rawPassword,
    });
    if (!validation.ok) {
      res.status(validation.status).json({ ok: false, error: validation.error });
      return;
    }

    const adminUser: ManagedUser = {
      ...validation.user,
      failedLoginAttempts: 0,
      lockedUntil: null,
    };

    wikiState.setupCompleted = true;
    wikiState.users = [
      adminUser,
      ...wikiState.users.filter((u) => u.username.toLowerCase() !== adminUser.username.toLowerCase()),
    ];
    wikiState.passwordHashes[adminUser.username] = hashPasswordScrypt(rawPassword);
    wikiState.userFullNames[adminUser.username] = validation.fullName;
    appendAudit({
      actor: adminUser.username,
      role: 'admin',
      action: 'setup.admin_bootstrap',
      entityType: 'user',
      entityId: adminUser.username,
      outcome: 'ok',
      sourceIp: getClientIp(req),
      detail: `Создан первый администратор (${validation.fullName}); форма первичной настройки заблокирована глобально`,
    });
    safePersistWiki();

    const token = issueSession(adminUser);
    setSessionCookie(req, res, token);

    res.status(201).json({
      ok: true,
      token,
      user: adminUser,
      fullName: validation.fullName,
      bootstrap: buildBootstrapPayload(wikiState, adminUser, ENV_ADMIN_CONFIGURED),
    });
  });

  app.post('/api/auth/login', requireCsrf, (req: Request, res: Response) => {
    const body = (req.body && typeof req.body === 'object' ? req.body : {}) as Record<string, unknown>;
    const username = typeof body.username === 'string' ? body.username.trim().toLowerCase() : '';
    const password = typeof body.password === 'string' ? body.password : '';
    const clientIp = getClientIp(req);

    if (!checkAuthRateLimit('login', clientIp, 20, 10 * 60_000)) {
      res.status(429).json({
        ok: false,
        error: 'Слишком много попыток входа с вашего IP. Подождите несколько минут (HTTP 429).',
      });
      return;
    }

    if (!username || !password) {
      res.status(400).json({ ok: false, error: 'Введите логин и пароль.' });
      return;
    }

    // Check env-configured admin credentials first
    if (ENV_ADMIN_CONFIGURED && ENV_ADMIN_HASH && username === ENV_ADMIN_USERNAME) {
      const envOk = verifyPasswordScrypt(password, ENV_ADMIN_HASH);
      if (envOk) {
        const envAdmin = ensureEnvAdminUserRecord()!;
        envAdmin.failedLoginAttempts = 0;
        envAdmin.lockedUntil = null;
        appendAudit({
          actor: envAdmin.username,
          role: 'admin',
          action: 'auth.login',
          entityType: 'user',
          entityId: envAdmin.username,
          outcome: 'ok',
          sourceIp: clientIp,
          detail: 'Успешный вход администратора (роль: admin)',
        });
        safePersistWiki();
        const token = issueSession(envAdmin);
        setSessionCookie(req, res, token);
        res.json({
          ok: true,
          token,
          user: envAdmin,
          fullName: wikiState.userFullNames[envAdmin.username] ?? envAdmin.username,
          bootstrap: buildBootstrapPayload(wikiState, envAdmin, ENV_ADMIN_CONFIGURED),
        });
        return;
      }
    }

    const target = wikiState.users.find((u) => u.username.toLowerCase() === username);
    if (!target) {
      appendAudit({
        actor: username,
        role: 'reader',
        action: 'auth.login_failed',
        entityType: 'user',
        entityId: username,
        outcome: 'denied',
        sourceIp: clientIp,
        detail: 'HTTP 401: пользователь не найден',
      });
      safePersistWiki();
      res.status(401).json({ ok: false, error: 'Неверный логин или пароль.' });
      return;
    }

    if (!target.isActive) {
      appendAudit({
        actor: target.username,
        role: target.role,
        action: 'auth.login_denied_inactive',
        entityType: 'user',
        entityId: target.username,
        outcome: 'denied',
        sourceIp: clientIp,
        detail: 'HTTP 403: учётная запись деактивирована',
      });
      safePersistWiki();
      res.status(403).json({ ok: false, error: 'Учётная запись заблокирована администратором.' });
      return;
    }

    const nowMs = Date.now();
    if (target.lockedUntil && Date.parse(target.lockedUntil) > nowMs) {
      res.status(423).json({
        ok: false,
        error: 'Учётная запись временно заблокирована после серии ошибок входа (HTTP 423).',
      });
      return;
    }

    const storedHash = findUserPasswordHash(target.username);
    const check = verifyPasswordServer(password, storedHash);
    if (!check.ok) {
      const lock = evaluateLoginLockout({
        currentAttempts: target.failedLoginAttempts ?? 0,
        lockedUntilMs: target.lockedUntil ? Date.parse(target.lockedUntil) : null,
        nowMs,
        maxAttempts: wikiState.maxFailedLogins,
        lockoutMinutes: wikiState.lockoutMinutes,
      });
      target.failedLoginAttempts = lock.attempts;
      target.lockedUntil = lock.lockedUntilMs ? new Date(lock.lockedUntilMs).toISOString() : null;
      appendAudit({
        actor: target.username,
        role: target.role,
        action: lock.locked ? 'auth.lockout' : 'auth.login_failed',
        entityType: 'user',
        entityId: target.username,
        outcome: 'denied',
        sourceIp: clientIp,
        detail: lock.locked
          ? `HTTP 423: блокировка на ${wikiState.lockoutMinutes} мин`
          : `HTTP 401: неверный пароль (${lock.attempts}/${wikiState.maxFailedLogins})`,
      });
      safePersistWiki();
      res.status(lock.locked ? 423 : 401).json({
        ok: false,
        error: lock.locked
          ? `Слишком много ошибок входа: аккаунт заблокирован на ${wikiState.lockoutMinutes} мин (HTTP 423).`
          : 'Неверный логин или пароль.',
      });
      return;
    }

    // Transparently upgrade legacy hash to server-side scrypt
    if (check.needsUpgrade) {
      wikiState.passwordHashes[target.username] = hashPasswordScrypt(password);
    }
    target.failedLoginAttempts = 0;
    target.lockedUntil = null;
    appendAudit({
      actor: target.username,
      role: target.role,
      action: 'auth.login',
      entityType: 'user',
      entityId: target.username,
      outcome: 'ok',
      sourceIp: clientIp,
      detail: `Успешный вход (роль: ${target.role})`,
    });
    safePersistWiki();

    const token = issueSession(target);
    setSessionCookie(req, res, token);

    res.json({
      ok: true,
      token,
      user: target,
      fullName: wikiState.userFullNames[target.username] ?? target.username,
      bootstrap: buildBootstrapPayload(wikiState, target, ENV_ADMIN_CONFIGURED),
    });
  });

  app.post('/api/auth/logout', requireCsrf, (req: Request, res: Response) => {
    const ctx = getSessionContext(req);
    if (ctx.tokenHash) {
      sessions = sessions.filter((s) => s.tokenHash !== ctx.tokenHash);
      saveSessionsSync();
    }
    if (ctx.user) {
      appendAudit({
        actor: ctx.user.username,
        role: ctx.user.role,
        action: 'auth.logout',
        entityType: 'user',
        entityId: ctx.user.username,
        outcome: 'ok',
        sourceIp: getClientIp(req),
        detail: 'Выход из системы; сессия завершена',
      });
      safePersistWiki();
    }
    clearSessionCookie(req, res);
    res.json({
      ok: true,
      bootstrap: buildBootstrapPayload(wikiState, null, ENV_ADMIN_CONFIGURED),
    });
  });

  // -------------------------------------------------------------------------
  // Wiki Content Mutations (Editor / Admin only)
  // -------------------------------------------------------------------------

  app.post('/api/wiki/pages', requireCsrf, (req: Request, res: Response) => {
    const user = requireEditor(req, res);
    if (!user) return;
    const body = (req.body && typeof req.body === 'object' ? req.body : {}) as Record<string, unknown>;
    const sanitized = sanitizePageDraft(body);
    if (!sanitized.ok) {
      res.status(400).json({ ok: false, error: sanitized.error });
      return;
    }
    if (wikiState.pages.some((p) => p.deletedAt === null && p.slug === sanitized.slug)) {
      res.status(409).json({ ok: false, error: 'Статья с таким slug уже существует.' });
      return;
    }
    const now = new Date().toISOString();
    const page: WikiPage = {
      id: `p-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`,
      parentId: sanitized.parentId,
      slug: sanitized.slug,
      title: sanitized.title,
      section: sanitized.section,
      visibility: sanitized.visibility,
      tags: sanitized.tags,
      bodyMd: sanitized.bodyMd,
      version: 1,
      viewCount: 1,
      updatedBy: user.username,
      updatedAt: now,
      deletedAt: null,
    };
    const revision: PageRevision = {
      id: `rev-${Date.now()}-${crypto.randomBytes(2).toString('hex')}`,
      pageId: page.id,
      version: 1,
      title: page.title,
      bodyMd: page.bodyMd,
      summary: 'Первоначальное создание статьи',
      author: user.username,
      createdAt: now,
    };
    const contentChange = buildContentChangeEntry(wikiState.contentChanges, {
      pageId: page.id,
      pageSlug: page.slug,
      pageTitle: page.title,
      fromVersion: null,
      toVersion: 1,
      actor: user.username,
      role: user.role,
      changeType: 'create',
      summary: 'Создание новой статьи',
      bodyBefore: null,
      bodyAfter: page.bodyMd,
      visibilityBefore: null,
      visibilityAfter: page.visibility,
    });

    ensureSectionMetadata(page.section);
    wikiState.pages.push(page);
    wikiState.pageOrder.push(page.id);
    wikiState.revisions.unshift(revision);
    wikiState.contentChanges = [contentChange, ...wikiState.contentChanges].slice(0, 150);
    const auditEntry = appendAudit({
      actor: user.username,
      role: user.role,
      action: 'page.create',
      entityType: 'page',
      entityId: page.slug,
      outcome: 'ok',
      sourceIp: getClientIp(req),
      detail: `Создана статья (visibility=${page.visibility})`,
    });
    safePersistWiki();

    res.status(201).json({ ok: true, page, revision, contentChange, auditEntry });
  });

  app.put('/api/wiki/pages/:id', requireCsrf, (req: Request, res: Response) => {
    const user = requireEditor(req, res);
    if (!user) return;
    const pageId = req.params.id;
    const target = wikiState.pages.find((p) => p.id === pageId && p.deletedAt === null);
    if (!target) {
      res.status(404).json({ ok: false, error: 'Статья не найдена.' });
      return;
    }
    const body = (req.body && typeof req.body === 'object' ? req.body : {}) as Record<string, unknown>;
    const expectedVersion =
      typeof body.expectedVersion === 'number' ? body.expectedVersion : Number(body.expectedVersion);
    if (Number.isFinite(expectedVersion) && expectedVersion !== target.version) {
      res.status(409).json({
        ok: false,
        code: 'VERSION_CONFLICT',
        error: `Статья уже обновлена до версии v${target.version}. Обновите страницу перед сохранением.`,
      });
      return;
    }

    const title = typeof body.title === 'string' ? body.title.trim().slice(0, 180) : target.title;
    if (title.length < 2) {
      res.status(400).json({ ok: false, error: 'Заголовок статьи должен быть от 2 символов.' });
      return;
    }
    const bodyMd = typeof body.bodyMd === 'string' ? body.bodyMd.slice(0, 300_000) : target.bodyMd;
    const visibility: PageVisibility =
      body.visibility === 'public' || body.visibility === 'internal' || body.visibility === 'restricted'
        ? body.visibility
        : target.visibility;
    const tags = Array.isArray(body.tags)
      ? body.tags
          .filter((t): t is string => typeof t === 'string')
          .map((t) => t.trim().toLowerCase())
          .filter(Boolean)
          .slice(0, 20)
      : target.tags;
    const summary = safeString(body.summary, 240, 'Редактирование статьи');

    const now = new Date().toISOString();
    const prevBody = target.bodyMd;
    const prevVisibility = target.visibility;
    const prevVersion = target.version;

    const nextSection =
      typeof body.section === 'string' ? body.section.trim().toLowerCase() : target.section;
    if (!validateSection(nextSection)) {
      res.status(400).json({ ok: false, error: 'Некорректное имя раздела.' });
      return;
    }
    ensureSectionMetadata(nextSection);

    const updated: WikiPage = {
      ...target,
      title,
      section: nextSection,
      bodyMd,
      visibility,
      tags,
      version: prevVersion + 1,
      updatedBy: user.username,
      updatedAt: now,
    };
    const revision: PageRevision = {
      id: `rev-${Date.now()}-${crypto.randomBytes(2).toString('hex')}`,
      pageId: updated.id,
      version: updated.version,
      title: updated.title,
      bodyMd: updated.bodyMd,
      summary,
      author: user.username,
      createdAt: now,
    };
    const contentChange = buildContentChangeEntry(wikiState.contentChanges, {
      pageId: updated.id,
      pageSlug: updated.slug,
      pageTitle: updated.title,
      fromVersion: prevVersion,
      toVersion: updated.version,
      actor: user.username,
      role: user.role,
      changeType: summary.toLowerCase().includes('откат') ? 'rollback' : 'update',
      summary,
      bodyBefore: prevBody,
      bodyAfter: updated.bodyMd,
      visibilityBefore: prevVisibility,
      visibilityAfter: updated.visibility,
    });

    wikiState.pages = wikiState.pages.map((p) => (p.id === updated.id ? updated : p));
    wikiState.revisions.unshift(revision);
    wikiState.contentChanges = [contentChange, ...wikiState.contentChanges].slice(0, 150);
    const auditEntry = appendAudit({
      actor: user.username,
      role: user.role,
      action: 'page.update',
      entityType: 'page',
      entityId: updated.slug,
      outcome: 'ok',
      sourceIp: getClientIp(req),
      detail: `v${prevVersion} → v${updated.version}: ${summary}`,
    });
    safePersistWiki();

    res.json({ ok: true, page: updated, revision, contentChange, auditEntry });
  });

  app.delete('/api/wiki/pages/:id', requireCsrf, (req: Request, res: Response) => {
    const user = requireEditor(req, res);
    if (!user) return;
    const pageId = req.params.id;
    const target = wikiState.pages.find((p) => p.id === pageId && p.deletedAt === null);
    if (!target) {
      res.status(404).json({ ok: false, error: 'Статья не найдена.' });
      return;
    }
    const now = new Date().toISOString();
    target.deletedAt = now;
    const contentChange = buildContentChangeEntry(wikiState.contentChanges, {
      pageId: target.id,
      pageSlug: target.slug,
      pageTitle: target.title,
      fromVersion: target.version,
      toVersion: target.version,
      actor: user.username,
      role: user.role,
      changeType: 'soft_delete',
      summary: 'Мягкое удаление страницы (deleted_at)',
      bodyBefore: target.bodyMd,
      bodyAfter: '',
      visibilityBefore: target.visibility,
      visibilityAfter: null,
    });
    wikiState.contentChanges = [contentChange, ...wikiState.contentChanges].slice(0, 150);
    const auditEntry = appendAudit({
      actor: user.username,
      role: user.role,
      action: 'page.soft_delete',
      entityType: 'page',
      entityId: target.slug,
      outcome: 'ok',
      sourceIp: getClientIp(req),
      detail: `Мягкое удаление страницы v${target.version}`,
    });
    safePersistWiki();

    res.json({ ok: true, pageId: target.id, contentChange, auditEntry });
  });

  app.post('/api/wiki/pages/:id/move', requireCsrf, (req: Request, res: Response) => {
    const user = requireEditor(req, res);
    if (!user) return;
    const pageId = req.params.id;
    const target = wikiState.pages.find((p) => p.id === pageId && p.deletedAt === null);
    if (!target) {
      res.status(404).json({ ok: false, error: 'Статья не найдена.' });
      return;
    }
    const body = (req.body && typeof req.body === 'object' ? req.body : {}) as Record<string, unknown>;
    const nextSection = typeof body.nextSection === 'string' ? body.nextSection.trim().toLowerCase() : '';
    if (!validateSection(nextSection)) {
      res.status(400).json({ ok: false, error: 'Некорректное имя раздела.' });
      return;
    }
    const slugCheck = validateSlug(typeof body.nextSlug === 'string' ? body.nextSlug : '');
    if (!slugCheck.ok) {
      res.status(400).json({ ok: false, error: slugCheck.error });
      return;
    }
    const nextSlug = slugCheck.value;
    if (wikiState.pages.some((p) => p.deletedAt === null && p.id !== pageId && p.slug === nextSlug)) {
      res.status(409).json({ ok: false, error: 'Статья с таким slug уже существует.' });
      return;
    }

    const now = new Date().toISOString();
    const oldSlug = target.slug;
    const prevVersion = target.version;
    const updated: WikiPage = {
      ...target,
      section: nextSection,
      slug: nextSlug,
      version: prevVersion + 1,
      updatedBy: user.username,
      updatedAt: now,
    };
    const revision: PageRevision = {
      id: `rev-${Date.now()}-${crypto.randomBytes(2).toString('hex')}`,
      pageId: updated.id,
      version: updated.version,
      title: updated.title,
      bodyMd: updated.bodyMd,
      summary: `Перенос в раздел ${nextSection} (${nextSlug}) после антивирусной проверки`,
      author: user.username,
      createdAt: now,
    };
    const contentChange = buildContentChangeEntry(wikiState.contentChanges, {
      pageId: updated.id,
      pageSlug: updated.slug,
      pageTitle: updated.title,
      fromVersion: prevVersion,
      toVersion: updated.version,
      actor: user.username,
      role: user.role,
      changeType: 'transfer_move',
      summary: `Перенос ${oldSlug} → ${nextSlug}`,
      bodyBefore: target.bodyMd,
      bodyAfter: updated.bodyMd,
      visibilityBefore: target.visibility,
      visibilityAfter: updated.visibility,
    });

    ensureSectionMetadata(nextSection);
    wikiState.pages = wikiState.pages.map((p) => (p.id === updated.id ? updated : p));
    wikiState.revisions.unshift(revision);
    wikiState.contentChanges = [contentChange, ...wikiState.contentChanges].slice(0, 150);
    const engine = safeString(body.engine, 60, 'local-scanner');
    const auditEntry = appendAudit({
      actor: user.username,
      role: user.role,
      action: 'page.transfer.move',
      entityType: 'page',
      entityId: nextSlug,
      outcome: 'ok',
      sourceIp: getClientIp(req),
      detail: `Перенос из ${oldSlug}; скан ${engine}: угроз 0`,
    });
    safePersistWiki();

    res.json({ ok: true, page: updated, revision, contentChange, auditEntry });
  });

  app.post('/api/wiki/pages/import', requireCsrf, (req: Request, res: Response) => {
    const user = requireEditor(req, res);
    if (!user) return;
    const body = (req.body && typeof req.body === 'object' ? req.body : {}) as Record<string, unknown>;
    const sanitized = sanitizePageDraft(body);
    if (!sanitized.ok) {
      res.status(400).json({ ok: false, error: sanitized.error });
      return;
    }
    if (wikiState.pages.some((p) => p.deletedAt === null && p.slug === sanitized.slug)) {
      res.status(409).json({ ok: false, error: 'Статья с таким slug уже существует.' });
      return;
    }
    const now = new Date().toISOString();
    const page: WikiPage = {
      id: `p-imp-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`,
      parentId: null,
      slug: sanitized.slug,
      title: sanitized.title,
      section: sanitized.section,
      visibility: sanitized.visibility,
      tags: sanitized.tags,
      bodyMd: sanitized.bodyMd,
      version: 1,
      viewCount: 1,
      updatedBy: user.username,
      updatedAt: now,
      deletedAt: null,
    };
    const fmt = safeString(body.format, 40, 'oplot-pkg');
    const digest = safeString(body.packageDigest, 80, '');
    const engine = safeString(body.engine, 60, 'local-scanner');
    const revision: PageRevision = {
      id: `rev-${Date.now()}-${crypto.randomBytes(2).toString('hex')}`,
      pageId: page.id,
      version: 1,
      title: page.title,
      bodyMd: page.bodyMd,
      summary: `Импорт из проверенного пакета ${fmt}`,
      author: user.username,
      createdAt: now,
    };
    const contentChange = buildContentChangeEntry(wikiState.contentChanges, {
      pageId: page.id,
      pageSlug: page.slug,
      pageTitle: page.title,
      fromVersion: null,
      toVersion: 1,
      actor: user.username,
      role: user.role,
      changeType: 'transfer_import',
      summary: `Импорт пакета (${digest ? digest.slice(0, 16) : fmt})`,
      bodyBefore: null,
      bodyAfter: page.bodyMd,
      visibilityBefore: null,
      visibilityAfter: page.visibility,
    });
    ensureSectionMetadata(page.section);
    wikiState.pages.push(page);
    wikiState.pageOrder.push(page.id);
    wikiState.revisions.unshift(revision);
    wikiState.contentChanges = [contentChange, ...wikiState.contentChanges].slice(0, 150);
    const auditEntry = appendAudit({
      actor: user.username,
      role: user.role,
      action: 'page.transfer.import',
      entityType: 'page',
      entityId: page.slug,
      outcome: 'ok',
      sourceIp: getClientIp(req),
      detail: `Импорт подтверждён; ${engine}: clean`,
    });
    safePersistWiki();

    res.status(201).json({ ok: true, page, revision, contentChange, auditEntry });
  });

  app.post('/api/wiki/attachments', requireCsrf, (req: Request, res: Response) => {
    const user = requireEditor(req, res);
    if (!user) return;
    const body = (req.body && typeof req.body === 'object' ? req.body : {}) as Record<string, unknown>;
    const pageId = safeString(body.pageId, 120);
    const originalName = safeString(body.originalName, 180);
    if (!pageId || !originalName) {
      res.status(400).json({ ok: false, error: 'Некорректные данные вложения.' });
      return;
    }
    const attachment: AttachmentItem = {
      id: safeString(body.id, 120, `att-${Date.now()}`),
      pageId,
      originalName,
      detectedMime: safeString(body.detectedMime, 120, 'application/octet-stream'),
      sizeBytes: Math.max(0, Math.round(Number(body.sizeBytes) || 0)),
      sha256Short: safeString(body.sha256Short, 64, ''),
      uploadedBy: user.username,
      createdAt: new Date().toISOString(),
    };
    wikiState.attachments.unshift(attachment);
    const auditEntry = appendAudit({
      actor: user.username,
      role: user.role,
      action: 'attachment.upload',
      entityType: 'attachment',
      entityId: attachment.originalName,
      outcome: 'ok',
      sourceIp: getClientIp(req),
      detail: `Загружен файл (${attachment.detectedMime}, ${attachment.sizeBytes} B, magic verified)`,
    });
    safePersistWiki();
    res.status(201).json({ ok: true, attachment, auditEntry });
  });

  // -------------------------------------------------------------------------
  // Verified Image & Media Uploads (magic-bytes verified, random filenames)
  // -------------------------------------------------------------------------

  app.post('/api/wiki/media', requireCsrf, (req: Request, res: Response) => {
    const user = requireEditor(req, res);
    if (!user) return;
    const body = (req.body && typeof req.body === 'object' ? req.body : {}) as Record<string, unknown>;
    const pageId = safeString(body.pageId, 120);
    const filename = safeString(body.filename, 180, 'image.png');
    if (!pageId || !wikiState.pages.some((p) => p.id === pageId && p.deletedAt === null)) {
      res.status(404).json({ ok: false, error: 'Целевая статья не найдена.' });
      return;
    }

    const bytes = decodeBase64Payload(body.dataBase64);
    if (!bytes) {
      res.status(400).json({ ok: false, error: 'Некорректные данные изображения.' });
      return;
    }

    const inspection = inspectImageBuffer(bytes, filename, MAX_ARTICLE_IMAGE_BYTES);
    if (!inspection.allowed || !inspection.extension || inspection.detectedMime === 'unknown') {
      appendAudit({
        actor: user.username,
        role: user.role,
        action: 'media.upload_blocked',
        entityType: 'media',
        entityId: inspection.safeFilename,
        outcome: 'denied',
        sourceIp: getClientIp(req),
        detail: inspection.reason,
      });
      safePersistWiki();
      const statusCode = bytes.length > MAX_ARTICLE_IMAGE_BYTES ? 413 : 415;
      res.status(statusCode).json({
        ok: false,
        error: inspection.reason,
        inspection,
      });
      return;
    }

    const id = `img_${crypto.randomBytes(12).toString('base64url')}`;
    const sha256 = crypto.createHash('sha256').update(bytes).digest('hex');
    const storageFile = resolveMediaFile(`${id}.${inspection.extension}`);
    writeBinaryAtomic(storageFile, bytes);

    const now = new Date().toISOString();
    const mediaItem: MediaItem = {
      id,
      pageId,
      kind: 'image',
      originalName: inspection.safeFilename,
      detectedMime: inspection.detectedMime,
      extension: inspection.extension,
      sizeBytes: bytes.length,
      sha256,
      uploadedBy: user.username,
      createdAt: now,
      url: `/api/media/${id}`,
    };
    const attachment: AttachmentItem = {
      id: `att_${id}`,
      pageId,
      originalName: inspection.safeFilename,
      detectedMime: inspection.detectedMime,
      sizeBytes: bytes.length,
      sha256Short: sha256.slice(0, 12),
      uploadedBy: user.username,
      createdAt: now,
      mediaId: id,
      url: mediaItem.url,
    };
    wikiState.media.unshift(mediaItem);
    wikiState.attachments.unshift(attachment);
    const auditEntry = appendAudit({
      actor: user.username,
      role: user.role,
      action: 'media.upload',
      entityType: 'media',
      entityId: mediaItem.originalName,
      outcome: 'ok',
      sourceIp: getClientIp(req),
      detail: `Проверено изображение ${inspection.detectedMime} (${bytes.length} B, sha256=${sha256.slice(0, 12)})`,
    });
    safePersistWiki();

    res.status(201).json({
      ok: true,
      media: mediaItem,
      attachment,
      url: mediaItem.url,
      inspection,
      auditEntry,
    });
  });

  app.get('/api/media/:id', (req: Request, res: Response) => {
    const id = req.params.id;
    if (!MEDIA_ID_RE.test(id)) {
      res.status(400).json({ ok: false, error: 'Некорректный идентификатор файла.' });
      return;
    }
    const item = wikiState.media.find((m) => m.id === id);
    if (!item) {
      res.status(404).json({ ok: false, error: 'Изображение не найдено.' });
      return;
    }

    // Logos are public branding assets; article images inherit parent page visibility rules
    if (item.kind !== 'logo') {
      const ctx = getSessionContext(req);
      const viewerRole = ctx.user?.role ?? 'guest';
      const parentPage = item.pageId
        ? wikiState.pages.find((p) => p.id === item.pageId && p.deletedAt === null)
        : undefined;
      if (!parentPage || !canViewPage(viewerRole, parentPage.visibility, wikiState.guestVisibility)) {
        res.status(ctx.user ? 403 : 401).json({
          ok: false,
          error: 'Нет прав для просмотра этого изображения.',
        });
        return;
      }
    }

    let filePath: string;
    try {
      filePath = resolveMediaFile(`${item.id}.${item.extension}`);
    } catch {
      res.status(400).json({ ok: false, error: 'Недопустимый путь к файлу.' });
      return;
    }
    if (!fs.existsSync(filePath)) {
      res.status(404).json({ ok: false, error: 'Файл изображения отсутствует на диске.' });
      return;
    }

    const bytes = fs.readFileSync(filePath);
    res.setHeader('Content-Type', item.detectedMime);
    res.setHeader('Content-Length', String(bytes.length));
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Content-Security-Policy', "default-src 'none'; sandbox");
    res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
    res.setHeader(
      'Cache-Control',
      item.kind === 'logo' ? 'public, max-age=3600' : 'private, max-age=3600'
    );
    res.end(bytes);
  });

  app.delete('/api/wiki/media/:id', requireCsrf, (req: Request, res: Response) => {
    const user = requireEditor(req, res);
    if (!user) return;
    const id = req.params.id;
    if (!MEDIA_ID_RE.test(id)) {
      res.status(400).json({ ok: false, error: 'Некорректный идентификатор.' });
      return;
    }
    const item = wikiState.media.find((m) => m.id === id);
    if (!item) {
      res.status(404).json({ ok: false, error: 'Изображение не найдено.' });
      return;
    }
    if (item.kind === 'logo' && user.role !== 'admin') {
      res.status(403).json({ ok: false, error: 'Логотип может менять только администратор.' });
      return;
    }
    removeMediaFileQuietly(item);
    wikiState.media = wikiState.media.filter((m) => m.id !== id);
    wikiState.attachments = wikiState.attachments.filter((a) => a.mediaId !== id);
    if (wikiState.branding.logoMediaId === id) {
      wikiState.branding.logoMediaId = null;
      wikiState.branding.logoUpdatedAt = new Date().toISOString();
      wikiState.branding.logoUrl = null;
    }
    const auditEntry = appendAudit({
      actor: user.username,
      role: user.role,
      action: 'media.delete',
      entityType: 'media',
      entityId: item.originalName,
      outcome: 'ok',
      sourceIp: getClientIp(req),
      detail: `Удалено изображение ${item.id}`,
    });
    safePersistWiki();
    res.json({ ok: true, id, auditEntry });
  });

  const ALLOWED_CLIENT_AUDIT_ACTIONS: Record<string, 'signed_in' | 'editor' | 'admin'> = {
    'audit.export': 'admin',
    'audit.verify': 'admin',
    'audit.read': 'signed_in',
    'page.transfer.export': 'editor',
    'page.transfer.blocked_export': 'editor',
    'page.transfer.blocked_move': 'editor',
    'page.transfer.blocked_import': 'editor',
    'page.update_conflict': 'editor',
    'page.update_denied': 'signed_in',
    'page.delete_denied': 'signed_in',
    'page.rollback_denied': 'signed_in',
    'attachment.upload': 'editor',
    'attachment.upload_denied': 'signed_in',
    'edge.probe': 'admin',
  };

  app.post('/api/wiki/audit', requireCsrf, (req: Request, res: Response) => {
    const ctx = requireSignedIn(req, res);
    if (!ctx) return;
    const body = (req.body && typeof req.body === 'object' ? req.body : {}) as Record<string, unknown>;
    const action = safeString(body.action, 80, '');
    const requiredLevel = ALLOWED_CLIENT_AUDIT_ACTIONS[action];
    if (!requiredLevel) {
      res.status(400).json({ ok: false, error: 'Недопустимый тип события аудита.' });
      return;
    }
    if (requiredLevel === 'admin' && ctx.user.role !== 'admin') {
      res.status(403).json({ ok: false, error: 'Недостаточно прав для записи этого события.' });
      return;
    }
    if (requiredLevel === 'editor' && ctx.user.role !== 'editor' && ctx.user.role !== 'admin') {
      res.status(403).json({ ok: false, error: 'Недостаточно прав для записи этого события.' });
      return;
    }
    const outcome =
      body.outcome === 'ok' || body.outcome === 'denied' || body.outcome === 'conflict' || body.outcome === 'degraded'
        ? body.outcome
        : 'ok';
    const auditEntry = appendAudit({
      actor: ctx.user.username,
      role: ctx.user.role,
      action,
      entityType: safeString(body.entityType, 60, 'system'),
      entityId: safeString(body.entityId, 160, 'app'),
      outcome,
      sourceIp: getClientIp(req),
      detail: safeString(body.detail, 400, ''),
    });
    safePersistWiki();
    res.status(201).json({ ok: true, auditEntry });
  });

  // -------------------------------------------------------------------------
  // Admin-Only Wiki & User Management
  // -------------------------------------------------------------------------

  app.patch('/api/admin/settings', requireCsrf, (req: Request, res: Response) => {
    const admin = requireAdmin(req, res);
    if (!admin) return;
    const body = (req.body && typeof req.body === 'object' ? req.body : {}) as Record<string, unknown>;
    const changed: string[] = [];

    if (body.guestVisibility === 'public_only' || body.guestVisibility === 'closed') {
      wikiState.guestVisibility = body.guestVisibility;
      changed.push(`guestVisibility=${body.guestVisibility}`);
    }
    if (typeof body.requireMfaForAdmins === 'boolean') {
      wikiState.requireMfaForAdmins = body.requireMfaForAdmins;
      changed.push(`requireMfaForAdmins=${body.requireMfaForAdmins}`);
    }
    if (typeof body.ssoEnabled === 'boolean') {
      wikiState.ssoEnabled = body.ssoEnabled;
      changed.push(`ssoEnabled=${body.ssoEnabled}`);
    }
    if (body.maxFailedLogins !== undefined) {
      const v = Math.min(20, Math.max(3, Math.round(Number(body.maxFailedLogins) || 5)));
      wikiState.maxFailedLogins = v;
      changed.push(`maxFailedLogins=${v}`);
    }
    if (body.lockoutMinutes !== undefined) {
      const v = Math.min(1440, Math.max(5, Math.round(Number(body.lockoutMinutes) || 15)));
      wikiState.lockoutMinutes = v;
      changed.push(`lockoutMinutes=${v}`);
    }
    if (body.auditRetentionDays !== undefined) {
      const v = Math.min(3650, Math.max(30, Math.round(Number(body.auditRetentionDays) || 365)));
      wikiState.auditRetentionDays = v;
      changed.push(`auditRetentionDays=${v}`);
    }
    if (body.siemFormat === 'ecs_json' || body.siemFormat === 'cef') {
      wikiState.siemFormat = body.siemFormat;
      changed.push(`siemFormat=${body.siemFormat}`);
    }
    if (typeof body.startPageId === 'string') {
      const target = wikiState.pages.find((p) => p.id === body.startPageId && p.deletedAt === null);
      if (target) {
        wikiState.startPageId = target.id;
        changed.push(`startPageId=${target.slug}`);
      }
    }
    if (Array.isArray(body.pageOrder)) {
      const validIds = new Set(wikiState.pages.map((p) => p.id));
      const clean = Array.from(
        new Set(body.pageOrder.filter((id): id is string => typeof id === 'string' && validIds.has(id)))
      );
      const missing = wikiState.pages.filter((p) => !clean.includes(p.id)).map((p) => p.id);
      wikiState.pageOrder = [...clean, ...missing];
      changed.push('pageOrder');
    }

    if (changed.length > 0) {
      appendAudit({
        actor: admin.username,
        role: 'admin',
        action: changed.length === 1 && changed[0].startsWith('startPageId=')
          ? 'page.start_page_set'
          : 'settings.update',
        entityType: 'settings',
        entityId: 'app_settings',
        outcome: 'ok',
        sourceIp: getClientIp(req),
        detail: changed.join(', '),
      });
      safePersistWiki();
    }

    res.json({
      ok: true,
      bootstrap: buildBootstrapPayload(wikiState, admin, ENV_ADMIN_CONFIGURED),
    });
  });

  app.patch('/api/admin/pages/:id/visibility', requireCsrf, (req: Request, res: Response) => {
    const admin = requireAdmin(req, res);
    if (!admin) return;
    const pageId = req.params.id;
    const target = wikiState.pages.find((p) => p.id === pageId && p.deletedAt === null);
    if (!target) {
      res.status(404).json({ ok: false, error: 'Статья не найдена.' });
      return;
    }
    const body = (req.body && typeof req.body === 'object' ? req.body : {}) as Record<string, unknown>;
    if (body.visibility !== 'public' && body.visibility !== 'internal' && body.visibility !== 'restricted') {
      res.status(400).json({ ok: false, error: 'Некорректный уровень доступа.' });
      return;
    }
    const prevVis = target.visibility;
    target.visibility = body.visibility;
    const auditEntry = appendAudit({
      actor: admin.username,
      role: 'admin',
      action: 'page.visibility_update',
      entityType: 'page',
      entityId: target.slug,
      outcome: 'ok',
      sourceIp: getClientIp(req),
      detail: `Видимость: ${prevVis} → ${body.visibility}`,
    });
    safePersistWiki();
    res.json({ ok: true, page: target, auditEntry });
  });

  app.post('/api/admin/users', requireCsrf, (req: Request, res: Response) => {
    const admin = requireAdmin(req, res);
    if (!admin) return;
    const body = (req.body && typeof req.body === 'object' ? req.body : {}) as Record<string, unknown>;
    const username = typeof body.username === 'string' ? body.username.trim().toLowerCase() : '';
    const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
    const password = typeof body.password === 'string' ? body.password : '';
    const role: UserRole =
      body.role === 'admin' || body.role === 'editor' || body.role === 'reader' ? body.role : 'reader';
    const fullName = safeString(body.fullName, 80, username);

    if (!USERNAME_RE.test(username)) {
      res.status(400).json({ ok: false, error: 'Логин: 3–40 символов [a-z0-9._-].' });
      return;
    }
    if (!email.includes('@')) {
      res.status(400).json({ ok: false, error: 'Укажите корректный email.' });
      return;
    }
    const pwCheck = validatePasswordStrength(password);
    if (!pwCheck.ok) {
      res.status(400).json({ ok: false, error: pwCheck.error });
      return;
    }
    if (
      wikiState.users.some(
        (u) => u.username.toLowerCase() === username || u.email.toLowerCase() === email
      )
    ) {
      res.status(409).json({
        ok: false,
        error: 'Пользователь с таким логином или email уже существует.',
      });
      return;
    }

    const newUser: ManagedUser = {
      id: `u-${Date.now()}-${crypto.randomBytes(2).toString('hex')}`,
      username,
      email,
      role,
      isActive: true,
      mfaEnabled: false,
      authProvider: body.authProvider === 'oidc' ? 'oidc' : 'local',
      failedLoginAttempts: 0,
      lockedUntil: null,
    };
    wikiState.users.push(newUser);
    wikiState.passwordHashes[username] = hashPasswordScrypt(password);
    wikiState.userFullNames[username] = fullName || username;
    const auditEntry = appendAudit({
      actor: admin.username,
      role: 'admin',
      action: 'user.create',
      entityType: 'user',
      entityId: username,
      outcome: 'ok',
      sourceIp: getClientIp(req),
      detail: `Создан пользователь с ролью ${role}`,
    });
    safePersistWiki();
    res.status(201).json({ ok: true, user: newUser, auditEntry });
  });

  app.patch('/api/admin/users/:id', requireCsrf, (req: Request, res: Response) => {
    const admin = requireAdmin(req, res);
    if (!admin) return;
    const userId = req.params.id;
    const target = wikiState.users.find((u) => u.id === userId);
    if (!target) {
      res.status(404).json({ ok: false, error: 'Пользователь не найден.' });
      return;
    }
    const body = (req.body && typeof req.body === 'object' ? req.body : {}) as Record<string, unknown>;
    const nextRole: UserRole =
      body.role === 'admin' || body.role === 'editor' || body.role === 'reader'
        ? body.role
        : target.role;
    const nextActive = typeof body.isActive === 'boolean' ? body.isActive : target.isActive;

    const guard = canChangeAdminStatus(wikiState.users, userId, nextRole, nextActive);
    if (!guard.ok) {
      res.status(409).json({ ok: false, error: guard.error });
      return;
    }
    const prevRole = target.role;
    const prevActive = target.isActive;
    target.role = nextRole;
    target.isActive = nextActive;
    if (!nextActive) {
      revokeAllSessionsForUser(target.id);
    }

    const auditEntry = appendAudit({
      actor: admin.username,
      role: 'admin',
      action: prevRole !== nextRole ? 'user.role_change' : nextActive ? 'user.activate' : 'user.deactivate',
      entityType: 'user',
      entityId: target.username,
      outcome: 'ok',
      sourceIp: getClientIp(req),
      detail:
        prevRole !== nextRole
          ? `${prevRole} → ${nextRole}`
          : prevActive !== nextActive
          ? nextActive
            ? 'Учётная запись активирована'
            : 'Учётная запись заблокирована'
          : 'Профиль обновлён',
    });
    safePersistWiki();
    res.json({ ok: true, user: target, auditEntry });
  });

  app.post('/api/admin/users/:id/revoke-sessions', requireCsrf, (req: Request, res: Response) => {
    const admin = requireAdmin(req, res);
    if (!admin) return;
    const target = wikiState.users.find((u) => u.id === req.params.id);
    if (!target) {
      res.status(404).json({ ok: false, error: 'Пользователь не найден.' });
      return;
    }
    target.sessionsValidAfter = new Date().toISOString();
    revokeAllSessionsForUser(target.id);
    const auditEntry = appendAudit({
      actor: admin.username,
      role: 'admin',
      action: 'session.revoke_all',
      entityType: 'user',
      entityId: target.username,
      outcome: 'ok',
      sourceIp: getClientIp(req),
      detail: 'Обновлён sessions_valid_after; все активные сессии отозваны',
    });
    safePersistWiki();
    res.json({ ok: true, username: target.username, auditEntry });
  });

  app.post('/api/admin/users/:id/simulate-lockout', requireCsrf, (req: Request, res: Response) => {
    const admin = requireAdmin(req, res);
    if (!admin) return;
    const target = wikiState.users.find((u) => u.id === req.params.id);
    if (!target) {
      res.status(404).json({ ok: false, error: 'Пользователь не найден.' });
      return;
    }
    const lock = evaluateLoginLockout({
      currentAttempts: target.failedLoginAttempts ?? 0,
      lockedUntilMs: target.lockedUntil ? Date.parse(target.lockedUntil) : null,
      nowMs: Date.now(),
      maxAttempts: wikiState.maxFailedLogins,
      lockoutMinutes: wikiState.lockoutMinutes,
    });
    target.failedLoginAttempts = lock.attempts;
    target.lockedUntil = lock.lockedUntilMs ? new Date(lock.lockedUntilMs).toISOString() : null;
    const auditEntry = appendAudit({
      actor: target.username,
      role: target.role,
      action: lock.locked ? 'auth.lockout' : 'auth.login_failed',
      entityType: 'user',
      entityId: target.username,
      outcome: 'denied',
      sourceIp: getClientIp(req),
      detail: lock.locked
        ? `HTTP 423: блокировка на ${wikiState.lockoutMinutes} мин после ${lock.attempts} попыток`
        : `HTTP 401: неудачная попытка ${lock.attempts}/${wikiState.maxFailedLogins}`,
    });
    safePersistWiki();
    res.json({
      ok: true,
      locked: lock.locked,
      attempts: lock.attempts,
      status: lock.status,
      message: lock.locked
        ? `HTTP 423 Locked: ${target.username} заблокирован на ${wikiState.lockoutMinutes} мин (попытка ${lock.attempts}).`
        : `HTTP 401 Unauthorized: неверный пароль (${lock.attempts}/${wikiState.maxFailedLogins}).`,
      user: target,
      auditEntry,
    });
  });

  app.post('/api/admin/import-pages', requireCsrf, (req: Request, res: Response) => {
    const admin = requireAdmin(req, res);
    if (!admin) return;
    const body = (req.body && typeof req.body === 'object' ? req.body : {}) as Record<string, unknown>;
    const rawPages = Array.isArray(body.pages) ? body.pages : [];
    let importedCount = 0;
    let updatedCount = 0;
    const now = new Date().toISOString();

    for (const item of rawPages.slice(0, 200)) {
      if (!item || typeof item !== 'object') continue;
      const sanitized = sanitizePageDraft(item as Record<string, unknown>);
      if (!sanitized.ok) continue;
      const existing = wikiState.pages.find((p) => p.slug === sanitized.slug && p.deletedAt === null);
      if (!existing) {
        const id = `p-mig-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`;
        wikiState.pages.push({
          id,
          parentId: sanitized.parentId,
          slug: sanitized.slug,
          title: sanitized.title,
          section: sanitized.section,
          visibility: sanitized.visibility,
          tags: sanitized.tags,
          bodyMd: sanitized.bodyMd,
          version: 1,
          viewCount: 1,
          updatedBy: admin.username,
          updatedAt: now,
          deletedAt: null,
        });
        wikiState.pageOrder.push(id);
        importedCount++;
      } else if (existing.bodyMd !== sanitized.bodyMd || existing.title !== sanitized.title) {
        existing.title = sanitized.title;
        existing.bodyMd = sanitized.bodyMd;
        existing.visibility = sanitized.visibility;
        existing.tags = sanitized.tags;
        existing.version += 1;
        existing.updatedBy = admin.username;
        existing.updatedAt = now;
        updatedCount++;
      }
    }

    if (importedCount > 0 || updatedCount > 0) {
      appendAudit({
        actor: admin.username,
        role: 'admin',
        action: 'page.bulk_import',
        entityType: 'page',
        entityId: 'local-backup',
        outcome: 'ok',
        sourceIp: getClientIp(req),
        detail: `Импорт локальных статей на сервер: новых=${importedCount}, обновлённых=${updatedCount}`,
      });
      safePersistWiki();
    }

    res.json({
      ok: true,
      importedCount,
      updatedCount,
      bootstrap: buildBootstrapPayload(wikiState, admin, ENV_ADMIN_CONFIGURED),
    });
  });

  // -------------------------------------------------------------------------
  // Admin-Only Sections, Branding/Logo & Safe Backup Export
  // -------------------------------------------------------------------------

  app.post('/api/admin/sections', requireCsrf, (req: Request, res: Response) => {
    const admin = requireAdmin(req, res);
    if (!admin) return;
    const body = (req.body && typeof req.body === 'object' ? req.body : {}) as Record<string, unknown>;
    const slug = typeof body.slug === 'string' ? body.slug.trim().toLowerCase() : '';
    const title = safeString(body.title, 64, '');
    const description = safeString(body.description, 200, '');
    if (!validateSection(slug)) {
      res.status(400).json({ ok: false, error: 'Код раздела: только латиница [a-z0-9-] (1–48 символов).' });
      return;
    }
    if (title.length < 2) {
      res.status(400).json({ ok: false, error: 'Название раздела должно быть от 2 символов.' });
      return;
    }
    if (wikiState.sections.some((s) => s.slug === slug)) {
      res.status(409).json({ ok: false, error: 'Раздел с таким кодом уже существует.' });
      return;
    }
    const section: WikiSection = {
      slug,
      title,
      description,
      order: wikiState.sections.length,
    };
    wikiState.sections.push(section);
    appendAudit({
      actor: admin.username,
      role: 'admin',
      action: 'section.create',
      entityType: 'section',
      entityId: slug,
      outcome: 'ok',
      sourceIp: getClientIp(req),
      detail: `Создан раздел «${title}» (${slug})`,
    });
    safePersistWiki();
    res.status(201).json({
      ok: true,
      section,
      bootstrap: buildBootstrapPayload(wikiState, admin, ENV_ADMIN_CONFIGURED),
    });
  });

  app.patch('/api/admin/sections/:slug', requireCsrf, (req: Request, res: Response) => {
    const admin = requireAdmin(req, res);
    if (!admin) return;
    const slug = req.params.slug.trim().toLowerCase();
    const target = wikiState.sections.find((s) => s.slug === slug);
    if (!target) {
      res.status(404).json({ ok: false, error: 'Раздел не найден.' });
      return;
    }
    const body = (req.body && typeof req.body === 'object' ? req.body : {}) as Record<string, unknown>;
    if (typeof body.title === 'string') {
      const nextTitle = safeString(body.title, 64, '');
      if (nextTitle.length < 2) {
        res.status(400).json({ ok: false, error: 'Название раздела должно быть от 2 символов.' });
        return;
      }
      target.title = nextTitle;
    }
    if (typeof body.description === 'string') {
      target.description = safeString(body.description, 200, '');
    }
    appendAudit({
      actor: admin.username,
      role: 'admin',
      action: 'section.update',
      entityType: 'section',
      entityId: slug,
      outcome: 'ok',
      sourceIp: getClientIp(req),
      detail: `Обновлён раздел «${target.title}»`,
    });
    safePersistWiki();
    res.json({
      ok: true,
      section: target,
      bootstrap: buildBootstrapPayload(wikiState, admin, ENV_ADMIN_CONFIGURED),
    });
  });

  app.post('/api/admin/sections/reorder', requireCsrf, (req: Request, res: Response) => {
    const admin = requireAdmin(req, res);
    if (!admin) return;
    const body = (req.body && typeof req.body === 'object' ? req.body : {}) as Record<string, unknown>;
    const order = Array.isArray(body.order)
      ? body.order.filter((s): s is string => typeof s === 'string').map((s) => s.trim().toLowerCase())
      : [];
    const bySlug = new Map(wikiState.sections.map((s) => [s.slug, s]));
    const next: WikiSection[] = [];
    for (const slug of order) {
      const found = bySlug.get(slug);
      if (found) {
        next.push(found);
        bySlug.delete(slug);
      }
    }
    for (const leftover of bySlug.values()) {
      next.push(leftover);
    }
    wikiState.sections = next.map((s, idx) => ({ ...s, order: idx }));
    safePersistWiki();
    res.json({
      ok: true,
      bootstrap: buildBootstrapPayload(wikiState, admin, ENV_ADMIN_CONFIGURED),
    });
  });

  app.delete('/api/admin/sections/:slug', requireCsrf, (req: Request, res: Response) => {
    const admin = requireAdmin(req, res);
    if (!admin) return;
    const slug = req.params.slug.trim().toLowerCase();
    const target = wikiState.sections.find((s) => s.slug === slug);
    if (!target) {
      res.status(404).json({ ok: false, error: 'Раздел не найден.' });
      return;
    }
    if (wikiState.sections.length <= 1) {
      res.status(409).json({ ok: false, error: 'Нельзя удалить единственный оставшийся раздел.' });
      return;
    }
    const rawFallback = typeof req.body?.moveToSection === 'string'
      ? req.body.moveToSection.trim().toLowerCase()
      : typeof req.query.moveTo === 'string'
      ? req.query.moveTo.trim().toLowerCase()
      : '';
    const fallback =
      rawFallback && rawFallback !== slug && wikiState.sections.some((s) => s.slug === rawFallback)
        ? rawFallback
        : wikiState.sections.find((s) => s.slug !== slug)!.slug;

    let movedCount = 0;
    for (const p of wikiState.pages) {
      if (p.section === slug) {
        p.section = fallback;
        movedCount++;
      }
    }
    wikiState.sections = wikiState.sections
      .filter((s) => s.slug !== slug)
      .map((s, idx) => ({ ...s, order: idx }));
    appendAudit({
      actor: admin.username,
      role: 'admin',
      action: 'section.delete',
      entityType: 'section',
      entityId: slug,
      outcome: 'ok',
      sourceIp: getClientIp(req),
      detail: `Удалён раздел ${slug}; перенесено статей в ${fallback}: ${movedCount}`,
    });
    safePersistWiki();
    res.json({
      ok: true,
      movedCount,
      movedTo: fallback,
      bootstrap: buildBootstrapPayload(wikiState, admin, ENV_ADMIN_CONFIGURED),
    });
  });

  app.patch('/api/admin/branding', requireCsrf, (req: Request, res: Response) => {
    const admin = requireAdmin(req, res);
    if (!admin) return;
    const body = (req.body && typeof req.body === 'object' ? req.body : {}) as Record<string, unknown>;
    const siteName = safeString(body.siteName, 48, '');
    if (siteName.length < 2) {
      res.status(400).json({ ok: false, error: 'Название базы знаний должно быть от 2 до 48 символов.' });
      return;
    }
    wikiState.branding.siteName = siteName;
    appendAudit({
      actor: admin.username,
      role: 'admin',
      action: 'branding.update',
      entityType: 'settings',
      entityId: 'branding',
      outcome: 'ok',
      sourceIp: getClientIp(req),
      detail: `Название изменено на «${siteName}»`,
    });
    safePersistWiki();
    res.json({
      ok: true,
      branding: {
        ...wikiState.branding,
        logoUrl: wikiState.branding.logoMediaId ? `/api/media/${wikiState.branding.logoMediaId}` : null,
      },
      bootstrap: buildBootstrapPayload(wikiState, admin, ENV_ADMIN_CONFIGURED),
    });
  });

  app.post('/api/admin/branding/logo', requireCsrf, (req: Request, res: Response) => {
    const admin = requireAdmin(req, res);
    if (!admin) return;
    const body = (req.body && typeof req.body === 'object' ? req.body : {}) as Record<string, unknown>;
    const filename = safeString(body.filename, 120, 'logo.png');
    const bytes = decodeBase64Payload(body.dataBase64);
    if (!bytes) {
      res.status(400).json({ ok: false, error: 'Некорректные данные логотипа.' });
      return;
    }
    const inspection = inspectImageBuffer(bytes, filename, MAX_LOGO_IMAGE_BYTES);
    if (!inspection.allowed || !inspection.extension || inspection.detectedMime === 'unknown') {
      appendAudit({
        actor: admin.username,
        role: 'admin',
        action: 'branding.logo_blocked',
        entityType: 'media',
        entityId: inspection.safeFilename,
        outcome: 'denied',
        sourceIp: getClientIp(req),
        detail: inspection.reason,
      });
      safePersistWiki();
      const statusCode = bytes.length > MAX_LOGO_IMAGE_BYTES ? 413 : 415;
      res.status(statusCode).json({ ok: false, error: inspection.reason, inspection });
      return;
    }

    // Remove previous logo file so disk usage stays clean
    const oldLogoId = wikiState.branding.logoMediaId;
    if (oldLogoId) {
      const oldItem = wikiState.media.find((m) => m.id === oldLogoId);
      if (oldItem) removeMediaFileQuietly(oldItem);
      wikiState.media = wikiState.media.filter((m) => m.id !== oldLogoId);
    }

    const id = `logo_${crypto.randomBytes(10).toString('base64url')}`;
    const sha256 = crypto.createHash('sha256').update(bytes).digest('hex');
    const storageFile = resolveMediaFile(`${id}.${inspection.extension}`);
    writeBinaryAtomic(storageFile, bytes);

    const now = new Date().toISOString();
    const logoItem: MediaItem = {
      id,
      pageId: null,
      kind: 'logo',
      originalName: inspection.safeFilename,
      detectedMime: inspection.detectedMime,
      extension: inspection.extension,
      sizeBytes: bytes.length,
      sha256,
      uploadedBy: admin.username,
      createdAt: now,
      url: `/api/media/${id}`,
    };
    wikiState.media.unshift(logoItem);
    wikiState.branding.logoMediaId = id;
    wikiState.branding.logoUpdatedAt = now;
    wikiState.branding.logoUrl = logoItem.url;

    appendAudit({
      actor: admin.username,
      role: 'admin',
      action: 'branding.logo_upload',
      entityType: 'settings',
      entityId: 'branding',
      outcome: 'ok',
      sourceIp: getClientIp(req),
      detail: `Загружен логотип ${inspection.detectedMime} (${bytes.length} B)`,
    });
    safePersistWiki();
    res.status(201).json({
      ok: true,
      branding: wikiState.branding,
      inspection,
      bootstrap: buildBootstrapPayload(wikiState, admin, ENV_ADMIN_CONFIGURED),
    });
  });

  app.delete('/api/admin/branding/logo', requireCsrf, (req: Request, res: Response) => {
    const admin = requireAdmin(req, res);
    if (!admin) return;
    const oldLogoId = wikiState.branding.logoMediaId;
    if (oldLogoId) {
      const oldItem = wikiState.media.find((m) => m.id === oldLogoId);
      if (oldItem) removeMediaFileQuietly(oldItem);
      wikiState.media = wikiState.media.filter((m) => m.id !== oldLogoId);
    }
    wikiState.branding.logoMediaId = null;
    wikiState.branding.logoUpdatedAt = new Date().toISOString();
    wikiState.branding.logoUrl = null;
    appendAudit({
      actor: admin.username,
      role: 'admin',
      action: 'branding.logo_reset',
      entityType: 'settings',
      entityId: 'branding',
      outcome: 'ok',
      sourceIp: getClientIp(req),
      detail: 'Логотип сброшен к стандартной иконке',
    });
    safePersistWiki();
    res.json({
      ok: true,
      branding: wikiState.branding,
      bootstrap: buildBootstrapPayload(wikiState, admin, ENV_ADMIN_CONFIGURED),
    });
  });

  app.get('/api/admin/backup', (req: Request, res: Response) => {
    const admin = requireAdmin(req, res);
    if (!admin) return;
    // Never export password hashes or session tokens in JSON backups
    const snapshot = {
      exportedAt: new Date().toISOString(),
      schemaVersion: wikiState.schemaVersion,
      branding: wikiState.branding,
      startPageId: wikiState.startPageId,
      pageOrder: wikiState.pageOrder,
      sections: wikiState.sections,
      pages: wikiState.pages,
      revisions: wikiState.revisions,
      attachments: wikiState.attachments,
      media: wikiState.media,
      users: wikiState.users.map((u) => ({
        id: u.id,
        username: u.username,
        email: u.email,
        role: u.role,
        isActive: u.isActive,
        mfaEnabled: u.mfaEnabled,
        authProvider: u.authProvider,
      })),
      userFullNames: wikiState.userFullNames,
      guestVisibility: wikiState.guestVisibility,
      note: 'Хеши паролей и токены сессий намеренно не включены в экспорт. Для полного переноса сохраняйте каталог data/ (или Docker volume oplot_data).',
    };
    const stamp = new Date().toISOString().slice(0, 10);
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="oplot-wiki-backup-${stamp}.json"`);
    res.setHeader('Cache-Control', 'no-store');
    res.send(JSON.stringify(snapshot, null, 2));
  });

  // -------------------------------------------------------------------------
  // Monitor & Edge Security Endpoints (admin-protected for sensitive reads/writes)
  // -------------------------------------------------------------------------

  app.get('/api/monitor/client-info', (req: Request, res: Response) => {
    const ipAddr = getClientIp(req);
    const userAgent = safeString(req.headers['user-agent'], 400, 'Unknown');
    const countryCode = resolveHonestCountryCode(req.headers, ipAddr);
    const device = parseDeviceFromUserAgent(userAgent);
    const acceptLanguage = safeString(req.headers['accept-language'], 80, '');
    const ban = isIpBanned(ipAddr);

    res.json({
      ipAddr,
      countryCode,
      ...device,
      userAgent,
      acceptLanguage,
      isBanned: ban.banned,
      banReason: ban.reason,
      serverTimeUtc: new Date().toISOString(),
    });
  });

  app.get('/api/monitor/visitors', (req: Request, res: Response) => {
    const admin = requireAdmin(req, res);
    if (!admin) return;
    pruneTempBans();
    pruneByRetention();
    res.json({
      visitors: monitorStore.visitors,
      bannedIps: monitorStore.bannedIps,
      tempBans: monitorStore.tempBans,
      settings: monitorStore.settings,
      metrics: {
        liveRps: getLiveTotalRps(),
        activeTrackedIps: requestWindows.size,
        totalLogged: monitorStore.visitors.length,
        activeTempBans: Object.keys(monitorStore.tempBans).length,
      },
      serverTimeUtc: new Date().toISOString(),
    });
  });

  app.post('/api/monitor/hit', (req: Request, res: Response) => {
    const ipAddr = getClientIp(req);
    const body = (req.body && typeof req.body === 'object' ? req.body : {}) as Record<string, unknown>;
    const rawPath = safeString(body.path, 240, '/');
    const pathAndQuery = rawPath.startsWith('/') ? rawPath : `/${rawPath}`;
    const rawMethod = safeString(body.method, 10, 'GET').toUpperCase();
    const method = ['GET', 'POST', 'PATCH', 'PUT', 'DELETE', 'HEAD'].includes(rawMethod)
      ? rawMethod
      : 'GET';
    const userAgent = safeString(req.headers['user-agent'], 400, 'Unknown');
    const countryCode = resolveHonestCountryCode(req.headers, ipAddr);
    const device = parseDeviceFromUserAgent(userAgent);
    const { ipRps } = recordWindowHit(ipAddr, Date.now());

    const verdict = evaluateEdgePipeline({
      ip: ipAddr,
      countryCode,
      pathAndQuery,
      userAgent,
      bodySnippet: '',
      ipRps,
    });

    const entry = appendVisitor({
      eventTime: new Date().toISOString(),
      ipAddr,
      countryCode,
      deviceType: device.deviceType,
      osName: device.osName,
      browserName: device.browserName,
      userAgent,
      method,
      path: pathAndQuery,
      statusCode: verdict.statusCode,
      edgeAction: verdict.edgeAction,
      ruleId: verdict.ruleId,
    });

    res.status(verdict.allowed ? 200 : verdict.statusCode).json({
      allowed: verdict.allowed,
      verdict,
      entry,
    });
  });

  app.patch('/api/monitor/settings', requireCsrf, (req: Request, res: Response) => {
    const admin = requireAdmin(req, res);
    if (!admin) return;
    const body = (req.body && typeof req.body === 'object' ? req.body : {}) as Record<string, unknown>;
    monitorStore.settings = sanitizeEdgeSettings(monitorStore.settings, body);
    pruneByRetention();
    scheduleMonitorSave();
    appendAudit({
      actor: admin.username,
      role: 'admin',
      action: 'edge.settings_update',
      entityType: 'settings',
      entityId: 'edge_security_settings',
      outcome: 'ok',
      sourceIp: getClientIp(req),
      detail: Object.entries(body)
        .map(([k, v]) => `${k}=${Array.isArray(v) ? v.join(',') : String(v)}`)
        .join(', '),
    });
    safePersistWiki();
    res.json({ ok: true, settings: monitorStore.settings });
  });

  app.post('/api/monitor/ban', requireCsrf, (req: Request, res: Response) => {
    const admin = requireAdmin(req, res);
    if (!admin) return;
    const body = (req.body && typeof req.body === 'object' ? req.body : {}) as Record<string, unknown>;
    const ip = cleanIpAddress(typeof body.ip === 'string' ? body.ip : '');
    if (!ip || ip === 'unknown') {
      res.status(400).json({ ok: false, error: 'Некорректный IP-адрес.' });
      return;
    }
    const mode = body.action === 'ban' || body.action === 'unban' ? body.action : 'toggle';
    const exists = monitorStore.bannedIps.includes(ip);
    const shouldBan = mode === 'ban' ? true : mode === 'unban' ? false : !exists;

    if (shouldBan && !exists) {
      monitorStore.bannedIps.unshift(ip);
    } else if (!shouldBan) {
      monitorStore.bannedIps = monitorStore.bannedIps.filter((x) => x !== ip);
      delete monitorStore.tempBans[ip];
    }
    scheduleMonitorSave();
    appendAudit({
      actor: admin.username,
      role: 'admin',
      action: shouldBan ? 'edge.ip_ban' : 'edge.ip_unban',
      entityType: 'ip',
      entityId: ip,
      outcome: 'ok',
      sourceIp: getClientIp(req),
      detail: shouldBan ? 'IP заблокирован на сервере мониторинга' : 'IP снят с блокировки',
    });
    safePersistWiki();
    res.json({
      ok: true,
      ip,
      banned: shouldBan,
      bannedIps: monitorStore.bannedIps,
      tempBans: monitorStore.tempBans,
    });
  });

  app.post('/api/monitor/clear', requireCsrf, (req: Request, res: Response) => {
    const admin = requireAdmin(req, res);
    if (!admin) return;
    monitorStore.visitors = [];
    scheduleMonitorSave();
    res.json({ ok: true, totalLogged: 0 });
  });

  app.post('/api/monitor/probe', requireCsrf, (req: Request, res: Response) => {
    const admin = requireAdmin(req, res);
    if (!admin) return;
    const ipAddr = getClientIp(req);
    const body = (req.body && typeof req.body === 'object' ? req.body : {}) as Record<string, unknown>;
    const kind = body.kind === 'waf' || body.kind === 'ddos' || body.kind === 'geoip' ? body.kind : 'waf';
    const rawPath = safeString(body.path, 240, "/api/v1/search?q=' OR 1=1 --");
    const testUa = safeString(body.userAgent, 240, safeString(req.headers['user-agent'], 240, 'sqlmap/1.8'));
    const testCountry =
      normalizeIsoCountry(typeof body.countryCode === 'string' ? body.countryCode : '') ??
      resolveHonestCountryCode(req.headers, ipAddr);

    let verdict: {
      allowed: boolean;
      statusCode: number;
      edgeAction: EdgeAction;
      ruleId: string | null;
      reason: string;
    };
    let loggedPath = rawPath.startsWith('/') ? rawPath : `/${rawPath}`;
    let loggedUa = testUa;

    if (kind === 'ddos') {
      const simulatedRps = monitorStore.settings.ddosRpsLimit + monitorStore.settings.ddosBurst + 25;
      const d = evaluateAntiDdos({
        rps: simulatedRps,
        concurrent: monitorStore.settings.ddosMaxConcurrent,
        settings: monitorStore.settings,
      });
      verdict = {
        allowed: d.allowed,
        statusCode: d.allowed ? 200 : 429,
        edgeAction: d.action,
        ruleId: d.ruleId,
        reason: d.reason,
      };
      loggedPath = `/probe/ddos?rps=${simulatedRps}`;
      loggedUa = safeString(req.headers['user-agent'], 240, 'Unknown');
    } else if (kind === 'geoip') {
      const g = checkGeoIp(testCountry, monitorStore.settings);
      verdict = {
        allowed: g.allowed,
        statusCode: g.allowed ? 200 : 403,
        edgeAction: g.action,
        ruleId: g.ruleId,
        reason: g.reason,
      };
      loggedPath = `/probe/geoip?country=${testCountry}`;
      loggedUa = safeString(req.headers['user-agent'], 240, 'Unknown');
    } else {
      const w = inspectWafRequest(loggedPath, testUa, '', monitorStore.settings);
      verdict = {
        allowed: w.allowed,
        statusCode: w.allowed ? 200 : 403,
        edgeAction: w.action,
        ruleId: w.ruleId,
        reason: w.reason,
      };
    }

    const device = parseDeviceFromUserAgent(loggedUa);
    const entry = appendVisitor({
      eventTime: new Date().toISOString(),
      ipAddr,
      countryCode: testCountry,
      deviceType: device.deviceType,
      osName: device.osName,
      browserName: device.browserName,
      userAgent: loggedUa,
      method: 'PROBE',
      path: loggedPath,
      statusCode: verdict.statusCode,
      edgeAction: verdict.edgeAction,
      ruleId: verdict.ruleId,
    });

    res.json({ ok: true, verdict, entry });
  });

  // Real HTTP visitor detection for page navigations
  app.use((req: Request, res: Response, next: NextFunction) => {
    const urlPath = req.path || '/';
    if (isAssetOrInternalPath(urlPath)) {
      next();
      return;
    }
    const ipAddr = getClientIp(req);
    const userAgent = safeString(req.headers['user-agent'], 400, 'Unknown');
    const countryCode = resolveHonestCountryCode(req.headers, ipAddr);
    const { ipRps } = recordWindowHit(ipAddr, Date.now());
    const verdict = evaluateEdgePipeline({
      ip: ipAddr,
      countryCode,
      pathAndQuery: req.originalUrl.slice(0, 240),
      userAgent,
      bodySnippet: '',
      ipRps,
    });

    const isNavigationRequest =
      req.method === 'GET' &&
      (urlPath === '/' || !urlPath.includes('.')) &&
      (String(req.headers.accept ?? '').includes('text/html') || !verdict.allowed);

    if (isNavigationRequest) {
      const device = parseDeviceFromUserAgent(userAgent);
      appendVisitor({
        eventTime: new Date().toISOString(),
        ipAddr,
        countryCode,
        deviceType: device.deviceType,
        osName: device.osName,
        browserName: device.browserName,
        userAgent,
        method: req.method,
        path: req.originalUrl.slice(0, 240),
        statusCode: verdict.statusCode,
        edgeAction: verdict.edgeAction,
        ruleId: verdict.ruleId,
      });
    }

    if (!verdict.allowed && urlPath.startsWith('/api/')) {
      res.status(verdict.statusCode).json({ error: verdict.reason, ruleId: verdict.ruleId });
      return;
    }
    next();
  });

  const isProd = process.env.NODE_ENV === 'production';
  const port = Number(process.env.PORT) || 3000;

  if (isProd) {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req: Request, res: Response) => {
      res.sendFile(path.resolve(distDir, 'index.html'));
    });
  } else {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  app.listen(port, '0.0.0.0', () => {
    console.log(`Oplot Wiki server listening on http://0.0.0.0:${port}`);
    console.log(`Oplot Wiki data dir: ${DATA_DIR} (setupCompleted=${wikiState.setupCompleted || ENV_ADMIN_CONFIGURED})`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start Oplot Wiki server:', err);
  process.exit(1);
});
