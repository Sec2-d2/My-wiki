import {
  SEED_ATTACHMENTS,
  SEED_AUDIT,
  SEED_CONTENT_CHANGES,
  SEED_PAGES,
  SEED_REVISIONS,
  SEED_USERS,
} from '../data/seedWiki';
import {
  DEFAULT_EDGE_SETTINGS,
  type EdgeSecuritySettings,
  SEED_VISITORS,
  type VisitorEntry,
} from './edgeSecurity';
import {
  type AttachmentItem,
  type AuditLogEntry,
  type ContentChangeEntry,
  type GuestVisibility,
  type ManagedUser,
  type PageRevision,
  type SiemFormat,
  type WikiPage,
  sealAuditChain,
} from './wikiLogic';

export const LEGACY_STORAGE_KEY_V5 = 'oplot_wiki_state_v5';
export const STORAGE_KEY = 'oplot_wiki_state_v6';

export interface PersistedState {
  pages: WikiPage[];
  revisions: PageRevision[];
  attachments: AttachmentItem[];
  auditLogs: AuditLogEntry[];
  contentChanges: ContentChangeEntry[];
  users: ManagedUser[];
  startPageId: string | null;
  pageOrder: string[];
  guestVisibility: GuestVisibility;
  requireMfaForAdmins: boolean;
  setupCompleted: boolean;
  ssoEnabled: boolean;
  maxFailedLogins: number;
  lockoutMinutes: number;
  auditRetentionDays: number;
  siemFormat: SiemFormat;
  edgeSettings: EdgeSecuritySettings;
  visitors: VisitorEntry[];
  bannedIps: string[];
  passwordHashes: Record<string, string>;
  userFullNames: Record<string, string>;
}

const DEFAULT_USER_FULL_NAMES: Record<string, string> = {
  admin: 'Администратор',
  elena: 'Елена Соколова',
  dmitry: 'Дмитрий Орлов',
  igor: 'Игорь Новиков',
};

export function defaultState(): PersistedState {
  return {
    pages: SEED_PAGES,
    revisions: SEED_REVISIONS,
    attachments: SEED_ATTACHMENTS,
    auditLogs: SEED_AUDIT,
    contentChanges: SEED_CONTENT_CHANGES,
    users: SEED_USERS,
    startPageId: SEED_PAGES[0]?.id ?? null,
    pageOrder: SEED_PAGES.map((p) => p.id),
    guestVisibility: 'public_only',
    requireMfaForAdmins: true,
    setupCompleted: false,
    ssoEnabled: false,
    maxFailedLogins: 5,
    lockoutMinutes: 15,
    auditRetentionDays: 365,
    siemFormat: 'ecs_json',
    edgeSettings: DEFAULT_EDGE_SETTINGS,
    visitors: [],
    bannedIps: [],
    passwordHashes: {},
    userFullNames: { ...DEFAULT_USER_FULL_NAMES },
  };
}

/**
 * Pure migration/normalization helper for persisted state.
 * - Ensures public_only is the default guest visibility when migrating from v5.
 * - Unlocks setupCompleted if a legacy store had setupCompleted=true with zero password hashes,
 *   preventing permanent lockout after migrating from the pre-password-hash schema.
 * - Backfills newly introduced seed articles (e.g. security/sso-saml-v2) so wiki links stay valid.
 * - Normalizes startPageId and pageOrder for admin-configurable article sequencing.
 */
export function normalizePersistedState(
  parsed: Partial<PersistedState>,
  options: { migratedFromLegacy?: boolean } = {}
): PersistedState {
  let pages: WikiPage[] =
    Array.isArray(parsed.pages) && parsed.pages.length > 0
      ? parsed.pages.map((p) => ({
          ...p,
          visibility: p.visibility ?? 'internal',
        }))
      : [...SEED_PAGES];

  const ssoSeed = SEED_PAGES.find((p) => p.slug === 'security/sso-saml-v2');
  if (ssoSeed && !pages.some((p) => p.slug === 'security/sso-saml-v2')) {
    pages = [...pages, ssoSeed];
  }

  const validIds = new Set(pages.map((p) => p.id));
  const rawOrder = Array.isArray(parsed.pageOrder) ? parsed.pageOrder : [];
  const filteredOrder = Array.from(new Set(rawOrder.filter((id) => validIds.has(id))));
  const missingIds = pages.filter((p) => !filteredOrder.includes(p.id)).map((p) => p.id);
  const pageOrder = [...filteredOrder, ...missingIds];

  const startPageId =
    typeof parsed.startPageId === 'string' && validIds.has(parsed.startPageId)
      ? parsed.startPageId
      : pageOrder[0] ?? null;

  const passwordHashes: Record<string, string> =
    parsed.passwordHashes && typeof parsed.passwordHashes === 'object'
      ? parsed.passwordHashes
      : {};

  const hasAnyPasswordHash = Object.values(passwordHashes).some(
    (h) => typeof h === 'string' && h.startsWith('streebog512-v1$')
  );

  // If migrating from a pre-password state or locked with no usable password hashes, allow first-run setup
  const setupCompleted =
    typeof parsed.setupCompleted === 'boolean' && parsed.setupCompleted && hasAnyPasswordHash;

  const guestVisibility: GuestVisibility = options.migratedFromLegacy
    ? 'public_only'
    : parsed.guestVisibility === 'closed'
    ? 'closed'
    : 'public_only';

  // Drop old static seed visitor rows if present so only real detected visits remain
  const seedVisitorIds = new Set(SEED_VISITORS.map((v) => v.id));
  const rawVisitors = Array.isArray(parsed.visitors) ? parsed.visitors : [];
  const realVisitors = rawVisitors.filter(
    (v) => !(seedVisitorIds.has(v.id) && String(v.eventTime).startsWith('2026-12-28T13:'))
  );

  return {
    pages,
    revisions: parsed.revisions ?? SEED_REVISIONS,
    attachments: parsed.attachments ?? SEED_ATTACHMENTS,
    auditLogs:
      Array.isArray(parsed.auditLogs) && parsed.auditLogs.length > 0
        ? sealAuditChain(parsed.auditLogs)
        : SEED_AUDIT,
    contentChanges:
      Array.isArray(parsed.contentChanges) && parsed.contentChanges.length > 0
        ? parsed.contentChanges
        : SEED_CONTENT_CHANGES,
    users:
      Array.isArray(parsed.users) && parsed.users.length > 0
        ? parsed.users.map((u) => ({
            ...u,
            // Clear stale lockout if user has no password hash configured
            ...(passwordHashes[u.username] || passwordHashes[u.username.toLowerCase()]
              ? {}
              : { failedLoginAttempts: 0, lockedUntil: null }),
          }))
        : SEED_USERS,
    startPageId,
    pageOrder,
    guestVisibility,
    requireMfaForAdmins:
      typeof parsed.requireMfaForAdmins === 'boolean' ? parsed.requireMfaForAdmins : true,
    setupCompleted,
    ssoEnabled: typeof parsed.ssoEnabled === 'boolean' ? parsed.ssoEnabled : false,
    maxFailedLogins: typeof parsed.maxFailedLogins === 'number' ? parsed.maxFailedLogins : 5,
    lockoutMinutes: typeof parsed.lockoutMinutes === 'number' ? parsed.lockoutMinutes : 15,
    auditRetentionDays:
      typeof parsed.auditRetentionDays === 'number' ? parsed.auditRetentionDays : 365,
    siemFormat: parsed.siemFormat === 'cef' ? 'cef' : 'ecs_json',
    edgeSettings: parsed.edgeSettings
      ? { ...DEFAULT_EDGE_SETTINGS, ...parsed.edgeSettings }
      : DEFAULT_EDGE_SETTINGS,
    visitors: realVisitors,
    bannedIps: Array.isArray(parsed.bannedIps) ? parsed.bannedIps : [],
    passwordHashes,
    userFullNames:
      parsed.userFullNames && typeof parsed.userFullNames === 'object'
        ? parsed.userFullNames
        : { ...DEFAULT_USER_FULL_NAMES },
  };
}

export function loadPersistedState(): PersistedState {
  try {
    const rawV6 = localStorage.getItem(STORAGE_KEY);
    if (rawV6) {
      const parsed = JSON.parse(rawV6) as Partial<PersistedState>;
      if (Array.isArray(parsed.pages) && parsed.pages.length > 0) {
        return normalizePersistedState(parsed);
      }
    }
    const rawV5 = localStorage.getItem(LEGACY_STORAGE_KEY_V5);
    if (rawV5) {
      const parsed = JSON.parse(rawV5) as Partial<PersistedState>;
      if (Array.isArray(parsed.pages) && parsed.pages.length > 0) {
        return normalizePersistedState(parsed, { migratedFromLegacy: true });
      }
    }
  } catch {
    // Fallback to clean seed state if localStorage is unavailable or malformed
  }
  return defaultState();
}

export function savePersistedState(state: PersistedState): void {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(state));
  } catch {
    // Ignore quota errors
  }
}
