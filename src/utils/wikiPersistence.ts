import {
  type AttachmentItem,
  type AuditLogEntry,
  type ContentChangeEntry,
  type EffectiveViewerRole,
  type GuestVisibility,
  type ManagedUser,
  type PageRevision,
  type PageVisibility,
  type SiemFormat,
  type WikiPage,
  canViewPage,
  sealAuditChain,
  validateSection,
  validateSlug,
  validateTag,
} from './wikiLogic.ts';

export interface ServerWikiState {
  schemaVersion: number;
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
  passwordHashes: Record<string, string>;
  userFullNames: Record<string, string>;
  updatedAt: string;
}

export interface BootstrapPayload {
  schemaVersion: number;
  setupCompleted: boolean;
  envAdminConfigured: boolean;
  currentUser: ManagedUser | null;
  currentUserFullName: string | null;
  pages: WikiPage[];
  revisions: PageRevision[];
  attachments: AttachmentItem[];
  auditLogs: AuditLogEntry[];
  contentChanges: ContentChangeEntry[];
  users: ManagedUser[];
  userFullNames: Record<string, string>;
  startPageId: string | null;
  pageOrder: string[];
  guestVisibility: GuestVisibility;
  requireMfaForAdmins: boolean;
  ssoEnabled: boolean;
  maxFailedLogins: number;
  lockoutMinutes: number;
  auditRetentionDays: number;
  siemFormat: SiemFormat;
}

export interface SeedBundle {
  pages: WikiPage[];
  revisions: PageRevision[];
  attachments: AttachmentItem[];
  auditLogs: AuditLogEntry[];
  contentChanges: ContentChangeEntry[];
  users: ManagedUser[];
  userFullNames: Record<string, string>;
}

export const WIKI_SCHEMA_VERSION = 1;

export function createDefaultServerWikiState(seed: SeedBundle): ServerWikiState {
  return {
    schemaVersion: WIKI_SCHEMA_VERSION,
    pages: seed.pages.map((p) => ({ ...p })),
    revisions: seed.revisions.map((r) => ({ ...r })),
    attachments: seed.attachments.map((a) => ({ ...a })),
    auditLogs: sealAuditChain(seed.auditLogs),
    contentChanges: seed.contentChanges.map((c) => ({ ...c })),
    users: seed.users.map((u) => ({ ...u })),
    startPageId: seed.pages[0]?.id ?? null,
    pageOrder: seed.pages.map((p) => p.id),
    guestVisibility: 'public_only',
    requireMfaForAdmins: true,
    setupCompleted: false,
    ssoEnabled: false,
    maxFailedLogins: 5,
    lockoutMinutes: 15,
    auditRetentionDays: 365,
    siemFormat: 'ecs_json',
    passwordHashes: {},
    userFullNames: { ...seed.userFullNames },
    updatedAt: new Date().toISOString(),
  };
}

/**
 * Non-destructive normalization when loading persisted state across updates/redeploys:
 * - Never overwrites or deletes existing articles (including edited or soft-deleted ones).
 * - Only appends newly added seed articles when neither their id nor slug exists yet.
 * - Preserves startPageId, pageOrder, users, passwordHashes, and setupCompleted.
 */
export function normalizeServerWikiState(
  raw: Partial<ServerWikiState>,
  seed: SeedBundle,
  envAdminConfigured = false
): ServerWikiState {
  const existingPages: WikiPage[] =
    Array.isArray(raw.pages) && raw.pages.length > 0
      ? raw.pages
          .filter((p): p is WikiPage => Boolean(p && typeof p.id === 'string' && typeof p.slug === 'string'))
          .map((p) => ({
            ...p,
            visibility:
              p.visibility === 'public' || p.visibility === 'internal' || p.visibility === 'restricted'
                ? p.visibility
                : 'internal',
            tags: Array.isArray(p.tags) ? p.tags.filter((t): t is string => typeof t === 'string') : [],
            deletedAt: typeof p.deletedAt === 'string' ? p.deletedAt : null,
          }))
      : seed.pages.map((p) => ({ ...p }));

  // Append newly introduced seed articles without overwriting any existing page
  const existingIds = new Set(existingPages.map((p) => p.id));
  const existingSlugs = new Set(existingPages.map((p) => p.slug));
  const appendedPages: WikiPage[] = [];
  for (const sp of seed.pages) {
    if (!existingIds.has(sp.id) && !existingSlugs.has(sp.slug)) {
      appendedPages.push({ ...sp });
      existingIds.add(sp.id);
      existingSlugs.add(sp.slug);
    }
  }
  const pages = appendedPages.length > 0 ? [...existingPages, ...appendedPages] : existingPages;

  const validPageIds = new Set(pages.map((p) => p.id));
  const rawOrder = Array.isArray(raw.pageOrder) ? raw.pageOrder : [];
  const filteredOrder = Array.from(
    new Set(rawOrder.filter((id): id is string => typeof id === 'string' && validPageIds.has(id)))
  );
  const missingIds = pages.filter((p) => !filteredOrder.includes(p.id)).map((p) => p.id);
  const pageOrder = [...filteredOrder, ...missingIds];

  const startPageId =
    typeof raw.startPageId === 'string' && validPageIds.has(raw.startPageId)
      ? raw.startPageId
      : pageOrder[0] ?? null;

  const passwordHashes: Record<string, string> = {};
  if (raw.passwordHashes && typeof raw.passwordHashes === 'object') {
    for (const [k, v] of Object.entries(raw.passwordHashes)) {
      if (typeof v === 'string' && v.length > 0) {
        passwordHashes[k] = v;
      }
    }
  }

  const hasUsableServerHash = Object.values(passwordHashes).some(
    (h) => h.startsWith('scrypt-v1$') || h.startsWith('streebog512-v1$')
  );

  // Lock setupCompleted whenever an admin hash exists on the server or env admin is configured
  const setupCompleted = Boolean(
    envAdminConfigured || (raw.setupCompleted === true && hasUsableServerHash)
  );

  const users: ManagedUser[] =
    Array.isArray(raw.users) && raw.users.length > 0
      ? raw.users
          .filter((u): u is ManagedUser => Boolean(u && typeof u.id === 'string' && typeof u.username === 'string'))
          .map((u) => ({
            ...u,
            role: u.role === 'admin' || u.role === 'editor' || u.role === 'reader' ? u.role : 'reader',
            isActive: u.isActive !== false,
            mfaEnabled: Boolean(u.mfaEnabled),
            authProvider: u.authProvider === 'oidc' ? 'oidc' : 'local',
          }))
      : seed.users.map((u) => ({ ...u }));

  const userFullNames: Record<string, string> = { ...seed.userFullNames };
  if (raw.userFullNames && typeof raw.userFullNames === 'object') {
    for (const [k, v] of Object.entries(raw.userFullNames)) {
      if (typeof v === 'string' && v.trim()) {
        userFullNames[k] = v.trim();
      }
    }
  }

  const clampNum = (v: unknown, fallback: number, min: number, max: number) => {
    const n = typeof v === 'number' ? v : Number(v);
    if (!Number.isFinite(n)) return fallback;
    return Math.min(max, Math.max(min, Math.round(n)));
  };

  return {
    schemaVersion: WIKI_SCHEMA_VERSION,
    pages,
    revisions: Array.isArray(raw.revisions) && raw.revisions.length > 0 ? raw.revisions : seed.revisions.map((r) => ({ ...r })),
    attachments: Array.isArray(raw.attachments) ? raw.attachments : seed.attachments.map((a) => ({ ...a })),
    auditLogs:
      Array.isArray(raw.auditLogs) && raw.auditLogs.length > 0
        ? sealAuditChain(raw.auditLogs)
        : sealAuditChain(seed.auditLogs),
    contentChanges: Array.isArray(raw.contentChanges)
      ? raw.contentChanges
      : seed.contentChanges.map((c) => ({ ...c })),
    users,
    startPageId,
    pageOrder,
    guestVisibility: raw.guestVisibility === 'closed' ? 'closed' : 'public_only',
    requireMfaForAdmins:
      typeof raw.requireMfaForAdmins === 'boolean' ? raw.requireMfaForAdmins : true,
    setupCompleted,
    ssoEnabled: typeof raw.ssoEnabled === 'boolean' ? raw.ssoEnabled : false,
    maxFailedLogins: clampNum(raw.maxFailedLogins, 5, 3, 20),
    lockoutMinutes: clampNum(raw.lockoutMinutes, 15, 5, 1440),
    auditRetentionDays: clampNum(raw.auditRetentionDays, 365, 30, 3650),
    siemFormat: raw.siemFormat === 'cef' ? 'cef' : 'ecs_json',
    passwordHashes,
    userFullNames,
    updatedAt: typeof raw.updatedAt === 'string' ? raw.updatedAt : new Date().toISOString(),
  };
}

/**
 * Strips secrets and enforces server-side RBAC/visibility before sending bootstrap state to any browser.
 */
export function buildBootstrapPayload(
  state: ServerWikiState,
  currentUser: ManagedUser | null,
  envAdminConfigured: boolean
): BootstrapPayload {
  const role: EffectiveViewerRole = currentUser?.role ?? 'guest';
  const isAdmin = role === 'admin';
  const isEditorOrAdmin = role === 'editor' || role === 'admin';

  const visiblePages = state.pages.filter(
    (p) => p.deletedAt === null && canViewPage(role, p.visibility, state.guestVisibility)
  );
  const visibleIds = new Set(visiblePages.map((p) => p.id));

  const visibleOrder = state.pageOrder.filter((id) => visibleIds.has(id));
  const missingVisible = visiblePages.filter((p) => !visibleOrder.includes(p.id)).map((p) => p.id);

  // Never send passwordHashes to any client
  const safeUserFullNames: Record<string, string> = isAdmin
    ? { ...state.userFullNames }
    : currentUser
    ? { [currentUser.username]: state.userFullNames[currentUser.username] ?? currentUser.username }
    : {};

  return {
    schemaVersion: state.schemaVersion,
    setupCompleted: state.setupCompleted || envAdminConfigured,
    envAdminConfigured,
    currentUser: currentUser ? { ...currentUser } : null,
    currentUserFullName: currentUser
      ? state.userFullNames[currentUser.username] ?? currentUser.username
      : null,
    pages: isEditorOrAdmin ? state.pages.filter((p) => p.deletedAt === null) : visiblePages,
    revisions: state.revisions.filter((r) => visibleIds.has(r.pageId)),
    attachments: state.attachments.filter((a) => visibleIds.has(a.pageId)),
    auditLogs: isAdmin ? state.auditLogs : [],
    contentChanges: isEditorOrAdmin ? state.contentChanges : [],
    users: isAdmin ? state.users.map((u) => ({ ...u })) : currentUser ? [{ ...currentUser }] : [],
    userFullNames: safeUserFullNames,
    startPageId:
      state.startPageId && visibleIds.has(state.startPageId)
        ? state.startPageId
        : visibleOrder[0] ?? missingVisible[0] ?? null,
    pageOrder: isEditorOrAdmin ? state.pageOrder : [...visibleOrder, ...missingVisible],
    guestVisibility: state.guestVisibility,
    requireMfaForAdmins: state.requireMfaForAdmins,
    ssoEnabled: state.ssoEnabled,
    maxFailedLogins: state.maxFailedLogins,
    lockoutMinutes: state.lockoutMinutes,
    auditRetentionDays: state.auditRetentionDays,
    siemFormat: state.siemFormat,
  };
}

export function sanitizePageDraft(input: Record<string, unknown>):
  | {
      ok: true;
      slug: string;
      title: string;
      section: string;
      visibility: PageVisibility;
      tags: string[];
      bodyMd: string;
      parentId: string | null;
    }
  | { ok: false; error: string } {
  const slugRes = validateSlug(typeof input.slug === 'string' ? input.slug : '');
  if (!slugRes.ok) return { ok: false, error: slugRes.error };

  const title = typeof input.title === 'string' ? input.title.trim().slice(0, 180) : '';
  if (title.length < 2) return { ok: false, error: 'Заголовок статьи должен быть от 2 символов.' };

  const rawSection = typeof input.section === 'string' ? input.section.trim().toLowerCase() : 'general';
  if (!validateSection(rawSection)) return { ok: false, error: 'Некорректное имя раздела.' };

  const visibility: PageVisibility =
    input.visibility === 'public' || input.visibility === 'internal' || input.visibility === 'restricted'
      ? input.visibility
      : 'internal';

  const tags = Array.isArray(input.tags)
    ? Array.from(
        new Set(
          input.tags
            .filter((t): t is string => typeof t === 'string')
            .map((t) => t.trim().toLowerCase())
            .filter((t) => validateTag(t))
        )
      ).slice(0, 20)
    : [];

  const bodyMd = typeof input.bodyMd === 'string' ? input.bodyMd.slice(0, 300_000) : '';
  const parentId = typeof input.parentId === 'string' && input.parentId.trim() ? input.parentId.trim().slice(0, 120) : null;

  return {
    ok: true,
    slug: slugRes.value,
    title,
    section: rawSection,
    visibility,
    tags,
    bodyMd,
    parentId,
  };
}
