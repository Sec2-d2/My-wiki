import {
  type AttachmentItem,
  type AuditLogEntry,
  type BrandingSettings,
  type ContentChangeEntry,
  type EffectiveViewerRole,
  type GuestVisibility,
  type ManagedUser,
  type MediaItem,
  type PageRevision,
  type PageVisibility,
  type SiemFormat,
  type WikiPage,
  type WikiSection,
  canViewPage,
  sealAuditChain,
  validateSection,
  validateSlug,
  validateTag,
} from './wikiLogic.ts';

export interface ServerWikiState {
  schemaVersion: number;
  pages: WikiPage[];
  sections: WikiSection[];
  revisions: PageRevision[];
  attachments: AttachmentItem[];
  media: MediaItem[];
  branding: BrandingSettings;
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
  sections: WikiSection[];
  revisions: PageRevision[];
  attachments: AttachmentItem[];
  media: MediaItem[];
  branding: BrandingSettings;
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

export const WIKI_SCHEMA_VERSION = 2;

export const DEFAULT_BRANDING: BrandingSettings = {
  siteName: 'Oplot Wiki',
  logoMediaId: null,
  logoUpdatedAt: null,
  logoUrl: null,
};

export const DEFAULT_SECTIONS: WikiSection[] = [
  {
    slug: 'guides',
    title: 'Руководства',
    description: 'Справочные инструкции и общие материалы для сотрудников',
    order: 0,
  },
  {
    slug: 'security',
    title: 'Безопасность',
    description: 'Меры защиты, политика доступа, шифрование и журналы',
    order: 1,
  },
  {
    slug: 'architecture',
    title: 'Архитектура',
    description: 'Схема сервиса, компоненты и модель данных',
    order: 2,
  },
  {
    slug: 'operations',
    title: 'Эксплуатация',
    description: 'Развёртывание, обновления, бэкапы и сопровождение',
    order: 3,
  },
  {
    slug: 'general',
    title: 'Общее',
    description: 'Прочие заметки и черновики без отдельного раздела',
    order: 4,
  },
];

function mergeSectionsNonDestructive(
  rawSections: unknown,
  pages: WikiPage[]
): WikiSection[] {
  const bySlug = new Map<string, WikiSection>();

  if (Array.isArray(rawSections)) {
    rawSections.forEach((item, idx) => {
      if (!item || typeof item !== 'object') return;
      const s = item as Partial<WikiSection>;
      const slug = typeof s.slug === 'string' ? s.slug.trim().toLowerCase() : '';
      if (!validateSection(slug)) return;
      const title =
        typeof s.title === 'string' && s.title.trim() ? s.title.trim().slice(0, 64) : slug;
      const description =
        typeof s.description === 'string' ? s.description.trim().slice(0, 200) : '';
      const order = typeof s.order === 'number' && Number.isFinite(s.order) ? s.order : idx;
      bySlug.set(slug, { slug, title, description, order });
    });
  }

  for (const def of DEFAULT_SECTIONS) {
    if (!bySlug.has(def.slug)) {
      // Only add default section if none exist yet OR if a page uses it
      const hasAnyCustom = bySlug.size > 0;
      const usedByPage = pages.some((p) => p.deletedAt === null && p.section === def.slug);
      if (!hasAnyCustom || usedByPage) {
        bySlug.set(def.slug, {
          ...def,
          order: hasAnyCustom ? bySlug.size : def.order,
        });
      }
    }
  }

  // Ensure every active page's section has a section entry so grouping never drops articles
  for (const page of pages) {
    if (page.deletedAt !== null) continue;
    const slug = page.section.trim().toLowerCase();
    if (!slug || bySlug.has(slug)) continue;
    bySlug.set(slug, {
      slug,
      title: slug.charAt(0).toUpperCase() + slug.slice(1).replace(/-/g, ' '),
      description: '',
      order: bySlug.size,
    });
  }

  return Array.from(bySlug.values())
    .sort((a, b) => a.order - b.order || a.title.localeCompare(b.title, 'ru'))
    .map((s, idx) => ({ ...s, order: idx }));
}

function normalizeBranding(raw: unknown): BrandingSettings {
  if (!raw || typeof raw !== 'object') return { ...DEFAULT_BRANDING };
  const b = raw as Partial<BrandingSettings>;
  const siteName =
    typeof b.siteName === 'string' && b.siteName.trim().length >= 2
      ? b.siteName.trim().slice(0, 48)
      : DEFAULT_BRANDING.siteName;
  const logoMediaId =
    typeof b.logoMediaId === 'string' && /^[a-zA-Z0-9_-]{8,64}$/.test(b.logoMediaId)
      ? b.logoMediaId
      : null;
  const logoUpdatedAt = typeof b.logoUpdatedAt === 'string' ? b.logoUpdatedAt : null;
  return {
    siteName,
    logoMediaId,
    logoUpdatedAt,
    logoUrl: logoMediaId ? `/api/media/${logoMediaId}` : null,
  };
}

function normalizeMedia(raw: unknown): MediaItem[] {
  if (!Array.isArray(raw)) return [];
  const allowedMimes = new Set(['image/png', 'image/jpeg', 'image/webp', 'image/gif']);
  const allowedExts = new Set(['png', 'jpg', 'webp', 'gif']);
  return raw
    .filter((item): item is MediaItem => {
      if (!item || typeof item !== 'object') return false;
      const m = item as Partial<MediaItem>;
      return Boolean(
        typeof m.id === 'string' &&
          /^[a-zA-Z0-9_-]{8,64}$/.test(m.id) &&
          typeof m.detectedMime === 'string' &&
          allowedMimes.has(m.detectedMime) &&
          typeof m.extension === 'string' &&
          allowedExts.has(m.extension)
      );
    })
    .map((m) => ({
      ...m,
      kind: m.kind === 'logo' ? 'logo' : 'image',
      pageId: typeof m.pageId === 'string' ? m.pageId : null,
      url: `/api/media/${m.id}`,
    }));
}

export function createDefaultServerWikiState(seed: SeedBundle): ServerWikiState {
  const pages = seed.pages.map((p) => ({ ...p }));
  return {
    schemaVersion: WIKI_SCHEMA_VERSION,
    pages,
    sections: mergeSectionsNonDestructive(DEFAULT_SECTIONS, pages),
    revisions: seed.revisions.map((r) => ({ ...r })),
    attachments: seed.attachments.map((a) => ({ ...a })),
    media: [],
    branding: { ...DEFAULT_BRANDING },
    auditLogs: sealAuditChain(seed.auditLogs),
    contentChanges: seed.contentChanges.map((c) => ({ ...c })),
    users: seed.users.map((u) => ({ ...u })),
    startPageId: pages[0]?.id ?? null,
    pageOrder: pages.map((p) => p.id),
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
 * - Preserves all user-created sections, media metadata, custom logo/branding, users, passwordHashes, and setupCompleted.
 * - Only appends newly added seed articles when neither their id nor slug exists yet.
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
            section:
              typeof p.section === 'string' && validateSection(p.section)
                ? p.section.trim().toLowerCase()
                : 'general',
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

  const sections = mergeSectionsNonDestructive(raw.sections, pages);
  const media = normalizeMedia(raw.media);
  const rawBranding = normalizeBranding(raw.branding);
  const validLogo =
    rawBranding.logoMediaId && media.some((m) => m.id === rawBranding.logoMediaId)
      ? rawBranding
      : { ...rawBranding, logoMediaId: null, logoUrl: null };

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
    sections,
    revisions: Array.isArray(raw.revisions) && raw.revisions.length > 0 ? raw.revisions : seed.revisions.map((r) => ({ ...r })),
    attachments: Array.isArray(raw.attachments) ? raw.attachments : seed.attachments.map((a) => ({ ...a })),
    media,
    branding: validLogo,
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

  const visibleSectionsSet = new Set(visiblePages.map((p) => p.section));
  const sections = isEditorOrAdmin
    ? [...state.sections].sort((a, b) => a.order - b.order)
    : state.sections
        .filter((s) => visibleSectionsSet.has(s.slug))
        .sort((a, b) => a.order - b.order);

  const publicBranding: BrandingSettings = {
    siteName: state.branding.siteName,
    logoMediaId: state.branding.logoMediaId,
    logoUpdatedAt: state.branding.logoUpdatedAt,
    logoUrl: state.branding.logoMediaId ? `/api/media/${state.branding.logoMediaId}` : null,
  };

  return {
    schemaVersion: state.schemaVersion,
    setupCompleted: state.setupCompleted || envAdminConfigured,
    envAdminConfigured,
    currentUser: currentUser ? { ...currentUser } : null,
    currentUserFullName: currentUser
      ? state.userFullNames[currentUser.username] ?? currentUser.username
      : null,
    pages: isEditorOrAdmin ? state.pages.filter((p) => p.deletedAt === null) : visiblePages,
    sections,
    revisions: state.revisions.filter((r) => visibleIds.has(r.pageId)),
    attachments: state.attachments.filter((a) => visibleIds.has(a.pageId)),
    media: state.media.filter(
      (m) => m.kind === 'logo' || (m.pageId !== null && visibleIds.has(m.pageId))
    ),
    branding: publicBranding,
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
