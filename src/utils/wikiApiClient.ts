import type { BootstrapPayload } from './wikiPersistence';
import type {
  AttachmentItem,
  AuditLogEntry,
  ContentChangeEntry,
  GuestVisibility,
  ManagedUser,
  PageRevision,
  PageVisibility,
  SiemFormat,
  UserRole,
  WikiPage,
} from './wikiLogic';

// Session Bearer token lives ONLY in JS memory (never localStorage/sessionStorage).
// Direct browser visits also stay authenticated across reloads via HttpOnly server cookie.
let inMemoryToken: string | null = null;

export function setAuthToken(token: string | null): void {
  inMemoryToken = token;
}

export function getAuthHeaders(): Record<string, string> {
  const headers: Record<string, string> = {
    'X-Requested-With': 'OplotWiki',
  };
  if (inMemoryToken) {
    headers.Authorization = `Bearer ${inMemoryToken}`;
  }
  return headers;
}

async function apiJson<T>(
  url: string,
  options: { method?: string; body?: unknown } = {}
): Promise<{ ok: true; status: number; data: T } | { ok: false; status: number; error: string; code?: string }> {
  try {
    const headers: Record<string, string> = {
      ...getAuthHeaders(),
    };
    if (options.body !== undefined) {
      headers['Content-Type'] = 'application/json';
    }
    const res = await fetch(url, {
      method: options.method ?? 'GET',
      credentials: 'same-origin',
      cache: 'no-store',
      headers,
      body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
    });
    const text = await res.text();
    let parsed: Record<string, unknown> = {};
    if (text) {
      try {
        parsed = JSON.parse(text) as Record<string, unknown>;
      } catch {
        parsed = {};
      }
    }
    if (!res.ok) {
      const error =
        typeof parsed.error === 'string' && parsed.error
          ? parsed.error
          : `Ошибка сервера (HTTP ${res.status}).`;
      const code = typeof parsed.code === 'string' ? parsed.code : undefined;
      return { ok: false, status: res.status, error, code };
    }
    return { ok: true, status: res.status, data: parsed as unknown as T };
  } catch {
    return { ok: false, status: 0, error: 'Не удалось связаться с сервером Oplot Wiki.' };
  }
}

export async function fetchWikiBootstrap() {
  return apiJson<BootstrapPayload>('/api/wiki/bootstrap');
}

export async function apiBootstrapAdmin(input: {
  username: string;
  fullName: string;
  password: string;
}) {
  const res = await apiJson<{
    ok: true;
    token: string;
    user: ManagedUser;
    fullName: string;
    bootstrap: BootstrapPayload;
  }>('/api/auth/bootstrap', { method: 'POST', body: input });
  if (res.ok && res.data.token) {
    setAuthToken(res.data.token);
  }
  return res;
}

export async function apiLogin(input: { username: string; password: string }) {
  const res = await apiJson<{
    ok: true;
    token: string;
    user: ManagedUser;
    fullName: string;
    bootstrap: BootstrapPayload;
  }>('/api/auth/login', { method: 'POST', body: input });
  if (res.ok && res.data.token) {
    setAuthToken(res.data.token);
  }
  return res;
}

export async function apiLogout() {
  const res = await apiJson<{ ok: true; bootstrap: BootstrapPayload }>('/api/auth/logout', {
    method: 'POST',
  });
  setAuthToken(null);
  return res;
}

export async function apiCreatePage(page: {
  slug: string;
  title: string;
  section: string;
  visibility: PageVisibility;
  tags: string[];
  bodyMd: string;
  parentId: string | null;
}) {
  return apiJson<{
    ok: true;
    page: WikiPage;
    revision: PageRevision;
    contentChange: ContentChangeEntry;
    auditEntry: AuditLogEntry;
  }>('/api/wiki/pages', { method: 'POST', body: page });
}

export async function apiUpdatePage(
  pageId: string,
  payload: {
    expectedVersion: number;
    title: string;
    bodyMd: string;
    visibility: PageVisibility;
    tags: string[];
    summary: string;
  }
) {
  return apiJson<{
    ok: true;
    page: WikiPage;
    revision: PageRevision;
    contentChange: ContentChangeEntry;
    auditEntry: AuditLogEntry;
  }>(`/api/wiki/pages/${encodeURIComponent(pageId)}`, { method: 'PUT', body: payload });
}

export async function apiDeletePage(pageId: string) {
  return apiJson<{
    ok: true;
    pageId: string;
    contentChange: ContentChangeEntry;
    auditEntry: AuditLogEntry;
  }>(`/api/wiki/pages/${encodeURIComponent(pageId)}`, { method: 'DELETE' });
}

export async function apiMovePage(
  pageId: string,
  payload: { nextSection: string; nextSlug: string; engine?: string }
) {
  return apiJson<{
    ok: true;
    page: WikiPage;
    revision: PageRevision;
    contentChange: ContentChangeEntry;
    auditEntry: AuditLogEntry;
  }>(`/api/wiki/pages/${encodeURIComponent(pageId)}/move`, { method: 'POST', body: payload });
}

export async function apiImportPage(payload: {
  slug: string;
  title: string;
  section: string;
  visibility: PageVisibility;
  tags: string[];
  bodyMd: string;
  format?: string;
  packageDigest?: string;
  engine?: string;
}) {
  return apiJson<{
    ok: true;
    page: WikiPage;
    revision: PageRevision;
    contentChange: ContentChangeEntry;
    auditEntry: AuditLogEntry;
  }>('/api/wiki/pages/import', { method: 'POST', body: payload });
}

export async function apiAddAttachment(item: Omit<AttachmentItem, 'uploadedBy' | 'createdAt'>) {
  return apiJson<{ ok: true; attachment: AttachmentItem; auditEntry: AuditLogEntry }>(
    '/api/wiki/attachments',
    { method: 'POST', body: item }
  );
}

export async function apiRecordAudit(entry: {
  action: string;
  entityType: string;
  entityId: string;
  outcome: 'ok' | 'denied' | 'conflict' | 'degraded';
  detail: string;
}) {
  return apiJson<{ ok: true; auditEntry: AuditLogEntry }>('/api/wiki/audit', {
    method: 'POST',
    body: entry,
  });
}

export async function apiUpdateSettings(patch: {
  guestVisibility?: GuestVisibility;
  requireMfaForAdmins?: boolean;
  ssoEnabled?: boolean;
  maxFailedLogins?: number;
  lockoutMinutes?: number;
  auditRetentionDays?: number;
  siemFormat?: SiemFormat;
  startPageId?: string;
  pageOrder?: string[];
}) {
  return apiJson<{ ok: true; bootstrap: BootstrapPayload }>('/api/admin/settings', {
    method: 'PATCH',
    body: patch,
  });
}

export async function apiUpdatePageVisibility(pageId: string, visibility: PageVisibility) {
  return apiJson<{ ok: true; page: WikiPage; auditEntry: AuditLogEntry }>(
    `/api/admin/pages/${encodeURIComponent(pageId)}/visibility`,
    { method: 'PATCH', body: { visibility } }
  );
}

export async function apiCreateUser(input: {
  username: string;
  email: string;
  password: string;
  role: UserRole;
  fullName?: string;
  authProvider?: 'local' | 'oidc';
}) {
  return apiJson<{ ok: true; user: ManagedUser; auditEntry: AuditLogEntry }>(
    '/api/admin/users',
    { method: 'POST', body: input }
  );
}

export async function apiUpdateUser(
  userId: string,
  patch: { role?: UserRole; isActive?: boolean }
) {
  return apiJson<{ ok: true; user: ManagedUser; auditEntry: AuditLogEntry }>(
    `/api/admin/users/${encodeURIComponent(userId)}`,
    { method: 'PATCH', body: patch }
  );
}

export async function apiRevokeUserSessions(userId: string) {
  return apiJson<{ ok: true; username: string; auditEntry: AuditLogEntry }>(
    `/api/admin/users/${encodeURIComponent(userId)}/revoke-sessions`,
    { method: 'POST' }
  );
}

export async function apiSimulateLockout(userId: string) {
  return apiJson<{
    ok: true;
    locked: boolean;
    attempts: number;
    status: 401 | 423;
    message: string;
    user: ManagedUser;
    auditEntry: AuditLogEntry;
  }>(`/api/admin/users/${encodeURIComponent(userId)}/simulate-lockout`, { method: 'POST' });
}

export async function apiImportLocalPagesBulk(pages: WikiPage[]) {
  return apiJson<{
    ok: true;
    importedCount: number;
    updatedCount: number;
    bootstrap: BootstrapPayload;
  }>('/api/admin/import-pages', { method: 'POST', body: { pages } });
}
