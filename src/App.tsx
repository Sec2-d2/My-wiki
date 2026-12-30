import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  BookOpen,
  Code2,
  Layers,
  Lock,
  LogIn,
  LogOut,
  Menu,
  Shield,
  ShieldCheck,
  SlidersHorizontal,
  X,
} from 'lucide-react';
import { ArchitectureView } from './components/ArchitectureView';
import { type AuthActionResult, AuthGateView } from './components/AuthGateView';
import { RustCodeBrowser } from './components/RustCodeBrowser';
import { SecurityView } from './components/SecurityView';
import { TransferArticleModal } from './components/TransferArticleModal';
import { UiCustomizerModal } from './components/UiCustomizerModal';
import { NewPageModal, WikiWorkspace } from './components/WikiWorkspace';
import {
  canAccessRedisControl,
  canAccessSecuritySettings,
  roleDisplayLabelRu,
} from './utils/authGate';
import {
  DEFAULT_EDGE_SETTINGS,
  type EdgeSecuritySettings,
  type VisitorEntry,
  resolveStartPage,
  sortPagesByOrder,
} from './utils/edgeSecurity';
import { GOST_HASH_SHORT_LABEL } from './utils/gostCrypto';
import {
  type MonitorClientInfo,
  type MonitorMetrics,
  clearServerVisitors,
  fetchMonitorClientInfo,
  fetchMonitorSnapshot,
  reportMonitorHit,
  syncMonitorSettings,
  toggleServerIpBan,
} from './utils/monitorClient';
import { LEGACY_STORAGE_KEY_V5, STORAGE_KEY } from './utils/storage';
import {
  type MalwareScanReport,
  type TransferPackage,
} from './utils/transferAndScan';
import {
  MAX_LOGO_IMAGE_BYTES,
  fileBytesToBase64,
} from './utils/mediaValidation';
import {
  apiAddAttachment,
  apiBootstrapAdmin,
  apiCreatePage,
  apiCreateSection,
  apiCreateUser,
  apiDeleteMedia,
  apiDeletePage,
  apiDeleteSection,
  apiDownloadBackup,
  apiImportLocalPagesBulk,
  apiImportPage,
  apiLogin,
  apiLogout,
  apiMovePage,
  apiRecordAudit,
  apiReorderSections,
  apiResetLogo,
  apiRevokeUserSessions,
  apiSimulateLockout,
  apiUpdateBranding,
  apiUpdatePage,
  apiUpdatePageVisibility,
  apiUpdateSection,
  apiUpdateSettings,
  apiUpdateUser,
  apiUploadLogo,
  apiUploadMedia,
  fetchWikiBootstrap,
} from './utils/wikiApiClient';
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
  UI_PREFS_STORAGE_KEY,
  type UiPreferences,
  type UserRole,
  type WikiPage,
  type WikiSection,
  canViewPage,
  loadUiPreferences,
} from './utils/wikiLogic';
import {
  type BootstrapPayload,
  DEFAULT_BRANDING,
  DEFAULT_SECTIONS,
} from './utils/wikiPersistence';

type TopTab = 'wiki' | 'security' | 'architecture' | 'code';

interface ClientWikiState {
  setupCompleted: boolean;
  envAdminConfigured: boolean;
  currentUser: ManagedUser | null;
  currentUserFullName: string | null;
  pages: WikiPage[];
  sections: WikiSection[];
  media: MediaItem[];
  branding: BrandingSettings;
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

const EMPTY_WIKI_STATE: ClientWikiState = {
  setupCompleted: true,
  envAdminConfigured: false,
  currentUser: null,
  currentUserFullName: null,
  pages: [],
  sections: DEFAULT_SECTIONS,
  media: [],
  branding: DEFAULT_BRANDING,
  revisions: [],
  attachments: [],
  auditLogs: [],
  contentChanges: [],
  users: [],
  userFullNames: {},
  startPageId: null,
  pageOrder: [],
  guestVisibility: 'public_only',
  requireMfaForAdmins: true,
  ssoEnabled: false,
  maxFailedLogins: 5,
  lockoutMinutes: 15,
  auditRetentionDays: 365,
  siemFormat: 'ecs_json',
};

function payloadToState(payload: BootstrapPayload): ClientWikiState {
  return {
    setupCompleted: payload.setupCompleted,
    envAdminConfigured: payload.envAdminConfigured,
    currentUser: payload.currentUser,
    currentUserFullName: payload.currentUserFullName,
    pages: payload.pages,
    sections: payload.sections ?? DEFAULT_SECTIONS,
    media: payload.media ?? [],
    branding: payload.branding ?? DEFAULT_BRANDING,
    revisions: payload.revisions,
    attachments: payload.attachments,
    auditLogs: payload.auditLogs,
    contentChanges: payload.contentChanges,
    users: payload.users,
    userFullNames: payload.userFullNames,
    startPageId: payload.startPageId,
    pageOrder: payload.pageOrder,
    guestVisibility: payload.guestVisibility,
    requireMfaForAdmins: payload.requireMfaForAdmins,
    ssoEnabled: payload.ssoEnabled,
    maxFailedLogins: payload.maxFailedLogins,
    lockoutMinutes: payload.lockoutMinutes,
    auditRetentionDays: payload.auditRetentionDays,
    siemFormat: payload.siemFormat,
  };
}

function readLegacyLocalPages(serverPages: WikiPage[]): WikiPage[] {
  try {
    const raw = localStorage.getItem(STORAGE_KEY) || localStorage.getItem(LEGACY_STORAGE_KEY_V5);
    if (!raw) return [];
    const parsed = JSON.parse(raw) as { pages?: unknown };
    if (!Array.isArray(parsed.pages)) return [];
    const serverBySlug = new Map(serverPages.map((p) => [p.slug, p]));
    return parsed.pages.filter((item): item is WikiPage => {
      if (!item || typeof item !== 'object') return false;
      const p = item as WikiPage;
      if (p.deletedAt || typeof p.slug !== 'string' || typeof p.bodyMd !== 'string') return false;
      const onServer = serverBySlug.get(p.slug);
      return !onServer || onServer.bodyMd !== p.bodyMd || onServer.title !== p.title;
    });
  } catch {
    return [];
  }
}

export function App() {
  const [wiki, setWiki] = useState<ClientWikiState>(EMPTY_WIKI_STATE);
  const [bootLoading, setBootLoading] = useState(true);
  const [bootError, setBootError] = useState<string | null>(null);
  const [uiPrefs, setUiPrefs] = useState<UiPreferences>(() => loadUiPreferences());
  const [showAuthScreen, setShowAuthScreen] = useState(false);
  const [activeTab, setActiveTab] = useState<TopTab>('wiki');
  const [redisOnline, setRedisOnline] = useState(true);
  const [activePageId, setActivePageId] = useState<string>('');
  const [edgeSettings, setEdgeSettings] = useState<EdgeSecuritySettings>(DEFAULT_EDGE_SETTINGS);
  const [clientInfo, setClientInfo] = useState<MonitorClientInfo | null>(null);
  const [liveVisitors, setLiveVisitors] = useState<VisitorEntry[]>([]);
  const [liveBannedIps, setLiveBannedIps] = useState<string[]>([]);
  const [monitorMetrics, setMonitorMetrics] = useState<MonitorMetrics | null>(null);
  const [liveConnected, setLiveConnected] = useState(false);
  const [autoRefreshMonitor, setAutoRefreshMonitor] = useState(true);
  const [showNewPage, setShowNewPage] = useState(false);
  const [showCustomizer, setShowCustomizer] = useState(false);
  const [transferPage, setTransferPage] = useState<WikiPage | null>(null);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [logoFailed, setLogoFailed] = useState(false);
  const [toast, setToast] = useState<{ kind: 'ok' | 'warn'; text: string } | null>(null);

  useEffect(() => {
    setLogoFailed(false);
  }, [wiki.branding.logoUrl]);

  const notify = useCallback(
    (text: string, kind: 'ok' | 'warn' = 'ok') => setToast({ kind, text }),
    []
  );

  const selectStartPageFromPayload = useCallback((payload: BootstrapPayload) => {
    const role: EffectiveViewerRole = payload.currentUser?.role ?? 'guest';
    const ordered = sortPagesByOrder(
      payload.pages.filter(
        (p) => p.deletedAt === null && canViewPage(role, p.visibility, payload.guestVisibility)
      ),
      payload.pageOrder
    );
    const chosen = resolveStartPage(ordered, payload.startPageId)?.id ?? ordered[0]?.id ?? '';
    setActivePageId((prev) => (prev && ordered.some((p) => p.id === prev) ? prev : chosen));
  }, []);

  const loadBootstrap = useCallback(async () => {
    setBootLoading(true);
    setBootError(null);
    const res = await fetchWikiBootstrap();
    if (res.ok) {
      setWiki(payloadToState(res.data));
      selectStartPageFromPayload(res.data);
      setBootLoading(false);
      return res.data;
    }
    setBootError(res.error);
    setBootLoading(false);
    return null;
  }, [selectStartPageFromPayload]);

  const refreshMonitor = useCallback(async () => {
    const snap = await fetchMonitorSnapshot();
    if (snap) {
      setLiveConnected(true);
      setLiveVisitors(snap.visitors);
      setLiveBannedIps(snap.bannedIps);
      setMonitorMetrics(snap.metrics);
      setEdgeSettings(snap.settings);
    } else {
      setLiveConnected(false);
    }
  }, []);

  useEffect(() => {
    try {
      localStorage.setItem(UI_PREFS_STORAGE_KEY, JSON.stringify(uiPrefs));
    } catch {
      // Ignore storage quota errors
    }
  }, [uiPrefs]);

  useEffect(() => {
    if (!toast) return;
    const t = window.setTimeout(() => setToast(null), 4200);
    return () => window.clearTimeout(t);
  }, [toast]);

  // Hydrate wiki state from server on initial load (single source of truth across all devices)
  useEffect(() => {
    let active = true;
    void loadBootstrap().then((payload) => {
      if (!active) return;
      if (payload?.currentUser?.role === 'admin') {
        void refreshMonitor();
      }
    });
    void fetchMonitorClientInfo().then((info) => {
      if (active) setClientInfo(info);
    });
    return () => {
      active = false;
    };
  }, [loadBootstrap, refreshMonitor]);

  const currentUser = wiki.currentUser;
  const role: EffectiveViewerRole = currentUser?.role ?? 'guest';
  const isAdmin = canAccessSecuritySettings(role);
  const activeActor = currentUser?.username ?? 'anonymous';
  const displayName = currentUser
    ? wiki.currentUserFullName ?? wiki.userFullNames[currentUser.username] ?? currentUser.username
    : 'Гость';

  // Poll live visitor feed while admin inspects the monitoring console
  useEffect(() => {
    if (!isAdmin || activeTab !== 'security' || !autoRefreshMonitor) return;
    void refreshMonitor();
    const timer = window.setInterval(() => {
      void refreshMonitor();
    }, 3000);
    return () => window.clearInterval(timer);
  }, [isAdmin, activeTab, autoRefreshMonitor, refreshMonitor]);

  // Drop admin-only tabs immediately if the user is not an administrator
  useEffect(() => {
    if (!isAdmin && activeTab !== 'wiki') {
      setActiveTab('wiki');
    }
  }, [isAdmin, activeTab]);

  const legacyLocalPages = useMemo(
    () => (isAdmin && !bootLoading ? readLegacyLocalPages(wiki.pages) : []),
    [isAdmin, bootLoading, wiki.pages]
  );

  const isAuthGateVisible = showAuthScreen;

  const sections = useMemo(() => {
    const uniq = new Set<string>(wiki.sections.map((s) => s.slug));
    for (const p of wiki.pages) {
      if (p.deletedAt === null) uniq.add(p.section);
    }
    return [...uniq];
  }, [wiki.sections, wiki.pages]);

  const existingSlugs = useMemo(
    () => new Set(wiki.pages.filter((p) => p.deletedAt === null).map((p) => p.slug)),
    [wiki.pages]
  );

  const handleRecordAudit = (entry: Omit<AuditLogEntry, 'id' | 'createdAt'>) => {
    if (!currentUser) return;
    void apiRecordAudit({
      action: entry.action,
      entityType: entry.entityType,
      entityId: entry.entityId,
      outcome: entry.outcome,
      detail: entry.detail,
    }).then((res) => {
      if (res.ok && isAdmin) {
        setWiki((prev) => ({
          ...prev,
          auditLogs: [res.data.auditEntry, ...prev.auditLogs],
        }));
      }
    });
  };

  const handleBootstrapFromGate = async (input: {
    username: string;
    fullName: string;
    password: string;
  }): Promise<AuthActionResult> => {
    const res = await apiBootstrapAdmin(input);
    if (!res.ok) {
      if (res.status === 409) {
        setWiki((prev) => ({ ...prev, setupCompleted: true }));
      }
      return { ok: false, error: res.error, status: res.status };
    }
    setWiki(payloadToState(res.data.bootstrap));
    selectStartPageFromPayload(res.data.bootstrap);
    setShowAuthScreen(false);
    setActiveTab('wiki');
    void refreshMonitor();
    notify(`Администратор ${res.data.fullName} создан. Форма настройки заблокирована для всех устройств.`);
    return { ok: true };
  };

  const handleLogin = async (username: string, password: string): Promise<AuthActionResult> => {
    const res = await apiLogin({ username, password });
    if (!res.ok) {
      return { ok: false, error: res.error, status: res.status };
    }
    setWiki(payloadToState(res.data.bootstrap));
    selectStartPageFromPayload(res.data.bootstrap);
    setShowAuthScreen(false);
    setActiveTab('wiki');
    if (res.data.user.role === 'admin') {
      void refreshMonitor();
    }
    notify(`Вы вошли как ${res.data.fullName}`);
    return { ok: true };
  };

  const handleLogout = async () => {
    const res = await apiLogout();
    if (res.ok) {
      setWiki(payloadToState(res.data.bootstrap));
      selectStartPageFromPayload(res.data.bootstrap);
    } else {
      setWiki((prev) => ({
        ...prev,
        currentUser: null,
        currentUserFullName: null,
        auditLogs: [],
        users: [],
      }));
    }
    setLiveVisitors([]);
    setLiveBannedIps([]);
    setMonitorMetrics(null);
    setLiveConnected(false);
    setShowAuthScreen(false);
    setActiveTab('wiki');
    setMobileMenuOpen(false);
    void reportMonitorHit('/auth/logout', 'POST');
  };

  const handleContinueAsGuest = () => {
    setShowAuthScreen(false);
    setActiveTab('wiki');
  };

  const handleSelectPageWithTracking = (pageId: string) => {
    setActivePageId(pageId);
    const page = wiki.pages.find((p) => p.id === pageId);
    if (page) {
      void reportMonitorHit(`/pages/${page.slug}`, 'GET').then((res) => {
        if (res.ok && res.entry && isAdmin) {
          setLiveVisitors((prev) => [res.entry!, ...prev].slice(0, 500));
        }
      });
    }
  };

  const handleUpdatePage = (updated: WikiPage, summary: string, _revision: PageRevision) => {
    if (role !== 'editor' && role !== 'admin') return;
    const oldPage = wiki.pages.find((p) => p.id === updated.id);
    const expectedVersion = oldPage?.version ?? Math.max(1, updated.version - 1);
    void apiUpdatePage(updated.id, {
      expectedVersion,
      title: updated.title,
      section: updated.section,
      bodyMd: updated.bodyMd,
      visibility: updated.visibility,
      tags: updated.tags,
      summary,
    }).then((res) => {
      if (!res.ok) {
        notify(res.error, 'warn');
        if (res.status === 409) {
          void loadBootstrap();
        }
        return;
      }
      setWiki((prev) => ({
        ...prev,
        pages: prev.pages.map((p) => (p.id === res.data.page.id ? res.data.page : p)),
        revisions: [res.data.revision, ...prev.revisions],
        contentChanges: [res.data.contentChange, ...prev.contentChanges].slice(0, 150),
        auditLogs: isAdmin ? [res.data.auditEntry, ...prev.auditLogs] : prev.auditLogs,
      }));
      notify(`Статья «${res.data.page.title}» сохранена на сервере (v${res.data.page.version})`);
    });
  };

  const handleCreatePage = (newPage: WikiPage) => {
    if (role !== 'editor' && role !== 'admin') return;
    void apiCreatePage({
      slug: newPage.slug,
      title: newPage.title,
      section: newPage.section,
      visibility: newPage.visibility,
      tags: newPage.tags,
      bodyMd: newPage.bodyMd,
      parentId: newPage.parentId,
    }).then((res) => {
      if (!res.ok) {
        notify(res.error, 'warn');
        return;
      }
      setWiki((prev) => ({
        ...prev,
        pages: [...prev.pages, res.data.page],
        pageOrder: [...prev.pageOrder, res.data.page.id],
        revisions: [res.data.revision, ...prev.revisions],
        contentChanges: [res.data.contentChange, ...prev.contentChanges].slice(0, 150),
        auditLogs: isAdmin ? [res.data.auditEntry, ...prev.auditLogs] : prev.auditLogs,
      }));
      setActivePageId(res.data.page.id);
      setActiveTab('wiki');
      notify(`Создана статья «${res.data.page.title}»`);
    });
  };

  const handleSoftDelete = (page: WikiPage) => {
    if (role !== 'editor' && role !== 'admin') return;
    void apiDeletePage(page.id).then((res) => {
      if (!res.ok) {
        notify(res.error, 'warn');
        return;
      }
      setWiki((prev) => {
        const nextPages = prev.pages.filter((p) => p.id !== page.id);
        return {
          ...prev,
          pages: nextPages,
          contentChanges: [res.data.contentChange, ...prev.contentChanges].slice(0, 150),
          auditLogs: isAdmin ? [res.data.auditEntry, ...prev.auditLogs] : prev.auditLogs,
        };
      });
      const fallback = wiki.pages.find((p) => p.deletedAt === null && p.id !== page.id);
      if (fallback) setActivePageId(fallback.id);
      notify(`Страница «${page.title}» перенесена в корзину`, 'warn');
    });
  };

  const handleAddAttachment = (item: AttachmentItem) => {
    if (role !== 'editor' && role !== 'admin') return;
    void apiAddAttachment({
      id: item.id,
      pageId: item.pageId,
      originalName: item.originalName,
      detectedMime: item.detectedMime,
      sizeBytes: item.sizeBytes,
      sha256Short: item.sha256Short,
    }).then((res) => {
      if (!res.ok) {
        notify(res.error, 'warn');
        return;
      }
      setWiki((prev) => ({
        ...prev,
        attachments: [res.data.attachment, ...prev.attachments],
        auditLogs: isAdmin ? [res.data.auditEntry, ...prev.auditLogs] : prev.auditLogs,
      }));
      notify(`Вложение «${res.data.attachment.originalName}» прошло проверку magic bytes`);
    });
  };

  const handleUploadMedia = async (input: {
    pageId: string;
    filename: string;
    dataBase64: string;
  }): Promise<{ ok: true; media: MediaItem } | { ok: false; error: string }> => {
    if (role !== 'editor' && role !== 'admin') {
      return { ok: false, error: 'Недостаточно прав для загрузки изображений.' };
    }
    const res = await apiUploadMedia(input);
    if (!res.ok) {
      notify(res.error, 'warn');
      return { ok: false, error: res.error };
    }
    setWiki((prev) => ({
      ...prev,
      media: [res.data.media, ...prev.media],
      attachments: [res.data.attachment, ...prev.attachments],
      auditLogs: isAdmin ? [res.data.auditEntry, ...prev.auditLogs] : prev.auditLogs,
    }));
    notify(`Изображение «${res.data.media.originalName}» проверено и сохранено`);
    return { ok: true, media: res.data.media };
  };

  const handleDeleteMedia = async (mediaId: string): Promise<void> => {
    if (role !== 'editor' && role !== 'admin') {
      notify('Недостаточно прав для удаления изображений.', 'warn');
      return;
    }
    const res = await apiDeleteMedia(mediaId);
    if (!res.ok) {
      notify(res.error, 'warn');
      return;
    }
    setWiki((prev) => ({
      ...prev,
      media: prev.media.filter((m) => m.id !== mediaId),
      attachments: prev.attachments.filter((a) => a.mediaId !== mediaId),
      auditLogs: isAdmin ? [res.data.auditEntry, ...prev.auditLogs] : prev.auditLogs,
    }));
    notify('Изображение удалено');
  };

  const handleMoveSection = (nextSection: string, nextSlug: string, report: MalwareScanReport) => {
    if (!transferPage || (role !== 'editor' && role !== 'admin')) return;
    void apiMovePage(transferPage.id, {
      nextSection,
      nextSlug,
      engine: report.engine,
    }).then((res) => {
      if (!res.ok) {
        notify(res.error, 'warn');
        return;
      }
      setWiki((prev) => ({
        ...prev,
        pages: prev.pages.map((p) => (p.id === res.data.page.id ? res.data.page : p)),
        revisions: [res.data.revision, ...prev.revisions],
        contentChanges: [res.data.contentChange, ...prev.contentChanges].slice(0, 150),
        auditLogs: isAdmin ? [res.data.auditEntry, ...prev.auditLogs] : prev.auditLogs,
      }));
      notify(`Статья перенесена в ${nextSection} (${nextSlug})`);
    });
  };

  const handleExportSuccess = (pkg: TransferPackage, report: MalwareScanReport) => {
    handleRecordAudit({
      actor: activeActor,
      role: currentUser?.role ?? 'reader',
      action: 'page.transfer.export',
      entityType: 'page',
      entityId: pkg.article.slug,
      outcome: 'ok',
      detail: `Экспорт пакета ${pkg.format}; ${GOST_HASH_SHORT_LABEL}=${pkg.packageDigest.slice(0, 16)}…; угроз ${report.findings.length}`,
    });
    notify(`Пакет «${pkg.article.slug}» проверен и подписан ${GOST_HASH_SHORT_LABEL}`);
  };

  const handleImportPackage = (pkg: TransferPackage, report: MalwareScanReport) => {
    if (role !== 'editor' && role !== 'admin') return;
    void apiImportPage({
      slug: pkg.article.slug,
      title: pkg.article.title,
      section: pkg.article.section,
      visibility: pkg.article.visibility,
      tags: pkg.article.tags,
      bodyMd: pkg.article.bodyMd,
      format: pkg.format,
      packageDigest: pkg.packageDigest,
      engine: report.engine,
    }).then((res) => {
      if (!res.ok) {
        notify(res.error, 'warn');
        return;
      }
      setWiki((prev) => ({
        ...prev,
        pages: [...prev.pages, res.data.page],
        pageOrder: [...prev.pageOrder, res.data.page.id],
        revisions: [res.data.revision, ...prev.revisions],
        contentChanges: [res.data.contentChange, ...prev.contentChanges].slice(0, 150),
        auditLogs: isAdmin ? [res.data.auditEntry, ...prev.auditLogs] : prev.auditLogs,
      }));
      setActivePageId(res.data.page.id);
      setTransferPage(null);
      notify(`Статья «${res.data.page.title}» импортирована после проверки`);
    });
  };

  const handleMalwareBlocked = (
    direction: 'export' | 'move' | 'import',
    slug: string,
    report: MalwareScanReport
  ) => {
    handleRecordAudit({
      actor: activeActor,
      role: currentUser?.role ?? 'reader',
      action: `page.transfer.blocked_${direction}`,
      entityType: 'page',
      entityId: slug,
      outcome: 'denied',
      detail: `Блокировка переноса: ${report.findings.length} угроз (${report.findings.map((f) => f.code).join(', ')})`,
    });
    notify(`Перенос заблокирован: найдено угроз (${report.findings.length})`, 'warn');
  };

  // Admin-only server-backed actions
  const handleCreateUser = async (input: {
    username: string;
    email: string;
    password: string;
    role: UserRole;
    authProvider?: 'local' | 'oidc';
  }): Promise<{ ok: true } | { ok: false; error: string }> => {
    const res = await apiCreateUser(input);
    if (!res.ok) return { ok: false, error: res.error };
    setWiki((prev) => ({
      ...prev,
      users: [...prev.users, res.data.user],
      auditLogs: [res.data.auditEntry, ...prev.auditLogs],
    }));
    return { ok: true };
  };

  const handleUpdateUserRole = async (
    userId: string,
    nextRole: UserRole
  ): Promise<{ ok: true } | { ok: false; error: string }> => {
    const res = await apiUpdateUser(userId, { role: nextRole });
    if (!res.ok) return { ok: false, error: res.error };
    setWiki((prev) => ({
      ...prev,
      users: prev.users.map((u) => (u.id === userId ? res.data.user : u)),
      auditLogs: [res.data.auditEntry, ...prev.auditLogs],
    }));
    return { ok: true };
  };

  const handleToggleUserActive = async (
    userId: string
  ): Promise<{ ok: true } | { ok: false; error: string }> => {
    const target = wiki.users.find((u) => u.id === userId);
    if (!target) return { ok: false, error: 'Пользователь не найден.' };
    const res = await apiUpdateUser(userId, { isActive: !target.isActive });
    if (!res.ok) return { ok: false, error: res.error };
    setWiki((prev) => ({
      ...prev,
      users: prev.users.map((u) => (u.id === userId ? res.data.user : u)),
      auditLogs: [res.data.auditEntry, ...prev.auditLogs],
    }));
    return { ok: true };
  };

  const handleRevokeUserSessions = async (
    userId: string
  ): Promise<{ ok: true; username: string } | { ok: false; error: string }> => {
    const res = await apiRevokeUserSessions(userId);
    if (!res.ok) return { ok: false, error: res.error };
    setWiki((prev) => ({
      ...prev,
      auditLogs: [res.data.auditEntry, ...prev.auditLogs],
    }));
    return { ok: true, username: res.data.username };
  };

  const handleSimulateFailedLogin = async (userId: string) => {
    const res = await apiSimulateLockout(userId);
    if (!res.ok) {
      return {
        locked: false,
        attempts: 0,
        status: 401 as const,
        message: res.error,
      };
    }
    setWiki((prev) => ({
      ...prev,
      users: prev.users.map((u) => (u.id === userId ? res.data.user : u)),
      auditLogs: [res.data.auditEntry, ...prev.auditLogs],
    }));
    return {
      locked: res.data.locked,
      attempts: res.data.attempts,
      status: res.data.status,
      message: res.data.message,
    };
  };

  const handleUpdateSettings = (patch: {
    guestVisibility?: GuestVisibility;
    requireMfaForAdmins?: boolean;
    ssoEnabled?: boolean;
    maxFailedLogins?: number;
    lockoutMinutes?: number;
    auditRetentionDays?: number;
    siemFormat?: SiemFormat;
  }) => {
    if (!isAdmin) return;
    void apiUpdateSettings(patch).then((res) => {
      if (!res.ok) {
        notify(res.error, 'warn');
        return;
      }
      setWiki(payloadToState(res.data.bootstrap));
    });
  };

  const handleUpdateEdgeSettings = (patch: Partial<EdgeSecuritySettings>) => {
    if (!isAdmin) return;
    setEdgeSettings((prev) => ({ ...prev, ...patch }));
    void syncMonitorSettings(patch).then((ok) => {
      if (!ok) {
        notify('Не удалось сохранить настройки WAF / Anti-DDoS / GeoIP на сервере.', 'warn');
      }
    });
  };

  const handleToggleBanIp = (ip: string) => {
    if (!isAdmin) return;
    void toggleServerIpBan(ip, 'toggle').then((res) => {
      if (res.ok && res.bannedIps) {
        setLiveBannedIps(res.bannedIps);
        notify(`Статус блокировки ${ip} обновлён`);
      } else {
        notify('Не удалось обновить блокировку IP.', 'warn');
      }
    });
  };

  const handleClearVisitors = () => {
    if (!isAdmin) return;
    void clearServerVisitors().then((ok) => {
      if (ok) {
        setLiveVisitors([]);
        notify('Журнал заходов очищен');
      }
    });
  };

  const handleSetStartPage = (pageId: string) => {
    if (!isAdmin) return;
    const target = wiki.pages.find((p) => p.id === pageId && p.deletedAt === null);
    if (!target) return;
    void apiUpdateSettings({ startPageId: pageId }).then((res) => {
      if (!res.ok) {
        notify(res.error, 'warn');
        return;
      }
      setWiki(payloadToState(res.data.bootstrap));
      notify(`Стартовая статья: «${target.title}»`);
    });
  };

  const handleMovePageOrder = (pageId: string, direction: 'up' | 'down') => {
    if (!isAdmin) return;
    const ordered = sortPagesByOrder(
      wiki.pages.filter((p) => p.deletedAt === null),
      wiki.pageOrder
    ).map((p) => p.id);
    const idx = ordered.indexOf(pageId);
    if (idx === -1) return;
    const targetIdx = direction === 'up' ? idx - 1 : idx + 1;
    if (targetIdx < 0 || targetIdx >= ordered.length) return;
    [ordered[idx], ordered[targetIdx]] = [ordered[targetIdx], ordered[idx]];
    setWiki((prev) => ({ ...prev, pageOrder: ordered }));
    void apiUpdateSettings({ pageOrder: ordered }).then((res) => {
      if (!res.ok) {
        notify(res.error, 'warn');
        return;
      }
      setWiki(payloadToState(res.data.bootstrap));
    });
  };

  const handleUpdatePageVisibility = (pageId: string, visibility: PageVisibility) => {
    if (!isAdmin) return;
    void apiUpdatePageVisibility(pageId, visibility).then((res) => {
      if (!res.ok) {
        notify(res.error, 'warn');
        return;
      }
      setWiki((prev) => ({
        ...prev,
        pages: prev.pages.map((p) => (p.id === pageId ? res.data.page : p)),
        auditLogs: [res.data.auditEntry, ...prev.auditLogs],
      }));
      notify(`Доступ к «${res.data.page.title}» обновлён`);
    });
  };

  const handleImportLegacyLocalPages = async () => {
    if (!isAdmin || legacyLocalPages.length === 0) return;
    const res = await apiImportLocalPagesBulk(legacyLocalPages);
    if (!res.ok) {
      notify(res.error, 'warn');
      return;
    }
    setWiki(payloadToState(res.data.bootstrap));
    notify(
      `Перенесено на сервер: новых — ${res.data.importedCount}, обновлённых — ${res.data.updatedCount}`
    );
  };

  const handleCreateSection = async (input: {
    slug: string;
    title: string;
    description?: string;
  }): Promise<{ ok: true } | { ok: false; error: string }> => {
    if (!isAdmin) return { ok: false, error: 'Доступно только администраторам.' };
    const res = await apiCreateSection(input);
    if (!res.ok) return { ok: false, error: res.error };
    setWiki(payloadToState(res.data.bootstrap));
    notify(`Создан раздел «${res.data.section.title}»`);
    return { ok: true };
  };

  const handleUpdateSection = async (
    slug: string,
    patch: { title?: string; description?: string }
  ): Promise<{ ok: true } | { ok: false; error: string }> => {
    if (!isAdmin) return { ok: false, error: 'Доступно только администраторам.' };
    const res = await apiUpdateSection(slug, patch);
    if (!res.ok) return { ok: false, error: res.error };
    setWiki(payloadToState(res.data.bootstrap));
    return { ok: true };
  };

  const handleReorderSections = async (
    order: string[]
  ): Promise<{ ok: true } | { ok: false; error: string }> => {
    if (!isAdmin) return { ok: false, error: 'Доступно только администраторам.' };
    const res = await apiReorderSections(order);
    if (!res.ok) return { ok: false, error: res.error };
    setWiki(payloadToState(res.data.bootstrap));
    return { ok: true };
  };

  const handleDeleteSection = async (
    slug: string,
    moveToSection?: string
  ): Promise<{ ok: true } | { ok: false; error: string }> => {
    if (!isAdmin) return { ok: false, error: 'Доступно только администраторам.' };
    const res = await apiDeleteSection(slug, moveToSection);
    if (!res.ok) return { ok: false, error: res.error };
    setWiki(payloadToState(res.data.bootstrap));
    notify('Раздел удалён');
    return { ok: true };
  };

  const handleUpdateSiteName = async (
    siteName: string
  ): Promise<{ ok: true } | { ok: false; error: string }> => {
    if (!isAdmin) return { ok: false, error: 'Доступно только администраторам.' };
    const res = await apiUpdateBranding(siteName);
    if (!res.ok) return { ok: false, error: res.error };
    setWiki(payloadToState(res.data.bootstrap));
    notify(`Название обновлено: «${res.data.branding.siteName}»`);
    return { ok: true };
  };

  const handleUploadLogo = async (
    file: File
  ): Promise<{ ok: true } | { ok: false; error: string }> => {
    if (!isAdmin) return { ok: false, error: 'Доступно только администраторам.' };
    if (file.size === 0 || file.size > MAX_LOGO_IMAGE_BYTES) {
      return { ok: false, error: 'Логотип должен быть непустым файлом размером до 1 МБ.' };
    }
    const bytes = new Uint8Array(await file.arrayBuffer());
    const res = await apiUploadLogo({
      filename: file.name,
      dataBase64: fileBytesToBase64(bytes),
    });
    if (!res.ok) return { ok: false, error: res.error };
    setLogoFailed(false);
    setWiki(payloadToState(res.data.bootstrap));
    notify('Логотип обновлён');
    return { ok: true };
  };

  const handleResetLogo = async (): Promise<{ ok: true } | { ok: false; error: string }> => {
    if (!isAdmin) return { ok: false, error: 'Доступно только администраторам.' };
    const res = await apiResetLogo();
    if (!res.ok) return { ok: false, error: res.error };
    setLogoFailed(false);
    setWiki(payloadToState(res.data.bootstrap));
    notify('Логотип сброшен на стандартный');
    return { ok: true };
  };

  const handleDownloadBackup = async (): Promise<{ ok: true } | { ok: false; error: string }> => {
    if (!isAdmin) return { ok: false, error: 'Доступно только администраторам.' };
    return apiDownloadBackup();
  };

  const handleOpenSummaryArticle = () => {
    const target = wiki.pages.find(
      (p) => p.deletedAt === null && p.slug === 'security/security-changelog'
    );
    if (target) {
      setActivePageId(target.id);
      setActiveTab('wiki');
    }
  };

  const navItems: { id: TopTab; label: string; icon: typeof BookOpen }[] = [
    { id: 'wiki', label: 'База знаний', icon: BookOpen },
    ...(isAdmin
      ? [
          { id: 'security' as TopTab, label: 'Управление', icon: Shield },
          { id: 'architecture' as TopTab, label: 'Архитектура', icon: Layers },
          { id: 'code' as TopTab, label: 'Код Rust MVP', icon: Code2 },
        ]
      : []),
  ];

  return (
    <div
      className="oplot-root flex min-h-screen flex-col"
      data-theme={uiPrefs.theme}
      data-accent={uiPrefs.accent}
      data-density={uiPrefs.density}
      data-font-family={uiPrefs.fontFamily}
      data-font-size={uiPrefs.fontSize}
      data-width={uiPrefs.contentWidth}
    >
      {/* Top Bar */}
      <header className="sticky top-0 z-40 border-b border-slate-200 bg-white">
        <div className="oplot-container mx-auto flex h-14 items-center justify-between gap-4 px-4 lg:px-8">
          <button
            type="button"
            onClick={() => {
              setShowAuthScreen(false);
              setActiveTab('wiki');
              setMobileMenuOpen(false);
            }}
            className="flex shrink-0 items-center gap-2 whitespace-nowrap text-left"
          >
            {wiki.branding.logoUrl && !logoFailed ? (
              <img
                src={wiki.branding.logoUrl}
                alt={wiki.branding.siteName}
                referrerPolicy="no-referrer"
                onError={() => setLogoFailed(true)}
                className="h-6 w-6 shrink-0 rounded object-contain"
              />
            ) : (
              <ShieldCheck className="h-4.5 w-4.5 shrink-0 text-slate-800" />
            )}
            <span className="oplot-display-heading text-[17px] font-semibold tracking-tight text-slate-900">
              {wiki.branding.siteName}
            </span>
          </button>

          {/* Primary Navigation (Desktop) */}
          <nav className="hidden h-full items-center gap-6 md:flex" aria-label="Основная навигация">
            {navItems.map((item) => {
              const active = !isAuthGateVisible && activeTab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => {
                    setShowAuthScreen(false);
                    setActiveTab(item.id);
                  }}
                  className={`flex h-full shrink-0 items-center border-b-2 text-[13px] whitespace-nowrap transition-colors ${
                    active
                      ? 'oplot-nav-active'
                      : 'border-transparent font-medium text-slate-600 hover:text-slate-900'
                  }`}
                >
                  {item.label}
                </button>
              );
            })}
          </nav>

          {/* Controls */}
          <div className="flex shrink-0 items-center gap-4">
            {currentUser ? (
              <div className="hidden items-center gap-3 sm:flex">
                <span className="text-xs whitespace-nowrap text-slate-600">
                  <strong className="font-semibold text-slate-900">{displayName}</strong>
                  <span className="ml-1 text-[11px] text-slate-500">
                    ({roleDisplayLabelRu(role)})
                  </span>
                </span>
                <button
                  type="button"
                  onClick={() => void handleLogout()}
                  className="flex shrink-0 items-center gap-1 text-xs font-medium whitespace-nowrap text-slate-600 hover:text-slate-900"
                >
                  <LogOut className="h-3.5 w-3.5" />
                  Выйти
                </button>
              </div>
            ) : (
              <button
                type="button"
                onClick={() => {
                  setMobileMenuOpen(false);
                  setShowAuthScreen((v) => !v);
                }}
                className={`flex shrink-0 items-center gap-1.5 text-[13px] whitespace-nowrap transition-colors ${
                  isAuthGateVisible
                    ? 'font-semibold text-slate-900'
                    : 'font-medium text-slate-600 hover:text-slate-900'
                }`}
              >
                <LogIn className="h-3.5 w-3.5" />
                Войти
              </button>
            )}

            <button
              type="button"
              onClick={() => setShowCustomizer(true)}
              aria-label="Настроить оформление интерфейса"
              className="flex shrink-0 items-center gap-1.5 text-[13px] font-medium whitespace-nowrap text-slate-600 hover:text-slate-900"
            >
              <SlidersHorizontal className="h-3.5 w-3.5" />
              <span className="hidden sm:inline">Оформление</span>
            </button>

            <button
              type="button"
              onClick={() => setMobileMenuOpen((v) => !v)}
              aria-label="Открыть меню навигации"
              className="flex items-center justify-center rounded p-1.5 text-slate-700 md:hidden"
            >
              {mobileMenuOpen ? <X className="h-4 w-4" /> : <Menu className="h-4 w-4" />}
            </button>
          </div>
        </div>

        {/* Mobile Nav Drawer */}
        {mobileMenuOpen ? (
          <div className="border-t border-slate-200 bg-white px-4 py-3 md:hidden">
            <div className="flex flex-col gap-1">
              {navItems.map((item) => {
                const Icon = item.icon;
                const active = !isAuthGateVisible && activeTab === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => {
                      setShowAuthScreen(false);
                      setActiveTab(item.id);
                      setMobileMenuOpen(false);
                    }}
                    className={`flex items-center gap-2 rounded-lg px-3 py-2 text-xs font-medium ${
                      active ? 'oplot-nav-active' : 'text-slate-700 hover:bg-slate-100'
                    }`}
                  >
                    <Icon className="h-4 w-4" />
                    {item.label}
                  </button>
                );
              })}
              {!currentUser ? (
                <button
                  type="button"
                  onClick={() => {
                    setMobileMenuOpen(false);
                    setShowAuthScreen(true);
                  }}
                  className={`flex items-center gap-2 rounded-lg px-3 py-2 text-xs font-medium ${
                    isAuthGateVisible ? 'oplot-nav-active' : 'text-slate-700 hover:bg-slate-100'
                  }`}
                >
                  <LogIn className="h-4 w-4" />
                  {wiki.setupCompleted ? 'Войти в систему' : 'Создать администратора / Войти'}
                </button>
              ) : null}
            </div>
            <div className="mt-3 flex items-center justify-between border-t border-slate-100 pt-3 sm:hidden">
              <div className="min-w-0">
                <div className="truncate text-xs font-semibold text-slate-900">{displayName}</div>
                <div className="text-[11px] text-slate-500">{roleDisplayLabelRu(role)}</div>
              </div>
              {currentUser ? (
                <button
                  type="button"
                  onClick={() => void handleLogout()}
                  className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-xs font-medium text-slate-700"
                >
                  <LogOut className="h-3.5 w-3.5" />
                  Выйти
                </button>
              ) : null}
            </div>
          </div>
        ) : null}
      </header>

      {/* Main Content */}
      <main className="flex flex-1 flex-col">
        {bootLoading ? (
          <div className="flex flex-1 items-center justify-center px-4 py-20 text-sm text-slate-500">
            Загрузка базы знаний…
          </div>
        ) : bootError ? (
          <div className="mx-auto w-full max-w-[600px] px-4 py-16">
            <div className="space-y-3 rounded-xl border border-red-300 bg-red-50 p-5 text-sm text-red-900">
              <div className="font-semibold">Сервер {wiki.branding.siteName} временно недоступен</div>
              <p>{bootError}</p>
              <button
                type="button"
                onClick={() => void loadBootstrap()}
                className="rounded-lg border border-red-300 bg-white px-3.5 py-1.5 text-xs font-medium text-red-900 hover:bg-red-100"
              >
                Повторить подключение
              </button>
            </div>
          </div>
        ) : isAuthGateVisible ? (
          <AuthGateView
            setupCompleted={wiki.setupCompleted}
            guestVisibility={wiki.guestVisibility}
            siteName={wiki.branding.siteName}
            logoUrl={wiki.branding.logoUrl}
            onBootstrapAdmin={handleBootstrapFromGate}
            onLogin={handleLogin}
            onContinueAsGuest={handleContinueAsGuest}
          />
        ) : (
          <>
            {activeTab === 'wiki' ? (
              <WikiWorkspace
                pages={wiki.pages}
                sections={wiki.sections}
                media={wiki.media}
                pageOrder={wiki.pageOrder}
                startPageId={wiki.startPageId}
                revisions={wiki.revisions}
                attachments={wiki.attachments}
                auditLogs={wiki.auditLogs}
                contentChanges={wiki.contentChanges}
                siemFormat={wiki.siemFormat}
                activePageId={activePageId}
                role={role}
                guestVisibility={wiki.guestVisibility}
                redisOnline={redisOnline}
                uiPrefs={uiPrefs}
                onSelectPage={handleSelectPageWithTracking}
                onOpenAuth={() => setShowAuthScreen(true)}
                onToggleRedis={() => {
                  if (canAccessRedisControl(role)) setRedisOnline((v) => !v);
                }}
                onUpdatePage={handleUpdatePage}
                onSoftDelete={handleSoftDelete}
                onAddAttachment={handleAddAttachment}
                onUploadMedia={handleUploadMedia}
                onDeleteMedia={handleDeleteMedia}
                onRecordAudit={handleRecordAudit}
                onOpenNewPage={() => setShowNewPage(true)}
                onOpenTransfer={(page) => setTransferPage(page)}
                onMovePage={isAdmin ? handleMovePageOrder : undefined}
                onSetStartPage={isAdmin ? handleSetStartPage : undefined}
              />
            ) : null}

            {activeTab === 'security' ? (
              isAdmin ? (
                <SecurityView
                  pages={wiki.pages}
                  sections={wiki.sections}
                  branding={wiki.branding}
                  pageOrder={wiki.pageOrder}
                  startPageId={wiki.startPageId}
                  users={wiki.users}
                  guestVisibility={wiki.guestVisibility}
                  requireMfaForAdmins={wiki.requireMfaForAdmins}
                  setupCompleted={wiki.setupCompleted}
                  ssoEnabled={wiki.ssoEnabled}
                  maxFailedLogins={wiki.maxFailedLogins}
                  lockoutMinutes={wiki.lockoutMinutes}
                  auditRetentionDays={wiki.auditRetentionDays}
                  siemFormat={wiki.siemFormat}
                  edgeSettings={edgeSettings}
                  visitors={liveVisitors}
                  bannedIps={liveBannedIps}
                  clientInfo={clientInfo}
                  monitorMetrics={monitorMetrics}
                  liveConnected={liveConnected}
                  autoRefreshMonitor={autoRefreshMonitor}
                  onToggleAutoRefreshMonitor={() => setAutoRefreshMonitor((v) => !v)}
                  onRefreshMonitorNow={() => void refreshMonitor()}
                  onClearVisitors={handleClearVisitors}
                  onSetStartPage={handleSetStartPage}
                  onMovePage={handleMovePageOrder}
                  onUpdatePageVisibility={handleUpdatePageVisibility}
                  onCreateSection={handleCreateSection}
                  onUpdateSection={handleUpdateSection}
                  onReorderSections={handleReorderSections}
                  onDeleteSection={handleDeleteSection}
                  onUpdateSiteName={handleUpdateSiteName}
                  onUploadLogo={handleUploadLogo}
                  onResetLogo={handleResetLogo}
                  onDownloadBackup={handleDownloadBackup}
                  onCreateUser={handleCreateUser}
                  onUpdateUserRole={handleUpdateUserRole}
                  onToggleUserActive={handleToggleUserActive}
                  onRevokeUserSessions={handleRevokeUserSessions}
                  onSimulateFailedLogin={handleSimulateFailedLogin}
                  legacyLocalPageCount={legacyLocalPages.length}
                  onImportLegacyLocalPages={handleImportLegacyLocalPages}
                  onUpdateSettings={handleUpdateSettings}
                  onUpdateEdgeSettings={handleUpdateEdgeSettings}
                  onEdgeTestEvent={(action, entityId, outcome, detail) => {
                    if (!isAdmin) return;
                    handleRecordAudit({
                      actor: activeActor,
                      role: currentUser?.role ?? 'reader',
                      action,
                      entityType: 'edge',
                      entityId,
                      outcome,
                      detail,
                    });
                  }}
                  onToggleBanIp={handleToggleBanIp}
                  onOpenSummaryArticle={handleOpenSummaryArticle}
                />
              ) : (
                <div className="mx-auto w-full max-w-[720px] px-4 py-16">
                  <div className="rounded-xl border border-red-300 bg-red-50 p-6 text-red-900">
                    <div className="flex items-start gap-3">
                      <Lock className="mt-0.5 h-5 w-5 shrink-0 text-red-700" />
                      <div className="space-y-1.5">
                        <h1 className="text-base font-semibold">
                          Доступ к настройкам безопасности запрещён
                        </h1>
                        <p className="text-sm text-red-800">
                          Все настройки безопасности, журнал заходов, управление пользователями и
                          порядком статей доступны только администраторам.
                        </p>
                      </div>
                    </div>
                  </div>
                </div>
              )
            ) : null}

            {activeTab === 'architecture' && isAdmin ? <ArchitectureView /> : null}

            {activeTab === 'code' && isAdmin ? <RustCodeBrowser /> : null}
          </>
        )}
      </main>

      {/* Modals */}
      {showNewPage && (role === 'editor' || role === 'admin') && !isAuthGateVisible ? (
        <NewPageModal
          pages={wiki.pages}
          sections={wiki.sections}
          authorName={activeActor}
          onClose={() => setShowNewPage(false)}
          onCreate={handleCreatePage}
        />
      ) : null}

      {showCustomizer ? (
        <UiCustomizerModal
          prefs={uiPrefs}
          onChange={setUiPrefs}
          onClose={() => setShowCustomizer(false)}
        />
      ) : null}

      {transferPage && (role === 'editor' || role === 'admin') && !isAuthGateVisible ? (
        <TransferArticleModal
          page={transferPage}
          sections={sections}
          existingSlugs={existingSlugs}
          onClose={() => setTransferPage(null)}
          onMoveSection={handleMoveSection}
          onExportSuccess={handleExportSuccess}
          onImportPackage={handleImportPackage}
          onMalwareBlocked={handleMalwareBlocked}
        />
      ) : null}

      {/* Inline Toast */}
      {toast ? (
        <div
          role="status"
          className={`fixed right-5 bottom-5 z-50 max-w-sm rounded-lg border px-4 py-2.5 text-xs font-medium shadow-lg ${
            toast.kind === 'warn'
              ? 'border-amber-300 bg-amber-50 text-amber-900'
              : 'border-emerald-300 bg-emerald-50 text-emerald-900'
          }`}
        >
          {toast.text}
        </div>
      ) : null}
    </div>
  );
}

export default App;
