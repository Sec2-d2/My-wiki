import { useEffect, useMemo, useState } from 'react';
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
import { AuthGateView } from './components/AuthGateView';
import { RustCodeBrowser } from './components/RustCodeBrowser';
import { SecurityView } from './components/SecurityView';
import { TransferArticleModal } from './components/TransferArticleModal';
import { UiCustomizerModal } from './components/UiCustomizerModal';
import { NewPageModal, WikiWorkspace } from './components/WikiWorkspace';
import {
  type BootstrapValidationResult,
  canAccessRedisControl,
  canAccessSecuritySettings,
  findPasswordHash,
  roleDisplayLabelRu,
  verifyPasswordStreebog,
} from './utils/authGate';
import { type EdgeSecuritySettings } from './utils/edgeSecurity';
import { GOST_HASH_SHORT_LABEL } from './utils/gostCrypto';
import { loadPersistedState, savePersistedState } from './utils/storage';
import {
  type MalwareScanReport,
  type TransferPackage,
} from './utils/transferAndScan';
import {
  type AttachmentItem,
  type AuditLogEntry,
  type EffectiveViewerRole,
  type GuestVisibility,
  type ManagedUser,
  type PageRevision,
  type SiemFormat,
  UI_PREFS_STORAGE_KEY,
  type UiPreferences,
  type UserRole,
  type WikiPage,
  appendChainedAuditEntry,
  buildContentChangeEntry,
  canChangeAdminStatus,
  evaluateLoginLockout,
  loadUiPreferences,
} from './utils/wikiLogic';

type TopTab = 'wiki' | 'security' | 'architecture' | 'code';

const SESSION_STORAGE_KEY = 'oplot_wiki_session_uid_v1';

function loadSessionUserId(): string | null {
  try {
    return sessionStorage.getItem(SESSION_STORAGE_KEY);
  } catch {
    return null;
  }
}

function saveSessionUserId(userId: string | null): void {
  try {
    if (userId) {
      sessionStorage.setItem(SESSION_STORAGE_KEY, userId);
    } else {
      sessionStorage.removeItem(SESSION_STORAGE_KEY);
    }
  } catch {
    // Ignore sessionStorage errors
  }
}

export function App() {
  const [persisted, setPersisted] = useState(() => loadPersistedState());
  const [uiPrefs, setUiPrefs] = useState<UiPreferences>(() => loadUiPreferences());
  const [currentUserId, setCurrentUserId] = useState<string | null>(() => loadSessionUserId());
  const [showAuthScreen, setShowAuthScreen] = useState(false);
  const [activeTab, setActiveTab] = useState<TopTab>('wiki');
  const [redisOnline, setRedisOnline] = useState(true);
  const [activePageId, setActivePageId] = useState<string>(
    () =>
      persisted.pages.find((p) => p.deletedAt === null && p.slug === 'architecture/overview')?.id ??
      persisted.pages.find((p) => p.deletedAt === null)?.id ??
      'p-home'
  );
  const [showNewPage, setShowNewPage] = useState(false);
  const [showCustomizer, setShowCustomizer] = useState(false);
  const [transferPage, setTransferPage] = useState<WikiPage | null>(null);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [toast, setToast] = useState<{ kind: 'ok' | 'warn'; text: string } | null>(null);

  useEffect(() => {
    savePersistedState(persisted);
  }, [persisted]);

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

  const currentUser = useMemo(() => {
    if (!currentUserId) return null;
    const found = persisted.users.find((u) => u.id === currentUserId);
    if (!found || !found.isActive) return null;
    return found;
  }, [currentUserId, persisted.users]);

  const role: EffectiveViewerRole = currentUser?.role ?? 'guest';
  const isAdmin = canAccessSecuritySettings(role);
  const activeActor = currentUser?.username ?? 'anonymous';
  const actorRole: UserRole = currentUser?.role ?? 'reader';
  const displayName = currentUser
    ? persisted.userFullNames[currentUser.username] ?? currentUser.username
    : 'Гость';

  // Drop active security tab immediately if the user is not an administrator
  useEffect(() => {
    if (!isAdmin && activeTab === 'security') {
      setActiveTab('wiki');
    }
  }, [isAdmin, activeTab]);

  // Default start screen is the public wiki workspace; login form opens from the menu
  const isAuthGateVisible = showAuthScreen;

  const sections = useMemo(() => {
    const uniq = new Set<string>(['architecture', 'security', 'guides', 'operations', 'general']);
    for (const p of persisted.pages) {
      if (p.deletedAt === null) uniq.add(p.section);
    }
    return [...uniq].sort();
  }, [persisted.pages]);

  const existingSlugs = useMemo(
    () => new Set(persisted.pages.filter((p) => p.deletedAt === null).map((p) => p.slug)),
    [persisted.pages]
  );

  const notify = (text: string, kind: 'ok' | 'warn' = 'ok') => setToast({ kind, text });

  const handleRecordAudit = (entry: Omit<AuditLogEntry, 'id' | 'createdAt'>) => {
    setPersisted((prev) => ({
      ...prev,
      auditLogs: appendChainedAuditEntry(prev.auditLogs, entry),
    }));
  };

  const handleBootstrapFromGate = (
    res: Extract<BootstrapValidationResult, { ok: true }>
  ) => {
    setPersisted((prev) => ({
      ...prev,
      setupCompleted: true,
      users: [
        res.user,
        ...prev.users.filter((u) => u.username.toLowerCase() !== res.user.username.toLowerCase()),
      ],
      passwordHashes: {
        ...prev.passwordHashes,
        [res.user.username]: res.passwordHash,
      },
      userFullNames: {
        ...prev.userFullNames,
        [res.user.username]: res.fullName,
      },
      auditLogs: appendChainedAuditEntry(prev.auditLogs, {
        actor: res.user.username,
        role: 'admin',
        action: 'setup.admin_bootstrap',
        entityType: 'user',
        entityId: res.user.username,
        outcome: 'ok',
        detail: `Создан первый администратор (${res.fullName}); форма первичной настройки заблокирована`,
      }),
    }));
    saveSessionUserId(res.user.id);
    setCurrentUserId(res.user.id);
    setShowAuthScreen(false);
    setActiveTab('wiki');
    notify(`Администратор ${res.fullName} создан. Форма настройки заблокирована.`);
  };

  const handleLogin = (
    rawUsername: string,
    password: string
  ): { ok: true; user: ManagedUser } | { ok: false; error: string } => {
    const username = rawUsername.trim().toLowerCase();
    if (!username || !password) {
      return { ok: false, error: 'Введите логин и пароль.' };
    }
    const target = persisted.users.find((u) => u.username.toLowerCase() === username);
    if (!target) {
      handleRecordAudit({
        actor: username,
        role: 'reader',
        action: 'auth.login_failed',
        entityType: 'user',
        entityId: username,
        outcome: 'denied',
        detail: 'HTTP 401: пользователь не найден',
      });
      return { ok: false, error: 'Неверный логин или пароль.' };
    }
    if (!target.isActive) {
      handleRecordAudit({
        actor: target.username,
        role: target.role,
        action: 'auth.login_denied_inactive',
        entityType: 'user',
        entityId: target.username,
        outcome: 'denied',
        detail: 'HTTP 403: учётная запись деактивирована',
      });
      return { ok: false, error: 'Учётная запись заблокирована администратором.' };
    }
    const nowMs = Date.now();
    if (target.lockedUntil && Date.parse(target.lockedUntil) > nowMs) {
      return {
        ok: false,
        error: `Учётная запись временно заблокирована после серии ошибок входа (HTTP 423).`,
      };
    }
    const storedHash = findPasswordHash(persisted.passwordHashes, target.username);
    if (!storedHash) {
      handleRecordAudit({
        actor: target.username,
        role: target.role,
        action: 'auth.login_failed',
        entityType: 'user',
        entityId: target.username,
        outcome: 'denied',
        detail: 'HTTP 401: для учётной записи не задан хеш пароля',
      });
      return {
        ok: false,
        error:
          'Для этой учётной записи не задан пароль. Создайте пользователя с паролем от имени администратора.',
      };
    }
    const verified = verifyPasswordStreebog(password, storedHash);
    if (!verified) {
      const lock = evaluateLoginLockout({
        currentAttempts: target.failedLoginAttempts ?? 0,
        lockedUntilMs: target.lockedUntil ? Date.parse(target.lockedUntil) : null,
        nowMs,
        maxAttempts: persisted.maxFailedLogins,
        lockoutMinutes: persisted.lockoutMinutes,
      });
      setPersisted((prev) => ({
        ...prev,
        users: prev.users.map((u) =>
          u.id === target.id
            ? {
                ...u,
                failedLoginAttempts: lock.attempts,
                lockedUntil: lock.lockedUntilMs ? new Date(lock.lockedUntilMs).toISOString() : null,
              }
            : u
        ),
        auditLogs: appendChainedAuditEntry(prev.auditLogs, {
          actor: target.username,
          role: target.role,
          action: lock.locked ? 'auth.lockout' : 'auth.login_failed',
          entityType: 'user',
          entityId: target.username,
          outcome: 'denied',
          detail: lock.locked
            ? `HTTP 423: блокировка на ${persisted.lockoutMinutes} мин`
            : `HTTP 401: неверный пароль (${lock.attempts}/${persisted.maxFailedLogins})`,
        }),
      }));
      return {
        ok: false,
        error: lock.locked
          ? `Слишком много ошибок входа: аккаунт заблокирован на ${persisted.lockoutMinutes} мин (HTTP 423).`
          : 'Неверный логин или пароль.',
      };
    }

    setPersisted((prev) => ({
      ...prev,
      users: prev.users.map((u) =>
        u.id === target.id ? { ...u, failedLoginAttempts: 0, lockedUntil: null } : u
      ),
      auditLogs: appendChainedAuditEntry(prev.auditLogs, {
        actor: target.username,
        role: target.role,
        action: 'auth.login',
        entityType: 'user',
        entityId: target.username,
        outcome: 'ok',
        detail: `Успешный вход (роль: ${target.role})`,
      }),
    }));
    saveSessionUserId(target.id);
    setCurrentUserId(target.id);
    setShowAuthScreen(false);
    setActiveTab('wiki');
    notify(`Вы вошли как ${persisted.userFullNames[target.username] ?? target.username}`);
    return { ok: true, user: target };
  };

  const handleLogout = () => {
    if (currentUser) {
      handleRecordAudit({
        actor: currentUser.username,
        role: currentUser.role,
        action: 'auth.logout',
        entityType: 'user',
        entityId: currentUser.username,
        outcome: 'ok',
        detail: 'Выход из системы; сессия завершена',
      });
    }
    saveSessionUserId(null);
    setCurrentUserId(null);
    setShowAuthScreen(false);
    setActiveTab('wiki');
    setMobileMenuOpen(false);
  };

  const handleContinueAsGuest = () => {
    setShowAuthScreen(false);
    setActiveTab('wiki');
  };

  const handleUpdatePage = (updated: WikiPage, summary: string, revision: PageRevision) => {
    if (role !== 'editor' && role !== 'admin') return;
    setPersisted((prev) => {
      const oldPage = prev.pages.find((p) => p.id === updated.id);
      const changeEntry = buildContentChangeEntry(prev.contentChanges, {
        pageId: updated.id,
        pageSlug: updated.slug,
        pageTitle: updated.title,
        fromVersion: oldPage?.version ?? null,
        toVersion: updated.version,
        actor: activeActor,
        role: actorRole,
        changeType: summary.toLowerCase().includes('откат') ? 'rollback' : 'update',
        summary,
        bodyBefore: oldPage?.bodyMd ?? null,
        bodyAfter: updated.bodyMd,
        visibilityBefore: oldPage?.visibility ?? null,
        visibilityAfter: updated.visibility,
      });
      return {
        ...prev,
        pages: prev.pages.map((p) => (p.id === updated.id ? updated : p)),
        revisions: [revision, ...prev.revisions],
        contentChanges: [changeEntry, ...prev.contentChanges].slice(0, 150),
        auditLogs: appendChainedAuditEntry(prev.auditLogs, {
          actor: activeActor,
          role: actorRole,
          action: 'page.update',
          entityType: 'page',
          entityId: updated.slug,
          outcome: 'ok',
          detail: `v${oldPage?.version ?? 1} → v${updated.version}: ${summary}`,
        }),
      };
    });
    notify(`Статья «${updated.title}» сохранена (v${updated.version})`);
  };

  const handleCreatePage = (newPage: WikiPage) => {
    if (role !== 'editor' && role !== 'admin') return;
    setPersisted((prev) => {
      const rev: PageRevision = {
        id: `rev-${Date.now()}`,
        pageId: newPage.id,
        version: 1,
        title: newPage.title,
        bodyMd: newPage.bodyMd,
        summary: 'Первоначальное создание статьи',
        author: activeActor,
        createdAt: newPage.updatedAt,
      };
      const changeEntry = buildContentChangeEntry(prev.contentChanges, {
        pageId: newPage.id,
        pageSlug: newPage.slug,
        pageTitle: newPage.title,
        fromVersion: null,
        toVersion: 1,
        actor: activeActor,
        role: actorRole,
        changeType: 'create',
        summary: 'Создание новой статьи',
        bodyBefore: null,
        bodyAfter: newPage.bodyMd,
        visibilityBefore: null,
        visibilityAfter: newPage.visibility,
      });
      return {
        ...prev,
        pages: [...prev.pages, newPage],
        revisions: [rev, ...prev.revisions],
        contentChanges: [changeEntry, ...prev.contentChanges].slice(0, 150),
        auditLogs: appendChainedAuditEntry(prev.auditLogs, {
          actor: activeActor,
          role: actorRole,
          action: 'page.create',
          entityType: 'page',
          entityId: newPage.slug,
          outcome: 'ok',
          detail: `Создана статья (visibility=${newPage.visibility})`,
        }),
      };
    });
    setActivePageId(newPage.id);
    setActiveTab('wiki');
    notify(`Создана статья «${newPage.title}»`);
  };

  const handleSoftDelete = (page: WikiPage) => {
    if (role !== 'editor' && role !== 'admin') return;
    const now = new Date().toISOString();
    setPersisted((prev) => {
      const changeEntry = buildContentChangeEntry(prev.contentChanges, {
        pageId: page.id,
        pageSlug: page.slug,
        pageTitle: page.title,
        fromVersion: page.version,
        toVersion: page.version,
        actor: activeActor,
        role: actorRole,
        changeType: 'soft_delete',
        summary: 'Мягкое удаление страницы (deleted_at)',
        bodyBefore: page.bodyMd,
        bodyAfter: '',
        visibilityBefore: page.visibility,
        visibilityAfter: null,
      });
      return {
        ...prev,
        pages: prev.pages.map((p) => (p.id === page.id ? { ...p, deletedAt: now } : p)),
        contentChanges: [changeEntry, ...prev.contentChanges].slice(0, 150),
        auditLogs: appendChainedAuditEntry(prev.auditLogs, {
          actor: activeActor,
          role: actorRole,
          action: 'page.soft_delete',
          entityType: 'page',
          entityId: page.slug,
          outcome: 'ok',
          detail: `Мягкое удаление страницы v${page.version}`,
        }),
      };
    });
    const fallback = persisted.pages.find((p) => p.deletedAt === null && p.id !== page.id);
    if (fallback) setActivePageId(fallback.id);
    notify(`Страница «${page.title}» перенесена в корзину`, 'warn');
  };

  const handleAddAttachment = (item: AttachmentItem) => {
    if (role !== 'editor' && role !== 'admin') return;
    setPersisted((prev) => ({
      ...prev,
      attachments: [item, ...prev.attachments],
      auditLogs: appendChainedAuditEntry(prev.auditLogs, {
        actor: activeActor,
        role: actorRole,
        action: 'attachment.upload',
        entityType: 'attachment',
        entityId: item.originalName,
        outcome: 'ok',
        detail: `Загружен файл (${item.detectedMime}, ${item.sizeBytes} B, magic verified)`,
      }),
    }));
    notify(`Вложение «${item.originalName}» прошло проверку magic bytes`);
  };

  const handleMoveSection = (nextSection: string, nextSlug: string, report: MalwareScanReport) => {
    if (!transferPage || (role !== 'editor' && role !== 'admin')) return;
    const now = new Date().toISOString();
    setPersisted((prev) => {
      const updated: WikiPage = {
        ...transferPage,
        section: nextSection,
        slug: nextSlug,
        version: transferPage.version + 1,
        updatedBy: activeActor,
        updatedAt: now,
      };
      const rev: PageRevision = {
        id: `rev-${Date.now()}`,
        pageId: transferPage.id,
        version: updated.version,
        title: updated.title,
        bodyMd: updated.bodyMd,
        summary: `Перенос в раздел ${nextSection} (${nextSlug}) после антивирусной проверки`,
        author: activeActor,
        createdAt: now,
      };
      const changeEntry = buildContentChangeEntry(prev.contentChanges, {
        pageId: updated.id,
        pageSlug: updated.slug,
        pageTitle: updated.title,
        fromVersion: transferPage.version,
        toVersion: updated.version,
        actor: activeActor,
        role: actorRole,
        changeType: 'transfer_move',
        summary: `Перенос ${transferPage.slug} → ${nextSlug} (${GOST_HASH_SHORT_LABEL})`,
        bodyBefore: transferPage.bodyMd,
        bodyAfter: updated.bodyMd,
        visibilityBefore: transferPage.visibility,
        visibilityAfter: updated.visibility,
      });
      return {
        ...prev,
        pages: prev.pages.map((p) => (p.id === updated.id ? updated : p)),
        revisions: [rev, ...prev.revisions],
        contentChanges: [changeEntry, ...prev.contentChanges].slice(0, 150),
        auditLogs: appendChainedAuditEntry(prev.auditLogs, {
          actor: activeActor,
          role: actorRole,
          action: 'page.transfer.move',
          entityType: 'page',
          entityId: nextSlug,
          outcome: 'ok',
          detail: `Перенос из ${transferPage.slug}; скан ${report.engine}: угроз 0`,
        }),
      };
    });
    notify(`Статья перенесена в ${nextSection} (${nextSlug})`);
  };

  const handleExportSuccess = (pkg: TransferPackage, report: MalwareScanReport) => {
    handleRecordAudit({
      actor: activeActor,
      role: actorRole,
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
    const now = new Date().toISOString();
    const id = `p-imp-${Date.now()}`;
    const importedPage: WikiPage = {
      id,
      parentId: null,
      slug: pkg.article.slug,
      title: pkg.article.title,
      section: pkg.article.section,
      visibility: pkg.article.visibility,
      tags: pkg.article.tags,
      bodyMd: pkg.article.bodyMd,
      version: 1,
      viewCount: 1,
      updatedBy: activeActor,
      updatedAt: now,
      deletedAt: null,
    };
    setPersisted((prev) => {
      const rev: PageRevision = {
        id: `rev-${Date.now()}`,
        pageId: id,
        version: 1,
        title: importedPage.title,
        bodyMd: importedPage.bodyMd,
        summary: `Импорт из проверенного пакета ${pkg.format}`,
        author: activeActor,
        createdAt: now,
      };
      const changeEntry = buildContentChangeEntry(prev.contentChanges, {
        pageId: id,
        pageSlug: importedPage.slug,
        pageTitle: importedPage.title,
        fromVersion: null,
        toVersion: 1,
        actor: activeActor,
        role: actorRole,
        changeType: 'transfer_import',
        summary: `Импорт пакета (${GOST_HASH_SHORT_LABEL}: ${pkg.packageDigest.slice(0, 16)}…)`,
        bodyBefore: null,
        bodyAfter: importedPage.bodyMd,
        visibilityBefore: null,
        visibilityAfter: importedPage.visibility,
      });
      return {
        ...prev,
        pages: [...prev.pages, importedPage],
        revisions: [rev, ...prev.revisions],
        contentChanges: [changeEntry, ...prev.contentChanges].slice(0, 150),
        auditLogs: appendChainedAuditEntry(prev.auditLogs, {
          actor: activeActor,
          role: actorRole,
          action: 'page.transfer.import',
          entityType: 'page',
          entityId: importedPage.slug,
          outcome: 'ok',
          detail: `Импорт подтверждён; ${report.engine}: clean`,
        }),
      };
    });
    setActivePageId(id);
    setTransferPage(null);
    notify(`Статья «${importedPage.title}» импортирована после проверки`);
  };

  const handleMalwareBlocked = (
    direction: 'export' | 'move' | 'import',
    slug: string,
    report: MalwareScanReport
  ) => {
    handleRecordAudit({
      actor: activeActor,
      role: actorRole,
      action: `page.transfer.blocked_${direction}`,
      entityType: 'page',
      entityId: slug,
      outcome: 'denied',
      detail: `Блокировка переноса: ${report.findings.length} угроз (${report.findings.map((f) => f.code).join(', ')})`,
    });
    notify(`Перенос заблокирован: найдено угроз (${report.findings.length})`, 'warn');
  };

  // Admin-only mutation guards for all security settings
  const requireAdmin = (): { ok: false; error: string } | null => {
    if (!isAdmin) {
      return { ok: false, error: 'HTTP 403 Forbidden: настройки безопасности доступны только администратору.' };
    }
    return null;
  };

  const handleClaimFirstAdmin = (adminUser: ManagedUser, passwordHash?: string) => {
    if (persisted.setupCompleted) return;
    setPersisted((prev) => ({
      ...prev,
      setupCompleted: true,
      users: [adminUser, ...prev.users.filter((u) => u.username.toLowerCase() !== adminUser.username.toLowerCase())],
      passwordHashes: passwordHash
        ? { ...prev.passwordHashes, [adminUser.username]: passwordHash }
        : prev.passwordHashes,
      auditLogs: appendChainedAuditEntry(prev.auditLogs, {
        actor: adminUser.username,
        role: 'admin',
        action: 'setup.admin_bootstrap',
        entityType: 'user',
        entityId: adminUser.username,
        outcome: 'ok',
        detail: 'Атомарное создание первого администратора (setup_completed=true)',
      }),
    }));
    notify(`Создан первый администратор ${adminUser.username}`);
  };

  const handleCreateUser = (
    newUser: ManagedUser,
    passwordHash?: string
  ): { ok: true } | { ok: false; error: string } => {
    const denied = requireAdmin();
    if (denied) return denied;
    if (
      persisted.users.some(
        (u) =>
          u.username.toLowerCase() === newUser.username.toLowerCase() ||
          u.email.toLowerCase() === newUser.email.toLowerCase()
      )
    ) {
      return { ok: false, error: 'Пользователь с таким логином или email уже существует.' };
    }
    setPersisted((prev) => ({
      ...prev,
      users: [...prev.users, newUser],
      passwordHashes: passwordHash
        ? { ...prev.passwordHashes, [newUser.username]: passwordHash }
        : prev.passwordHashes,
      auditLogs: appendChainedAuditEntry(prev.auditLogs, {
        actor: activeActor,
        role: actorRole,
        action: 'user.create',
        entityType: 'user',
        entityId: newUser.username,
        outcome: 'ok',
        detail: `Создан пользователь с ролью ${newUser.role}`,
      }),
    }));
    return { ok: true };
  };

  const handleUpdateUserRole = (
    userId: string,
    nextRole: UserRole
  ): { ok: true } | { ok: false; error: string } => {
    const denied = requireAdmin();
    if (denied) return denied;
    const target = persisted.users.find((u) => u.id === userId);
    if (!target) return { ok: false, error: 'Пользователь не найден.' };
    const guard = canChangeAdminStatus(persisted.users, userId, nextRole, target.isActive);
    if (!guard.ok) return guard;
    setPersisted((prev) => ({
      ...prev,
      users: prev.users.map((u) => (u.id === userId ? { ...u, role: nextRole } : u)),
      auditLogs: appendChainedAuditEntry(prev.auditLogs, {
        actor: activeActor,
        role: actorRole,
        action: 'user.role_change',
        entityType: 'user',
        entityId: target.username,
        outcome: 'ok',
        detail: `${target.role} → ${nextRole}`,
      }),
    }));
    return { ok: true };
  };

  const handleToggleUserActive = (
    userId: string
  ): { ok: true } | { ok: false; error: string } => {
    const denied = requireAdmin();
    if (denied) return denied;
    const target = persisted.users.find((u) => u.id === userId);
    if (!target) return { ok: false, error: 'Пользователь не найден.' };
    const nextActive = !target.isActive;
    const guard = canChangeAdminStatus(persisted.users, userId, target.role, nextActive);
    if (!guard.ok) return guard;
    setPersisted((prev) => ({
      ...prev,
      users: prev.users.map((u) => (u.id === userId ? { ...u, isActive: nextActive } : u)),
      auditLogs: appendChainedAuditEntry(prev.auditLogs, {
        actor: activeActor,
        role: actorRole,
        action: nextActive ? 'user.activate' : 'user.deactivate',
        entityType: 'user',
        entityId: target.username,
        outcome: 'ok',
        detail: nextActive ? 'Учётная запись активирована' : 'Учётная запись заблокирована',
      }),
    }));
    return { ok: true };
  };

  const handleRevokeUserSessions = (
    userId: string
  ): { ok: true; username: string } | { ok: false; error: string } => {
    const denied = requireAdmin();
    if (denied) return denied;
    const target = persisted.users.find((u) => u.id === userId);
    if (!target) return { ok: false, error: 'Пользователь не найден.' };
    handleRecordAudit({
      actor: activeActor,
      role: actorRole,
      action: 'session.revoke_all',
      entityType: 'user',
      entityId: target.username,
      outcome: 'ok',
      detail: 'Обновлён sessions_valid_after; все активные сессии отозваны',
    });
    return { ok: true, username: target.username };
  };

  const handleSimulateFailedLogin = (userId: string) => {
    if (!isAdmin) {
      return {
        locked: false,
        attempts: 0,
        status: 401 as const,
        message: 'HTTP 403 Forbidden: доступ только для администратора.',
      };
    }
    const target = persisted.users.find((u) => u.id === userId);
    const nowMs = Date.now();
    const res = evaluateLoginLockout({
      currentAttempts: target?.failedLoginAttempts ?? 0,
      lockedUntilMs: target?.lockedUntil ? Date.parse(target.lockedUntil) : null,
      nowMs,
      maxAttempts: persisted.maxFailedLogins,
      lockoutMinutes: persisted.lockoutMinutes,
    });
    if (target) {
      setPersisted((prev) => ({
        ...prev,
        users: prev.users.map((u) =>
          u.id === userId
            ? {
                ...u,
                failedLoginAttempts: res.attempts,
                lockedUntil: res.lockedUntilMs ? new Date(res.lockedUntilMs).toISOString() : null,
              }
            : u
        ),
        auditLogs: appendChainedAuditEntry(prev.auditLogs, {
          actor: target.username,
          role: target.role,
          action: res.locked ? 'auth.lockout' : 'auth.login_failed',
          entityType: 'user',
          entityId: target.username,
          outcome: 'denied',
          detail: res.locked
            ? `HTTP 423: блокировка на ${persisted.lockoutMinutes} мин после ${res.attempts} попыток`
            : `HTTP 401: неудачная попытка ${res.attempts}/${persisted.maxFailedLogins}`,
        }),
      }));
    }
    return {
      locked: res.locked,
      attempts: res.attempts,
      status: res.status,
      message: res.locked
        ? `HTTP 423 Locked: ${target?.username ?? 'user'} заблокирован на ${persisted.lockoutMinutes} мин (попытка ${res.attempts}).`
        : `HTTP 401 Unauthorized: неверный пароль (${res.attempts}/${persisted.maxFailedLogins}).`,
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
    setPersisted((prev) => ({
      ...prev,
      ...patch,
      auditLogs: appendChainedAuditEntry(prev.auditLogs, {
        actor: activeActor,
        role: actorRole,
        action: 'settings.update',
        entityType: 'settings',
        entityId: 'app_settings',
        outcome: 'ok',
        detail: Object.entries(patch)
          .map(([k, v]) => `${k}=${String(v)}`)
          .join(', '),
      }),
    }));
  };

  const handleUpdateEdgeSettings = (patch: Partial<EdgeSecuritySettings>) => {
    if (!isAdmin) return;
    setPersisted((prev) => ({
      ...prev,
      edgeSettings: { ...prev.edgeSettings, ...patch },
      auditLogs: appendChainedAuditEntry(prev.auditLogs, {
        actor: activeActor,
        role: actorRole,
        action: 'edge.settings_update',
        entityType: 'settings',
        entityId: 'edge_security_settings',
        outcome: 'ok',
        detail: Object.entries(patch)
          .map(([k, v]) => `${k}=${Array.isArray(v) ? v.join(',') : String(v)}`)
          .join(', '),
      }),
    }));
  };

  const handleToggleBanIp = (ip: string) => {
    if (!isAdmin) return;
    setPersisted((prev) => {
      const exists = prev.bannedIps.includes(ip);
      const bannedIps = exists ? prev.bannedIps.filter((x) => x !== ip) : [ip, ...prev.bannedIps];
      return {
        ...prev,
        bannedIps,
        auditLogs: appendChainedAuditEntry(prev.auditLogs, {
          actor: activeActor,
          role: actorRole,
          action: exists ? 'edge.ip_unban' : 'edge.ip_ban',
          entityType: 'ip',
          entityId: ip,
          outcome: 'ok',
          detail: exists ? 'IP снят с блокировки' : 'IP заблокирован на уровне edge/nginx',
        }),
      };
    });
  };

  const handleOpenSummaryArticle = () => {
    const target = persisted.pages.find(
      (p) => p.deletedAt === null && p.slug === 'security/security-changelog'
    );
    if (target) {
      setActivePageId(target.id);
      setActiveTab('wiki');
    }
  };

  const navItems: { id: TopTab; label: string; icon: typeof BookOpen }[] = [
    { id: 'wiki', label: 'База знаний', icon: BookOpen },
    ...(isAdmin ? [{ id: 'security' as TopTab, label: 'Безопасность', icon: Shield }] : []),
    { id: 'architecture', label: 'Архитектура', icon: Layers },
    { id: 'code', label: 'Код Rust MVP', icon: Code2 },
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
      <header className="sticky top-0 z-40 border-b border-slate-200 bg-white/95 backdrop-blur">
        <div className="oplot-container mx-auto flex h-14 items-center justify-between gap-3 px-4 lg:px-8">
          {/* Brand (clicks back to public wiki) */}
          <button
            type="button"
            onClick={() => {
              setShowAuthScreen(false);
              setActiveTab('wiki');
              setMobileMenuOpen(false);
            }}
            className="flex shrink-0 items-center gap-2.5 text-left"
          >
            <div className="oplot-accent-btn flex h-8 w-8 items-center justify-center rounded-lg">
              <ShieldCheck className="h-4 w-4" />
            </div>
            <div className="leading-tight">
              <div className="text-sm font-bold tracking-tight text-slate-900">Oplot Wiki</div>
              <div className="hidden text-[10px] font-medium text-slate-500 sm:block">
                Rust · Axum · PG · Redis
              </div>
            </div>
          </button>

          {/* Primary Navigation (Desktop) — always accessible; Security tab strictly hidden for guests & non-admins */}
          <nav className="hidden items-center gap-1 md:flex" aria-label="Основная навигация">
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
                  }}
                  className={`flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium whitespace-nowrap transition-colors ${
                    active
                      ? 'oplot-nav-active'
                      : 'border border-transparent text-slate-600 hover:bg-slate-100 hover:text-slate-900'
                  }`}
                >
                  <Icon className="h-3.5 w-3.5 shrink-0" />
                  {item.label}
                </button>
              );
            })}
          </nav>

          {/* Controls */}
          <div className="flex shrink-0 items-center gap-2">
            {currentUser ? (
              <div className="hidden items-center gap-2 sm:flex">
                <span className="text-xs text-slate-600">
                  <strong className="font-semibold text-slate-900">{displayName}</strong>
                  <span className="ml-1.5 text-[11px] text-slate-500">
                    ({roleDisplayLabelRu(role)})
                  </span>
                </span>
                <button
                  type="button"
                  onClick={handleLogout}
                  className="flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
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
                className={`flex items-center gap-1.5 rounded-lg px-2.5 py-1.5 text-xs font-medium transition-colors ${
                  isAuthGateVisible
                    ? 'oplot-nav-active'
                    : 'border border-slate-200 bg-white text-slate-700 hover:bg-slate-50'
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
              className="flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
            >
              <SlidersHorizontal className="h-3.5 w-3.5" />
              <span className="hidden sm:inline">Оформление</span>
            </button>

            <button
              type="button"
              onClick={() => setMobileMenuOpen((v) => !v)}
              aria-label="Открыть меню навигации"
              className="flex items-center justify-center rounded-lg border border-slate-200 p-1.5 text-slate-700 md:hidden"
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
                  {persisted.setupCompleted ? 'Войти в систему' : 'Создать администратора / Войти'}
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
                  onClick={handleLogout}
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
        {isAuthGateVisible ? (
          <AuthGateView
            setupCompleted={persisted.setupCompleted}
            guestVisibility={persisted.guestVisibility}
            onBootstrapAdmin={handleBootstrapFromGate}
            onLogin={handleLogin}
            onContinueAsGuest={handleContinueAsGuest}
          />
        ) : (
          <>
            {activeTab === 'wiki' ? (
              <WikiWorkspace
                pages={persisted.pages}
                revisions={persisted.revisions}
                attachments={persisted.attachments}
                auditLogs={persisted.auditLogs}
                contentChanges={persisted.contentChanges}
                siemFormat={persisted.siemFormat}
                activePageId={activePageId}
                role={role}
                displayName={displayName}
                guestVisibility={persisted.guestVisibility}
                redisOnline={redisOnline}
                uiPrefs={uiPrefs}
                onSelectPage={setActivePageId}
                onOpenAuth={() => setShowAuthScreen(true)}
                onLogout={handleLogout}
                onToggleRedis={() => {
                  if (canAccessRedisControl(role)) setRedisOnline((v) => !v);
                }}
                onUpdatePage={handleUpdatePage}
                onSoftDelete={handleSoftDelete}
                onAddAttachment={handleAddAttachment}
                onRecordAudit={handleRecordAudit}
                onOpenNewPage={() => setShowNewPage(true)}
                onOpenTransfer={(page) => setTransferPage(page)}
              />
            ) : null}

            {activeTab === 'security' ? (
              isAdmin ? (
                <SecurityView
                  users={persisted.users}
                  guestVisibility={persisted.guestVisibility}
                  requireMfaForAdmins={persisted.requireMfaForAdmins}
                  setupCompleted={persisted.setupCompleted}
                  ssoEnabled={persisted.ssoEnabled}
                  maxFailedLogins={persisted.maxFailedLogins}
                  lockoutMinutes={persisted.lockoutMinutes}
                  auditRetentionDays={persisted.auditRetentionDays}
                  siemFormat={persisted.siemFormat}
                  edgeSettings={persisted.edgeSettings}
                  visitors={persisted.visitors}
                  bannedIps={persisted.bannedIps}
                  onClaimFirstAdmin={handleClaimFirstAdmin}
                  onCreateUser={handleCreateUser}
                  onUpdateUserRole={handleUpdateUserRole}
                  onToggleUserActive={handleToggleUserActive}
                  onRevokeUserSessions={handleRevokeUserSessions}
                  onSimulateFailedLogin={handleSimulateFailedLogin}
                  onUpdateSettings={handleUpdateSettings}
                  onUpdateEdgeSettings={handleUpdateEdgeSettings}
                  onEdgeTestEvent={(action, entityId, outcome, detail) => {
                    if (!isAdmin) return;
                    handleRecordAudit({
                      actor: activeActor,
                      role: actorRole,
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
                  <div className="rounded-xl border border-red-200 bg-red-50 p-6 text-red-900">
                    <div className="flex items-start gap-3">
                      <Lock className="mt-0.5 h-5 w-5 shrink-0 text-red-700" />
                      <div className="space-y-1.5">
                        <h1 className="text-base font-semibold">
                          HTTP 403 FORBIDDEN — доступ к настройкам безопасности запрещён
                        </h1>
                        <p className="text-sm text-red-800">
                          Все настройки безопасности, журнал аудита, управление пользователями и
                          защита периметра доступны только администраторам. Ваша текущая роль:{' '}
                          <strong>{roleDisplayLabelRu(role)}</strong>.
                        </p>
                      </div>
                    </div>
                  </div>
                </div>
              )
            ) : null}

            {activeTab === 'architecture' ? <ArchitectureView /> : null}

            {activeTab === 'code' ? <RustCodeBrowser /> : null}
          </>
        )}
      </main>

      {/* Modals */}
      {showNewPage && (role === 'editor' || role === 'admin') && !isAuthGateVisible ? (
        <NewPageModal
          pages={persisted.pages}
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
