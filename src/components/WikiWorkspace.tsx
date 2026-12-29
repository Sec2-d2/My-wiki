import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowLeftRight,
  ArrowRight,
  CheckCircle2,
  ChevronRight,
  Link2,
  Lock,
  ShieldAlert,
  Trash2,
} from 'lucide-react';
import {
  type AttachmentItem,
  type AuditLogEntry,
  type ContentChangeEntry,
  type EffectiveViewerRole,
  type GuestVisibility,
  type MagicInspectResult,
  type PageRevision,
  type PageVisibility,
  type SiemFormat,
  type UiPreferences,
  type UserRole,
  type WikiPage,
  applyOptimisticUpdate,
  buildBreadcrumbs,
  canViewPage,
  checkPermission,
  computeLineDiff,
  extractWikiLinks,
  inspectFileMagicBytes,
  parseMarkdownSafe,
  visibilityLabelRu,
} from '../utils/wikiLogic';
import { GOST_HASH_SHORT_LABEL } from '../utils/gostCrypto';
import { AuditSiemPanel } from './AuditSiemPanel';
import { SafeMarkdownView } from './SafeMarkdownView';
import { AttachmentsTab } from './wiki/AttachmentsTab';
import { HistoryTab } from './wiki/HistoryTab';
import { WikiSidebar } from './wiki/WikiSidebar';

export { NewPageModal } from './wiki/NewPageModal';

type SubTab = 'view' | 'edit' | 'history' | 'attachments' | 'audit';

interface WikiWorkspaceProps {
  pages: WikiPage[];
  revisions: PageRevision[];
  attachments: AttachmentItem[];
  auditLogs: AuditLogEntry[];
  contentChanges: ContentChangeEntry[];
  siemFormat: SiemFormat;
  activePageId: string;
  role: EffectiveViewerRole;
  displayName: string;
  guestVisibility: GuestVisibility;
  redisOnline: boolean;
  uiPrefs: UiPreferences;
  onSelectPage: (pageId: string) => void;
  onOpenAuth: () => void;
  onLogout: () => void;
  onToggleRedis: () => void;
  onUpdatePage: (updated: WikiPage, summary: string, revision: PageRevision) => void;
  onSoftDelete: (page: WikiPage) => void;
  onAddAttachment: (item: AttachmentItem) => void;
  onRecordAudit: (entry: Omit<AuditLogEntry, 'id' | 'createdAt'>) => void;
  onOpenNewPage: () => void;
  onOpenTransfer: (page: WikiPage) => void;
}

function formatDateRu(iso: string): string {
  try {
    return new Date(iso).toLocaleString('ru-RU', {
      day: '2-digit',
      month: 'short',
      hour: '2-digit',
      minute: '2-digit',
    });
  } catch {
    return iso;
  }
}

export function WikiWorkspace({
  pages,
  revisions,
  attachments,
  auditLogs,
  contentChanges,
  siemFormat,
  activePageId,
  role,
  displayName,
  guestVisibility,
  redisOnline,
  uiPrefs,
  onSelectPage,
  onOpenAuth,
  onLogout,
  onToggleRedis,
  onUpdatePage,
  onSoftDelete,
  onAddAttachment,
  onRecordAudit,
  onOpenNewPage,
  onOpenTransfer,
}: WikiWorkspaceProps) {
  const [subTab, setSubTab] = useState<SubTab>('view');
  const [searchQuery, setSearchQuery] = useState('');
  const [sectionFilter, setSectionFilter] = useState('all');
  const [tagFilter, setTagFilter] = useState('all');
  const [draftTitle, setDraftTitle] = useState('');
  const [draftBody, setDraftBody] = useState('');
  const [draftSection, setDraftSection] = useState('architecture');
  const [draftVisibility, setDraftVisibility] = useState<PageVisibility>('internal');
  const [draftTags, setDraftTags] = useState('');
  const [draftSummary, setDraftSummary] = useState('');
  const [expectedVersion, setExpectedVersion] = useState(1);
  const [remoteVersionOffset, setRemoteVersionOffset] = useState(0);
  const [banner, setBanner] = useState<{ kind: 'ok' | 'error' | 'warn'; text: string } | null>(null);
  const [diffFromVer, setDiffFromVer] = useState<number>(1);
  const [diffToVer, setDiffToVer] = useState<number>(2);
  const [inspectResult, setInspectResult] = useState<MagicInspectResult | null>(null);
  const [inspectedName, setInspectedName] = useState<string>('');

  const auditRole: UserRole = role === 'guest' ? 'reader' : role;
  const activePages = useMemo(
    () => pages.filter((p) => p.deletedAt === null && canViewPage(role, p.visibility, guestVisibility)),
    [pages, role, guestVisibility]
  );
  const activePage = activePages.find((p) => p.id === activePageId) ?? activePages[0];
  const existingSlugs = useMemo(() => new Set(activePages.map((p) => p.slug)), [activePages]);
  const isGuestBlocked = role === 'guest' && guestVisibility === 'closed';
  const canMutate = role !== 'guest' && checkPermission(role, 'page.edit');

  const sections = useMemo(() => Array.from(new Set(activePages.map((p) => p.section))).sort(), [activePages]);
  const allTags = useMemo(() => Array.from(new Set(activePages.flatMap((p) => p.tags))).sort(), [activePages]);
  const filteredPages = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return activePages.filter((p) => {
      if (sectionFilter !== 'all' && p.section !== sectionFilter) return false;
      if (tagFilter !== 'all' && !p.tags.includes(tagFilter)) return false;
      return !q || p.title.toLowerCase().includes(q) || p.bodyMd.toLowerCase().includes(q) || p.slug.toLowerCase().includes(q);
    });
  }, [activePages, searchQuery, sectionFilter, tagFilter]);

  const recentPages = useMemo(() => [...activePages].sort((a, b) => b.updatedAt.localeCompare(a.updatedAt)).slice(0, 3), [activePages]);
  const popularPages = useMemo(() => [...activePages].sort((a, b) => b.viewCount - a.viewCount).slice(0, 3), [activePages]);
  const parsed = useMemo(() => parseMarkdownSafe(activePage ? activePage.bodyMd : ''), [activePage]);
  const breadcrumbs = useMemo(() => (activePage ? buildBreadcrumbs(activePage, activePages) : []), [activePage, activePages]);
  const backlinks = useMemo(
    () => (activePage ? activePages.filter((p) => p.id !== activePage.id && extractWikiLinks(p.bodyMd).includes(activePage.slug)) : []),
    [activePage, activePages]
  );
  const brokenLinks = useMemo(() => parsed.wikiLinks.filter((slug) => !existingSlugs.has(slug)), [parsed.wikiLinks, existingSlugs]);
  const pageRevisions = useMemo(
    () => (activePage ? revisions.filter((r) => r.pageId === activePage.id).sort((a, b) => b.version - a.version) : []),
    [revisions, activePage]
  );
  const pageAttachments = useMemo(
    () => (activePage ? attachments.filter((a) => a.pageId === activePage.id) : []),
    [attachments, activePage]
  );
  const diffLines = useMemo(() => {
    const oldRev = pageRevisions.find((r) => r.version === diffFromVer);
    const newRev = pageRevisions.find((r) => r.version === diffToVer);
    return oldRev && newRev ? computeLineDiff(oldRev.bodyMd, newRev.bodyMd) : [];
  }, [pageRevisions, diffFromVer, diffToVer]);
  const draftPreview = useMemo(() => parseMarkdownSafe(draftBody), [draftBody]);

  const denyMutation = (action: string, entityId: string, label: string) => {
    onRecordAudit({
      actor: role === 'reader' ? 'guest_reader' : role,
      role: auditRole,
      action,
      entityType: 'page',
      entityId,
      outcome: 'denied',
      detail:
        role === 'guest'
          ? `Неавторизованный гость не может ${label} (HTTP 401).`
          : `RequireEditor отклонил действие (${label}) для роли ${role} (HTTP 403 FORBIDDEN).`,
    });
    setBanner({
      kind: 'error',
      text:
        role === 'guest'
          ? `HTTP 401 UNAUTHORIZED: действие недоступно гостю. Войдите под ролью editor или admin.`
          : `HTTP 403 FORBIDDEN: роль «${role}» имеет права только на чтение.`,
    });
  };

  const openEditor = () => {
    if (!activePage) return;
    if (!canMutate) return denyMutation('page.update_denied', activePage.slug, 'редактировать статьи');
    setDraftTitle(activePage.title);
    setDraftBody(activePage.bodyMd);
    setDraftSection(activePage.section);
    setDraftVisibility(activePage.visibility);
    setDraftTags(activePage.tags.join(', '));
    setDraftSummary('');
    setExpectedVersion(activePage.version);
    setRemoteVersionOffset(0);
    setBanner(null);
    setSubTab('edit');
  };

  const handleSaveEdit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!activePage) return;
    if (!canMutate) return denyMutation('page.update_denied', activePage.slug, 'сохранить правку');
    const lock = applyOptimisticUpdate(activePage.version + remoteVersionOffset, expectedVersion);
    if (!lock.ok) {
      onRecordAudit({
        actor: role, role: auditRole, action: 'page.update_conflict', entityType: 'page',
        entityId: activePage.slug, outcome: 'conflict',
        detail: `HTTP 409 VERSION_CONFLICT: expected=${lock.expected}, current=${lock.current}.`,
      });
      setBanner({
        kind: 'warn',
        text: `HTTP 409 VERSION_CONFLICT: статья изменена параллельно (ваша v${lock.expected}, в PG уже v${lock.current}).`,
      });
      return;
    }
    if (!draftTitle.trim()) {
      setBanner({ kind: 'error', text: 'HTTP 400 VALIDATION_ERROR: заголовок не может быть пустым.' });
      return;
    }
    const now = new Date().toISOString();
    const summary = draftSummary.trim() || 'Обновление содержимого статьи';
    const updated: WikiPage = {
      ...activePage,
      title: draftTitle.trim(),
      bodyMd: draftBody,
      section: draftSection,
      visibility: draftVisibility,
      tags: draftTags.split(',').map((t) => t.trim().toLowerCase()).filter(Boolean),
      version: lock.newVersion,
      updatedBy: role,
      updatedAt: now,
    };
    onUpdatePage(updated, summary, {
      id: `rev-${Date.now()}`, pageId: activePage.id, version: lock.newVersion,
      title: updated.title, bodyMd: updated.bodyMd, summary, author: role, createdAt: now,
    });
    setExpectedVersion(lock.newVersion);
    setRemoteVersionOffset(0);
    setBanner({ kind: 'ok', text: `Сохранена версия ${lock.newVersion}. Инвалидированы ключи кэша Redis.` });
    setSubTab('view');
  };

  const handleRollback = (rev: PageRevision) => {
    if (!activePage) return;
    if (!canMutate) return denyMutation('page.rollback_denied', activePage.slug, `откатить к v${rev.version}`);
    const newVersion = activePage.version + 1;
    const now = new Date().toISOString();
    const summary = `Откат к версии ${rev.version}`;
    onUpdatePage({ ...activePage, title: rev.title, bodyMd: rev.bodyMd, version: newVersion, updatedBy: role, updatedAt: now }, summary, {
      id: `rev-${Date.now()}`, pageId: activePage.id, version: newVersion,
      title: rev.title, bodyMd: rev.bodyMd, summary, author: role, createdAt: now,
    });
    setBanner({ kind: 'ok', text: `Выполнен откат к v${rev.version} — создана новая ревизия v${newVersion}.` });
    setSubTab('view');
  };

  const handleDelete = () => {
    if (!activePage) return;
    if (!canMutate) return denyMutation('page.delete_denied', activePage.slug, 'удалить статью');
    onSoftDelete(activePage);
    setBanner({ kind: 'ok', text: `Страница «${activePage.title}» мягко удалена (deleted_at установлен).` });
  };

  const handleNavigateSlug = (slug: string) => {
    const target = activePages.find((p) => p.slug === slug);
    if (target) {
      onSelectPage(target.id);
      setSubTab('view');
      setBanner(null);
    } else {
      setBanner({ kind: 'warn', text: `Битая wiki-ссылка [[${slug}]]: страница пока не существует.` });
    }
  };

  const runSampleMagicCheck = (label: string, bytes: Uint8Array, filename: string) => {
    if (!activePage) return;
    const res = inspectFileMagicBytes(bytes, filename);
    setInspectResult(res);
    setInspectedName(label);
    if (!res.allowed) {
      onRecordAudit({ actor: role, role: auditRole, action: 'attachment.upload', entityType: 'attachment', entityId: filename, outcome: 'denied', detail: res.reason });
    } else if (role !== 'guest' && checkPermission(role, 'attachment.upload')) {
      onAddAttachment({
        id: `att-${Date.now()}`, pageId: activePage.id, originalName: res.safeFilename,
        detectedMime: res.detectedMime, sizeBytes: bytes.length, sha256Short: Math.random().toString(16).slice(2, 14),
        uploadedBy: role, createdAt: new Date().toISOString(),
      });
    }
  };

  const handleRealFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file || !activePage) return;
    if (role === 'guest' || !checkPermission(role, 'attachment.upload')) {
      denyMutation('attachment.upload_denied', file.name, 'загрузить вложение');
      return;
    }
    runSampleMagicCheck(file.name, new Uint8Array(await file.arrayBuffer()), file.name);
    e.target.value = '';
  };

  const handleOpenAudit = () => {
    setSubTab('audit');
    if (role === 'guest' || !checkPermission(role, 'audit.read')) {
      onRecordAudit({
        actor: role, role: auditRole, action: 'audit.read', entityType: 'audit_logs', entityId: '*', outcome: 'denied',
        detail: `RequireAdmin отклонил чтение аудита для роли ${role} (HTTP 403).`,
      });
    }
  };

  const handleOpenHistory = () => {
    setSubTab('history');
    if (pageRevisions.length >= 2) {
      setDiffToVer(pageRevisions[0].version);
      setDiffFromVer(pageRevisions[1].version);
    } else if (pageRevisions.length === 1) {
      setDiffFromVer(pageRevisions[0].version);
      setDiffToVer(pageRevisions[0].version);
    }
  };

  return (
    <div className="oplot-container oplot-workspace mx-auto flex w-full flex-col gap-5 px-4 py-6 lg:flex-row lg:px-8">
      <WikiSidebar
        compact={uiPrefs.compactSidebar}
        searchQuery={searchQuery}
        sectionFilter={sectionFilter}
        tagFilter={tagFilter}
        sections={sections}
        allTags={allTags}
        role={role}
        displayName={displayName}
        guestVisibility={guestVisibility}
        redisOnline={redisOnline}
        isGuestBlocked={isGuestBlocked}
        canMutate={canMutate}
        filteredPages={filteredPages}
        recentPages={recentPages}
        popularPages={popularPages}
        activePageId={activePage?.id}
        onSearchChange={setSearchQuery}
        onSectionChange={setSectionFilter}
        onTagChange={setTagFilter}
        onOpenAuth={onOpenAuth}
        onLogout={onLogout}
        onToggleRedis={onToggleRedis}
        onOpenNewPage={onOpenNewPage}
        onSelectPage={(id) => { onSelectPage(id); setSubTab('view'); setBanner(null); }}
      />

      <main className="min-w-0 flex-1 space-y-4">
        {!redisOnline ? (
          <div role="status" className="flex items-start gap-2.5 rounded-lg border border-amber-300 bg-amber-50 px-4 py-3 text-sm text-amber-950">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-700" />
            <div>
              <strong className="font-semibold">Режим деградации (Redis недоступен):</strong> чтение
              страниц и поиска работает напрямую через PostgreSQL (<code className="font-mono text-xs">X-Cache: BYPASS</code>).
            </div>
          </div>
        ) : null}

        {banner ? (
          <div
            role="alert"
            className={`flex items-start justify-between gap-3 rounded-lg border px-4 py-3 text-sm ${
              banner.kind === 'error'
                ? 'border-red-200 bg-red-50 text-red-900'
                : banner.kind === 'warn'
                ? 'border-amber-200 bg-amber-50 text-amber-950'
                : 'border-emerald-200 bg-emerald-50 text-emerald-950'
            }`}
          >
            <div className="flex items-start gap-2">
              {banner.kind === 'ok' ? <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-700" /> : <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" />}
              <span>{banner.text}</span>
            </div>
            <button type="button" onClick={() => setBanner(null)} className="text-xs font-medium underline whitespace-nowrap">Скрыть</button>
          </div>
        ) : null}

        {role === 'guest' && guestVisibility === 'public_only' ? (
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-blue-200 bg-blue-50/70 px-4 py-2.5 text-xs text-blue-950">
            <span>
              Режим гостя (только чтение): показаны <strong>общие статьи</strong> без права
              редактирования.
            </span>
            <button
              type="button"
              onClick={onOpenAuth}
              className="font-semibold underline hover:opacity-80"
            >
              Войти
            </button>
          </div>
        ) : null}

        {isGuestBlocked ? (
          <div className="rounded-xl border border-slate-200 bg-white p-8">
            <div className="flex items-start gap-3">
              <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-red-700" />
              <div className="space-y-3">
                <h1 className="text-lg font-semibold text-slate-900">HTTP 401 UNAUTHORIZED — доступ для гостей закрыт</h1>
                <p className="max-w-[60ch] text-sm leading-relaxed text-slate-600">
                  Установлена политика <code className="font-mono text-xs">guest_visibility = closed</code>. Запросы без сессии отклоняются сервером.
                </p>
                <div className="flex flex-wrap items-center gap-2.5 pt-1">
                  <button
                    type="button"
                    onClick={onOpenAuth}
                    className="rounded-lg bg-slate-900 px-4 py-2 text-xs font-medium text-white hover:bg-slate-800"
                  >
                    Войти в систему
                  </button>
                </div>
              </div>
            </div>
          </div>
        ) : activePage ? (
          <div className="rounded-xl border border-slate-200 bg-white">
            <div className="border-b border-slate-100 px-6 py-4">
              <div className="mb-2 flex flex-wrap items-center gap-1.5 text-xs text-slate-500">
                <span>{activePage.section}</span>
                {breadcrumbs.map((bc, idx) => (
                  <React.Fragment key={bc.id}>
                    <ChevronRight className="h-3.5 w-3.5 text-slate-400" />
                    <button type="button" onClick={() => { onSelectPage(bc.id); setSubTab('view'); }} className={`hover:text-blue-700 ${idx === breadcrumbs.length - 1 ? 'font-medium text-slate-800' : ''}`}>
                      {bc.title}
                    </button>
                  </React.Fragment>
                ))}
              </div>
              <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
                <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500">
                  <span className="font-mono tabular-nums">Версия {activePage.version}</span>
                  <span aria-hidden="true">·</span>
                  <span>Автор: {activePage.updatedBy}</span>
                  <span aria-hidden="true">·</span>
                  <span className="tabular-nums">{formatDateRu(activePage.updatedAt)}</span>
                  <span aria-hidden="true">·</span>
                  <span className={activePage.visibility === 'public' ? 'font-medium text-emerald-700' : activePage.visibility === 'restricted' ? 'font-medium text-amber-800' : 'text-slate-600'}>
                    {visibilityLabelRu(activePage.visibility)}
                  </span>
                </div>
                <div className="flex max-w-full shrink-0 flex-nowrap items-center gap-1 overflow-x-auto rounded-lg bg-slate-100 p-1">
                  {([
                    { id: 'view', label: 'Просмотр', fn: () => setSubTab('view') },
                    { id: 'edit', label: 'Редактор', fn: openEditor, lock: !canMutate },
                    { id: 'history', label: 'История', fn: handleOpenHistory },
                    { id: 'attachments', label: 'Вложения', fn: () => setSubTab('attachments') },
                    ...(role === 'admin' ? [{ id: 'audit' as SubTab, label: 'Аудит', fn: handleOpenAudit }] : []),
                  ] as { id: SubTab; label: string; fn: () => void; lock?: boolean }[]).map((t) => (
                    <button
                      key={t.id}
                      type="button"
                      onClick={t.fn}
                      className={`inline-flex items-center gap-1 rounded-md px-3 py-1.5 text-xs font-medium whitespace-nowrap transition-colors ${
                        subTab === t.id ? 'bg-white text-slate-900 shadow-sm' : t.lock ? 'text-slate-400 hover:text-red-700' : 'text-slate-600 hover:text-slate-900'
                      }`}
                    >
                      {t.lock ? <Lock className="h-3 w-3" /> : null}
                      {t.label}
                    </button>
                  ))}
                </div>
              </div>
            </div>

            {subTab === 'view' ? (
              <div className={`grid grid-cols-1 gap-6 p-6 ${uiPrefs.showToc ? 'xl:grid-cols-[minmax(0,1fr)_240px]' : ''}`}>
                <article className="oplot-article-body min-w-0 space-y-4">
                  {!canMutate ? (
                    <div className="flex items-center gap-2 rounded-lg border border-slate-200 bg-slate-50 px-3.5 py-2 text-xs text-slate-600">
                      <Lock className="h-3.5 w-3.5 shrink-0 text-slate-500" />
                      <span>Режим только для чтения (роль <strong>{role === 'guest' ? 'Гость' : role}</strong>): правка, удаление и перенос заблокированы.</span>
                    </div>
                  ) : null}
                  {parsed.neutralizedThreats.length > 0 ? (
                    <div className="rounded-lg border border-slate-200 bg-slate-50 px-3.5 py-2.5 text-xs text-slate-700">
                      <span className="font-semibold text-slate-900">Санитайзер активен:</span> {parsed.neutralizedThreats.join('; ')}.
                    </div>
                  ) : null}
                  <SafeMarkdownView blocks={parsed.blocks} existingSlugs={existingSlugs} onNavigateSlug={handleNavigateSlug} />
                  <div className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-100 pt-5">
                    <span className="font-mono text-xs text-slate-400">slug: {activePage.slug}</span>
                    <div className="flex flex-wrap items-center gap-2">
                      <button
                        type="button"
                        onClick={() => (!canMutate ? denyMutation('page.transfer_denied', activePage.slug, 'перенести статью') : onOpenTransfer(activePage))}
                        className={`inline-flex items-center gap-1.5 rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-medium whitespace-nowrap ${
                          canMutate ? 'text-slate-800 hover:bg-slate-50' : 'text-slate-400 hover:bg-red-50 hover:text-red-700'
                        }`}
                      >
                        {canMutate ? <ArrowLeftRight className="h-3.5 w-3.5 text-blue-700" /> : <Lock className="h-3.5 w-3.5" />}
                        Перенести
                      </button>
                      <button
                        type="button"
                        onClick={handleDelete}
                        className={`inline-flex items-center gap-1.5 rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-medium whitespace-nowrap ${
                          canMutate ? 'text-red-700 hover:bg-red-50' : 'text-slate-400 hover:bg-red-50 hover:text-red-700'
                        }`}
                      >
                        {canMutate ? <Trash2 className="h-3.5 w-3.5" /> : <Lock className="h-3.5 w-3.5" />}
                        Удалить статью
                      </button>
                    </div>
                  </div>
                </article>
                {uiPrefs.showToc ? (
                  <aside className="space-y-5 border-t border-slate-100 pt-4 xl:border-t-0 xl:border-l xl:pt-0 xl:pl-5">
                    <div>
                      <div className="mb-2 text-xs font-semibold text-slate-800">Оглавление</div>
                      {parsed.toc.length === 0 ? <div className="text-xs text-slate-400">Нет заголовков</div> : (
                        <ul className="space-y-1.5 text-xs">
                          {parsed.toc.map((item) => (
                            <li key={item.id} style={{ paddingLeft: `${(item.level - 1) * 10}px` }}>
                              <a href={`#${item.id}`} className="text-slate-600 hover:text-blue-700">{item.text}</a>
                            </li>
                          ))}
                        </ul>
                      )}
                    </div>
                    <div className="border-t border-slate-100 pt-4">
                      <div className="mb-2 flex items-center gap-1.5 text-xs font-semibold text-slate-800">
                        <Link2 className="h-3.5 w-3.5 text-slate-400" />Обратные ссылки ({backlinks.length})
                      </div>
                      {backlinks.length === 0 ? <div className="text-xs text-slate-400">Нет входящих ссылок</div> : (
                        <ul className="space-y-1.5 text-xs">
                          {backlinks.map((b) => (
                            <li key={b.id}>
                              <button type="button" onClick={() => onSelectPage(b.id)} className="inline-flex items-center gap-1 text-left text-blue-700 hover:underline">
                                <ArrowRight className="h-3 w-3 shrink-0" />{b.title}
                              </button>
                            </li>
                          ))}
                        </ul>
                      )}
                    </div>
                    <div className="border-t border-slate-100 pt-4">
                      <div className="mb-2 text-xs font-semibold text-slate-800">Битые ссылки ({brokenLinks.length})</div>
                      {brokenLinks.length === 0 ? <div className="text-xs text-slate-400">Все wiki-ссылки ведут на статьи</div> : (
                        <ul className="space-y-1 text-xs">{brokenLinks.map((slug) => <li key={slug} className="font-mono text-red-700">[[{slug}]]</li>)}</ul>
                      )}
                    </div>
                  </aside>
                ) : null}
              </div>
            ) : null}

            {subTab === 'edit' ? (
              <form onSubmit={handleSaveEdit} className="space-y-4 p-6">
                <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-200 bg-slate-50 px-4 py-2.5 text-xs text-slate-700">
                  <div className="flex items-center gap-3">
                    <span>Ожидаемая: <strong className="font-mono">v{expectedVersion}</strong></span>
                    <span>·</span>
                    <span>В PG: <strong className="font-mono">v{activePage.version + remoteVersionOffset}</strong></span>
                  </div>
                  <div className="flex items-center gap-2">
                    <button type="button" onClick={() => setRemoteVersionOffset((v) => v + 1)} className="rounded border border-amber-300 bg-amber-50 px-2.5 py-1 font-medium text-amber-900 hover:bg-amber-100">Симулировать правку коллеги</button>
                    {remoteVersionOffset > 0 ? (
                      <button type="button" onClick={() => { setExpectedVersion(activePage.version + remoteVersionOffset); setBanner(null); }} className="rounded border border-slate-200 bg-white px-2.5 py-1 font-medium text-slate-700">Принять версию PG</button>
                    ) : null}
                  </div>
                </div>
                <div className="grid grid-cols-1 gap-3 md:grid-cols-4">
                  <input value={draftTitle} onChange={(e) => setDraftTitle(e.target.value)} aria-label="Заголовок" className="rounded-lg border border-slate-200 px-3 py-2 text-sm md:col-span-2" />
                  <input value={draftSection} onChange={(e) => setDraftSection(e.target.value)} aria-label="Раздел" className="rounded-lg border border-slate-200 px-3 py-2 font-mono text-sm" />
                  <select value={draftVisibility} onChange={(e) => setDraftVisibility(e.target.value as PageVisibility)} aria-label="Видимость" className="rounded-lg border border-slate-200 bg-white px-3 py-2 text-sm">
                    <option value="public">Публичная</option>
                    <option value="internal">Внутренняя</option>
                    <option value="restricted">Ограниченная</option>
                  </select>
                </div>
                <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                  <textarea rows={15} value={draftBody} onChange={(e) => setDraftBody(e.target.value)} aria-label="Текст Markdown" className="w-full rounded-lg border border-slate-200 bg-slate-50/60 p-3 font-mono text-[13px] leading-relaxed" />
                  <div className="thin-scroll h-[340px] overflow-y-auto rounded-lg border border-slate-200 bg-white p-4">
                    <SafeMarkdownView blocks={draftPreview.blocks} existingSlugs={existingSlugs} onNavigateSlug={handleNavigateSlug} />
                  </div>
                </div>
                <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                  <input value={draftTags} onChange={(e) => setDraftTags(e.target.value)} placeholder="Теги через запятую" aria-label="Теги" className="rounded-lg border border-slate-200 px-3 py-2 font-mono text-xs" />
                  <input value={draftSummary} onChange={(e) => setDraftSummary(e.target.value)} placeholder="Комментарий к ревизии" aria-label="Комментарий к ревизии" className="rounded-lg border border-slate-200 px-3 py-2 text-xs" />
                </div>
                <div className="flex justify-end gap-2 border-t border-slate-100 pt-4">
                  <button type="button" onClick={() => setSubTab('view')} className="rounded-lg border border-slate-200 px-4 py-2 text-xs font-medium text-slate-700">Отмена</button>
                  <button type="submit" className="rounded-lg bg-blue-700 px-4 py-2 text-xs font-medium text-white hover:bg-blue-800">Сохранить ревизию</button>
                </div>
              </form>
            ) : null}

            {subTab === 'history' ? (
              <HistoryTab
                currentVersion={activePage.version}
                revisions={pageRevisions}
                diffFromVer={diffFromVer}
                diffToVer={diffToVer}
                diffLines={diffLines}
                canMutate={canMutate}
                onChangeFromVer={setDiffFromVer}
                onChangeToVer={setDiffToVer}
                onRollback={handleRollback}
                formatDate={formatDateRu}
              />
            ) : null}

            {subTab === 'attachments' ? (
              <AttachmentsTab
                attachments={pageAttachments}
                inspectResult={inspectResult}
                inspectedName={inspectedName}
                onRealFileUpload={handleRealFileUpload}
                onRunSample={runSampleMagicCheck}
              />
            ) : null}

            {subTab === 'audit' ? (
              <div className="p-6">
                {role === 'guest' || !checkPermission(role, 'audit.read') ? (
                  <div className="rounded-lg border border-red-200 bg-red-50 p-5 text-sm text-red-900">
                    <div className="font-semibold">HTTP 403 FORBIDDEN — доступ закрыт</div>
                    <p className="mt-1 text-xs">Эндпоинт <code className="font-mono">GET /api/v1/audit</code> защищён <code className="font-mono">RequireAdmin</code>. Ваша роль: <strong>{role}</strong>.</p>
                  </div>
                ) : (
                  <AuditSiemPanel
                    auditLogs={auditLogs}
                    contentChanges={contentChanges}
                    siemFormat={siemFormat}
                    onExportLogged={(format, count) => onRecordAudit({ actor: role, role: auditRole, action: 'audit.export', entityType: 'audit_logs', entityId: format, outcome: 'ok', detail: `Экспортировано ${count} записей (${format === 'cef' ? 'CEF' : 'ECS 8.11'}).` })}
                    onVerifyLogged={(intact, checkedCount) => onRecordAudit({ actor: role, role: auditRole, action: 'audit.verify', entityType: 'audit_logs', entityId: 'gost_streebog512_chain', outcome: intact ? 'ok' : 'conflict', detail: intact ? `Цепочка ${GOST_HASH_SHORT_LABEL} цела (${checkedCount} записей).` : `Нарушение целостности ${GOST_HASH_SHORT_LABEL}!` })}
                  />
                )}
              </div>
            ) : null}
          </div>
        ) : null}
      </main>
    </div>
  );
}
