import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowLeftRight,
  ArrowRight,
  CheckCircle2,
  ChevronRight,
  Home,
  ImagePlus,
  Link2,
  ShieldAlert,
  Trash2,
} from 'lucide-react';
import { sortPagesByOrder } from '../utils/edgeSecurity';
import { GOST_HASH_SHORT_LABEL, streebog512HexSync } from '../utils/gostCrypto';
import { MAX_ARTICLE_IMAGE_BYTES, fileBytesToBase64, inspectImageBuffer } from '../utils/mediaValidation';
import {
  type AttachmentItem,
  type AuditLogEntry,
  type ContentChangeEntry,
  type EffectiveViewerRole,
  type GuestVisibility,
  type MagicInspectResult,
  type MediaItem,
  type PageRevision,
  type PageVisibility,
  type SiemFormat,
  type UiPreferences,
  type UserRole,
  type WikiPage,
  type WikiSection,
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
import { AuditSiemPanel } from './AuditSiemPanel';
import { SafeMarkdownView } from './SafeMarkdownView';
import { AttachmentsTab } from './wiki/AttachmentsTab';
import { HistoryTab } from './wiki/HistoryTab';
import { WikiSidebar } from './wiki/WikiSidebar';

export { NewPageModal } from './wiki/NewPageModal';

type SubTab = 'view' | 'edit' | 'history' | 'attachments' | 'audit';

interface WikiWorkspaceProps {
  pages: WikiPage[];
  sections: WikiSection[];
  pageOrder: string[];
  startPageId: string | null;
  revisions: PageRevision[];
  attachments: AttachmentItem[];
  media: MediaItem[];
  auditLogs: AuditLogEntry[];
  contentChanges: ContentChangeEntry[];
  siemFormat: SiemFormat;
  activePageId: string;
  role: EffectiveViewerRole;
  guestVisibility: GuestVisibility;
  redisOnline: boolean;
  uiPrefs: UiPreferences;
  onSelectPage: (pageId: string) => void;
  onOpenAuth: () => void;
  onToggleRedis: () => void;
  onUpdatePage: (updated: WikiPage, summary: string, revision: PageRevision) => void;
  onSoftDelete: (page: WikiPage) => void;
  onAddAttachment: (item: AttachmentItem) => void;
  onUploadMedia: (input: {
    pageId: string;
    filename: string;
    dataBase64: string;
  }) => Promise<{ ok: true; media: MediaItem } | { ok: false; error: string }>;
  onDeleteMedia: (mediaId: string) => Promise<void>;
  onRecordAudit: (entry: Omit<AuditLogEntry, 'id' | 'createdAt'>) => void;
  onOpenNewPage: () => void;
  onOpenTransfer: (page: WikiPage) => void;
  onMovePage?: (pageId: string, direction: 'up' | 'down') => void;
  onSetStartPage?: (pageId: string) => void;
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
  sections: sectionList,
  pageOrder,
  startPageId,
  revisions,
  attachments,
  media,
  auditLogs,
  contentChanges,
  siemFormat,
  activePageId,
  role,
  guestVisibility,
  redisOnline,
  uiPrefs,
  onSelectPage,
  onOpenAuth,
  onToggleRedis,
  onUpdatePage,
  onSoftDelete,
  onAddAttachment,
  onUploadMedia,
  onDeleteMedia,
  onRecordAudit,
  onOpenNewPage,
  onOpenTransfer,
  onMovePage,
  onSetStartPage,
}: WikiWorkspaceProps) {
  const [subTab, setSubTab] = useState<SubTab>('view');
  const [searchQuery, setSearchQuery] = useState('');
  const [sectionFilter, setSectionFilter] = useState('all');
  const [tagFilter, setTagFilter] = useState('all');
  const [draftTitle, setDraftTitle] = useState('');
  const [draftBody, setDraftBody] = useState('');
  const [draftSection, setDraftSection] = useState('guides');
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
  const [uploadingImage, setUploadingImage] = useState(false);

  const auditRole: UserRole = role === 'guest' ? 'reader' : role;
  const allActivePages = useMemo(
    () => pages.filter((p) => p.deletedAt === null),
    [pages]
  );
  const allExistingSlugs = useMemo(
    () => new Set(allActivePages.map((p) => p.slug)),
    [allActivePages]
  );
  const activePages = useMemo(
    () =>
      sortPagesByOrder(
        allActivePages.filter((p) => canViewPage(role, p.visibility, guestVisibility)),
        pageOrder
      ),
    [allActivePages, role, guestVisibility, pageOrder]
  );
  const activePage = activePages.find((p) => p.id === activePageId) ?? activePages[0];
  const existingSlugs = useMemo(() => new Set(activePages.map((p) => p.slug)), [activePages]);
  const isGuestBlocked = role === 'guest' && guestVisibility === 'closed';
  const canMutate = role !== 'guest' && checkPermission(role, 'page.edit');

  const sectionTitleBySlug = useMemo(() => {
    const map = new Map<string, string>();
    for (const s of sectionList) map.set(s.slug, s.title);
    return map;
  }, [sectionList]);
  const allTags = useMemo(() => Array.from(new Set(activePages.flatMap((p) => p.tags))).sort(), [activePages]);
  const filteredPages = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return activePages.filter((p) => {
      if (sectionFilter !== 'all' && p.section !== sectionFilter) return false;
      if (tagFilter !== 'all' && !p.tags.includes(tagFilter)) return false;
      return (
        !q ||
        p.title.toLowerCase().includes(q) ||
        p.bodyMd.toLowerCase().includes(q) ||
        p.slug.toLowerCase().includes(q)
      );
    });
  }, [activePages, searchQuery, sectionFilter, tagFilter]);

  const recentPages = useMemo(
    () => [...activePages].sort((a, b) => b.updatedAt.localeCompare(a.updatedAt)).slice(0, 3),
    [activePages]
  );
  const popularPages = useMemo(
    () => [...activePages].sort((a, b) => b.viewCount - a.viewCount).slice(0, 3),
    [activePages]
  );
  const parsed = useMemo(() => parseMarkdownSafe(activePage ? activePage.bodyMd : ''), [activePage]);
  const breadcrumbs = useMemo(
    () => (activePage ? buildBreadcrumbs(activePage, activePages) : []),
    [activePage, activePages]
  );
  const backlinks = useMemo(
    () =>
      activePage
        ? activePages.filter(
            (p) => p.id !== activePage.id && extractWikiLinks(p.bodyMd).includes(activePage.slug)
          )
        : [],
    [activePage, activePages]
  );
  // Only count truly non-existent slugs as broken links (restricted pages require sign-in)
  const brokenLinks = useMemo(
    () => parsed.wikiLinks.filter((slug) => !allExistingSlugs.has(slug)),
    [parsed.wikiLinks, allExistingSlugs]
  );
  const pageRevisions = useMemo(
    () =>
      activePage
        ? revisions.filter((r) => r.pageId === activePage.id).sort((a, b) => b.version - a.version)
        : [],
    [revisions, activePage]
  );
  const pageAttachments = useMemo(
    () => (activePage ? attachments.filter((a) => a.pageId === activePage.id) : []),
    [attachments, activePage]
  );
  const pageMedia = useMemo(
    () =>
      activePage
        ? media.filter((m) => m.kind === 'image' && m.pageId === activePage.id)
        : [],
    [media, activePage]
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
          ? 'Недостаточно прав. Войдите под учётной записью редактора или администратора.'
          : 'Ваша роль позволяет только чтение статей.',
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
        actor: role,
        role: auditRole,
        action: 'page.update_conflict',
        entityType: 'page',
        entityId: activePage.slug,
        outcome: 'conflict',
        detail: `HTTP 409 VERSION_CONFLICT: expected=${lock.expected}, current=${lock.current}.`,
      });
      setBanner({
        kind: 'warn',
        text: `Конфликт версий: статья изменена параллельно (ваша v${lock.expected}, текущая v${lock.current}).`,
      });
      return;
    }
    if (!draftTitle.trim()) {
      setBanner({ kind: 'error', text: 'Заголовок не может быть пустым.' });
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
      tags: draftTags
        .split(',')
        .map((t) => t.trim().toLowerCase())
        .filter(Boolean),
      version: lock.newVersion,
      updatedBy: role,
      updatedAt: now,
    };
    onUpdatePage(updated, summary, {
      id: `rev-${Date.now()}`,
      pageId: activePage.id,
      version: lock.newVersion,
      title: updated.title,
      bodyMd: updated.bodyMd,
      summary,
      author: role,
      createdAt: now,
    });
    setExpectedVersion(lock.newVersion);
    setRemoteVersionOffset(0);
    setBanner({ kind: 'ok', text: `Сохранена версия ${lock.newVersion}.` });
    setSubTab('view');
  };

  const handleRollback = (rev: PageRevision) => {
    if (!activePage) return;
    if (!canMutate) return denyMutation('page.rollback_denied', activePage.slug, `откатить к v${rev.version}`);
    const newVersion = activePage.version + 1;
    const now = new Date().toISOString();
    const summary = `Откат к версии ${rev.version}`;
    onUpdatePage(
      { ...activePage, title: rev.title, bodyMd: rev.bodyMd, version: newVersion, updatedBy: role, updatedAt: now },
      summary,
      {
        id: `rev-${Date.now()}`,
        pageId: activePage.id,
        version: newVersion,
        title: rev.title,
        bodyMd: rev.bodyMd,
        summary,
        author: role,
        createdAt: now,
      }
    );
    setBanner({ kind: 'ok', text: `Выполнен откат к v${rev.version} — создана версия v${newVersion}.` });
    setSubTab('view');
  };

  const handleDelete = () => {
    if (!activePage) return;
    if (!canMutate) return denyMutation('page.delete_denied', activePage.slug, 'удалить статью');
    onSoftDelete(activePage);
    setBanner({ kind: 'ok', text: `Статья «${activePage.title}» перемещена в корзину.` });
  };

  const handleNavigateSlug = (slug: string) => {
    const target = activePages.find((p) => p.slug === slug);
    if (target) {
      onSelectPage(target.id);
      setSubTab('view');
      setBanner(null);
      return;
    }
    const hiddenTarget = allActivePages.find((p) => p.slug === slug);
    if (hiddenTarget) {
      onOpenAuth();
      return;
    }
    setBanner({ kind: 'warn', text: `Страница «${slug}» пока не создана.` });
  };

  const runSampleMagicCheck = (label: string, bytes: Uint8Array, filename: string) => {
    if (!activePage) return;
    const res = inspectFileMagicBytes(bytes, filename);
    setInspectResult(res);
    setInspectedName(label);
    if (!res.allowed) {
      onRecordAudit({
        actor: role,
        role: auditRole,
        action: 'attachment.upload',
        entityType: 'attachment',
        entityId: filename,
        outcome: 'denied',
        detail: res.reason,
      });
    } else if (role !== 'guest' && checkPermission(role, 'attachment.upload')) {
      const hexDigest = streebog512HexSync(
        Array.from(bytes)
          .map((b) => b.toString(16).padStart(2, '0'))
          .join('') + `:${filename}`
      ).slice(0, 12);
      onAddAttachment({
        id: `att-${Date.now()}`,
        pageId: activePage.id,
        originalName: res.safeFilename,
        detectedMime: res.detectedMime,
        sizeBytes: bytes.length,
        sha256Short: hexDigest,
        uploadedBy: role,
        createdAt: new Date().toISOString(),
      });
    }
  };

  const handleVerifiedImageUpload = async (
    e: React.ChangeEvent<HTMLInputElement>,
    insertIntoDraft: boolean
  ) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file || !activePage) return;
    if (role === 'guest' || !checkPermission(role, 'attachment.upload')) {
      denyMutation('attachment.upload_denied', file.name, 'загрузить изображение');
      return;
    }

    const bytes = new Uint8Array(await file.arrayBuffer());
    const localCheck = inspectImageBuffer(bytes, file.name, MAX_ARTICLE_IMAGE_BYTES);
    setInspectResult({
      allowed: localCheck.allowed,
      detectedMime: localCheck.detectedMime,
      hexSignature: localCheck.hexSignature,
      reason: localCheck.reason,
      safeFilename: localCheck.safeFilename,
    });
    setInspectedName(file.name);

    if (!localCheck.allowed) {
      setBanner({ kind: 'error', text: localCheck.reason });
      return;
    }

    setUploadingImage(true);
    try {
      const dataBase64 = fileBytesToBase64(bytes);
      const res = await onUploadMedia({
        pageId: activePage.id,
        filename: file.name,
        dataBase64,
      });
      if (!res.ok) {
        setInspectResult({
          allowed: false,
          detectedMime: 'unknown',
          hexSignature: localCheck.hexSignature,
          reason: res.error,
          safeFilename: localCheck.safeFilename,
        });
        setBanner({ kind: 'error', text: res.error });
        return;
      }
      if (insertIntoDraft) {
        const mdSnippet = `\n\n![${res.media.originalName}](${res.media.url})\n`;
        setDraftBody((prev) => `${prev.trimEnd()}${mdSnippet}`);
        setBanner({
          kind: 'ok',
          text: `Изображение «${res.media.originalName}» проверено и добавлено в текст статьи.`,
        });
      } else {
        setBanner({
          kind: 'ok',
          text: `Изображение «${res.media.originalName}» проверено и загружено.`,
        });
      }
    } finally {
      setUploadingImage(false);
    }
  };

  const handleInsertMediaIntoEditor = (item: MediaItem) => {
    if (!activePage || !canMutate) return;
    if (subTab !== 'edit') {
      setDraftTitle(activePage.title);
      setDraftBody(`${activePage.bodyMd.trimEnd()}\n\n![${item.originalName}](${item.url})\n`);
      setDraftSection(activePage.section);
      setDraftVisibility(activePage.visibility);
      setDraftTags(activePage.tags.join(', '));
      setDraftSummary(`Добавлено изображение ${item.originalName}`);
      setExpectedVersion(activePage.version);
      setRemoteVersionOffset(0);
      setSubTab('edit');
    } else {
      setDraftBody((prev) => `${prev.trimEnd()}\n\n![${item.originalName}](${item.url})\n`);
    }
    setBanner({
      kind: 'ok',
      text: `Ссылка на «${item.originalName}» вставлена в редактор — не забудьте сохранить статью.`,
    });
  };

  const handleOpenAudit = () => {
    setSubTab('audit');
    if (role === 'guest' || !checkPermission(role, 'audit.read')) {
      onRecordAudit({
        actor: role,
        role: auditRole,
        action: 'audit.read',
        entityType: 'audit_logs',
        entityId: '*',
        outcome: 'denied',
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
    <div className="oplot-container oplot-workspace mx-auto flex w-full flex-col px-4 lg:flex-row lg:px-8">
      <WikiSidebar
        compact={uiPrefs.compactSidebar}
        searchQuery={searchQuery}
        sectionFilter={sectionFilter}
        tagFilter={tagFilter}
        sections={sectionList}
        allTags={allTags}
        role={role}
        guestVisibility={guestVisibility}
        redisOnline={redisOnline}
        isGuestBlocked={isGuestBlocked}
        canMutate={canMutate}
        filteredPages={filteredPages}
        recentPages={recentPages}
        popularPages={popularPages}
        activePageId={activePage?.id}
        startPageId={startPageId}
        onSearchChange={setSearchQuery}
        onSectionChange={setSectionFilter}
        onTagChange={setTagFilter}
        onToggleRedis={onToggleRedis}
        onOpenNewPage={onOpenNewPage}
        onSelectPage={(id) => {
          onSelectPage(id);
          setSubTab('view');
          setBanner(null);
        }}
        onMovePage={onMovePage}
      />

      <main className="min-w-0 flex-1 space-y-4">
        {!redisOnline && role === 'admin' ? (
          <div
            role="status"
            className="flex items-start gap-2.5 rounded-lg border border-amber-300 bg-amber-50 px-4 py-2.5 text-sm text-amber-950"
          >
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-700" />
            <span>
              Кэш Redis отключён — чтение идёт напрямую из базы (<code className="font-mono text-xs">BYPASS</code>).
            </span>
          </div>
        ) : null}

        {banner ? (
          <div
            role="alert"
            className={`flex items-start justify-between gap-3 rounded-lg border px-4 py-2.5 text-sm ${
              banner.kind === 'error'
                ? 'border-red-300 bg-red-50 text-red-900'
                : banner.kind === 'warn'
                ? 'border-amber-300 bg-amber-50 text-amber-950'
                : 'border-emerald-300 bg-emerald-50 text-emerald-950'
            }`}
          >
            <div className="flex items-start gap-2">
              {banner.kind === 'ok' ? (
                <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-700" />
              ) : (
                <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" />
              )}
              <span>{banner.text}</span>
            </div>
            <button
              type="button"
              onClick={() => setBanner(null)}
              className="text-xs font-medium underline whitespace-nowrap"
            >
              Скрыть
            </button>
          </div>
        ) : null}

        {isGuestBlocked ? (
          <div className="max-w-[60ch] space-y-4 py-8">
            <h1 className="oplot-display-heading text-2xl font-semibold text-slate-900">
              Доступ к базе знаний закрыт
            </h1>
            <p className="text-sm leading-relaxed text-slate-600">
              Администратор ограничил просмотр статей для неавторизованных посетителей. Войдите в
              учётную запись, чтобы продолжить работу.
            </p>
            <button
              type="button"
              onClick={onOpenAuth}
              className="oplot-accent-btn rounded-md px-4 py-2 text-xs font-medium"
            >
              Войти в систему
            </button>
          </div>
        ) : activePage ? (
          <div className="space-y-2">
            {/* Editorial metadata & sub-navigation bar */}
            <div className="border-b border-slate-200 pb-3">
              <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-1.5 text-xs text-slate-500">
                  <span className="font-medium text-slate-600">
                    {sectionTitleBySlug.get(activePage.section) ?? activePage.section}
                  </span>
                  {breadcrumbs.map((bc, idx) => (
                    <React.Fragment key={bc.id}>
                      <ChevronRight className="h-3.5 w-3.5 text-slate-400" />
                      <button
                        type="button"
                        onClick={() => {
                          onSelectPage(bc.id);
                          setSubTab('view');
                        }}
                        className={`hover:text-slate-900 ${
                          idx === breadcrumbs.length - 1 ? 'font-medium text-slate-800' : ''
                        }`}
                      >
                        {bc.title}
                      </button>
                    </React.Fragment>
                  ))}
                </div>

                {role === 'admin' && onSetStartPage ? (
                  startPageId === activePage.id ? (
                    <span className="inline-flex items-center gap-1.5 rounded-md border border-emerald-200 bg-emerald-50 px-2.5 py-1 text-[11px] font-medium whitespace-nowrap text-emerald-800">
                      <Home className="h-3 w-3" />
                      Стартовая статья
                    </span>
                  ) : (
                    <button
                      type="button"
                      onClick={() => onSetStartPage(activePage.id)}
                      className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 bg-white px-2.5 py-1 text-[11px] font-medium whitespace-nowrap text-slate-700 transition-colors hover:bg-slate-50 hover:text-slate-900"
                    >
                      <Home className="h-3 w-3" />
                      Сделать стартовой
                    </button>
                  )
                ) : null}
              </div>
              <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
                <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500">
                  <span className="tabular-nums">{formatDateRu(activePage.updatedAt)}</span>
                  <span aria-hidden="true">·</span>
                  <span>{activePage.updatedBy}</span>
                  {canMutate ? (
                    <>
                      <span aria-hidden="true">·</span>
                      <span className="font-mono tabular-nums">v{activePage.version}</span>
                      <span aria-hidden="true">·</span>
                      <span
                        className={
                          activePage.visibility === 'public'
                            ? 'font-medium text-emerald-700'
                            : activePage.visibility === 'restricted'
                            ? 'font-medium text-amber-800'
                            : 'text-slate-600'
                        }
                      >
                        {visibilityLabelRu(activePage.visibility)}
                      </span>
                    </>
                  ) : null}
                </div>

                {/* Underline sub-tabs — hide Editor from read-only roles */}
                <div className="flex max-w-full shrink-0 flex-nowrap items-center gap-4 overflow-x-auto">
                  {([
                    { id: 'view', label: 'Чтение', fn: () => setSubTab('view') },
                    ...(canMutate
                      ? [{ id: 'edit' as SubTab, label: 'Редактор', fn: openEditor }]
                      : []),
                    { id: 'history', label: 'История', fn: handleOpenHistory },
                    { id: 'attachments', label: 'Картинки и файлы', fn: () => setSubTab('attachments') },
                    ...(role === 'admin'
                      ? [{ id: 'audit' as SubTab, label: 'Аудит', fn: handleOpenAudit }]
                      : []),
                  ] as { id: SubTab; label: string; fn: () => void }[]).map((t) => (
                    <button
                      key={t.id}
                      type="button"
                      onClick={t.fn}
                      className={`pb-1 text-xs whitespace-nowrap transition-colors ${
                        subTab === t.id
                          ? 'oplot-nav-active'
                          : 'border-b-2 border-transparent font-medium text-slate-500 hover:text-slate-900'
                      }`}
                    >
                      {t.label}
                    </button>
                  ))}
                </div>
              </div>
            </div>

            {subTab === 'view' ? (
              <div
                className={`grid grid-cols-1 gap-8 pt-4 ${
                  uiPrefs.showToc ? 'xl:grid-cols-[minmax(0,1fr)_228px]' : ''
                }`}
              >
                <article className="oplot-article-body min-w-0 space-y-4">
                  {parsed.neutralizedThreats.length > 0 ? (
                    <div className="rounded-lg border border-slate-200 bg-slate-50 px-3.5 py-2 text-xs text-slate-700">
                      <span className="font-semibold text-slate-900">Санитайзер:</span>{' '}
                      {parsed.neutralizedThreats.join('; ')}.
                    </div>
                  ) : null}

                  <SafeMarkdownView
                    blocks={parsed.blocks}
                    existingSlugs={existingSlugs}
                    allExistingSlugs={allExistingSlugs}
                    onNavigateSlug={handleNavigateSlug}
                    onRestrictedSlugClick={() => onOpenAuth()}
                  />

                  {canMutate ? (
                    <div className="mt-8 flex flex-wrap items-center justify-between gap-3 border-t border-slate-200 pt-5">
                      <span className="font-mono text-xs text-slate-400">
                        slug: {activePage.slug}
                      </span>
                      <div className="flex flex-wrap items-center gap-2">
                        <button
                          type="button"
                          onClick={() => onOpenTransfer(activePage)}
                          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium whitespace-nowrap text-slate-800 hover:bg-slate-50"
                        >
                          <ArrowLeftRight className="h-3.5 w-3.5 opacity-75" />
                          Перенести
                        </button>
                        <button
                          type="button"
                          onClick={handleDelete}
                          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium whitespace-nowrap text-red-700 hover:bg-red-50"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                          Удалить статью
                        </button>
                      </div>
                    </div>
                  ) : null}
                </article>

                {uiPrefs.showToc ? (
                  <aside className="space-y-5 border-t border-slate-200 pt-5 xl:border-t-0 xl:border-l xl:pt-0 xl:pl-5">
                    <div>
                      <div className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                        Оглавление
                      </div>
                      {parsed.toc.length === 0 ? (
                        <div className="text-xs text-slate-400">Нет заголовков</div>
                      ) : (
                        <ul className="space-y-1.5 text-xs">
                          {parsed.toc.map((item) => (
                            <li
                              key={item.id}
                              style={{ paddingLeft: `${(item.level - 1) * 10}px` }}
                            >
                              <a
                                href={`#${item.id}`}
                                className="text-slate-600 hover:text-slate-900"
                              >
                                {item.text}
                              </a>
                            </li>
                          ))}
                        </ul>
                      )}
                    </div>

                    <div className="border-t border-slate-200 pt-4">
                      <div className="mb-2 flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                        <Link2 className="h-3.5 w-3.5" />
                        Обратные ссылки ({backlinks.length})
                      </div>
                      {backlinks.length === 0 ? (
                        <div className="text-xs text-slate-400">Нет входящих ссылок</div>
                      ) : (
                        <ul className="space-y-1.5 text-xs">
                          {backlinks.map((b) => (
                            <li key={b.id}>
                              <button
                                type="button"
                                onClick={() => onSelectPage(b.id)}
                                className="oplot-inline-link inline-flex items-center gap-1 text-left hover:underline"
                              >
                                <ArrowRight className="h-3 w-3 shrink-0" />
                                {b.title}
                              </button>
                            </li>
                          ))}
                        </ul>
                      )}
                    </div>

                    {brokenLinks.length > 0 ? (
                      <div className="border-t border-slate-200 pt-4">
                        <div className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-red-700">
                          Несозданные ссылки ({brokenLinks.length})
                        </div>
                        <ul className="space-y-1 text-xs">
                          {brokenLinks.map((slug) => (
                            <li key={slug} className="font-mono text-red-700">
                              [[{slug}]]
                            </li>
                          ))}
                        </ul>
                      </div>
                    ) : null}
                  </aside>
                ) : null}
              </div>
            ) : null}

            {subTab === 'edit' && canMutate ? (
              <form onSubmit={handleSaveEdit} className="space-y-4 py-5">
                <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-200 bg-slate-50 px-4 py-2 text-xs text-slate-700">
                  <div className="flex flex-wrap items-center gap-3">
                    <span>
                      Версия: <strong className="font-mono">v{expectedVersion}</strong>
                    </span>
                    <span className="text-slate-300">·</span>
                    <span>
                      Актуальная: <strong className="font-mono">v{activePage.version + remoteVersionOffset}</strong>
                    </span>
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <label className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-slate-300 bg-white px-2.5 py-1 font-medium text-slate-800 hover:bg-slate-100 whitespace-nowrap">
                      <ImagePlus className="h-3.5 w-3.5" />
                      {uploadingImage ? 'Загрузка…' : 'Вставить картинку'}
                      <input
                        type="file"
                        accept="image/png,image/jpeg,image/webp,image/gif"
                        disabled={uploadingImage}
                        onChange={(e) => void handleVerifiedImageUpload(e, true)}
                        className="sr-only"
                      />
                    </label>
                    <button
                      type="button"
                      onClick={() => setRemoteVersionOffset((v) => v + 1)}
                      className="rounded-md border border-amber-300 bg-amber-50 px-2.5 py-1 font-medium text-amber-900 hover:bg-amber-100 whitespace-nowrap"
                    >
                      Тест конфликта
                    </button>
                    {remoteVersionOffset > 0 ? (
                      <button
                        type="button"
                        onClick={() => {
                          setExpectedVersion(activePage.version + remoteVersionOffset);
                          setBanner(null);
                        }}
                        className="rounded-md border border-slate-300 bg-white px-2.5 py-1 font-medium text-slate-700"
                      >
                        Принять актуальную
                      </button>
                    ) : null}
                  </div>
                </div>
                <div className="grid grid-cols-1 gap-3 md:grid-cols-4">
                  <input
                    value={draftTitle}
                    onChange={(e) => setDraftTitle(e.target.value)}
                    aria-label="Заголовок"
                    className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm md:col-span-2"
                  />
                  <select
                    value={draftSection}
                    onChange={(e) => setDraftSection(e.target.value)}
                    aria-label="Раздел"
                    className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm"
                  >
                    {sectionList.map((s) => (
                      <option key={s.slug} value={s.slug}>
                        {s.title}
                      </option>
                    ))}
                  </select>
                  <select
                    value={draftVisibility}
                    onChange={(e) => setDraftVisibility(e.target.value as PageVisibility)}
                    aria-label="Видимость"
                    className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm"
                  >
                    <option value="public">Публичная</option>
                    <option value="internal">Внутренняя</option>
                    <option value="restricted">Ограниченная</option>
                  </select>
                </div>
                <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                  <textarea
                    rows={15}
                    value={draftBody}
                    onChange={(e) => setDraftBody(e.target.value)}
                    aria-label="Текст Markdown"
                    className="w-full rounded-lg border border-slate-300 bg-white p-3 font-mono text-[13px] leading-relaxed"
                  />
                  <div className="thin-scroll h-[340px] overflow-y-auto rounded-lg border border-slate-200 bg-white p-4">
                    <SafeMarkdownView
                      blocks={draftPreview.blocks}
                      existingSlugs={existingSlugs}
                      allExistingSlugs={allExistingSlugs}
                      onNavigateSlug={handleNavigateSlug}
                      onRestrictedSlugClick={() => onOpenAuth()}
                    />
                  </div>
                </div>
                <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                  <input
                    value={draftTags}
                    onChange={(e) => setDraftTags(e.target.value)}
                    placeholder="Теги через запятую"
                    aria-label="Теги"
                    className="rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs"
                  />
                  <input
                    value={draftSummary}
                    onChange={(e) => setDraftSummary(e.target.value)}
                    placeholder="Комментарий к правке"
                    aria-label="Комментарий к ревизии"
                    className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs"
                  />
                </div>
                <div className="flex justify-end gap-2 border-t border-slate-200 pt-4">
                  <button
                    type="button"
                    onClick={() => setSubTab('view')}
                    className="rounded-lg border border-slate-300 bg-white px-4 py-2 text-xs font-medium text-slate-700"
                  >
                    Отмена
                  </button>
                  <button
                    type="submit"
                    className="oplot-accent-btn rounded-lg px-4 py-2 text-xs font-medium"
                  >
                    Сохранить версию
                  </button>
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
                mediaItems={pageMedia}
                canMutate={canMutate}
                uploadingImage={uploadingImage}
                inspectResult={inspectResult}
                inspectedName={inspectedName}
                onImageUpload={(e) => void handleVerifiedImageUpload(e, false)}
                onInsertImageMarkdown={handleInsertMediaIntoEditor}
                onDeleteMedia={(id) => void onDeleteMedia(id)}
                onRunSample={runSampleMagicCheck}
              />
            ) : null}

            {subTab === 'audit' ? (
              <div className="py-5">
                {role === 'guest' || !checkPermission(role, 'audit.read') ? (
                  <div className="rounded-lg border border-red-200 bg-red-50 p-4 text-sm text-red-900">
                    Доступ к журналу аудита разрешён только администратору.
                  </div>
                ) : (
                  <AuditSiemPanel
                    auditLogs={auditLogs}
                    contentChanges={contentChanges}
                    siemFormat={siemFormat}
                    onExportLogged={(format, count) =>
                      onRecordAudit({
                        actor: role,
                        role: auditRole,
                        action: 'audit.export',
                        entityType: 'audit_logs',
                        entityId: format,
                        outcome: 'ok',
                        detail: `Экспортировано ${count} записей (${format === 'cef' ? 'CEF' : 'ECS 8.11'}).`,
                      })
                    }
                    onVerifyLogged={(intact, checkedCount) =>
                      onRecordAudit({
                        actor: role,
                        role: auditRole,
                        action: 'audit.verify',
                        entityType: 'audit_logs',
                        entityId: 'gost_streebog512_chain',
                        outcome: intact ? 'ok' : 'conflict',
                        detail: intact
                          ? `Цепочка ${GOST_HASH_SHORT_LABEL} цела (${checkedCount} записей).`
                          : `Нарушение целостности ${GOST_HASH_SHORT_LABEL}!`,
                      })
                    }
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
