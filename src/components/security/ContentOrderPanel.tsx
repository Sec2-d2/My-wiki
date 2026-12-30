import { useState } from 'react';
import { ArrowDown, ArrowUp, FolderPlus, Home, Pencil, Trash2, Check, X } from 'lucide-react';
import { sortPagesByOrder } from '../../utils/edgeSecurity';
import { slugifyRussianTitle } from '../../utils/mediaValidation';
import {
  type PageVisibility,
  type WikiPage,
  type WikiSection,
  visibilityLabelRu,
} from '../../utils/wikiLogic';

interface ContentOrderPanelProps {
  pages: WikiPage[];
  sections: WikiSection[];
  pageOrder: string[];
  startPageId: string | null;
  onSetStartPage: (pageId: string) => void;
  onMovePage: (pageId: string, direction: 'up' | 'down') => void;
  onUpdateVisibility: (pageId: string, visibility: PageVisibility) => void;
  onCreateSection: (input: {
    slug: string;
    title: string;
    description?: string;
  }) => Promise<{ ok: true } | { ok: false; error: string }>;
  onUpdateSection: (
    slug: string,
    patch: { title?: string; description?: string }
  ) => Promise<{ ok: true } | { ok: false; error: string }>;
  onReorderSections: (order: string[]) => Promise<{ ok: true } | { ok: false; error: string }>;
  onDeleteSection: (
    slug: string,
    moveToSection?: string
  ) => Promise<{ ok: true } | { ok: false; error: string }>;
}

export function ContentOrderPanel({
  pages,
  sections,
  pageOrder,
  startPageId,
  onSetStartPage,
  onMovePage,
  onUpdateVisibility,
  onCreateSection,
  onUpdateSection,
  onReorderSections,
  onDeleteSection,
}: ContentOrderPanelProps) {
  const [newSectionTitle, setNewSectionTitle] = useState('');
  const [newSectionSlug, setNewSectionSlug] = useState('');
  const [slugTouched, setSlugTouched] = useState(false);
  const [newSectionDesc, setNewSectionDesc] = useState('');
  const [editingSlug, setEditingSlug] = useState<string | null>(null);
  const [editTitle, setEditTitle] = useState('');
  const [editDesc, setEditDesc] = useState('');
  const [deletingSlug, setDeletingSlug] = useState<string | null>(null);
  const [moveTargetSlug, setMoveTargetSlug] = useState('');
  const [sectionFeedback, setSectionFeedback] = useState<{ kind: 'ok' | 'error'; text: string } | null>(
    null
  );

  const activePages = pages.filter((p) => p.deletedAt === null);
  const orderedPages = sortPagesByOrder(activePages, pageOrder);
  const startPage = orderedPages.find((p) => p.id === startPageId) ?? orderedPages[0];
  const startIsPublic = startPage?.visibility === 'public';

  const orderedSections = [...sections].sort((a, b) => a.order - b.order);
  const sectionBySlug = new Map(orderedSections.map((s) => [s.slug, s]));
  const pageCountBySection = new Map<string, number>();
  for (const p of activePages) {
    pageCountBySection.set(p.section, (pageCountBySection.get(p.section) ?? 0) + 1);
  }

  const handleTitleChange = (value: string) => {
    setNewSectionTitle(value);
    if (!slugTouched) {
      setNewSectionSlug(slugifyRussianTitle(value));
    }
  };

  const handleAddSection = async (e: React.FormEvent) => {
    e.preventDefault();
    const title = newSectionTitle.trim();
    const slug = (newSectionSlug.trim() || slugifyRussianTitle(title)).toLowerCase();
    if (title.length < 2) {
      setSectionFeedback({ kind: 'error', text: 'Введите название раздела (минимум 2 символа).' });
      return;
    }
    if (!/^[a-z0-9][a-z0-9_-]{1,39}$/.test(slug)) {
      setSectionFeedback({
        kind: 'error',
        text: 'Код раздела (slug): 2–40 символов [a-z0-9_-], начинается с буквы или цифры.',
      });
      return;
    }
    const res = await onCreateSection({
      slug,
      title,
      description: newSectionDesc.trim() || undefined,
    });
    if (!res.ok) {
      setSectionFeedback({ kind: 'error', text: res.error });
      return;
    }
    setNewSectionTitle('');
    setNewSectionSlug('');
    setNewSectionDesc('');
    setSlugTouched(false);
    setSectionFeedback({ kind: 'ok', text: `Создан раздел «${title}».` });
  };

  const startEdit = (sec: WikiSection) => {
    setEditingSlug(sec.slug);
    setEditTitle(sec.title);
    setEditDesc(sec.description ?? '');
    setSectionFeedback(null);
  };

  const saveEdit = async () => {
    if (!editingSlug) return;
    const title = editTitle.trim();
    if (title.length < 2) {
      setSectionFeedback({ kind: 'error', text: 'Название раздела должно содержать минимум 2 символа.' });
      return;
    }
    const res = await onUpdateSection(editingSlug, {
      title,
      description: editDesc.trim(),
    });
    if (!res.ok) {
      setSectionFeedback({ kind: 'error', text: res.error });
      return;
    }
    setEditingSlug(null);
    setSectionFeedback({ kind: 'ok', text: `Раздел «${title}» обновлён.` });
  };

  const moveSection = async (slug: string, direction: 'up' | 'down') => {
    const order = orderedSections.map((s) => s.slug);
    const idx = order.indexOf(slug);
    if (idx === -1) return;
    const targetIdx = direction === 'up' ? idx - 1 : idx + 1;
    if (targetIdx < 0 || targetIdx >= order.length) return;
    [order[idx], order[targetIdx]] = [order[targetIdx], order[idx]];
    const res = await onReorderSections(order);
    if (!res.ok) {
      setSectionFeedback({ kind: 'error', text: res.error });
    }
  };

  const beginDelete = (slug: string) => {
    const fallback = orderedSections.find((s) => s.slug !== slug)?.slug ?? '';
    setDeletingSlug(slug);
    setMoveTargetSlug(fallback);
    setSectionFeedback(null);
  };

  const confirmDelete = async (slug: string) => {
    const count = pageCountBySection.get(slug) ?? 0;
    const res = await onDeleteSection(slug, count > 0 ? moveTargetSlug : undefined);
    if (!res.ok) {
      setSectionFeedback({ kind: 'error', text: res.error });
      return;
    }
    setDeletingSlug(null);
    setSectionFeedback({
      kind: 'ok',
      text:
        count > 0
          ? `Раздел удалён. Статьи (${count}) перенесены в выбранный раздел.`
          : 'Пустой раздел удалён.',
    });
  };

  return (
    <section className="space-y-8 border-b border-slate-200 pb-8">
      {/* Start page & article order */}
      <div className="space-y-4">
        <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-end">
          <div>
            <h2 className="text-lg font-semibold tracking-tight text-slate-900">
              Стартовая статья и порядок публикаций
            </h2>
            <p className="mt-0.5 text-xs text-slate-500">
              Стартовую страницу можно также поменять в один клик прямо в шапке любой статьи.
            </p>
          </div>

          <label className="flex items-center gap-2 text-xs text-slate-700">
            <span className="shrink-0 font-medium">Стартовая:</span>
            <select
              value={startPage?.id ?? ''}
              onChange={(e) => onSetStartPage(e.target.value)}
              aria-label="Выбор стартовой статьи"
              className="max-w-[260px] rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900"
            >
              {orderedPages.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.title} ({visibilityLabelRu(p.visibility)})
                </option>
              ))}
            </select>
          </label>
        </div>

        {startPage && !startIsPublic ? (
          <div
            role="note"
            className="rounded-lg border border-amber-300 bg-amber-50/80 px-3.5 py-2.5 text-xs text-amber-950"
          >
            Выбранная стартовая статья «<strong>{startPage.title}</strong>» имеет доступ «
            {visibilityLabelRu(startPage.visibility)}». Неавторизованным гостям автоматически
            откроется первая статья с доступом «Публичная».
          </div>
        ) : null}

        <div className="overflow-x-auto rounded-xl border border-slate-200">
          <table className="w-full border-collapse text-left text-xs">
            <thead className="border-b border-slate-200 bg-slate-50/70 text-[11px] font-semibold uppercase tracking-wide text-slate-500">
              <tr>
                <th className="w-10 px-3 py-2.5">#</th>
                <th className="px-3 py-2.5">Статья</th>
                <th className="px-3 py-2.5 whitespace-nowrap">Доступ</th>
                <th className="px-3 py-2.5 whitespace-nowrap">Старт</th>
                <th className="px-3 py-2.5 text-right whitespace-nowrap">Порядок</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200/70">
              {orderedPages.map((p, idx) => {
                const isStart = startPage?.id === p.id;
                const secTitle = sectionBySlug.get(p.section)?.title ?? p.section;
                return (
                  <tr key={p.id} className="hover:bg-slate-50/70">
                    <td className="px-3 py-2.5 font-mono tabular-nums text-slate-400">
                      {idx + 1}
                    </td>
                    <td className="px-3 py-2.5">
                      <div className="font-medium text-slate-900">{p.title}</div>
                      <div className="text-[11px] text-slate-500">{secTitle}</div>
                    </td>
                    <td className="px-3 py-2.5 whitespace-nowrap">
                      <select
                        value={p.visibility}
                        onChange={(e) =>
                          onUpdateVisibility(p.id, e.target.value as PageVisibility)
                        }
                        aria-label={`Видимость статьи ${p.title}`}
                        className="rounded-lg border border-slate-200 bg-white px-2 py-1 text-xs text-slate-700"
                      >
                        <option value="public">Публичная</option>
                        <option value="internal">Внутренняя</option>
                        <option value="restricted">Ограниченная</option>
                      </select>
                    </td>
                    <td className="px-3 py-2.5 whitespace-nowrap">
                      {isStart ? (
                        <span className="inline-flex items-center gap-1 rounded-md border border-emerald-200 bg-emerald-50 px-2 py-0.5 text-[11px] font-semibold text-emerald-700">
                          <Home className="h-3 w-3" />
                          Стартовая
                        </span>
                      ) : (
                        <button
                          type="button"
                          onClick={() => onSetStartPage(p.id)}
                          className="rounded-md border border-slate-200 bg-white px-2 py-0.5 text-[11px] font-medium text-slate-700 hover:bg-slate-100"
                        >
                          Сделать стартовой
                        </button>
                      )}
                    </td>
                    <td className="px-3 py-2.5 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-1">
                        <button
                          type="button"
                          disabled={idx === 0}
                          onClick={() => onMovePage(p.id, 'up')}
                          aria-label={`Поднять статью «${p.title}» выше`}
                          className="rounded border border-slate-200 p-1 text-slate-700 hover:bg-slate-100 disabled:cursor-not-allowed disabled:opacity-35"
                        >
                          <ArrowUp className="h-3.5 w-3.5" />
                        </button>
                        <button
                          type="button"
                          disabled={idx === orderedPages.length - 1}
                          onClick={() => onMovePage(p.id, 'down')}
                          aria-label={`Опустить статью «${p.title}» ниже`}
                          className="rounded border border-slate-200 p-1 text-slate-700 hover:bg-slate-100 disabled:cursor-not-allowed disabled:opacity-35"
                        >
                          <ArrowDown className="h-3.5 w-3.5" />
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      {/* Sections management */}
      <div className="space-y-4">
        <div>
          <h3 className="text-base font-semibold tracking-tight text-slate-900">
            Разделы базы знаний
          </h3>
          <p className="mt-0.5 text-xs text-slate-500">
            Статьи в боковом меню автоматически группируются по этим разделам в заданном порядке.
          </p>
        </div>

        {sectionFeedback ? (
          <div
            role="status"
            className={`rounded-lg border px-3.5 py-2 text-xs ${
              sectionFeedback.kind === 'ok'
                ? 'border-emerald-300 bg-emerald-50 text-emerald-950'
                : 'border-red-300 bg-red-50 text-red-900'
            }`}
          >
            {sectionFeedback.text}
          </div>
        ) : null}

        <div className="overflow-x-auto rounded-xl border border-slate-200">
          <table className="w-full border-collapse text-left text-xs">
            <thead className="border-b border-slate-200 bg-slate-50/70 text-[11px] font-semibold uppercase tracking-wide text-slate-500">
              <tr>
                <th className="px-3 py-2.5">Название и описание</th>
                <th className="px-3 py-2.5 whitespace-nowrap">Код (slug)</th>
                <th className="px-3 py-2.5 text-right whitespace-nowrap">Статей</th>
                <th className="px-3 py-2.5 text-right whitespace-nowrap">Действия</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200/70">
              {orderedSections.map((sec, idx) => {
                const count = pageCountBySection.get(sec.slug) ?? 0;
                const isEditing = editingSlug === sec.slug;
                const isDeleting = deletingSlug === sec.slug;
                return (
                  <tr key={sec.slug} className="align-top hover:bg-slate-50/60">
                    <td className="px-3 py-2.5">
                      {isEditing ? (
                        <div className="space-y-1.5">
                          <input
                            value={editTitle}
                            onChange={(e) => setEditTitle(e.target.value)}
                            aria-label="Новое название раздела"
                            className="w-full rounded border border-slate-300 bg-white px-2 py-1 text-xs"
                          />
                          <input
                            value={editDesc}
                            onChange={(e) => setEditDesc(e.target.value)}
                            placeholder="Короткое описание (необязательно)"
                            aria-label="Новое описание раздела"
                            className="w-full rounded border border-slate-300 bg-white px-2 py-1 text-[11px]"
                          />
                        </div>
                      ) : (
                        <>
                          <div className="font-medium text-slate-900">{sec.title}</div>
                          {sec.description ? (
                            <div className="mt-0.5 text-[11px] text-slate-500">
                              {sec.description}
                            </div>
                          ) : null}
                        </>
                      )}
                      {isDeleting ? (
                        <div className="mt-2 flex flex-wrap items-center gap-2 rounded-lg border border-amber-200 bg-amber-50 p-2 text-[11px] text-amber-950">
                          {count > 0 ? (
                            <>
                              <span>Перенести статьи ({count}) в:</span>
                              <select
                                value={moveTargetSlug}
                                onChange={(e) => setMoveTargetSlug(e.target.value)}
                                className="rounded border border-amber-300 bg-white px-2 py-0.5 text-[11px]"
                              >
                                {orderedSections
                                  .filter((other) => other.slug !== sec.slug)
                                  .map((other) => (
                                    <option key={other.slug} value={other.slug}>
                                      {other.title}
                                    </option>
                                  ))}
                              </select>
                            </>
                          ) : (
                            <span>Удалить пустой раздел?</span>
                          )}
                          <button
                            type="button"
                            onClick={() => void confirmDelete(sec.slug)}
                            className="rounded border border-red-300 bg-red-600 px-2 py-0.5 font-medium text-white hover:bg-red-700"
                          >
                            Подтвердить
                          </button>
                          <button
                            type="button"
                            onClick={() => setDeletingSlug(null)}
                            className="rounded border border-slate-300 bg-white px-2 py-0.5 text-slate-700"
                          >
                            Отмена
                          </button>
                        </div>
                      ) : null}
                    </td>
                    <td className="px-3 py-2.5 font-mono text-[11px] text-slate-500 whitespace-nowrap">
                      {sec.slug}
                    </td>
                    <td className="px-3 py-2.5 text-right font-mono tabular-nums text-slate-600 whitespace-nowrap">
                      {count}
                    </td>
                    <td className="px-3 py-2.5 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-1">
                        {isEditing ? (
                          <>
                            <button
                              type="button"
                              onClick={() => void saveEdit()}
                              aria-label="Сохранить раздел"
                              className="rounded border border-emerald-300 bg-emerald-50 p-1 text-emerald-700 hover:bg-emerald-100"
                            >
                              <Check className="h-3.5 w-3.5" />
                            </button>
                            <button
                              type="button"
                              onClick={() => setEditingSlug(null)}
                              aria-label="Отменить редактирование"
                              className="rounded border border-slate-200 p-1 text-slate-600 hover:bg-slate-100"
                            >
                              <X className="h-3.5 w-3.5" />
                            </button>
                          </>
                        ) : (
                          <>
                            <button
                              type="button"
                              disabled={idx === 0}
                              onClick={() => void moveSection(sec.slug, 'up')}
                              aria-label={`Поднять раздел «${sec.title}» выше`}
                              className="rounded border border-slate-200 p-1 text-slate-700 hover:bg-slate-100 disabled:cursor-not-allowed disabled:opacity-35"
                            >
                              <ArrowUp className="h-3.5 w-3.5" />
                            </button>
                            <button
                              type="button"
                              disabled={idx === orderedSections.length - 1}
                              onClick={() => void moveSection(sec.slug, 'down')}
                              aria-label={`Опустить раздел «${sec.title}» ниже`}
                              className="rounded border border-slate-200 p-1 text-slate-700 hover:bg-slate-100 disabled:cursor-not-allowed disabled:opacity-35"
                            >
                              <ArrowDown className="h-3.5 w-3.5" />
                            </button>
                            <button
                              type="button"
                              onClick={() => startEdit(sec)}
                              aria-label={`Переименовать раздел «${sec.title}»`}
                              className="rounded border border-slate-200 p-1 text-slate-700 hover:bg-slate-100"
                            >
                              <Pencil className="h-3.5 w-3.5" />
                            </button>
                            <button
                              type="button"
                              disabled={orderedSections.length <= 1}
                              onClick={() => beginDelete(sec.slug)}
                              aria-label={`Удалить раздел «${sec.title}»`}
                              className="rounded border border-slate-200 p-1 text-slate-700 hover:bg-red-50 hover:text-red-700 disabled:cursor-not-allowed disabled:opacity-35"
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                            </button>
                          </>
                        )}
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>

        <form
          onSubmit={(e) => void handleAddSection(e)}
          className="grid grid-cols-1 gap-2.5 rounded-xl border border-slate-200 bg-slate-50/50 p-3.5 md:grid-cols-12"
        >
          <input
            value={newSectionTitle}
            onChange={(e) => handleTitleChange(e.target.value)}
            placeholder="Название нового раздела"
            aria-label="Название нового раздела"
            className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs md:col-span-4"
          />
          <input
            value={newSectionSlug}
            onChange={(e) => {
              setSlugTouched(true);
              setNewSectionSlug(e.target.value.toLowerCase().replace(/[^a-z0-9_-]/g, ''));
            }}
            placeholder="slug (авто)"
            aria-label="Код нового раздела"
            className="rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs md:col-span-2"
          />
          <input
            value={newSectionDesc}
            onChange={(e) => setNewSectionDesc(e.target.value)}
            placeholder="Описание раздела (необязательно)"
            aria-label="Описание нового раздела"
            className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs md:col-span-4"
          />
          <button
            type="submit"
            className="oplot-accent-btn inline-flex items-center justify-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-medium whitespace-nowrap md:col-span-2"
          >
            <FolderPlus className="h-3.5 w-3.5" />
            Создать
          </button>
        </form>
      </div>
    </section>
  );
}
