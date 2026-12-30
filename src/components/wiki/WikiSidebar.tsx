import React, { useMemo, useState } from 'react';
import {
  ArrowDown,
  ArrowUp,
  ChevronDown,
  ChevronRight,
  FilePlus2,
  FolderOpen,
  Home,
  Search,
} from 'lucide-react';
import { canAccessRedisControl } from '../../utils/authGate';
import {
  type EffectiveViewerRole,
  type GuestVisibility,
  type WikiPage,
  type WikiSection,
} from '../../utils/wikiLogic';

interface WikiSidebarProps {
  compact: boolean;
  searchQuery: string;
  sectionFilter: string;
  tagFilter: string;
  sections: WikiSection[];
  allTags: string[];
  role: EffectiveViewerRole;
  guestVisibility: GuestVisibility;
  redisOnline: boolean;
  isGuestBlocked: boolean;
  canMutate: boolean;
  filteredPages: WikiPage[];
  recentPages: WikiPage[];
  popularPages: WikiPage[];
  activePageId?: string;
  startPageId?: string | null;
  onSearchChange: (val: string) => void;
  onSectionChange: (val: string) => void;
  onTagChange: (val: string) => void;
  onToggleRedis: () => void;
  onOpenNewPage: () => void;
  onSelectPage: (pageId: string) => void;
  onMovePage?: (pageId: string, direction: 'up' | 'down') => void;
}

function highlightMatch(text: string, query: string): React.ReactNode {
  const q = query.trim();
  if (!q) return text;
  const escaped = q.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const parts = text.split(new RegExp(`(${escaped})`, 'gi'));
  return parts.map((part, idx) =>
    part.toLowerCase() === q.toLowerCase() ? (
      <mark key={idx} className="rounded bg-amber-100 px-0.5 text-slate-900">
        {part}
      </mark>
    ) : (
      <React.Fragment key={idx}>{part}</React.Fragment>
    )
  );
}

export function WikiSidebar({
  compact,
  searchQuery,
  sectionFilter,
  tagFilter,
  sections,
  allTags,
  role,
  guestVisibility,
  redisOnline,
  isGuestBlocked,
  canMutate,
  filteredPages,
  recentPages,
  popularPages,
  activePageId,
  startPageId,
  onSearchChange,
  onSectionChange,
  onTagChange,
  onToggleRedis,
  onOpenNewPage,
  onSelectPage,
  onMovePage,
}: WikiSidebarProps) {
  const [collapsed, setCollapsed] = useState<Record<string, boolean>>({});
  const isAdmin = canAccessRedisControl(role);
  const hasFilters = Boolean(searchQuery.trim() || sectionFilter !== 'all' || tagFilter !== 'all');
  const canReorder = isAdmin && Boolean(onMovePage) && !hasFilters;

  const groupedSections = useMemo(() => {
    const bySlug = new Map<string, WikiPage[]>();
    for (const p of filteredPages) {
      const list = bySlug.get(p.section) ?? [];
      list.push(p);
      bySlug.set(p.section, list);
    }

    const result: { section: WikiSection; pages: WikiPage[] }[] = [];
    for (const sec of sections) {
      const list = bySlug.get(sec.slug) ?? [];
      if (list.length > 0 || (canMutate && !hasFilters)) {
        result.push({ section: sec, pages: list });
      }
      bySlug.delete(sec.slug);
    }
    for (const [slug, list] of bySlug.entries()) {
      result.push({
        section: {
          slug,
          title: slug.charAt(0).toUpperCase() + slug.slice(1).replace(/-/g, ' '),
          description: '',
          order: 999,
        },
        pages: list,
      });
    }
    return result;
  }, [sections, filteredPages, canMutate, hasFilters]);

  const toggleGroup = (slug: string) => {
    setCollapsed((prev) => ({ ...prev, [slug]: !prev[slug] }));
  };

  return (
    <aside
      className={`w-full shrink-0 space-y-5 lg:border-r lg:border-slate-200 lg:pr-6 ${
        compact ? 'lg:w-[236px]' : 'lg:w-[276px]'
      }`}
    >
      <div className="space-y-2">
        <div className="relative">
          <Search className="pointer-events-none absolute top-2.5 left-3 h-4 w-4 text-slate-400" />
          <input
            type="search"
            value={searchQuery}
            onChange={(e) => onSearchChange(e.target.value)}
            placeholder="Поиск по статьям"
            aria-label="Поиск по статьям"
            className="w-full rounded-lg border border-slate-200 bg-white py-2 pr-3 pl-9 text-sm text-slate-900 placeholder:text-slate-400 focus:border-slate-400 focus:outline-none"
          />
        </div>
        <div className="grid grid-cols-2 gap-2">
          <select
            value={sectionFilter}
            onChange={(e) => onSectionChange(e.target.value)}
            aria-label="Фильтр по разделу"
            className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs text-slate-700 focus:border-slate-400 focus:outline-none"
          >
            <option value="all">Все разделы</option>
            {sections.map((s) => (
              <option key={s.slug} value={s.slug}>
                {s.title}
              </option>
            ))}
          </select>
          <select
            value={tagFilter}
            onChange={(e) => onTagChange(e.target.value)}
            aria-label="Фильтр по тегу"
            className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs text-slate-700 focus:border-slate-400 focus:outline-none"
          >
            <option value="all">Все теги</option>
            {allTags.map((t) => (
              <option key={t} value={t}>
                #{t}
              </option>
            ))}
          </select>
        </div>
      </div>

      <nav aria-label="Разделы вики" className="space-y-3">
        <div className="flex items-center justify-between px-1">
          <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">
            Разделы ({filteredPages.length})
          </span>
          {canMutate ? (
            <button
              type="button"
              onClick={onOpenNewPage}
              title="Создать новую статью"
              className="oplot-inline-link inline-flex items-center gap-1 text-xs font-medium whitespace-nowrap hover:underline"
            >
              <FilePlus2 className="h-3.5 w-3.5" />
              Новая статья
            </button>
          ) : null}
        </div>

        {isGuestBlocked ? (
          <div className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-2.5 text-xs text-slate-600">
            Доступ к статьям открывается после входа в систему.
            {guestVisibility === 'closed' ? '' : null}
          </div>
        ) : groupedSections.length === 0 || (filteredPages.length === 0 && hasFilters) ? (
          <div className="space-y-2 rounded-lg border border-slate-200 bg-slate-50 px-3 py-3 text-xs text-slate-500">
            <div>Ничего не найдено.</div>
            {hasFilters ? (
              <button
                type="button"
                onClick={() => {
                  onSearchChange('');
                  onSectionChange('all');
                  onTagChange('all');
                }}
                className="oplot-inline-link font-medium hover:underline"
              >
                Сбросить фильтры
              </button>
            ) : null}
          </div>
        ) : (
          <div className="space-y-3">
            {groupedSections.map(({ section, pages: groupPages }) => {
              const isOpen = hasFilters || !collapsed[section.slug];
              return (
                <div key={section.slug} className="space-y-1">
                  <button
                    type="button"
                    onClick={() => toggleGroup(section.slug)}
                    className="flex w-full items-center justify-between gap-2 rounded-md px-1.5 py-1 text-left transition-colors hover:bg-slate-100"
                  >
                    <span className="flex min-w-0 items-center gap-1.5">
                      {isOpen ? (
                        <ChevronDown className="h-3.5 w-3.5 shrink-0 text-slate-400" />
                      ) : (
                        <ChevronRight className="h-3.5 w-3.5 shrink-0 text-slate-400" />
                      )}
                      <FolderOpen className="h-3.5 w-3.5 shrink-0 text-slate-400" />
                      <span className="truncate text-[12px] font-semibold text-slate-700">
                        {section.title}
                      </span>
                    </span>
                    <span className="shrink-0 font-mono text-[10.5px] tabular-nums text-slate-400">
                      {groupPages.length}
                    </span>
                  </button>

                  {isOpen ? (
                    groupPages.length === 0 ? (
                      <div className="py-1 pl-7 text-[11px] text-slate-400">
                        Пока нет статей
                      </div>
                    ) : (
                      <ul className="space-y-0.5 pl-2">
                        {groupPages.map((p) => {
                          const globalIdx = filteredPages.findIndex((x) => x.id === p.id);
                          const isSelected = activePageId === p.id;
                          const isStart = startPageId === p.id;
                          return (
                            <li key={p.id} className="group flex items-center gap-1">
                              <button
                                type="button"
                                onClick={() => onSelectPage(p.id)}
                                className={`min-w-0 flex-1 rounded-md px-2.5 py-1.5 text-left transition-colors ${
                                  p.parentId !== null ? 'pl-5' : ''
                                } ${
                                  isSelected
                                    ? 'oplot-sidebar-active'
                                    : 'text-slate-700 hover:bg-slate-100'
                                }`}
                              >
                                <div className="flex items-center gap-1.5">
                                  {isStart ? (
                                    <Home
                                      className="h-3 w-3 shrink-0 opacity-70"
                                      aria-label="Стартовая статья"
                                    />
                                  ) : null}
                                  <span className="truncate text-[13px]">
                                    {highlightMatch(p.title, searchQuery)}
                                  </span>
                                </div>
                              </button>
                              {canReorder && onMovePage ? (
                                <div className="flex shrink-0 flex-col opacity-0 transition-opacity group-hover:opacity-100 focus-within:opacity-100">
                                  <button
                                    type="button"
                                    disabled={globalIdx <= 0}
                                    onClick={() => onMovePage(p.id, 'up')}
                                    aria-label={`Выше: ${p.title}`}
                                    className="rounded p-0.5 text-slate-400 hover:bg-slate-100 hover:text-slate-800 disabled:opacity-25"
                                  >
                                    <ArrowUp className="h-3 w-3" />
                                  </button>
                                  <button
                                    type="button"
                                    disabled={globalIdx >= filteredPages.length - 1}
                                    onClick={() => onMovePage(p.id, 'down')}
                                    aria-label={`Ниже: ${p.title}`}
                                    className="rounded p-0.5 text-slate-400 hover:bg-slate-100 hover:text-slate-800 disabled:opacity-25"
                                  >
                                    <ArrowDown className="h-3 w-3" />
                                  </button>
                                </div>
                              ) : null}
                            </li>
                          );
                        })}
                      </ul>
                    )
                  ) : null}
                </div>
              );
            })}
          </div>
        )}
      </nav>

      {!isGuestBlocked ? (
        <div className="space-y-4 border-t border-slate-200 pt-4">
          <div>
            <div className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
              Обновлённые
            </div>
            <ul className="space-y-0.5 text-xs">
              {recentPages.map((p) => (
                <li key={p.id}>
                  <button
                    type="button"
                    onClick={() => onSelectPage(p.id)}
                    className="flex w-full items-center justify-between gap-2 rounded py-1 text-left text-slate-600 hover:text-slate-900"
                  >
                    <span className="truncate">{p.title}</span>
                    {canMutate ? (
                      <span className="shrink-0 font-mono text-[10.5px] tabular-nums text-slate-400">
                        v{p.version}
                      </span>
                    ) : null}
                  </button>
                </li>
              ))}
            </ul>
          </div>
          <div>
            <div className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
              Популярные
            </div>
            <ul className="space-y-0.5 text-xs">
              {popularPages.map((p) => (
                <li key={p.id}>
                  <button
                    type="button"
                    onClick={() => onSelectPage(p.id)}
                    className="flex w-full items-center justify-between gap-2 rounded py-1 text-left text-slate-600 hover:text-slate-900"
                  >
                    <span className="truncate">{p.title}</span>
                    <span className="shrink-0 font-mono text-[10.5px] tabular-nums text-slate-400">
                      {p.viewCount}
                    </span>
                  </button>
                </li>
              ))}
            </ul>
          </div>
        </div>
      ) : null}

      {isAdmin ? (
        <div className="flex items-center justify-between border-t border-slate-200 pt-4 text-xs">
          <div>
            <div className="font-medium text-slate-700">Кэш Redis</div>
            <div className="font-mono text-[10.5px] text-slate-500">
              {redisOnline ? 'Включён' : 'Обход'}
            </div>
          </div>
          <button
            type="button"
            onClick={onToggleRedis}
            className={`rounded-md border px-2.5 py-1 font-medium whitespace-nowrap transition-colors ${
              redisOnline
                ? 'border-slate-300 bg-white text-slate-700 hover:bg-slate-50'
                : 'border-amber-300 bg-amber-50 text-amber-900 hover:bg-amber-100'
            }`}
          >
            {redisOnline ? 'Откл.' : 'Вкл.'}
          </button>
        </div>
      ) : null}
    </aside>
  );
}
