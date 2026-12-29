import React from 'react';
import { FilePlus2, Lock, LogIn, LogOut, Search } from 'lucide-react';
import {
  canAccessRedisControl,
  roleDisplayLabelRu,
} from '../../utils/authGate';
import {
  type EffectiveViewerRole,
  type GuestVisibility,
  type WikiPage,
} from '../../utils/wikiLogic';

interface WikiSidebarProps {
  compact: boolean;
  searchQuery: string;
  sectionFilter: string;
  tagFilter: string;
  sections: string[];
  allTags: string[];
  role: EffectiveViewerRole;
  displayName: string;
  guestVisibility: GuestVisibility;
  redisOnline: boolean;
  isGuestBlocked: boolean;
  canMutate: boolean;
  filteredPages: WikiPage[];
  recentPages: WikiPage[];
  popularPages: WikiPage[];
  activePageId?: string;
  onSearchChange: (val: string) => void;
  onSectionChange: (val: string) => void;
  onTagChange: (val: string) => void;
  onOpenAuth: () => void;
  onLogout: () => void;
  onToggleRedis: () => void;
  onOpenNewPage: () => void;
  onSelectPage: (pageId: string) => void;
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
  displayName,
  guestVisibility,
  redisOnline,
  isGuestBlocked,
  canMutate,
  filteredPages,
  recentPages,
  popularPages,
  activePageId,
  onSearchChange,
  onSectionChange,
  onTagChange,
  onOpenAuth,
  onLogout,
  onToggleRedis,
  onOpenNewPage,
  onSelectPage,
}: WikiSidebarProps) {
  const isAdmin = canAccessRedisControl(role);

  return (
    <aside className={`w-full shrink-0 space-y-5 ${compact ? 'lg:w-[228px]' : 'lg:w-[272px]'}`}>
      <div className="space-y-2.5">
        <div className="relative">
          <Search className="pointer-events-none absolute top-2.5 left-3 h-4 w-4 text-slate-400" />
          <input
            type="search"
            value={searchQuery}
            onChange={(e) => onSearchChange(e.target.value)}
            placeholder="Поиск (PG FTS)"
            aria-label="Полнотекстовый поиск по статьям"
            className="w-full rounded-lg border border-slate-200 bg-white py-2 pr-3 pl-9 text-sm text-slate-900 placeholder:text-slate-400 focus:border-blue-600 focus:outline-none"
          />
        </div>
        <div className="grid grid-cols-2 gap-2">
          <select
            value={sectionFilter}
            onChange={(e) => onSectionChange(e.target.value)}
            aria-label="Фильтр по разделу"
            className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs text-slate-700 focus:border-blue-600 focus:outline-none"
          >
            <option value="all">Все разделы</option>
            {sections.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
          <select
            value={tagFilter}
            onChange={(e) => onTagChange(e.target.value)}
            aria-label="Фильтр по тегу"
            className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs text-slate-700 focus:border-blue-600 focus:outline-none"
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

      <div className="space-y-3 rounded-lg border border-slate-200 bg-white p-3.5">
        <div className="flex items-center justify-between gap-2">
          <div className="min-w-0">
            <div className="truncate text-xs font-semibold text-slate-900">{displayName}</div>
            <div className="text-[11px] text-slate-500">
              {roleDisplayLabelRu(role)}
              {role === 'guest' && guestVisibility === 'closed' ? ' · 401' : ''}
            </div>
          </div>
          {role === 'guest' ? (
            <button
              type="button"
              onClick={onOpenAuth}
              className="inline-flex shrink-0 items-center gap-1 rounded-md border border-slate-200 bg-slate-50 px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-100"
            >
              <LogIn className="h-3.5 w-3.5" />
              Войти
            </button>
          ) : (
            <button
              type="button"
              onClick={onLogout}
              className="inline-flex shrink-0 items-center gap-1 rounded-md border border-slate-200 bg-slate-50 px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-100"
            >
              <LogOut className="h-3.5 w-3.5" />
              Выйти
            </button>
          )}
        </div>
        {isAdmin ? (
          <div className="flex items-center justify-between border-t border-slate-100 pt-2.5">
            <div>
              <div className="text-xs font-medium text-slate-700">Состояние Redis</div>
              <div className="font-mono text-[11px] text-slate-500">
                {redisOnline ? 'X-Cache: HIT' : 'X-Cache: BYPASS (PG)'}
              </div>
            </div>
            <button
              type="button"
              onClick={onToggleRedis}
              className={`rounded-md border px-2.5 py-1 text-xs font-medium whitespace-nowrap transition-colors ${
                redisOnline
                  ? 'border-slate-200 bg-slate-50 text-slate-700 hover:bg-slate-100'
                  : 'border-amber-300 bg-amber-50 text-amber-900 hover:bg-amber-100'
              }`}
            >
              {redisOnline ? 'Отключить' : 'Включить'}
            </button>
          </div>
        ) : null}
      </div>

      <nav aria-label="Разделы вики" className="space-y-2">
        <div className="flex items-center justify-between px-1">
          <span className="text-xs font-semibold text-slate-700">
            Статьи ({filteredPages.length})
          </span>
          {canMutate ? (
            <button
              type="button"
              onClick={onOpenNewPage}
              title="Создать новую статью"
              className="inline-flex items-center gap-1 text-xs font-medium whitespace-nowrap text-blue-700 hover:text-blue-900"
            >
              <FilePlus2 className="h-3.5 w-3.5" />
              Создать
            </button>
          ) : role !== 'guest' ? (
            <span className="inline-flex items-center gap-1 text-[11px] text-slate-400">
              <Lock className="h-3 w-3" />
              Чтение
            </span>
          ) : null}
        </div>
        {isGuestBlocked ? (
          <div className="rounded-lg border border-slate-200 bg-white p-3.5 text-xs text-slate-500">
            Доступ для неавторизованных гостей закрыт политикой{' '}
            <code className="font-mono">guest_visibility = closed</code>.
          </div>
        ) : filteredPages.length === 0 ? (
          <div className="rounded-lg border border-slate-200 bg-white p-3.5 text-xs text-slate-500">
            По запросу ничего не найдено. Сбросьте фильтры или создайте новую статью.
          </div>
        ) : (
          <ul className="space-y-1">
            {filteredPages.map((p) => {
              const isSelected = activePageId === p.id;
              return (
                <li key={p.id}>
                  <button
                    type="button"
                    onClick={() => onSelectPage(p.id)}
                    className={`w-full rounded-lg px-2.5 py-2 text-left transition-colors ${
                      p.parentId !== null ? 'pl-6' : ''
                    } ${
                      isSelected ? 'bg-blue-50 text-blue-900 font-medium' : 'text-slate-700 hover:bg-slate-100'
                    }`}
                  >
                    <div className="truncate text-sm">{highlightMatch(p.title, searchQuery)}</div>
                    <div className="truncate font-mono text-[11px] text-slate-400">{p.slug}</div>
                  </button>
                </li>
              );
            })}
          </ul>
        )}
      </nav>

      {!isGuestBlocked ? (
        <div className="space-y-4 border-t border-slate-200 pt-4">
          <div>
            <div className="mb-1.5 flex items-center justify-between text-xs text-slate-500">
              <span className="font-medium text-slate-700">Недавно изменённые</span>
              <span className="font-mono text-[11px]">{redisOnline ? 'Redis' : 'PG'}</span>
            </div>
            <ul className="space-y-1 text-xs">
              {recentPages.map((p) => (
                <li key={p.id}>
                  <button
                    type="button"
                    onClick={() => onSelectPage(p.id)}
                    className="flex w-full items-center justify-between gap-2 rounded py-1 text-left text-slate-600 hover:text-blue-700"
                  >
                    <span className="truncate">{p.title}</span>
                    <span className="shrink-0 font-mono text-[11px] tabular-nums text-slate-400">
                      v{p.version}
                    </span>
                  </button>
                </li>
              ))}
            </ul>
          </div>
          <div>
            <div className="mb-1.5 flex items-center justify-between text-xs text-slate-500">
              <span className="font-medium text-slate-700">Популярные</span>
              <span className="font-mono text-[11px]">{redisOnline ? 'Redis' : 'PG'}</span>
            </div>
            <ul className="space-y-1 text-xs">
              {popularPages.map((p) => (
                <li key={p.id}>
                  <button
                    type="button"
                    onClick={() => onSelectPage(p.id)}
                    className="flex w-full items-center justify-between gap-2 rounded py-1 text-left text-slate-600 hover:text-blue-700"
                  >
                    <span className="truncate">{p.title}</span>
                    <span className="shrink-0 font-mono text-[11px] tabular-nums text-slate-400">
                      {p.viewCount}
                    </span>
                  </button>
                </li>
              ))}
            </ul>
          </div>
        </div>
      ) : null}
    </aside>
  );
}
