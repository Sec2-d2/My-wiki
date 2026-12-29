import { ArrowDown, ArrowUp, Home } from 'lucide-react';
import { sortPagesByOrder } from '../../utils/edgeSecurity';
import {
  type PageVisibility,
  type WikiPage,
  visibilityLabelRu,
} from '../../utils/wikiLogic';

interface ContentOrderPanelProps {
  pages: WikiPage[];
  pageOrder: string[];
  startPageId: string | null;
  onSetStartPage: (pageId: string) => void;
  onMovePage: (pageId: string, direction: 'up' | 'down') => void;
  onUpdateVisibility: (pageId: string, visibility: PageVisibility) => void;
}

export function ContentOrderPanel({
  pages,
  pageOrder,
  startPageId,
  onSetStartPage,
  onMovePage,
  onUpdateVisibility,
}: ContentOrderPanelProps) {
  const orderedPages = sortPagesByOrder(
    pages.filter((p) => p.deletedAt === null),
    pageOrder
  );
  const startPage = orderedPages.find((p) => p.id === startPageId) ?? orderedPages[0];
  const startIsPublic = startPage?.visibility === 'public';

  return (
    <section className="space-y-4 border-b border-slate-200 pb-8">
      <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-end">
        <div>
          <h2 className="text-lg font-semibold tracking-tight text-slate-900">
            Стартовая статья и порядок разделов
          </h2>
          <p className="mt-0.5 text-xs text-slate-500">
            Определяет первую страницу при открытии базы знаний и порядок статей в боковом меню.
          </p>
        </div>

        <label className="flex items-center gap-2 text-xs text-slate-700">
          <span className="shrink-0 font-medium">Стартовая:</span>
          <select
            value={startPage?.id ?? ''}
            onChange={(e) => onSetStartPage(e.target.value)}
            aria-label="Выбор стартовой статьи"
            className="max-w-[260px] rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900"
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
          className="border-l-2 border-amber-500 bg-amber-50/70 px-3.5 py-2 text-xs text-amber-950"
        >
          Выбранная стартовая статья «<strong>{startPage.title}</strong>» имеет доступ «
          {visibilityLabelRu(startPage.visibility)}». Неавторизованным гостям автоматически
          откроется первая статья с доступом «Публичная».
        </div>
      ) : null}

      <div className="overflow-x-auto border-y border-slate-200">
        <table className="w-full border-collapse text-left text-xs">
          <thead className="border-b border-slate-200 text-[11px] font-semibold uppercase tracking-wide text-slate-500">
            <tr>
              <th className="w-10 py-2.5 pr-2">#</th>
              <th className="py-2.5 pr-3">Статья</th>
              <th className="py-2.5 pr-3 whitespace-nowrap">Доступ</th>
              <th className="py-2.5 pr-3 whitespace-nowrap">Старт</th>
              <th className="py-2.5 text-right whitespace-nowrap">Порядок</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200/70">
            {orderedPages.map((p, idx) => {
              const isStart = startPage?.id === p.id;
              return (
                <tr key={p.id} className="hover:bg-slate-50/70">
                  <td className="py-2.5 pr-2 font-mono tabular-nums text-slate-400">
                    {idx + 1}
                  </td>
                  <td className="py-2.5 pr-3">
                    <div className="font-medium text-slate-900">{p.title}</div>
                    <div className="text-[11px] text-slate-500">{p.section}</div>
                  </td>
                  <td className="py-2.5 pr-3 whitespace-nowrap">
                    <select
                      value={p.visibility}
                      onChange={(e) =>
                        onUpdateVisibility(p.id, e.target.value as PageVisibility)
                      }
                      aria-label={`Видимость статьи ${p.title}`}
                      className="rounded border border-slate-200 bg-white px-2 py-1 text-xs text-slate-700"
                    >
                      <option value="public">Публичная</option>
                      <option value="internal">Внутренняя</option>
                      <option value="restricted">Ограниченная</option>
                    </select>
                  </td>
                  <td className="py-2.5 pr-3 whitespace-nowrap">
                    {isStart ? (
                      <span className="inline-flex items-center gap-1 text-[11px] font-semibold text-emerald-700">
                        <Home className="h-3 w-3" />
                        Стартовая
                      </span>
                    ) : (
                      <button
                        type="button"
                        onClick={() => onSetStartPage(p.id)}
                        className="text-[11px] font-medium text-slate-600 underline decoration-slate-300 underline-offset-2 hover:text-slate-900"
                      >
                        Назначить
                      </button>
                    )}
                  </td>
                  <td className="py-2.5 text-right whitespace-nowrap">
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
    </section>
  );
}
