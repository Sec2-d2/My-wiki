import { History, Lock, RotateCcw } from 'lucide-react';
import { type DiffLine, type PageRevision } from '../../utils/wikiLogic';

interface HistoryTabProps {
  currentVersion: number;
  revisions: PageRevision[];
  diffFromVer: number;
  diffToVer: number;
  diffLines: DiffLine[];
  canMutate: boolean;
  onChangeFromVer: (ver: number) => void;
  onChangeToVer: (ver: number) => void;
  onRollback: (rev: PageRevision) => void;
  formatDate: (iso: string) => string;
}

export function HistoryTab({
  currentVersion,
  revisions,
  diffFromVer,
  diffToVer,
  diffLines,
  canMutate,
  onChangeFromVer,
  onChangeToVer,
  onRollback,
  formatDate,
}: HistoryTabProps) {
  return (
    <div className="space-y-5 p-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
          <History className="h-4 w-4 text-slate-500" />
          История ревизий в PostgreSQL ({revisions.length})
        </div>
        {revisions.length >= 2 ? (
          <div className="flex items-center gap-2 text-xs">
            <span className="text-slate-500">Сравнить</span>
            <select
              value={diffFromVer}
              onChange={(e) => onChangeFromVer(Number(e.target.value))}
              aria-label="Исходная версия для diff"
              className="rounded border border-slate-200 bg-white px-2 py-1 font-mono"
            >
              {revisions.map((r) => (
                <option key={r.id} value={r.version}>
                  v{r.version}
                </option>
              ))}
            </select>
            <span className="text-slate-400">→</span>
            <select
              value={diffToVer}
              onChange={(e) => onChangeToVer(Number(e.target.value))}
              aria-label="Целевая версия для diff"
              className="rounded border border-slate-200 bg-white px-2 py-1 font-mono"
            >
              {revisions.map((r) => (
                <option key={r.id} value={r.version}>
                  v{r.version}
                </option>
              ))}
            </select>
          </div>
        ) : null}
      </div>

      <div className="overflow-x-auto rounded-lg border border-slate-200 bg-white font-mono text-xs">
        {diffLines.map((line, i) => (
          <div
            key={i}
            className={`grid grid-cols-[44px_44px_20px_minmax(0,1fr)] px-2 py-0.5 tabular-nums ${
              line.kind === 'insert'
                ? 'bg-emerald-50 text-emerald-950'
                : line.kind === 'delete'
                ? 'bg-red-50 text-red-950'
                : 'text-slate-700'
            }`}
          >
            <span className="pr-2 text-right text-slate-400">{line.oldLine ?? ''}</span>
            <span className="pr-2 text-right text-slate-400">{line.newLine ?? ''}</span>
            <span className="text-center font-semibold">
              {line.kind === 'insert' ? '+' : line.kind === 'delete' ? '-' : ' '}
            </span>
            <span className="whitespace-pre-wrap break-words">{line.content || ' '}</span>
          </div>
        ))}
      </div>

      <div className="divide-y divide-slate-100 rounded-lg border border-slate-200">
        {revisions.map((rev) => (
          <div key={rev.id} className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-sm">
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-mono font-semibold tabular-nums text-slate-900">
                  v{rev.version}
                </span>
                <span className="text-slate-800">{rev.summary}</span>
              </div>
              <div className="mt-0.5 text-xs text-slate-500">
                {rev.author} · {formatDate(rev.createdAt)}
              </div>
            </div>
            {rev.version !== currentVersion ? (
              <button
                type="button"
                onClick={() => onRollback(rev)}
                className={`inline-flex items-center gap-1.5 rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-medium whitespace-nowrap ${
                  canMutate
                    ? 'text-slate-700 hover:bg-slate-50'
                    : 'text-slate-400 hover:bg-red-50 hover:text-red-700'
                }`}
              >
                {canMutate ? <RotateCcw className="h-3.5 w-3.5" /> : <Lock className="h-3.5 w-3.5" />}
                Откатить к v{rev.version}
              </button>
            ) : (
              <span className="text-xs font-medium text-slate-400">Текущая</span>
            )}
          </div>
        ))}
      </div>
    </div>
  );
}
