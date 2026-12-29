import { useState } from 'react';
import { CIS_CONTROLS_V8 } from '../../data/seedWiki';

export function CisMatrixSection() {
  const [igFilter, setIgFilter] = useState<'all' | 'IG1' | 'IG2' | 'IG3'>('all');
  const [statusFilter, setStatusFilter] = useState<'all' | 'implemented' | 'configurable'>('all');

  const rows = CIS_CONTROLS_V8.filter(
    (c) => (igFilter === 'all' || c.ig === igFilter) && (statusFilter === 'all' || c.status === statusFilter)
  );

  return (
    <section className="space-y-3">
      <div className="flex flex-col justify-between gap-3 md:flex-row md:items-end">
        <div>
          <h2 className="text-lg font-semibold text-slate-900">Матрица соответствия CIS Controls v8</h2>
          <p className="text-xs text-slate-500">
            Реализовано: <strong className="font-mono text-emerald-700">{CIS_CONTROLS_V8.filter((c) => c.status === 'implemented').length}</strong>{' '}
            · Настраиваемо: <strong className="font-mono text-blue-700">{CIS_CONTROLS_V8.filter((c) => c.status === 'configurable').length}</strong>{' '}
            · Всего: <strong className="font-mono text-slate-800">{CIS_CONTROLS_V8.length}</strong>
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <select
            value={igFilter}
            onChange={(e) => setIgFilter(e.target.value as 'all' | 'IG1' | 'IG2' | 'IG3')}
            aria-label="Фильтр CIS по группе внедрения"
            className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-mono"
          >
            <option value="all">Все IG</option>
            <option value="IG1">IG1</option>
            <option value="IG2">IG2</option>
            <option value="IG3">IG3</option>
          </select>
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value as 'all' | 'implemented' | 'configurable')}
            aria-label="Фильтр CIS по статусу"
            className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5"
          >
            <option value="all">Все статусы</option>
            <option value="implemented">Реализовано</option>
            <option value="configurable">Настраиваемо</option>
          </select>
        </div>
      </div>

      <div className="overflow-x-auto rounded-xl border border-slate-200 bg-white">
        <table className="w-full border-collapse text-left text-xs">
          <thead className="border-b border-slate-200 bg-slate-50 font-semibold text-slate-700">
            <tr>
              <th className="px-4 py-2.5 whitespace-nowrap">Контроль</th>
              <th className="px-4 py-2.5 whitespace-nowrap">IG</th>
              <th className="px-4 py-2.5">Требование</th>
              <th className="px-4 py-2.5">Реализация в Oplot Wiki</th>
              <th className="px-4 py-2.5 whitespace-nowrap">Статус</th>
              <th className="px-4 py-2.5">Файлы</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {rows.map((c) => (
              <tr key={c.id} className="align-top hover:bg-slate-50/60">
                <td className="px-4 py-2.5 font-mono font-semibold text-slate-900 whitespace-nowrap">{c.id}</td>
                <td className="px-4 py-2.5 font-mono text-slate-600 whitespace-nowrap">{c.ig}</td>
                <td className="px-4 py-2.5">
                  <div className="font-medium text-slate-900">{c.title}</div>
                  <div className="text-[11px] text-slate-400">{c.group}</div>
                </td>
                <td className="px-4 py-2.5 text-slate-700">{c.implementation}</td>
                <td className="px-4 py-2.5 whitespace-nowrap">
                  <span className={c.status === 'implemented' ? 'font-medium text-emerald-700' : 'font-medium text-blue-700'}>
                    {c.status === 'implemented' ? 'Реализовано' : 'Настраиваемо'}
                  </span>
                </td>
                <td className="px-4 py-2.5 font-mono text-[11px] text-slate-500">{c.location}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
