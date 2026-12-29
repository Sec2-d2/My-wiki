import { useMemo, useState } from 'react';
import {
  type AuditLogEntry,
  type ContentChangeEntry,
  type SiemCategory,
  type SiemFormat,
  type SiemSeverity,
  classifyAuditAction,
  formatAuditAsCef,
  formatAuditAsEcsJson,
  formatUtcTimestampMs,
  verifyAuditChain,
} from '../utils/wikiLogic';
import { GOST_HASH_SHORT_LABEL } from '../utils/gostCrypto';

interface AuditSiemPanelProps {
  auditLogs: AuditLogEntry[];
  contentChanges: ContentChangeEntry[];
  siemFormat: SiemFormat;
  onExportLogged: (format: SiemFormat, count: number) => void;
  onVerifyLogged: (intact: boolean, checkedCount: number) => void;
}

type AuditViewMode = 'siem' | 'content';
type SiemDisplayFormat = 'table' | 'ecs_json' | 'cef';

function severityLabelRu(sev: SiemSeverity): string {
  switch (sev) {
    case 'critical':
      return 'CRITICAL';
    case 'high':
      return 'HIGH';
    case 'medium':
      return 'MEDIUM';
    case 'low':
      return 'LOW';
    case 'info':
      return 'INFO';
  }
}

function severityColor(sev: SiemSeverity): string {
  switch (sev) {
    case 'critical':
    case 'high':
      return 'text-red-700 font-semibold';
    case 'medium':
      return 'text-amber-700 font-medium';
    case 'low':
      return 'text-blue-700 font-medium';
    case 'info':
      return 'text-slate-600 font-medium';
  }
}

function changeTypeRu(kind: ContentChangeEntry['changeType']): string {
  switch (kind) {
    case 'create':
      return 'Создание';
    case 'update':
      return 'Правка текста';
    case 'rollback':
      return 'Откат';
    case 'soft_delete':
      return 'Мягкое удаление';
    case 'transfer_move':
      return 'Перенос раздела';
    case 'transfer_import':
      return 'Импорт пакета';
  }
}

export function AuditSiemPanel({
  auditLogs,
  contentChanges,
  siemFormat,
  onExportLogged,
  onVerifyLogged,
}: AuditSiemPanelProps) {
  const [mode, setMode] = useState<AuditViewMode>('siem');
  const [displayFormat, setDisplayFormat] = useState<SiemDisplayFormat>('table');
  const [severityFilter, setSeverityFilter] = useState<'all' | SiemSeverity>('all');
  const [categoryFilter, setCategoryFilter] = useState<'all' | SiemCategory>('all');
  const [outcomeFilter, setOutcomeFilter] = useState<'all' | AuditLogEntry['outcome']>('all');
  const [searchText, setSearchText] = useState('');
  const [expandedChangeId, setExpandedChangeId] = useState<number | null>(
    contentChanges[0]?.id ?? null
  );
  const [simulateTamper, setSimulateTamper] = useState(false);
  const [verifyMessage, setVerifyMessage] = useState<{ kind: 'ok' | 'bad'; text: string } | null>(
    null
  );
  const [copiedNotice, setCopiedNotice] = useState(false);

  const effectiveLogs = useMemo(() => {
    if (!simulateTamper || auditLogs.length < 2) return auditLogs;
    const targetIdx = Math.min(1, auditLogs.length - 1);
    return auditLogs.map((entry, idx) =>
      idx === targetIdx
        ? { ...entry, detail: `${entry.detail} [ПОДМЕНЕНО]` }
        : entry
    );
  }, [auditLogs, simulateTamper]);

  const chainCheck = useMemo(() => verifyAuditChain(effectiveLogs), [effectiveLogs]);

  const auditStats = useMemo(() => {
    let ok = 0;
    let denied = 0;
    let highCrit = 0;
    for (const entry of effectiveLogs) {
      if (entry.outcome === 'ok') ok += 1;
      if (entry.outcome === 'denied') denied += 1;
      const sev = entry.severity ?? classifyAuditAction(entry.action).severity;
      if (sev === 'high' || sev === 'critical') highCrit += 1;
    }
    return { total: effectiveLogs.length, ok, denied, highCrit };
  }, [effectiveLogs]);

  const filteredLogs = useMemo(() => {
    const q = searchText.trim().toLowerCase();
    return effectiveLogs.filter((entry) => {
      const meta = classifyAuditAction(entry.action);
      const sev = entry.severity ?? meta.severity;
      const cat = entry.category ?? meta.category;
      if (severityFilter !== 'all' && sev !== severityFilter) return false;
      if (categoryFilter !== 'all' && cat !== categoryFilter) return false;
      if (outcomeFilter !== 'all' && entry.outcome !== outcomeFilter) return false;
      if (!q) return true;
      return (
        entry.actor.toLowerCase().includes(q) ||
        entry.action.toLowerCase().includes(q) ||
        entry.entityId.toLowerCase().includes(q) ||
        entry.detail.toLowerCase().includes(q) ||
        (entry.cisControl ?? meta.cisControl).toLowerCase().includes(q)
      );
    });
  }, [effectiveLogs, severityFilter, categoryFilter, outcomeFilter, searchText]);

  const filteredChanges = useMemo(() => {
    const q = searchText.trim().toLowerCase();
    if (!q) return contentChanges;
    return contentChanges.filter(
      (c) =>
        c.pageSlug.toLowerCase().includes(q) ||
        c.pageTitle.toLowerCase().includes(q) ||
        c.actor.toLowerCase().includes(q) ||
        c.summary.toLowerCase().includes(q)
    );
  }, [contentChanges, searchText]);

  const exportText = useMemo(() => {
    const fmt: SiemFormat = displayFormat === 'cef' ? 'cef' : displayFormat === 'ecs_json' ? 'ecs_json' : siemFormat;
    return filteredLogs
      .map((entry) => (fmt === 'cef' ? formatAuditAsCef(entry) : formatAuditAsEcsJson(entry)))
      .join('\n');
  }, [filteredLogs, displayFormat, siemFormat]);

  const handleVerifyClick = () => {
    const report = verifyAuditChain(effectiveLogs);
    setVerifyMessage(
      report.intact
        ? {
            kind: 'ok',
            text: `Цепочка ${GOST_HASH_SHORT_LABEL} цела: проверено ${report.checkedCount} записей, расхождений нет.`,
          }
        : {
            kind: 'bad',
            text: report.reason ?? 'Обнаружено нарушение целостности журнала.',
          }
    );
    onVerifyLogged(report.intact, report.checkedCount);
  };

  const handleDownload = (format: SiemFormat) => {
    const payload = filteredLogs
      .map((entry) => (format === 'cef' ? formatAuditAsCef(entry) : formatAuditAsEcsJson(entry)))
      .join('\n');
    const blob = new Blob([payload], {
      type: format === 'cef' ? 'text/plain;charset=utf-8' : 'application/x-ndjson;charset=utf-8',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = format === 'cef' ? 'oplot-audit.cef' : 'oplot-audit-ecs.ndjson';
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    onExportLogged(format, filteredLogs.length);
  };

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(exportText);
      setCopiedNotice(true);
      setTimeout(() => setCopiedNotice(false), 1800);
    } catch {
      // Ignore clipboard denials in sandboxed frames
    }
  };

  return (
    <div className="space-y-4">
      {/* Header Controls & Integrity Status */}
      <div className="space-y-3 rounded-lg border border-slate-200 bg-slate-50/70 p-4">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs">
            <span className="font-semibold text-slate-900">
              Целостность журнала ({GOST_HASH_SHORT_LABEL} · CIS 8.3):
            </span>
            <span
              className={`font-mono font-semibold ${
                chainCheck.intact ? 'text-emerald-700' : 'text-red-700'
              }`}
            >
              {chainCheck.intact
                ? `ЦЕЛО (${chainCheck.checkedCount} записей)`
                : `НАРУШЕНО (запись #${chainCheck.firstInvalidId})`}
            </span>
          </div>
          <p className="text-[11px] text-slate-500">
            Все события имеют строгий штамп времени <strong>UTC RFC 3339 (мс)</strong>, хеш-цепочку{' '}
            <strong>ГОСТ Р 34.11-2012 (Стрибог-512)</strong>, защиту от CRLF-инъекций и привязку к
            CIS Controls v8.
          </p>
        </div>

        {/* Summary KPI Strip */}
        <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-5">
          <div className="rounded-lg border border-slate-200 bg-white px-3 py-2">
            <div className="text-[10px] text-slate-500">Всего событий</div>
            <div className="font-mono text-sm font-semibold tabular-nums text-slate-900">{auditStats.total}</div>
          </div>
          <div className="rounded-lg border border-slate-200 bg-white px-3 py-2">
            <div className="text-[10px] text-slate-500">Успешно (OK)</div>
            <div className="font-mono text-sm font-semibold tabular-nums text-emerald-700">{auditStats.ok}</div>
          </div>
          <div className="rounded-lg border border-slate-200 bg-white px-3 py-2">
            <div className="text-[10px] text-slate-500">Отклонено (DENIED)</div>
            <div className="font-mono text-sm font-semibold tabular-nums text-red-700">{auditStats.denied}</div>
          </div>
          <div className="rounded-lg border border-slate-200 bg-white px-3 py-2">
            <div className="text-[10px] text-slate-500">HIGH / CRITICAL</div>
            <div className="font-mono text-sm font-semibold tabular-nums text-amber-700">{auditStats.highCrit}</div>
          </div>
          <div className="col-span-2 rounded-lg border border-slate-200 bg-white px-3 py-2 sm:col-span-1">
            <div className="text-[10px] text-slate-500">Алгоритм</div>
            <div className="truncate font-mono text-[11px] font-semibold text-blue-700">
              Стрибог-512
            </div>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 pt-0.5">
          <button
            type="button"
            onClick={handleVerifyClick}
            className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-100 whitespace-nowrap"
          >
            Проверить цепочку
          </button>
          <button
            type="button"
            onClick={() => setSimulateTamper((v) => !v)}
            className={`rounded-lg border px-3 py-1.5 text-xs font-medium whitespace-nowrap ${
              simulateTamper
                ? 'border-red-300 bg-red-50 text-red-800 hover:bg-red-100'
                : 'border-slate-200 bg-white text-slate-700 hover:bg-amber-50 hover:text-amber-800'
            }`}
          >
            {simulateTamper ? 'Сбросить тест подмены' : 'Тест подмены'}
          </button>
          <div className="hidden h-4 w-px bg-slate-200 sm:block" aria-hidden="true" />
          <button
            type="button"
            onClick={() => handleDownload('ecs_json')}
            className="rounded-lg bg-slate-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-800 whitespace-nowrap"
          >
            Экспорт ECS JSON
          </button>
          <button
            type="button"
            onClick={() => handleDownload('cef')}
            className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-100 whitespace-nowrap"
          >
            Экспорт CEF
          </button>
        </div>
      </div>

      {verifyMessage ? (
        <div
          role="alert"
          className={`rounded-lg border px-3.5 py-2.5 text-xs ${
            verifyMessage.kind === 'ok'
              ? 'border-emerald-200 bg-emerald-50 text-emerald-950'
              : 'border-red-200 bg-red-50 text-red-900'
          }`}
        >
          {verifyMessage.text}
        </div>
      ) : null}

      {/* Mode Switcher & Filters */}
      <div className="space-y-2.5 border-b border-slate-200 pb-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="inline-flex rounded-lg border border-slate-200 bg-slate-100 p-0.5 text-xs">
            <button
              type="button"
              onClick={() => setMode('siem')}
              className={`rounded-md px-3 py-1.5 font-medium whitespace-nowrap transition-colors ${
                mode === 'siem'
                  ? 'bg-white text-slate-900 shadow-sm'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              События безопасности ({auditLogs.length})
            </button>
            <button
              type="button"
              onClick={() => setMode('content')}
              className={`rounded-md px-3 py-1.5 font-medium whitespace-nowrap transition-colors ${
                mode === 'content'
                  ? 'bg-white text-slate-900 shadow-sm'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              Изменения текста ({contentChanges.length})
            </button>
          </div>

          {mode === 'siem' ? (
            <div className="inline-flex rounded-lg border border-slate-200 bg-slate-100 p-0.5 font-mono text-[11px]">
              {(['table', 'ecs_json', 'cef'] as SiemDisplayFormat[]).map((fmt) => (
                <button
                  key={fmt}
                  type="button"
                  onClick={() => setDisplayFormat(fmt)}
                  className={`rounded px-2.5 py-1 whitespace-nowrap transition-colors ${
                    displayFormat === fmt
                      ? 'bg-white font-semibold text-slate-900 shadow-sm'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  {fmt === 'table' ? 'Таблица' : fmt === 'ecs_json' ? 'ECS JSON' : 'CEF'}
                </button>
              ))}
            </div>
          ) : null}
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs">
          <input
            value={searchText}
            onChange={(e) => setSearchText(e.target.value)}
            placeholder="Поиск по актору, slug, CIS…"
            aria-label="Фильтр записей журнала аудита"
            className="min-w-[200px] flex-1 rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs focus:border-blue-600 focus:outline-none sm:max-w-xs"
          />
          {mode === 'siem' ? (
            <>
              <select
                value={severityFilter}
                onChange={(e) => setSeverityFilter(e.target.value as 'all' | SiemSeverity)}
                aria-label="Фильтр по критичности"
                className="min-w-[132px] rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs focus:border-blue-600 focus:outline-none"
              >
                <option value="all">Все уровни</option>
                <option value="critical">CRITICAL</option>
                <option value="high">HIGH</option>
                <option value="medium">MEDIUM</option>
                <option value="low">LOW</option>
                <option value="info">INFO</option>
              </select>
              <select
                value={categoryFilter}
                onChange={(e) => setCategoryFilter(e.target.value as 'all' | SiemCategory)}
                aria-label="Фильтр по категории"
                className="min-w-[152px] rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs focus:border-blue-600 focus:outline-none"
              >
                <option value="all">Все категории</option>
                <option value="authentication">authentication</option>
                <option value="iam">iam</option>
                <option value="security">security</option>
                <option value="content">content</option>
                <option value="configuration">configuration</option>
                <option value="file">file</option>
                <option value="system">system</option>
              </select>
              <select
                value={outcomeFilter}
                onChange={(e) =>
                  setOutcomeFilter(e.target.value as 'all' | AuditLogEntry['outcome'])
                }
                aria-label="Фильтр по исходу"
                className="min-w-[132px] rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs focus:border-blue-600 focus:outline-none"
              >
                <option value="all">Все исходы</option>
                <option value="ok">OK</option>
                <option value="denied">DENIED</option>
                <option value="conflict">409 Conflict</option>
                <option value="degraded">DEGRADED</option>
              </select>
            </>
          ) : null}
        </div>
      </div>

      {/* Mode 1: SIEM Security Events */}
      {mode === 'siem' ? (
        displayFormat === 'table' ? (
          <div className="overflow-x-auto rounded-lg border border-slate-200">
            <table className="w-full border-collapse text-left text-xs">
              <thead className="border-b border-slate-200 bg-slate-50 font-semibold text-slate-700">
                <tr>
                  <th className="px-3 py-2.5 whitespace-nowrap">Штамп времени (UTC)</th>
                  <th className="px-3 py-2.5 whitespace-nowrap">Уровень</th>
                  <th className="px-3 py-2.5 whitespace-nowrap">CIS</th>
                  <th className="px-3 py-2.5 whitespace-nowrap">Актор / IP</th>
                  <th className="px-3 py-2.5 whitespace-nowrap">Событие</th>
                  <th className="px-3 py-2.5 whitespace-nowrap">Исход</th>
                  <th className="px-3 py-2.5 whitespace-nowrap">ГОСТ Стрибог-512</th>
                  <th className="px-3 py-2.5">Детали</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {filteredLogs.map((entry) => {
                  const meta = classifyAuditAction(entry.action);
                  const sev = entry.severity ?? meta.severity;
                  const cis = entry.cisControl ?? meta.cisControl;
                  const isBad = !chainCheck.intact && chainCheck.firstInvalidId === entry.id;
                  const isDenied = entry.outcome === 'denied';
                  return (
                    <tr
                      key={entry.id}
                      className={
                        isBad
                          ? 'bg-red-50/70'
                          : isDenied
                          ? 'bg-red-50/35 hover:bg-red-50/60'
                          : 'hover:bg-slate-50/60'
                      }
                    >
                      <td className="px-3 py-2.5 font-mono tabular-nums text-[11px] text-slate-600 whitespace-nowrap">
                        {formatUtcTimestampMs(entry.createdAt)}
                      </td>
                      <td className={`px-3 py-2.5 font-mono text-[11px] whitespace-nowrap ${severityColor(sev)}`}>
                        {severityLabelRu(sev)}
                      </td>
                      <td className="px-3 py-2.5 font-mono text-[11px] text-slate-700 whitespace-nowrap">
                        {cis}
                      </td>
                      <td className="px-3 py-2.5 whitespace-nowrap">
                        <div className="font-medium text-slate-900">{entry.actor}</div>
                        <div className="font-mono text-[10px] text-slate-400">
                          {entry.sourceIp ?? '10.24.8.14'}
                        </div>
                      </td>
                      <td className="px-3 py-2.5 whitespace-nowrap">
                        <div className="font-mono text-slate-800">{entry.action}</div>
                        <div className="font-mono text-[10px] text-slate-400">{entry.entityId}</div>
                      </td>
                      <td className="px-3 py-2.5 whitespace-nowrap">
                        <span
                          className={
                            entry.outcome === 'ok'
                              ? 'font-medium text-emerald-700'
                              : entry.outcome === 'conflict' || entry.outcome === 'degraded'
                              ? 'font-medium text-amber-700'
                              : 'font-medium text-red-700'
                          }
                        >
                          {entry.outcome === 'ok'
                            ? 'OK'
                            : entry.outcome === 'conflict'
                            ? '409'
                            : entry.outcome === 'degraded'
                            ? 'DEGRADED'
                            : 'DENIED'}
                        </span>
                      </td>
                      <td className="px-3 py-2.5 font-mono text-[10px] text-slate-500 whitespace-nowrap">
                        {(entry.entryHash ?? '').slice(0, 10)}…
                      </td>
                      <td className="px-3 py-2.5 text-slate-600">{entry.detail}</td>
                    </tr>
                  );
                })}
                {filteredLogs.length === 0 ? (
                  <tr>
                    <td colSpan={8} className="px-4 py-6 text-center text-xs text-slate-500">
                      По выбранным фильтрам событий не найдено.
                    </td>
                  </tr>
                ) : null}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="space-y-2">
            <div className="flex items-center justify-between text-xs text-slate-600">
              <span>
                Формат:{' '}
                <strong className="font-mono">
                  {displayFormat === 'ecs_json'
                    ? 'Elastic Common Schema 8.11 (NDJSON)'
                    : 'ArcSight CEF (Syslog)'}
                </strong>{' '}
                · {filteredLogs.length} строк
              </span>
              <button
                type="button"
                onClick={handleCopy}
                className="rounded border border-slate-200 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50"
              >
                {copiedNotice ? 'Скопировано' : 'Копировать'}
              </button>
            </div>
            <pre className="max-h-[420px] overflow-auto rounded-lg border border-slate-200 bg-slate-950 p-4 font-mono text-[11px] leading-relaxed text-slate-100">
              {exportText || '// Нет событий по выбранному фильтру'}
            </pre>
          </div>
        )
      ) : (
        /* Mode 2: Immutable Content Change Log */
        <div className="space-y-3">
          {filteredChanges.map((chg) => {
            const isOpen = expandedChangeId === chg.id;
            return (
              <div
                key={chg.id}
                className="overflow-hidden rounded-lg border border-slate-200 bg-white"
              >
                <button
                  type="button"
                  onClick={() => setExpandedChangeId(isOpen ? null : chg.id)}
                  className="flex w-full flex-col gap-2 px-4 py-3 text-left transition-colors hover:bg-slate-50 md:flex-row md:items-center md:justify-between"
                >
                  <div className="space-y-0.5">
                    <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs">
                      <span className="font-mono tabular-nums text-[11px] text-slate-500">
                        {chg.timestampUtc}
                      </span>
                      <span className="font-semibold text-slate-900">{changeTypeRu(chg.changeType)}</span>
                      <span className="font-mono text-blue-700">{chg.pageSlug}</span>
                      <span className="font-mono text-slate-600">
                        {chg.fromVersion ? `v${chg.fromVersion} → v${chg.toVersion}` : `v${chg.toVersion}`}
                      </span>
                    </div>
                    <div className="text-xs text-slate-600">
                      <strong className="text-slate-800">{chg.actor}</strong> ({chg.role}) · {chg.summary}
                      {chg.visibilityBefore && chg.visibilityAfter && chg.visibilityBefore !== chg.visibilityAfter ? (
                        <span className="ml-2 font-mono text-[11px] text-amber-700">
                          [{chg.visibilityBefore} → {chg.visibilityAfter}]
                        </span>
                      ) : null}
                    </div>
                  </div>

                  <div className="flex shrink-0 items-center gap-3 font-mono text-[11px] tabular-nums">
                    <span className="text-emerald-700">+{chg.linesAdded}</span>
                    <span className="text-red-700">-{chg.linesRemoved}</span>
                    <span className="text-slate-400">
                      {chg.sha256After.slice(0, 8)}…
                    </span>
                    <span className="font-sans text-xs text-slate-500">
                      {isOpen ? 'Скрыть diff' : 'Показать diff'}
                    </span>
                  </div>
                </button>

                {isOpen ? (
                  <div className="space-y-2 border-t border-slate-100 bg-slate-50/60 p-4 text-[11px]">
                    <div className="flex flex-wrap gap-x-6 gap-y-1 font-mono text-slate-600">
                      <span>
                        Стрибог-512 до:{' '}
                        <strong className="text-slate-800">
                          {chg.sha256Before ? `${chg.sha256Before.slice(0, 16)}…` : '— (новая)'}
                        </strong>
                      </span>
                      <span>
                        Стрибог-512 после:{' '}
                        <strong className="text-slate-800">{chg.sha256After.slice(0, 16)}…</strong>
                      </span>
                      <span>
                        chain hash:{' '}
                        <strong className="text-slate-800">{chg.entryHash.slice(0, 16)}…</strong>
                      </span>
                      <span>alg: {chg.hashAlg ?? 'GOST_R_34_11_2012_512'}</span>
                      <span>request_id: {chg.requestId}</span>
                    </div>

                    <div className="max-h-60 overflow-auto rounded-lg border border-slate-200 bg-white font-mono text-[11px]">
                      {chg.diffLines.length > 0 ? (
                        chg.diffLines.map((line, idx) => (
                          <div
                            key={`${chg.id}-${idx}`}
                            className={`whitespace-pre-wrap px-3 py-0.5 ${
                              line.kind === 'insert'
                                ? 'bg-emerald-50 text-emerald-900'
                                : line.kind === 'delete'
                                ? 'bg-red-50 text-red-900'
                                : 'text-slate-600'
                            }`}
                          >
                            {line.kind === 'insert' ? '+ ' : '- '}
                            {line.content}
                          </div>
                        ))
                      ) : (
                        <div className="px-3 py-2 text-slate-500">
                          Изменений в строках текста не зафиксировано (изменены метаданные).
                        </div>
                      )}
                    </div>
                  </div>
                ) : null}
              </div>
            );
          })}
          {filteredChanges.length === 0 ? (
            <div className="rounded-lg border border-slate-200 bg-white p-6 text-center text-xs text-slate-500">
              Записей об изменениях текста не найдено.
            </div>
          ) : null}
        </div>
      )}
    </div>
  );
}
