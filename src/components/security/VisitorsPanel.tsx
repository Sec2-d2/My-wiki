import { useMemo, useState } from 'react';
import { RefreshCw, Trash2 } from 'lucide-react';
import {
  type DeviceType,
  type EdgeAction,
  type VisitorEntry,
} from '../../utils/edgeSecurity';
import {
  type MonitorClientInfo,
  type MonitorMetrics,
} from '../../utils/monitorClient';
import { formatUtcTimestampMs } from '../../utils/wikiLogic';

interface VisitorsPanelProps {
  visitors: VisitorEntry[];
  bannedIps: string[];
  retentionDays: number;
  clientInfo: MonitorClientInfo | null;
  metrics: MonitorMetrics | null;
  liveConnected: boolean;
  autoRefresh: boolean;
  onToggleAutoRefresh: () => void;
  onRefreshNow: () => void;
  onClearLogs: () => void;
  onToggleBanIp: (ip: string) => void;
  onRetentionChange: (days: number) => void;
}

function actionLabel(action: EdgeAction): { text: string; cls: string } {
  switch (action) {
    case 'allow':
      return { text: 'ALLOW', cls: 'text-emerald-700 font-medium' };
    case 'waf_detected':
      return { text: 'WAF DETECT', cls: 'text-amber-700 font-medium' };
    case 'waf_blocked':
      return { text: 'WAF BLOCK', cls: 'text-red-700 font-semibold' };
    case 'ddos_banned':
      return { text: 'DDOS BAN', cls: 'text-red-700 font-semibold' };
    case 'geoip_blocked':
      return { text: 'GEO BLOCK', cls: 'text-red-700 font-semibold' };
    case 'ip_banned':
      return { text: 'IP BAN', cls: 'text-red-700 font-semibold' };
  }
}

export function VisitorsPanel({
  visitors,
  bannedIps,
  retentionDays,
  clientInfo,
  metrics,
  liveConnected,
  autoRefresh,
  onToggleAutoRefresh,
  onRefreshNow,
  onClearLogs,
  onToggleBanIp,
  onRetentionChange,
}: VisitorsPanelProps) {
  const [query, setQuery] = useState('');
  const [deviceFilter, setDeviceFilter] = useState<'all' | DeviceType>('all');
  const [countryFilter, setCountryFilter] = useState('all');

  const countries = useMemo(
    () => Array.from(new Set(visitors.map((v) => v.countryCode))).sort(),
    [visitors]
  );

  const stats = useMemo(() => {
    const blocked = visitors.filter(
      (v) => v.edgeAction !== 'allow' && v.edgeAction !== 'waf_detected'
    ).length;
    const bots = visitors.filter((v) => v.deviceType === 'bot').length;
    const uniqueIps = new Set(visitors.map((v) => v.ipAddr)).size;
    return { total: visitors.length, uniqueIps, blocked, bots };
  }, [visitors]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return visitors.filter((v) => {
      if (deviceFilter !== 'all' && v.deviceType !== deviceFilter) return false;
      if (countryFilter !== 'all' && v.countryCode !== countryFilter) return false;
      if (!q) return true;
      return (
        v.ipAddr.toLowerCase().includes(q) ||
        v.osName.toLowerCase().includes(q) ||
        v.browserName.toLowerCase().includes(q) ||
        v.path.toLowerCase().includes(q) ||
        v.countryCode.toLowerCase().includes(q) ||
        (v.ruleId ?? '').toLowerCase().includes(q)
      );
    });
  }, [visitors, deviceFilter, countryFilter, query]);

  return (
    <section className="space-y-4 border-b border-slate-200 pb-8">
      <div className="flex flex-col justify-between gap-3 md:flex-row md:items-end">
        <div>
          <h2 className="text-lg font-semibold tracking-tight text-slate-900">
            Журнал заходов и устройств
          </h2>
          <p className="mt-0.5 text-xs text-slate-500">
            {liveConnected
              ? 'Данные поступают напрямую с HTTP-сервера. В локальном превью IP отображается как LOCAL / 127.0.0.1; за Nginx подставляются X-Forwarded-For и CF-IPCountry / X-GeoIP-Country.'
              : 'Сервер мониторинга недоступен — показаны локальные события текущей сессии.'}
          </p>
        </div>

        <div className="flex flex-wrap md:flex-nowrap shrink-0 items-center gap-2 text-xs">
          <label className="flex cursor-pointer items-center gap-1.5 text-slate-700 whitespace-nowrap">
            <input
              type="checkbox"
              checked={autoRefresh}
              onChange={onToggleAutoRefresh}
              className="h-3.5 w-3.5"
            />
            <span>Автообновление</span>
          </label>
          <button
            type="button"
            onClick={onRefreshNow}
            className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2.5 py-1.5 font-medium text-slate-800 hover:bg-slate-50 whitespace-nowrap"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Обновить
          </button>
          <button
            type="button"
            onClick={onClearLogs}
            className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2.5 py-1.5 font-medium text-slate-700 hover:bg-red-50 hover:text-red-700 whitespace-nowrap"
          >
            <Trash2 className="h-3.5 w-3.5" />
            Очистить
          </button>
        </div>
      </div>

      {/* Current detected browser session */}
      {clientInfo ? (
        <div className="flex flex-wrap items-center gap-x-5 gap-y-1 border-y border-slate-200 bg-slate-50/70 px-3.5 py-2.5 text-xs text-slate-700">
          <span className="font-semibold text-slate-900">Текущий сеанс:</span>
          <span className="font-mono tabular-nums text-slate-900">{clientInfo.ipAddr}</span>
          <span>GeoIP: <strong className="font-mono text-slate-900">{clientInfo.countryCode}</strong></span>
          <span>
            {clientInfo.deviceType} · {clientInfo.osName} · {clientInfo.browserName}
          </span>
          {clientInfo.acceptLanguage ? (
            <span className="font-mono text-slate-500">lang: {clientInfo.acceptLanguage}</span>
          ) : null}
          {clientInfo.isBanned ? (
            <span className="font-semibold text-red-700">IP в списке блокировки</span>
          ) : null}
        </div>
      ) : null}

      {/* Flat tabular metrics row */}
      <div className="grid grid-cols-2 gap-6 py-1 sm:grid-cols-5">
        <div>
          <div className="text-[11px] text-slate-500">Зафиксировано заходов</div>
          <div className="mt-0.5 font-mono text-xl font-semibold tabular-nums text-slate-900">
            {stats.total}
          </div>
        </div>
        <div>
          <div className="text-[11px] text-slate-500">Уникальных IP</div>
          <div className="mt-0.5 font-mono text-xl font-semibold tabular-nums text-slate-900">
            {stats.uniqueIps}
          </div>
        </div>
        <div>
          <div className="text-[11px] text-slate-500">Блокировок WAF / DDoS</div>
          <div className="mt-0.5 font-mono text-xl font-semibold tabular-nums text-red-700">
            {stats.blocked}
          </div>
        </div>
        <div>
          <div className="text-[11px] text-slate-500">Боты / сканеры</div>
          <div className="mt-0.5 font-mono text-xl font-semibold tabular-nums text-amber-700">
            {stats.bots}
          </div>
        </div>
        <div>
          <div className="text-[11px] text-slate-500">Текущий RPS</div>
          <div className="mt-0.5 font-mono text-xl font-semibold tabular-nums text-slate-900">
            {metrics?.liveRps ?? 0}
          </div>
        </div>
      </div>

      {/* Filters & retention */}
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
        <div className="flex flex-1 flex-wrap items-center gap-2">
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Поиск по IP, ОС, браузеру, пути, правилу…"
            aria-label="Фильтр посетителей"
            className="min-w-[200px] flex-1 rounded border border-slate-300 bg-white px-3 py-1.5 sm:max-w-xs"
          />
          <select
            value={deviceFilter}
            onChange={(e) => setDeviceFilter(e.target.value as 'all' | DeviceType)}
            aria-label="Фильтр по типу устройства"
            className="rounded border border-slate-300 bg-white px-2.5 py-1.5"
          >
            <option value="all">Все устройства</option>
            <option value="desktop">desktop</option>
            <option value="mobile">mobile</option>
            <option value="tablet">tablet</option>
            <option value="bot">bot</option>
          </select>
          <select
            value={countryFilter}
            onChange={(e) => setCountryFilter(e.target.value)}
            aria-label="Фильтр по стране"
            className="rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono"
          >
            <option value="all">Все страны</option>
            {countries.map((c) => (
              <option key={c} value={c}>
                {c}
              </option>
            ))}
          </select>
        </div>

        <label className="flex items-center gap-2 text-slate-600 whitespace-nowrap">
          <span>Хранить (дней):</span>
          <input
            type="number"
            min={7}
            max={3650}
            value={retentionDays}
            onChange={(e) =>
              onRetentionChange(Math.min(3650, Math.max(7, Number(e.target.value) || 90)))
            }
            aria-label="Срок хранения журнала посетителей"
            className="w-20 rounded border border-slate-300 bg-white px-2 py-1 font-mono"
          />
        </label>
      </div>

      {/* Hairline table */}
      <div className="overflow-x-auto border-y border-slate-200">
        {filtered.length === 0 ? (
          <div className="px-4 py-8 text-center text-xs text-slate-500">
            {visitors.length === 0
              ? 'Журнал пока пуст. Откройте любую статью или запустите проверку WAF ниже — событие появится здесь.'
              : 'По заданным фильтрам записей нет.'}
          </div>
        ) : (
          <table className="w-full border-collapse text-left text-xs">
            <thead className="border-b border-slate-200 text-[11px] font-semibold uppercase tracking-wide text-slate-500">
              <tr>
                <th className="py-2.5 pr-3 whitespace-nowrap">Время (UTC)</th>
                <th className="py-2.5 pr-3 whitespace-nowrap">IP / Страна</th>
                <th className="py-2.5 pr-3 whitespace-nowrap">Устройство</th>
                <th className="py-2.5 pr-3 whitespace-nowrap">Запрос</th>
                <th className="py-2.5 pr-3 whitespace-nowrap">Вердикт</th>
                <th className="py-2.5 text-right whitespace-nowrap">Действие</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200/70">
              {filtered.map((v) => {
                const banned = bannedIps.includes(v.ipAddr);
                const verdict = actionLabel(banned ? 'ip_banned' : v.edgeAction);
                return (
                  <tr
                    key={v.id}
                    className={
                      banned || (v.edgeAction !== 'allow' && v.edgeAction !== 'waf_detected')
                        ? 'bg-red-50/35'
                        : 'hover:bg-slate-50/60'
                    }
                  >
                    <td className="py-2.5 pr-3 font-mono text-[11px] tabular-nums text-slate-600 whitespace-nowrap">
                      {formatUtcTimestampMs(v.eventTime)}
                    </td>
                    <td className="py-2.5 pr-3 whitespace-nowrap">
                      <div className="font-mono font-medium text-slate-900">{v.ipAddr}</div>
                      <div className="font-mono text-[10px] text-slate-500">
                        GeoIP: {v.countryCode}
                      </div>
                    </td>
                    <td className="py-2.5 pr-3 whitespace-nowrap">
                      <div className="font-medium text-slate-800">
                        {v.deviceType} · {v.osName}
                      </div>
                      <div className="text-[10px] text-slate-500">{v.browserName}</div>
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-[11px] text-slate-600">
                      <div className="max-w-[360px] truncate" title={`${v.method} ${v.path}`}>
                        {v.method} {v.path}
                      </div>
                      {v.ruleId ? (
                        <div className="text-[10px] text-red-700">rule: {v.ruleId}</div>
                      ) : null}
                    </td>
                    <td className={`py-2.5 pr-3 font-mono text-[11px] whitespace-nowrap ${verdict.cls}`}>
                      {verdict.text} ({v.statusCode})
                    </td>
                    <td className="py-2.5 text-right whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => onToggleBanIp(v.ipAddr)}
                        className={`rounded border px-2.5 py-1 text-[11px] font-medium transition-colors ${
                          banned
                            ? 'border-emerald-300 bg-emerald-50 text-emerald-800 hover:bg-emerald-100'
                            : 'border-slate-300 bg-white text-slate-700 hover:bg-red-50 hover:text-red-700'
                        }`}
                      >
                        {banned ? 'Разбанить' : 'Бан IP'}
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>
    </section>
  );
}
