import { useMemo, useState } from 'react';
import {
  type DeviceType,
  type EdgeAction,
  type VisitorEntry,
} from '../../utils/edgeSecurity';
import { formatUtcTimestampMs } from '../../utils/wikiLogic';

interface VisitorsPanelProps {
  visitors: VisitorEntry[];
  bannedIps: string[];
  retentionDays: number;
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
    const blocked = visitors.filter((v) => v.edgeAction !== 'allow' && v.edgeAction !== 'waf_detected').length;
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
        v.countryCode.toLowerCase().includes(q)
      );
    });
  }, [visitors, deviceFilter, countryFilter, query]);

  return (
    <section className="space-y-4 rounded-xl border border-slate-200 bg-white p-6">
      <div className="flex flex-col justify-between gap-3 md:flex-row md:items-center">
        <div>
          <h2 className="text-lg font-semibold text-slate-900">Посетители сайта и их устройства</h2>
          <p className="text-xs text-slate-500">
            Таблица <code className="font-mono">visitors_log</code> (IP, страна GeoIP, тип
            устройства, ОС, браузер, вердикт WAF/Anti-DDoS). Срок хранения (152-ФЗ / минимизация данных):
          </p>
        </div>
        <label className="flex items-center gap-2 text-xs text-slate-700 whitespace-nowrap">
          <span>Хранить (дней):</span>
          <input
            type="number"
            min={7}
            max={3650}
            value={retentionDays}
            onChange={(e) => onRetentionChange(Math.min(3650, Math.max(7, Number(e.target.value) || 90)))}
            aria-label="Срок хранения журнала посетителей"
            className="w-20 rounded border border-slate-200 bg-white px-2 py-1 font-mono"
          />
        </label>
      </div>

      <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
        <div className="rounded-lg border border-slate-200 bg-slate-50/70 px-3 py-2">
          <div className="text-[10px] text-slate-500">Визитов</div>
          <div className="font-mono text-sm font-semibold tabular-nums text-slate-900">{stats.total}</div>
        </div>
        <div className="rounded-lg border border-slate-200 bg-slate-50/70 px-3 py-2">
          <div className="text-[10px] text-slate-500">Уникальных IP</div>
          <div className="font-mono text-sm font-semibold tabular-nums text-blue-700">{stats.uniqueIps}</div>
        </div>
        <div className="rounded-lg border border-slate-200 bg-slate-50/70 px-3 py-2">
          <div className="text-[10px] text-slate-500">Заблокировано</div>
          <div className="font-mono text-sm font-semibold tabular-nums text-red-700">{stats.blocked}</div>
        </div>
        <div className="rounded-lg border border-slate-200 bg-slate-50/70 px-3 py-2">
          <div className="text-[10px] text-slate-500">Боты / сканеры</div>
          <div className="font-mono text-sm font-semibold tabular-nums text-amber-700">{stats.bots}</div>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2 text-xs">
        <input
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="Поиск по IP, ОС, браузеру, пути…"
          aria-label="Фильтр посетителей"
          className="min-w-[200px] flex-1 rounded-lg border border-slate-200 bg-white px-3 py-1.5 sm:max-w-xs"
        />
        <select
          value={deviceFilter}
          onChange={(e) => setDeviceFilter(e.target.value as 'all' | DeviceType)}
          aria-label="Фильтр по типу устройства"
          className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5"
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
          className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-mono"
        >
          <option value="all">Все страны</option>
          {countries.map((c) => (
            <option key={c} value={c}>
              {c}
            </option>
          ))}
        </select>
      </div>

      <div className="overflow-x-auto rounded-lg border border-slate-200">
        <table className="w-full border-collapse text-left text-xs">
          <thead className="border-b border-slate-200 bg-slate-50 font-semibold text-slate-700">
            <tr>
              <th className="px-3 py-2.5 whitespace-nowrap">Время (UTC)</th>
              <th className="px-3 py-2.5 whitespace-nowrap">IP / Страна</th>
              <th className="px-3 py-2.5 whitespace-nowrap">Устройство</th>
              <th className="px-3 py-2.5 whitespace-nowrap">Запрос</th>
              <th className="px-3 py-2.5 whitespace-nowrap">Вердикт</th>
              <th className="px-3 py-2.5 whitespace-nowrap">Действие</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {filtered.map((v) => {
              const banned = bannedIps.includes(v.ipAddr);
              const verdict = actionLabel(banned ? 'ip_banned' : v.edgeAction);
              return (
                <tr key={v.id} className={banned || v.edgeAction !== 'allow' ? 'bg-red-50/35' : 'hover:bg-slate-50/60'}>
                  <td className="px-3 py-2.5 font-mono tabular-nums text-[11px] text-slate-600 whitespace-nowrap">
                    {formatUtcTimestampMs(v.eventTime)}
                  </td>
                  <td className="px-3 py-2.5 whitespace-nowrap">
                    <div className="font-mono font-medium text-slate-900">{v.ipAddr}</div>
                    <div className="font-mono text-[10px] text-slate-500">GeoIP: {v.countryCode}</div>
                  </td>
                  <td className="px-3 py-2.5 whitespace-nowrap">
                    <div className="font-medium text-slate-800">
                      {v.deviceType} · {v.osName}
                    </div>
                    <div className="text-[10px] text-slate-500">{v.browserName}</div>
                  </td>
                  <td className="px-3 py-2.5 font-mono text-[11px] text-slate-600">
                    <div>
                      {v.method} {v.path}
                    </div>
                    {v.ruleId ? <div className="text-[10px] text-red-700">rule: {v.ruleId}</div> : null}
                  </td>
                  <td className={`px-3 py-2.5 font-mono text-[11px] whitespace-nowrap ${verdict.cls}`}>
                    {verdict.text} ({v.statusCode})
                  </td>
                  <td className="px-3 py-2.5 whitespace-nowrap">
                    <button
                      type="button"
                      onClick={() => onToggleBanIp(v.ipAddr)}
                      className={`rounded border px-2.5 py-1 text-[11px] font-medium transition-colors ${
                        banned
                          ? 'border-emerald-200 bg-emerald-50 text-emerald-800 hover:bg-emerald-100'
                          : 'border-slate-200 bg-white text-slate-700 hover:bg-red-50 hover:text-red-700'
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
      </div>
    </section>
  );
}
