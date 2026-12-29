import { useState } from 'react';
import {
  COUNTRY_PRESETS,
  type EdgeSecuritySettings,
  type GeoIpMode,
  type WafMode,
  checkGeoIp,
  evaluateAntiDdos,
  inspectWafRequest,
  normalizeIsoCountry,
} from '../../utils/edgeSecurity';
import { runServerEdgeProbe } from '../../utils/monitorClient';

interface EdgeProtectionPanelProps {
  settings: EdgeSecuritySettings;
  onUpdate: (patch: Partial<EdgeSecuritySettings>) => void;
  onTestEvent: (action: string, entityId: string, outcome: 'ok' | 'denied', detail: string) => void;
  onProbeCompleted?: () => void;
}

export function EdgeProtectionPanel({
  settings,
  onUpdate,
  onTestEvent,
  onProbeCompleted,
}: EdgeProtectionPanelProps) {
  const [countryInput, setCountryInput] = useState('');
  const [testPayload, setTestPayload] = useState("/api/v1/search?q=' OR 1=1 --");
  const [testUa, setTestUa] = useState('sqlmap/1.8');
  const [testCountry, setTestCountry] = useState('US');
  const [running, setRunning] = useState<string | null>(null);
  const [testResult, setTestResult] = useState<{ allowed: boolean; text: string } | null>(null);

  const toggleCountry = (code: string) => {
    const exists = settings.geoipCountries.includes(code);
    const next = exists
      ? settings.geoipCountries.filter((c) => c !== code)
      : [...settings.geoipCountries, code];
    onUpdate({ geoipCountries: next });
  };

  const addCustomCountry = () => {
    const cc = normalizeIsoCountry(countryInput);
    if (!cc) return;
    if (!settings.geoipCountries.includes(cc)) {
      onUpdate({ geoipCountries: [...settings.geoipCountries, cc] });
    }
    setCountryInput('');
  };

  const runEdgeTest = async (kind: 'waf' | 'ddos' | 'geoip') => {
    setRunning(kind);
    try {
      const serverRes = await runServerEdgeProbe({
        kind,
        path: testPayload,
        userAgent: testUa,
        countryCode: testCountry,
      });

      if (serverRes) {
        setTestResult({
          allowed: serverRes.verdict.allowed,
          text: `${serverRes.verdict.reason} (событие записано в журнал сервера, HTTP ${serverRes.verdict.statusCode}).`,
        });
        onTestEvent(
          kind === 'ddos'
            ? serverRes.verdict.allowed
              ? 'security.ddos_check'
              : 'security.ddos_banned'
            : kind === 'geoip'
            ? serverRes.verdict.allowed
              ? 'security.geoip_allow'
              : 'security.geoip_blocked'
            : serverRes.verdict.allowed
            ? 'security.waf_allow'
            : 'security.waf_blocked',
          serverRes.verdict.ruleId ?? kind,
          serverRes.verdict.allowed ? 'ok' : 'denied',
          serverRes.verdict.reason
        );
        onProbeCompleted?.();
        return;
      }

      // Honest local fallback if backend unreachable
      if (kind === 'ddos') {
        const verdict = evaluateAntiDdos({
          rps: settings.ddosRpsLimit + settings.ddosBurst + 25,
          concurrent: settings.ddosMaxConcurrent,
          settings,
        });
        setTestResult({ allowed: verdict.allowed, text: verdict.reason });
        onTestEvent(
          verdict.allowed ? 'security.ddos_check' : 'security.ddos_banned',
          'edge:anti_ddos',
          verdict.allowed ? 'ok' : 'denied',
          verdict.reason
        );
        return;
      }
      if (kind === 'geoip') {
        const verdict = checkGeoIp(testCountry, settings);
        setTestResult({ allowed: verdict.allowed, text: verdict.reason });
        onTestEvent(
          verdict.allowed ? 'security.geoip_allow' : 'security.geoip_blocked',
          testCountry,
          verdict.allowed ? 'ok' : 'denied',
          verdict.reason
        );
        return;
      }
      const verdict = inspectWafRequest(testPayload, testUa, '', settings);
      setTestResult({ allowed: verdict.allowed, text: verdict.reason });
      onTestEvent(
        verdict.allowed ? 'security.waf_allow' : 'security.waf_blocked',
        verdict.ruleId ?? 'waf',
        verdict.allowed ? 'ok' : 'denied',
        verdict.reason
      );
    } finally {
      setRunning(null);
    }
  };

  return (
    <section className="space-y-5 border-b border-slate-200 pb-8">
      <div className="flex flex-wrap items-end justify-between gap-2">
        <div>
          <h2 className="text-lg font-semibold tracking-tight text-slate-900">
            Периметральная защита: Anti-DDoS, WAF и GeoIP
          </h2>
          <p className="mt-0.5 text-xs text-slate-500">
            Изменения немедленно применяются на сервере мониторинга. Пробы выполняют реальный
            запрос к <code className="font-mono">/api/monitor/probe</code> и пишутся в журнал заходов.
          </p>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-8 lg:grid-cols-3">
        {/* Anti-DDoS */}
        <div className="flex flex-col space-y-3 text-xs lg:border-r lg:border-slate-200 lg:pr-6">
          <div className="flex items-center justify-between border-b border-slate-200/80 pb-2">
            <h3 className="text-sm font-semibold text-slate-900">Anti-DDoS (rate &amp; conn)</h3>
            <label className="flex cursor-pointer items-center gap-1.5 font-medium text-slate-700">
              <input
                type="checkbox"
                checked={settings.ddosEnabled}
                onChange={(e) => onUpdate({ ddosEnabled: e.target.checked })}
                className="h-3.5 w-3.5"
              />
              {settings.ddosEnabled ? 'Вкл' : 'Выкл'}
            </label>
          </div>
          <div className="grid grid-cols-2 gap-2.5">
            <label className="space-y-1">
              <span className="text-slate-600">Лимит RPS / IP</span>
              <input
                type="number"
                min={1}
                max={1000}
                value={settings.ddosRpsLimit}
                onChange={(e) =>
                  onUpdate({ ddosRpsLimit: Math.max(1, Number(e.target.value) || 25) })
                }
                aria-label="Лимит запросов в секунду на IP"
                className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono"
              />
            </label>
            <label className="space-y-1">
              <span className="text-slate-600">Burst</span>
              <input
                type="number"
                min={1}
                max={5000}
                value={settings.ddosBurst}
                onChange={(e) =>
                  onUpdate({ ddosBurst: Math.max(1, Number(e.target.value) || 50) })
                }
                aria-label="Всплеск запросов Anti-DDoS"
                className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono"
              />
            </label>
            <label className="space-y-1">
              <span className="text-slate-600">Макс. соединений</span>
              <input
                type="number"
                min={1}
                max={500}
                value={settings.ddosMaxConcurrent}
                onChange={(e) =>
                  onUpdate({ ddosMaxConcurrent: Math.max(1, Number(e.target.value) || 20) })
                }
                aria-label="Максимум одновременных соединений на IP"
                className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono"
              />
            </label>
            <label className="space-y-1">
              <span className="text-slate-600">Бан (минут)</span>
              <input
                type="number"
                min={1}
                max={1440}
                value={settings.ddosBanMinutes}
                onChange={(e) =>
                  onUpdate({ ddosBanMinutes: Math.max(1, Number(e.target.value) || 15) })
                }
                aria-label="Длительность бана IP в минутах"
                className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono"
              />
            </label>
          </div>
          <button
            type="button"
            disabled={running !== null}
            onClick={() => runEdgeTest('ddos')}
            className="mt-auto w-full rounded border border-slate-300 bg-white px-3 py-1.5 font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-60"
          >
            {running === 'ddos' ? 'Проверка…' : 'Проверить лимит Anti-DDoS'}
          </button>
        </div>

        {/* Open-source WAF */}
        <div className="flex flex-col space-y-3 text-xs lg:border-r lg:border-slate-200 lg:pr-6">
          <div className="flex items-center justify-between border-b border-slate-200/80 pb-2">
            <h3 className="text-sm font-semibold text-slate-900">WAF (OWASP CRS 4)</h3>
            <label className="flex cursor-pointer items-center gap-1.5 font-medium text-slate-700">
              <input
                type="checkbox"
                checked={settings.wafEnabled}
                onChange={(e) => onUpdate({ wafEnabled: e.target.checked })}
                className="h-3.5 w-3.5"
              />
              {settings.wafEnabled ? 'Вкл' : 'Выкл'}
            </label>
          </div>
          <div className="grid grid-cols-2 gap-2">
            <label className="space-y-1">
              <span className="text-slate-600">Режим</span>
              <select
                value={settings.wafMode}
                onChange={(e) => onUpdate({ wafMode: e.target.value as WafMode })}
                aria-label="Режим работы WAF"
                className="w-full rounded border border-slate-300 bg-white px-2 py-1.5 font-mono"
              >
                <option value="blocking">blocking</option>
                <option value="detection">detection</option>
                <option value="off">off</option>
              </select>
            </label>
            <label className="space-y-1">
              <span className="text-slate-600">Paranoia Level</span>
              <select
                value={settings.wafParanoiaLevel}
                onChange={(e) =>
                  onUpdate({ wafParanoiaLevel: Number(e.target.value) as 1 | 2 | 3 | 4 })
                }
                aria-label="Уровень строгости OWASP CRS"
                className="w-full rounded border border-slate-300 bg-white px-2 py-1.5 font-mono"
              >
                <option value={1}>PL1 (базовый)</option>
                <option value={2}>PL2 (реком.)</option>
                <option value={3}>PL3 (строгий)</option>
                <option value={4}>PL4 (макс.)</option>
              </select>
            </label>
          </div>
          <div className="grid grid-cols-2 gap-x-2 gap-y-1.5 text-[11px] text-slate-700">
            {([
              ['wafBlockSqli', 'SQLi'],
              ['wafBlockXss', 'XSS'],
              ['wafBlockTraversal', 'Traversal'],
              ['wafBlockRce', 'RCE'],
              ['wafBlockBadBots', 'Сканеры'],
              ['wafAutoUpdateCrs', 'Авто-CRS'],
            ] as const).map(([key, label]) => (
              <label key={key} className="flex cursor-pointer items-center gap-1.5">
                <input
                  type="checkbox"
                  checked={settings[key]}
                  onChange={(e) => onUpdate({ [key]: e.target.checked })}
                  className="h-3 w-3"
                />
                <span>{label}</span>
              </label>
            ))}
          </div>
          <div className="mt-auto space-y-1.5 pt-0.5">
            <input
              value={testPayload}
              onChange={(e) => setTestPayload(e.target.value)}
              aria-label="Тестовый запрос WAF"
              placeholder="Путь / query для проверки"
              className="w-full rounded border border-slate-300 bg-white px-2 py-1.5 font-mono text-[11px]"
            />
            <input
              value={testUa}
              onChange={(e) => setTestUa(e.target.value)}
              aria-label="Тестовый User-Agent для WAF"
              placeholder="User-Agent (напр. sqlmap/1.8)"
              className="w-full rounded border border-slate-300 bg-white px-2 py-1.5 font-mono text-[11px]"
            />
            <button
              type="button"
              disabled={running !== null}
              onClick={() => runEdgeTest('waf')}
              className="w-full rounded border border-slate-300 bg-white px-3 py-1.5 font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-60"
            >
              {running === 'waf' ? 'Проверка…' : 'Проверить запрос через WAF'}
            </button>
          </div>
        </div>

        {/* GeoIP Blocking */}
        <div className="flex flex-col space-y-3 text-xs">
          <div className="flex items-center justify-between border-b border-slate-200/80 pb-2">
            <h3 className="text-sm font-semibold text-slate-900">Блокировка GeoIP</h3>
            <label className="flex cursor-pointer items-center gap-1.5 font-medium text-slate-700">
              <input
                type="checkbox"
                checked={settings.geoipEnabled}
                onChange={(e) => onUpdate({ geoipEnabled: e.target.checked })}
                className="h-3.5 w-3.5"
              />
              {settings.geoipEnabled ? 'Вкл' : 'Выкл'}
            </label>
          </div>
          <div className="grid grid-cols-2 gap-2">
            <label className="space-y-1">
              <span className="text-slate-600">Режим списка</span>
              <select
                value={settings.geoipMode}
                onChange={(e) => onUpdate({ geoipMode: e.target.value as GeoIpMode })}
                aria-label="Режим GeoIP фильтра"
                className="w-full rounded border border-slate-300 bg-white px-2 py-1.5 font-mono"
              >
                <option value="denylist">denylist (блок)</option>
                <option value="allowlist">allowlist (только)</option>
              </select>
            </label>
            <label className="space-y-1">
              <span className="text-slate-600">Неизв. страна</span>
              <select
                value={settings.geoipUnknownAction}
                onChange={(e) =>
                  onUpdate({ geoipUnknownAction: e.target.value as 'allow' | 'block' })
                }
                aria-label="Действие для неизвестной страны"
                className="w-full rounded border border-slate-300 bg-white px-2 py-1.5 font-mono"
              >
                <option value="allow">allow</option>
                <option value="block">block</option>
              </select>
            </label>
          </div>
          <div className="grid grid-cols-5 gap-1.5">
            {COUNTRY_PRESETS.map((c) => {
              const active = settings.geoipCountries.includes(c.code);
              return (
                <button
                  key={c.code}
                  type="button"
                  title={c.label}
                  onClick={() => toggleCountry(c.code)}
                  className={`rounded border px-2 py-0.5 font-mono text-[11px] font-medium transition-colors ${
                    active
                      ? 'oplot-accent-btn border-transparent'
                      : 'border-slate-300 bg-white text-slate-600 hover:bg-slate-50'
                  }`}
                >
                  {c.code}
                </button>
              );
            })}
          </div>
          <div className="mt-auto flex flex-wrap gap-1.5 pt-1">
            <input
              value={countryInput}
              onChange={(e) => setCountryInput(e.target.value)}
              maxLength={2}
              placeholder="ISO (FR)"
              aria-label="Добавить ISO код страны"
              className="w-20 rounded border border-slate-300 bg-white px-2 py-1.5 font-mono text-[11px] uppercase"
            />
            <button
              type="button"
              onClick={addCustomCountry}
              className="rounded border border-slate-300 bg-white px-2.5 py-1.5 text-[11px] font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap"
            >
              + Страна
            </button>
            <select
              value={testCountry}
              onChange={(e) => setTestCountry(e.target.value)}
              aria-label="Страна для теста GeoIP"
              className="rounded border border-slate-300 bg-white px-1.5 py-1 font-mono text-[11px]"
            >
              {COUNTRY_PRESETS.map((c) => (
                <option key={c.code} value={c.code}>
                  {c.code}
                </option>
              ))}
            </select>
            <button
              type="button"
              disabled={running !== null}
              onClick={() => runEdgeTest('geoip')}
              className="flex-1 rounded border border-slate-300 bg-white px-2 py-1.5 font-medium text-slate-800 hover:bg-slate-50 whitespace-nowrap disabled:opacity-60"
            >
              {running === 'geoip' ? '…' : 'Проверить'}
            </button>
          </div>
        </div>
      </div>

      {testResult ? (
        <div
          role="alert"
          className={`border-l-2 px-3.5 py-2.5 text-xs ${
            testResult.allowed
              ? 'border-emerald-600 bg-emerald-50 text-emerald-950'
              : 'border-red-600 bg-red-50 text-red-900'
          }`}
        >
          {testResult.text}
        </div>
      ) : null}
    </section>
  );
}
