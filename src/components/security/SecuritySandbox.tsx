import { useState } from 'react';
import {
  parseMarkdownSafe,
  validateSlug,
  verifyCsrfSimulation,
} from '../../utils/wikiLogic';

export function SecuritySandbox() {
  const [xssInput, setXssInput] = useState(
    '<script>alert("xss")</script>\n<img src=x onerror=alert(1)>\n[Нажми](javascript:alert(2))\nБезопасный **текст** и [[architecture/overview|ссылка]].'
  );
  const [slugInput, setSlugInput] = useState('../etc/passwd');
  const [csrfOrigin, setCsrfOrigin] = useState('https://evil.example');
  const [csrfToken, setCsrfToken] = useState('session-tok-256bit');

  const xssResult = parseMarkdownSafe(xssInput);
  const slugCheck = validateSlug(slugInput);
  const csrfCheck = verifyCsrfSimulation({
    method: 'POST',
    origin: csrfOrigin,
    expectedOrigin: 'https://wiki.internal',
    token: csrfToken,
    sessionToken: 'session-tok-256bit',
  });

  return (
    <section className="space-y-4">
      <h2 className="text-lg font-semibold text-slate-900">Интерактивная проверка защит</h2>
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-3">
        <div className="flex flex-col space-y-3 rounded-xl border border-slate-200 bg-white p-5">
          <div>
            <h3 className="text-sm font-semibold text-slate-900">1. Санитайзер Markdown (XSS)</h3>
            <p className="mt-0.5 text-xs text-slate-500">Эквивалент связки pulldown-cmark + ammonia.</p>
          </div>
          <textarea
            rows={5}
            value={xssInput}
            onChange={(e) => setXssInput(e.target.value)}
            aria-label="Входная строка для проверки защиты от XSS"
            className="w-full rounded-lg border border-slate-200 bg-slate-50 p-2.5 font-mono text-xs text-slate-900"
          />
          <div className="rounded-lg border border-slate-200 bg-slate-50 p-3 text-xs">
            <div className="font-semibold text-slate-800">
              Заблокировано угроз: {xssResult.neutralizedThreats.length}
            </div>
            {xssResult.neutralizedThreats.length > 0 ? (
              <ul className="mt-1 list-disc space-y-0.5 pl-4 text-emerald-800">
                {xssResult.neutralizedThreats.map((t) => (
                  <li key={t}>{t}</li>
                ))}
              </ul>
            ) : (
              <div className="mt-1 text-slate-500">Опасных конструкций не обнаружено.</div>
            )}
          </div>
        </div>

        <div className="flex flex-col space-y-3 rounded-xl border border-slate-200 bg-white p-5">
          <div>
            <h3 className="text-sm font-semibold text-slate-900">2. Валидация newtype Slug</h3>
            <p className="mt-0.5 text-xs text-slate-500">Блокирует path traversal и инъекцию ключей Redis.</p>
          </div>
          <input
            value={slugInput}
            onChange={(e) => setSlugInput(e.target.value)}
            aria-label="Значение slug для проверки"
            className="w-full rounded-lg border border-slate-200 px-3 py-2 font-mono text-xs text-slate-900"
          />
          <div className="flex flex-wrap gap-1.5">
            {['security/auth-flow', '../etc/passwd', 'wiki:v1:session:1'].map((preset) => (
              <button
                key={preset}
                type="button"
                onClick={() => setSlugInput(preset)}
                className="rounded border border-slate-200 bg-slate-50 px-2 py-1 font-mono text-[11px] text-slate-700 hover:bg-slate-100"
              >
                {preset}
              </button>
            ))}
          </div>
          <div
            className={`rounded-lg border p-3 text-xs ${
              slugCheck.ok
                ? 'border-emerald-200 bg-emerald-50 text-emerald-950'
                : 'border-red-200 bg-red-50 text-red-950'
            }`}
          >
            {slugCheck.ok ? (
              <span>Принято. Ключ Redis: <code className="font-mono">wiki:v1:page:{slugCheck.value}</code></span>
            ) : (
              <span>HTTP 400 VALIDATION_ERROR: {slugCheck.error}</span>
            )}
          </div>
        </div>

        <div className="flex flex-col space-y-3 rounded-xl border border-slate-200 bg-white p-5">
          <div>
            <h3 className="text-sm font-semibold text-slate-900">3. Проверка CSRF (POST)</h3>
            <p className="mt-0.5 text-xs text-slate-500">
              Ожидаемый Origin: <code className="font-mono">https://wiki.internal</code>
            </p>
          </div>
          <div className="space-y-2">
            <input
              value={csrfOrigin}
              onChange={(e) => setCsrfOrigin(e.target.value)}
              aria-label="Заголовок Origin"
              className="w-full rounded-lg border border-slate-200 px-3 py-2 font-mono text-xs text-slate-900"
            />
            <input
              value={csrfToken}
              onChange={(e) => setCsrfToken(e.target.value)}
              aria-label="Заголовок X-CSRF-Token"
              className="w-full rounded-lg border border-slate-200 px-3 py-2 font-mono text-xs text-slate-900"
            />
          </div>
          <div className="flex gap-2">
            <button
              type="button"
              onClick={() => { setCsrfOrigin('https://wiki.internal'); setCsrfToken('session-tok-256bit'); }}
              className="rounded border border-slate-200 bg-slate-50 px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-100"
            >
              Валидный запрос
            </button>
            <button
              type="button"
              onClick={() => setCsrfOrigin('https://evil.example')}
              className="rounded border border-slate-200 bg-slate-50 px-2.5 py-1 text-[11px] font-medium text-red-700 hover:bg-red-50"
            >
              Чужой Origin
            </button>
          </div>
          <div
            className={`rounded-lg border p-3 text-xs ${
              csrfCheck.ok
                ? 'border-emerald-200 bg-emerald-50 text-emerald-950'
                : 'border-red-200 bg-red-50 text-red-950'
            }`}
          >
            {csrfCheck.reason}
          </div>
        </div>
      </div>
    </section>
  );
}
