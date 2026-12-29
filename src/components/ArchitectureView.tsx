import { REDIS_KEYS } from '../data/seedWiki';

const PG_TABLES = [
  {
    name: 'app_settings',
    columns: 'id, guest_visibility, require_mfa_for_admins, setup_completed, max_failed_logins, lockout_minutes, audit_retention_days, siem_format',
    constraints: 'Синглтон-строка с FOR UPDATE при bootstrap и политиками CIS 4.1 / 5.2 / 8.3.',
  },
  {
    name: 'users',
    columns: 'id (UUID), username, email, password_hash (Argon2id), role, is_active, mfa_enabled, mfa_secret_enc, auth_provider, failed_login_attempts, locked_until, sessions_valid_after',
    constraints: 'Lockout HTTP 423 после N попыток; мгновенный отзыв сессий через sessions_valid_after.',
  },
  {
    name: 'pages',
    columns: 'id (PK UUID), parent_id (FK pages), slug (UNIQUE CHECK), title, body_md, body_html, section, visibility, version, view_count, deleted_at, search_vector (TSVECTOR)',
    constraints: 'visibility IN (public, internal, restricted); GIN-индекс по search_vector; version >= 1.',
  },
  {
    name: 'page_revisions',
    columns: 'id (PK UUID), page_id (FK pages), version, title, body_md, summary, author_id (FK users), created_at',
    constraints: 'UNIQUE(page_id, version); ON DELETE CASCADE при hard purge страницы.',
  },
  {
    name: 'tags / page_tags',
    columns: 'tags(id, name UNIQUE); page_tags(page_id FK, tag_id FK)',
    constraints: 'Составной PK(page_id, tag_id); каскадное удаление связей.',
  },
  {
    name: 'page_links',
    columns: 'source_page_id (FK pages), target_slug, target_page_id (FK pages NULL)',
    constraints: 'Частичный индекс WHERE target_page_id IS NULL для мгновенного поиска битых ссылок.',
  },
  {
    name: 'attachments',
    columns: 'id (PK UUID), page_id (FK pages), storage_key (SHA-256 UNIQUE), original_name, detected_mime (CHECK), size_bytes (<= 10MB)',
    constraints: 'Белый список MIME зафиксирован CHECK-ограничением прямо в БД.',
  },
  {
    name: 'audit_logs',
    columns: 'id, event_id, event_time (UTC), severity, category, outcome, cis_control, actor_name, ip_addr, request_id, hash_algorithm, prev_hash (128), entry_hash (128), details',
    constraints: 'Append-only триггер PostgreSQL + цепочка ГОСТ Р 34.11-2012 (Стрибог-512); экспорт ECS 8.11 / CEF.',
  },
  {
    name: 'content_change_logs',
    columns: 'id, event_time (UTC), page_slug, from_version, to_version, actor_name, change_type, lines_added, lines_removed, hash_algorithm, sha256_before (128), sha256_after (128), diff_excerpt, entry_hash (128)',
    constraints: 'Append-only триггер + цепочка ГОСТ Стрибог-512 изменений текста (CIS 8.2 / 8.3).',
  },
  {
    name: 'page_transfers',
    columns: 'id (UUID), page_id, page_slug, direction (export|import|move), actor_name, scan_engine, scan_clean, findings_count, hash_algorithm, package_digest (128), created_at',
    constraints: 'Append-only триггер trg_page_transfers_append_only; аудит каждого переноса (CIS 10.5).',
  },
  {
    name: 'edge_security_settings',
    columns: 'id (CHECK=1), ddos_enabled, ddos_rps_limit, ddos_burst, ddos_max_concurrent, ddos_ban_minutes, waf_enabled, waf_mode, waf_paranoia_level, waf_auto_update_crs, geoip_enabled, geoip_mode, geoip_countries[], visitor_log_enabled, visitor_retention_days',
    constraints: 'Синглтон-строка политик Anti-DDoS, OWASP ModSecurity CRS 4 WAF, GeoIP и хранения лога посетителей.',
  },
  {
    name: 'ip_bans',
    columns: 'ip_addr (INET PK), reason, source (manual|ddos|waf|geoip), expires_at, created_by, created_at',
    constraints: 'Временные и постоянные блокировки IP с синхронизацией в edge/Nginx.',
  },
  {
    name: 'visitors_log',
    columns: 'id (BIGSERIAL), event_time (UTC), ip_addr (INET), country_code (CHAR 2), device_type, os_name, browser_name, user_agent, method, path, status_code, edge_action, rule_id',
    constraints: 'Индексы по event_time DESC, ip_addr и country_code; ротация по visitor_retention_days (152-ФЗ).',
  },
];

const FLOW_STEPS = [
  { step: '01', title: 'Security Headers & Limit', desc: 'CSP, HSTS, nosniff, frame-ancestors, лимит размера тела запроса.' },
  { step: '02', title: 'Cookie → Auth', desc: 'Чтение HttpOnly/SameSite=Strict cookie → SHA-256(token) → Redis session.' },
  { step: '03', title: 'RBAC & CSRF', desc: 'RequireAuth / RequireEditor / RequireAdmin + Origin & constant-time X-CSRF-Token.' },
  { step: '04', title: 'Rate Limit & Validation', desc: 'Оконный лимитер в Redis + newtype-парсинг Slug, TagName, SectionName.' },
  { step: '05', title: 'PG / Redis & Invalidation', desc: 'Транзакция PostgreSQL (optimistic lock) → CacheInvalidator → аудит.' },
];

export function ArchitectureView() {
  return (
    <div className="mx-auto w-full max-w-[1200px] space-y-10 px-4 py-8 lg:px-8">
      <section className="space-y-3">
        <h1 className="text-2xl font-bold tracking-tight text-slate-900">
          Архитектура и границы между хранилищами
        </h1>
        <p className="max-w-[74ch] text-[15px] leading-relaxed text-slate-600">
          PostgreSQL — единственный источник истины. Redis используется исключительно для сессий,
          кэширования, ограничителей частоты запросов и transient-очередей переиндексации.
          Полная очистка или недоступность Redis не приводит к потере данных: чтение автоматически
          переходит на PostgreSQL без ошибок 500.
        </p>
      </section>

      {/* Architecture SVG Diagram */}
      <section className="rounded-xl border border-slate-200 bg-white p-6">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-sm font-semibold text-slate-900">Компонентная схема системы</h2>
          <span className="font-mono text-[11px] text-slate-500">
            wiki_edge (443) → wiki_backend (internal: true)
          </span>
        </div>
        <div className="overflow-x-auto">
          <svg
            viewBox="0 0 980 265"
            className="h-auto w-full min-w-[740px]"
            role="img"
            aria-label="Схема взаимодействия браузера, Nginx TLS proxy, Axum API, опционального OIDC IdP, PostgreSQL, Redis и хранилища вложений"
          >
            <defs>
              <marker id="arrow" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
                <path d="M0,0 L8,4 L0,8 Z" fill="#64748B" />
              </marker>
            </defs>

            {/* Internal network zone */}
            <rect
              x="360"
              y="10"
              width="605"
              height="245"
              rx="10"
              fill="#F8FAFC"
              stroke="#CBD5E1"
              strokeWidth="1.2"
              strokeDasharray="6 4"
            />
            <text x="374" y="29" fontSize="11" fontWeight="600" fill="#64748B">
              Изолированная сеть Docker: wiki_backend (нет портов наружу)
            </text>

            {/* Browser */}
            <rect x="14" y="75" width="128" height="76" rx="8" fill="#F8FAFC" stroke="#CBD5E1" strokeWidth="1.5" />
            <text x="78" y="106" textAnchor="middle" fontSize="12.5" fontWeight="600" fill="#0F172A">Браузер / CLI</text>
            <text x="78" y="125" textAnchor="middle" fontSize="10.5" fill="#64748B">HTTPS · Cookie</text>

            {/* Nginx Proxy */}
            <rect x="178" y="54" width="154" height="118" rx="8" fill="#FFFFFF" stroke="#0F172A" strokeWidth="1.5" />
            <text x="255" y="81" textAnchor="middle" fontSize="12.5" fontWeight="700" fill="#0F172A">Nginx (edge)</text>
            <text x="255" y="101" textAnchor="middle" fontSize="10.5" fill="#334155">TLS 1.2 / 1.3 · HSTS</text>
            <text x="255" y="119" textAnchor="middle" fontSize="10.5" fill="#334155">CSP · server_tokens off</text>
            <text x="255" y="137" textAnchor="middle" fontSize="10.5" fill="#334155">Auth Rate Limit (10/m)</text>
            <text x="255" y="155" textAnchor="middle" fontSize="10.5" fill="#64748B">порты 80 / 443</text>

            {/* Optional OIDC IdP */}
            <rect x="178" y="192" width="154" height="54" rx="8" fill="#FFFFFF" stroke="#64748B" strokeWidth="1.2" strokeDasharray="4 3" />
            <text x="255" y="216" textAnchor="middle" fontSize="11.5" fontWeight="600" fill="#334155">OIDC IdP (SSO)</text>
            <text x="255" y="233" textAnchor="middle" fontSize="10" fill="#64748B">Опционально · PKCE S256</text>

            {/* Axum App */}
            <rect x="378" y="48" width="222" height="148" rx="8" fill="#EFF6FF" stroke="#1D4ED8" strokeWidth="1.5" />
            <text x="489" y="75" textAnchor="middle" fontSize="12.5" fontWeight="700" fill="#1E3A8A">oplot-wiki (Rust / Axum)</text>
            <text x="489" y="96" textAnchor="middle" fontSize="10.5" fill="#334155">#![forbid(unsafe_code)]</text>
            <text x="489" y="114" textAnchor="middle" fontSize="10.5" fill="#334155">MaybeAuth · CSRF · RBAC</text>
            <text x="489" y="132" textAnchor="middle" fontSize="10.5" fill="#334155">MFA TOTP · OIDC · Setup Lock</text>
            <text x="489" y="150" textAnchor="middle" fontSize="10.5" fill="#334155">pulldown-cmark + ammonia</text>
            <text x="489" y="170" textAnchor="middle" fontSize="10" fill="#64748B">внутренний порт 8080</text>

            {/* PostgreSQL */}
            <rect x="646" y="42" width="302" height="72" rx="8" fill="#FFFFFF" stroke="#0F172A" strokeWidth="1.5" />
            <text x="797" y="69" textAnchor="middle" fontSize="12.5" fontWeight="600" fill="#0F172A">PostgreSQL 16 (Источник истины)</text>
            <text x="797" y="90" textAnchor="middle" fontSize="10.5" fill="#64748B">pages · revisions · settings · MFA · FTS GIN</text>

            {/* Redis */}
            <rect x="646" y="128" width="302" height="60" rx="8" fill="#FFFFFF" stroke="#64748B" strokeWidth="1.5" strokeDasharray="5 3" />
            <text x="797" y="152" textAnchor="middle" fontSize="12.5" fontWeight="600" fill="#0F172A">Redis 7 (AOF everysec · эфемерный слой)</text>
            <text x="797" y="171" textAnchor="middle" fontSize="10.5" fill="#64748B">session · cache · mfa:used · sso:state · rl</text>

            {/* Uploads */}
            <rect x="646" y="201" width="302" height="40" rx="8" fill="#FFFFFF" stroke="#CBD5E1" strokeWidth="1.5" />
            <text x="797" y="225" textAnchor="middle" fontSize="11.5" fontWeight="600" fill="#334155">Том вложений (вне webroot, SHA-256)</text>

            {/* Arrows */}
            <line x1="142" y1="113" x2="176" y2="113" stroke="#64748B" strokeWidth="1.5" markerEnd="url(#arrow)" />
            <line x1="332" y1="113" x2="376" y2="113" stroke="#64748B" strokeWidth="1.5" markerEnd="url(#arrow)" />
            <line x1="378" y1="168" x2="334" y2="215" stroke="#64748B" strokeWidth="1.2" strokeDasharray="4 3" markerEnd="url(#arrow)" />
            <line x1="600" y1="88" x2="644" y2="78" stroke="#64748B" strokeWidth="1.5" markerEnd="url(#arrow)" />
            <line x1="600" y1="132" x2="644" y2="152" stroke="#64748B" strokeWidth="1.5" markerEnd="url(#arrow)" />
            <line x1="600" y1="165" x2="644" y2="218" stroke="#64748B" strokeWidth="1.5" markerEnd="url(#arrow)" />
          </svg>
        </div>
      </section>

      {/* Request Flow */}
      <section className="space-y-4">
        <h2 className="text-lg font-semibold text-slate-900">Поток обработки запроса</h2>
        <div className="grid grid-cols-1 gap-3 md:grid-cols-5">
          {FLOW_STEPS.map((s) => (
            <div key={s.step} className="rounded-lg border border-slate-200 bg-white p-4">
              <div className="font-mono text-xs tabular-nums text-blue-700">{s.step}</div>
              <div className="mt-1 text-sm font-semibold text-slate-900">{s.title}</div>
              <p className="mt-1 text-xs leading-relaxed text-slate-600">{s.desc}</p>
            </div>
          ))}
        </div>
      </section>

      {/* Redis Keys Table */}
      <section className="space-y-3">
        <div>
          <h2 className="text-lg font-semibold text-slate-900">Ключи Redis (префикс wiki:v1:)</h2>
          <p className="text-xs text-slate-500">
            Все ключи формируются только через типизированный модуль{' '}
            <code className="font-mono">src/cache_redis/keys.rs</code>. Инвалидация выполняется
            через единый <code className="font-mono">CacheInvalidator</code>.
          </p>
        </div>
        <div className="overflow-x-auto rounded-xl border border-slate-200 bg-white">
          <table className="w-full border-collapse text-left text-xs">
            <thead className="border-b border-slate-200 bg-slate-50 font-semibold text-slate-700">
              <tr>
                <th className="px-4 py-3">Ключ</th>
                <th className="px-4 py-3">Тип</th>
                <th className="px-4 py-3">TTL</th>
                <th className="px-4 py-3">Назначение</th>
                <th className="px-4 py-3">Поведение при потере</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {REDIS_KEYS.map((row) => (
                <tr key={row.key} className="hover:bg-slate-50/60">
                  <td className="px-4 py-3 font-mono font-medium text-slate-900 whitespace-nowrap">
                    {row.key}
                  </td>
                  <td className="px-4 py-3 text-slate-600 whitespace-nowrap">{row.type}</td>
                  <td className="px-4 py-3 font-mono tabular-nums text-slate-600 whitespace-nowrap">
                    {row.ttl}
                  </td>
                  <td className="px-4 py-3 text-slate-700">{row.purpose}</td>
                  <td className="px-4 py-3 text-slate-600">{row.onLoss}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* PostgreSQL Schema */}
      <section className="space-y-3">
        <h2 className="text-lg font-semibold text-slate-900">
          Схема БД PostgreSQL (миграции 001–005)
        </h2>
        <div className="overflow-x-auto rounded-xl border border-slate-200 bg-white">
          <table className="w-full border-collapse text-left text-xs">
            <thead className="border-b border-slate-200 bg-slate-50 font-semibold text-slate-700">
              <tr>
                <th className="px-4 py-3">Таблица</th>
                <th className="px-4 py-3">Колонки</th>
                <th className="px-4 py-3">Ограничения и индексы</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {PG_TABLES.map((t) => (
                <tr key={t.name} className="align-top hover:bg-slate-50/60">
                  <td className="px-4 py-3 font-mono font-semibold text-slate-900 whitespace-nowrap">
                    {t.name}
                  </td>
                  <td className="px-4 py-3 font-mono text-slate-700">{t.columns}</td>
                  <td className="px-4 py-3 text-slate-600">{t.constraints}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Trade-offs & V2 */}
      <section className="grid grid-cols-1 gap-6 md:grid-cols-2">
        <div className="rounded-xl border border-slate-200 bg-white p-5">
          <h2 className="mb-3 text-sm font-semibold text-slate-900">Ключевые компромиссы MVP</h2>
          <ul className="space-y-2 text-xs leading-relaxed text-slate-600">
            <li>
              <strong className="text-slate-900">PostgreSQL FTS вместо RediSearch:</strong> меньше
              операционной сложности и 100% консистентность с ревизиями ценой чуть более высокой
              нагрузки на CPU БД при росте корпуса выше сотен тысяч страниц.
            </li>
            <li>
              <strong className="text-slate-900">Сессии fail-closed при падении Redis:</strong>{' '}
              чтение статей не падает (BYPASS), но потеря Redis сбрасывает логины. Это сознательная
              мера безопасности против хранения сессий без TTL или в неподписанных JWT.
            </li>
            <li>
              <strong className="text-slate-900">Optimistic locking вместо блокировок:</strong>{' '}
              простой и предсказуемый HTTP 409 без зависших пессимистичных локов.
            </li>
          </ul>
        </div>
        <div className="rounded-xl border border-slate-200 bg-white p-5">
          <h2 className="mb-3 text-sm font-semibold text-slate-900">План второй версии (v2)</h2>
          <ul className="space-y-2 text-xs leading-relaxed text-slate-600">
            <li>
              <strong className="text-slate-900">WYSIWYG-редактор:</strong> надстройка поверх того же
              Markdown-хранилища и серверной санитаризации ammonia.
            </li>
            <li>
              <strong className="text-slate-900">Комментарии и @упоминания:</strong> отдельная таблица
              в PG + уведомления через Redis Pub/Sub.
            </li>
            <li>
              <strong className="text-slate-900">Real-time соавторство:</strong> CRDT (yrs / Yjs) по
              WebSocket с сохранением финальных снимков в page_revisions.
            </li>
            <li>
              <strong className="text-slate-900">Экспорт и SAML 2.0:</strong> архив Markdown/PDF с
              водяными знаками, S3-адаптер для вложений и корпоративный SAML 2.0 в дополнение к OIDC.
            </li>
          </ul>
        </div>
      </section>
    </div>
  );
}
