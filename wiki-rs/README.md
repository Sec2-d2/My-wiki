# Oplot Wiki (Rust, Secure by Design)

Внутренняя вики-система на Rust (`#![forbid(unsafe_code)]`) за защищённым **Nginx TLS-прокси**, с жёстким разделением ответственности между **PostgreSQL** (источник истины) и **Redis** (вспомогательный кэш, сессии, rate limiting, challenge-состояния MFA/SSO и очереди).

## Стек и защита периметра

- **Reverse proxy**: `nginx` (TLS 1.2/1.3, HSTS, CSP, `server_tokens off`, edge rate limiting для auth-маршрутов). Контейнер `app` не публикует порты наружу и доступен только во внутренней сети `wiki_backend`.
- **Web**: `axum 0.7` + `tower-http` (строгая типизация extractors `RequireAuth`, `MaybeAuth`, `RequireEditor`, `RequireAdmin`).
- **PostgreSQL**: `sqlx 0.8` (параметризованные запросы, нативные миграции, `tsvector + GIN`, транзакции `FOR UPDATE` для первого админа и защиты последнего администратора).
- **Redis**: `redis 0.27` (`ConnectionManager` с таймаутами, AOF `everysec`, деградация чтения без 500 при падении Redis).
- **Markdown**: `pulldown-cmark` + обязательный санитайзер `ammonia`.
- **Auth & MFA**: `argon2id` + CSPRNG-токены (256 бит) в Redis под SHA-256-хешем + `HttpOnly; Secure; SameSite=Strict`. Встроенный **TOTP MFA (RFC 6238)** с шифрованием секрета AES-256-GCM, 8 одноразовыми recovery-кодами (Argon2) и защитой от replay-атак через Redis.
- **Опциональное SSO**: OIDC (Discovery по HTTPS, PKCE S256, одноразовые `state` и `nonce` в Redis). Выключено по умолчанию (`SSO_ENABLED=false`).
- **Supply Chain & Patching**: `trivy` (vuln + secret + misconfig), `cargo-audit`, `cargo-deny`, **Dependabot**, **Renovate** (auto-merge только после зелёного CI и Trivy), локальный скрипт безопасного автопатчинга.
- **OpenAPI**: `utoipa` + Swagger UI (`/docs`, схема `/api-docs/openapi.json`).

## Быстрый старт

```bash
cp .env.example .env
# Задайте POSTGRES_PASSWORD, REDIS_PASSWORD, WIKI_DOMAIN и ключ шифрования MFA:
# openssl rand -hex 32  -> MFA_MASTER_KEY_HEX
mkdir -p deploy/nginx/certs
# Поместите fullchain.pem и privkey.pem в deploy/nginx/certs/
docker compose up -d --build
```

При старте `oplot-wiki` автоматически применяет миграции SQLx из `migrations/`.

## Первый запуск и создание администратора

В системе нет зашитых паролей или небезопасных учётных записей по умолчанию. При первом запуске доступен одноразовый защищённый маршрут:

- `GET /api/v1/setup/status` — возвращает `{"setup_completed": false}` до создания первого администратора.
- `POST /api/v1/setup/admin` — атомарно (транзакция с `FOR UPDATE` на `app_settings`) создаёт первого `admin`, фиксирует `setup_completed = true` и навсегда блокирует повторный вызов (`409 Conflict`).

Резервный способ через CLI (пароль читается из stdin, не попадает в `ps` и историю shell):

```bash
printf '%s\n' 'StrongUniquePassphrase!2026' | docker compose exec -T app \
  /usr/local/bin/create-admin --username admin --email admin@internal.local
```

## Управление пользователями и видимостью для гостей

Администратор может управлять пользователями и политиками через `/api/v1/admin/*`:
- `GET/POST /api/v1/admin/users` — список и создание пользователей (`reader`, `editor`, `admin`).
- `PATCH /api/v1/admin/users/:id/role` — назначение ролей и других администраторов (защита от снятия прав у последнего активного `admin`).
- `PATCH /api/v1/admin/users/:id/active` — активация/блокировка (защита последнего активного `admin`).
- `GET/PATCH /api/v1/admin/settings` — глобальные политики:
  - `guest_visibility`: `closed` (по умолчанию — гостям всё закрыто, `401`) или `public_only` (гости видят и ищут только статьи с `visibility = "public"`).
  - `require_mfa_for_admins`: при `true` (по умолчанию) администратор не может отключить MFA (`403`).

Уровни видимости статей (`pages.visibility`): `public`, `internal` (только авторизованные), `restricted` (только `editor` и `admin`).

## Опциональное SSO (OIDC)

Для включения SSO заполните в `.env`:

```env
SSO_ENABLED=true
OIDC_ISSUER_URL=https://idp.company.internal/realms/main
OIDC_CLIENT_ID=oplot-wiki
OIDC_CLIENT_SECRET=replace-with-secret
OIDC_REDIRECT_URI=https://wiki.internal.local/api/v1/auth/sso/callback
OIDC_DEFAULT_ROLE=reader
```

Эндпоинты: `GET /api/v1/auth/sso/login` и `GET /api/v1/auth/sso/callback`. Поддерживается только HTTPS Discovery и PKCE S256; редиректы в HTTP-клиенте отключены против SSRF.

## Trivy, сканирование и автопатчинг безопасности

```bash
# Локальная проверка (cargo-audit, cargo-deny, Trivy fs + config + secrets + Docker-образ)
./scripts/security-scan.sh

# Безопасное обновление базовых образов и зависимостей:
# перед перезапуском контейнеров образ проверяется Trivy (exit-code 1 блокирует деплой)
./scripts/auto-patch.sh
```

В репозитории также настроены:
- `.github/workflows/security.yml` — CI-гейт (`cargo audit`, `cargo deny`, `cargo test`, Trivy FS SARIF и Trivy image scan).
- `.github/dependabot.yml` — ежедневные PR для Cargo и Docker, еженедельные для GitHub Actions.
- `renovate.json` — автоматическое слияние patch/security-обновлений только после прохождения обязательных проверок безопасности.
- `trivy.yaml` — единая политика сканирования (`CRITICAL` / `HIGH`, уязвимости, секреты, misconfigurations).

## Запуск тестов

```bash
cargo test --lib
export DATABASE_URL=postgres://wiki_app:secret@127.0.0.1:5432/oplot_wiki
export REDIS_URL=redis://:secret@127.0.0.1:6379/0
cargo test --test security_tests
```

## Логирование для SIEM, журнал изменений текста и CIS Controls v8

- **SIEM-события (`src/security/siem.rs`, `target = "siem"`)**: строгий штамп времени **UTC RFC 3339 с миллисекундами** (`YYYY-MM-DDTHH:MM:SS.sssZ`), санитайзинг от CRLF/log-injection, поддержка форматов **Elastic Common Schema (ECS 8.11 NDJSON)** и **ArcSight CEF** (`CEF:0|Oplot|Wiki|...`). Пример конфигурации доставки: `deploy/siem/vector.toml.example`.
- **Неизменяемая цепочка SHA-256**: `audit_logs` и `content_change_logs` защищены PostgreSQL-триггерами `BEFORE UPDATE OR DELETE` (append-only) и связаны SHA-256-хешами (`prev_hash → entry_hash`) под `pg_advisory_xact_lock`.
- **Лог изменений текста (`content_change_logs`)**: каждая операция `create`, `update`, `rollback`, `soft_delete` сохраняет автора, роль, UTC-штамп времени, `from_version → to_version`, `lines_added / lines_removed`, `sha256_before / sha256_after` и ограниченный фрагмент diff.
- **Новые эндпоинты аудита (`RequireAdmin`)**:
  - `GET /api/v1/audit?severity=&category=&since=&limit=`
  - `GET /api/v1/audit/export?format=ecs_json|cef` (сам факт экспорта логируется как `audit.export`, CIS 8.9)
  - `GET /api/v1/audit/verify` (проверка целостности SHA-256 цепочек обеих таблиц, CIS 8.3)
  - `GET /api/v1/audit/content-changes?slug=&limit=`
- **Усиление учётных записей и сессий (CIS 5.2, 6.2)**:
  - Временная блокировка аккаунта (`HTTP 423 Locked`) после `max_failed_logins` неудачных входов (настраивается в `app_settings`, по умолчанию 5 попыток / 15 минут).
  - Мгновенный отзыв всех активных сессий пользователя: `POST /api/v1/admin/users/:id/revoke-sessions` (`users.sessions_valid_after`, проверяется в `RequireAuth`).
  - Фиксация попыток повторного использования TOTP-кода (`auth.mfa_replay_blocked`) как события высокой критичности.

## Деградация при отказе Redis

- Авторизованное чтение и гостевое чтение `public`-страниц (в режиме `public_only`) продолжают работать напрямую через PostgreSQL (`X-Cache: BYPASS` / `FILTERED`).
- При потере Redis защищённые маршруты закрываются **fail-closed** (`401 Unauthorized` — `MaybeAuth` деградирует до гостя, `RequireAuth` отклоняет запрос), данные не теряются.
- Логин защищён локальным in-memory fallback limiter на случай недоступности Redis.
