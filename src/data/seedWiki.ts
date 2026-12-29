import {
  type AttachmentItem,
  type AuditLogEntry,
  type ContentChangeEntry,
  type ManagedUser,
  type PageRevision,
  type WikiPage,
  buildContentChangeEntry,
  sealAuditChain,
} from '../utils/wikiLogic.ts';

export const SEED_USERS: ManagedUser[] = [
  {
    id: 'u-admin',
    username: 'admin',
    email: 'admin@internal.local',
    role: 'admin',
    isActive: true,
    mfaEnabled: true,
    authProvider: 'local',
  },
  {
    id: 'u-elena',
    username: 'elena',
    email: 'elena@internal.local',
    role: 'editor',
    isActive: true,
    mfaEnabled: true,
    authProvider: 'local',
  },
  {
    id: 'u-dmitry',
    username: 'dmitry',
    email: 'dmitry@internal.local',
    role: 'editor',
    isActive: true,
    mfaEnabled: false,
    authProvider: 'oidc',
  },
  {
    id: 'u-igor',
    username: 'igor',
    email: 'igor@internal.local',
    role: 'reader',
    isActive: true,
    mfaEnabled: false,
    authProvider: 'local',
  },
];

export const SEED_PAGES: WikiPage[] = [
  {
    id: 'p-root-arch',
    parentId: null,
    slug: 'architecture/overview',
    title: 'Архитектура Oplot Wiki',
    section: 'architecture',
    visibility: 'public',
    tags: ['rust', 'axum', 'architecture'],
    version: 3,
    viewCount: 148,
    updatedBy: 'admin',
    updatedAt: '2026-12-28T10:15:00Z',
    deletedAt: null,
    bodyMd: `# Архитектура Oplot Wiki

Внутренняя база знаний построена на Rust (` + '`#![forbid(unsafe_code)]`' + `) с жёстким разделением ответственности между источником истины и ускоряющим слоем.

## Выбор стека

- **Axum 0.7** вместо actix-web: минимальная поверхность зависимостей, нативная работа с Tokio и строгие compile-time extractors.
- **SQLx 0.8** вместо Diesel: чистый параметризованный SQL без DSL-слоя, нативные миграции, удобная работа с PostgreSQL \`tsvector + GIN\`.
- **Redis 7** с режимом AOF \`everysec\`: сессии, read-through кэш, rate limiting и FIFO-очередь переиндексации.

| Слой | Технология | Ответственность |
| --- | --- | --- |
| API | Axum + Tower | Маршрутизация, лимиты тела, заголовки |
| Данные | PostgreSQL 16 | Контент, ревизии, права, аудит, FTS |
| Кэш | Redis 7 | Сессии, кэш, счётчики, очереди |
| Рендер | pulldown-cmark + ammonia | Markdown → безопасный HTML |

## Связанные документы

- Быстрый старт и настройка оформления: [[guides/user-guide|Руководство пользователя]].
- Резервное копирование и восстановление: [[operations/backup-runbook|Регламент резервного копирования]].
- Подробнее о разделении хранилищ: [[architecture/storage-boundaries|Границы PostgreSQL и Redis]].
- Как работают куки, Argon2id и CSRF: [[security/auth-and-rbac|Аутентификация и RBAC]].
- Планы по интеграции внешнего IdP: [[security/sso-saml-v2|SSO SAML v2 (план)]].`,
  },
  {
    id: 'p-storage',
    parentId: 'p-root-arch',
    slug: 'architecture/storage-boundaries',
    title: 'Границы PostgreSQL и Redis',
    section: 'architecture',
    visibility: 'internal',
    tags: ['postgres', 'redis', 'architecture'],
    version: 2,
    viewCount: 112,
    updatedBy: 'elena',
    updatedAt: '2026-12-28T09:40:00Z',
    deletedAt: null,
    bodyMd: `# Границы между хранилищами

Главный принцип: **потеря или полная очистка Redis не приводит к потере контента**.

## Что живёт только в PostgreSQL

- Тексты статей, иерархия разделов (\`parent_id\`) и \`slug\`.
- Полная история ревизий (\`page_revisions\`) с каскадным удалением только при hard purge.
- Граф ссылок (\`page_links\`), включая целевые slug для выявления битых ссылок.
- Пользователи, роли (\`reader\`, \`editor\`, \`admin\`), метаданные вложений и журнал аудита (\`audit_logs\`).

## Что живёт в Redis

- Сессии пользователей под SHA-256-хешем токена (\`wiki:v1:session:*\`).
- Кэш страниц, дерева разделов, списков «Недавно изменённые» и «Популярные».
- Счётчики rate limiting (\`wiki:v1:rl:*\`) и очередь переиндексации ссылок.

## Поведение при падении Redis

\`\`\`rust
if let Some(cached) = state.redis.get_json::<PageDetail>(&cache_key).await {
    return Ok(with_cache_header(Json(cached), "HIT"));
}
let page = state.pg.get_page_by_slug(&slug).await?;
Ok(with_cache_header(Json(page), "BYPASS"))
\`\`\`

Переключите тумблер **Redis** в левой панели, чтобы увидеть деградацию вживую без ошибок 500. См. также [[architecture/overview|Обзор архитектуры]] и [[operations/backup-runbook|Регламент резервного копирования]].`,
  },
  {
    id: 'p-auth',
    parentId: null,
    slug: 'security/auth-and-rbac',
    title: 'Аутентификация и RBAC',
    section: 'security',
    visibility: 'restricted',
    tags: ['security', 'auth', 'rbac'],
    version: 2,
    viewCount: 164,
    updatedBy: 'admin',
    updatedAt: '2026-12-28T11:20:00Z',
    deletedAt: null,
    bodyMd: `# Аутентификация и авторизация

Вся проверка прав выполняется **только на сервере** через Axum extractors по принципу deny-by-default.

## Параметры сессий и паролей

- Пароли: **Argon2id** (64 МиБ памяти, 3 итерации, соль CSPRNG). При несуществующем логине выполняется \`dummy_verify()\`.
- Токен сессии: 256 бит энтропии из \`OsRng\`. В Redis хранится только \`SHA-256(token)\`.
- Cookie: \`HttpOnly; Secure; SameSite=Strict; Path=/\`.
- Ротация при логине: старый ключ в Redis удаляется, выдаётся новый токен и новый \`csrf_token\`.

## Матрица ролей

| Действие | reader | editor | admin |
| --- | --- | --- | --- |
| Чтение страниц и поиск | Да | Да | Да |
| Создание / правка / откат | Нет (403) | Да | Да |
| Загрузка вложений | Нет (403) | Да | Да |
| Журнал аудита и роли | Нет (403) | Нет (403) | Да |

## Проверка защиты от XSS

Пример ниже демонстрирует, как опасная разметка нейтрализуется парсером:
<script>alert('xss-blocked')</script>

Связанная документация: [[security/uploads-policy|Политика загрузки вложений]] и [[architecture/overview|Обзор архитектуры]].`,
  },
  {
    id: 'p-uploads',
    parentId: 'p-auth',
    slug: 'security/uploads-policy',
    title: 'Политика загрузки вложений',
    section: 'security',
    visibility: 'internal',
    tags: ['security', 'uploads'],
    version: 1,
    viewCount: 79,
    updatedBy: 'dmitry',
    updatedAt: '2026-12-27T17:10:00Z',
    deletedAt: null,
    bodyMd: `# Политика загрузки вложений

Расширение файла никогда не считается достоверным. Сервер проверяет первые байты (**magic bytes**) через крейт \`infer\`.

## Разрешённые MIME-типы

- Изображения: \`image/png\`, \`image/jpeg\`, \`image/webp\`, \`image/gif\`.
- Документы: \`application/pdf\` и чистый текст \`text/plain\` без HTML/SVG/XML.
- **Запрещено**: SVG (риск встроенного JS), HTML, ELF/EXE/скрипты.

## Безопасная отдача

- Хранилище адресуется по \`SHA-256\`-ключу вне webroot (защита от path traversal).
- Все файлы отдаются с \`Content-Disposition: attachment\` и \`X-Content-Type-Options: nosniff\`.

Перейдите во вкладку **Вложения**, чтобы проверить реальный файл или тестовые образцы подмены MIME. Назад к [[security/auth-and-rbac|Аутентификации и RBAC]].`,
  },
  {
    id: 'p-backup',
    parentId: null,
    slug: 'operations/backup-runbook',
    title: 'Регламент резервного копирования',
    section: 'operations',
    visibility: 'public',
    tags: ['postgres', 'operations'],
    version: 1,
    viewCount: 62,
    updatedBy: 'elena',
    updatedAt: '2026-12-26T14:00:00Z',
    deletedAt: null,
    bodyMd: `# Регламент резервного копирования

Поскольку единственным источником истины является PostgreSQL + хранилище вложений, резервное копирование Redis **не требуется** для восстановления данных.

## Расписание

1. Ежедневный \`pg_dump -Fc\` с шифрованием и хранением 30 дней.
2. Непрерывная архивация WAL для RPO ≤ 5 минут.
3. Еженедельная проверка восстановления в изолированный стенд.

## Быстрая проверка целостности

\`\`\`bash
pg_restore --list oplot_wiki_latest.dump | head -n 20
docker compose exec redis redis-cli PING
\`\`\`

См. также [[architecture/overview|Архитектура Oplot Wiki]], [[guides/user-guide|Руководство пользователя]] и [[architecture/storage-boundaries|Границы PostgreSQL и Redis]].`,
  },
  {
    id: 'p-admin-guide',
    parentId: null,
    slug: 'operations/admin-guide',
    title: 'Руководство администратора и публикация',
    section: 'operations',
    visibility: 'internal',
    tags: ['operations', 'admin', 'deploy', 'gost', 'security'],
    version: 2,
    viewCount: 94,
    updatedBy: 'admin',
    updatedAt: '2026-12-28T14:20:00Z',
    deletedAt: null,
    bodyMd: `# Руководство администратора Oplot Wiki

Документ описывает развёртывание (в том числе в контейнере **Proxmox VE LXC**), **публикацию приложения в production**, настройку **Anti-DDoS, WAF (OWASP ModSecurity CRS 4) и GeoIP**, журнал посетителей, управление доступом, SIEM-мониторинг и криптографический профиль ГОСТ.

Полная сводка реализованных защит вынесена в отдельную статью: [[security/security-changelog|Что реализовано по безопасности (сводка)]].

## 1. Требования к серверу

- Linux x86_64/arm64 (2 vCPU, 4 ГБ RAM, 20 ГБ SSD под PostgreSQL и вложения).
- Установленные Docker Engine 24+ и Docker Compose v2 (либо хост **Proxmox VE 8+** для запуска в непривилегированном LXC).
- Доменное имя, направленное на IP-адрес сервера (порты **80** и **443**).
- Опционально: корпоративный IdP (Keycloak / Authentik / ADFS) с поддержкой OIDC + PKCE S256 и демон ClamAV (\`clamd\`) для антивирусного сканирования при переносе статей.

## 2. Способ публикации приложения (Docker Compose)

### Шаг 1. Подготовка конфигурации и секретов

Создайте файл \`.env\` из шаблона и сгенерируйте независимые криптографические секреты (не храните \`.env\` в Git):

\`\`\`bash
cp .env.example .env
openssl rand -hex 32   # POSTGRES_PASSWORD / REDIS_PASSWORD
openssl rand -hex 32   # MFA_MASTER_KEY_HEX (32 байта)
openssl rand -hex 32   # GOST_TRANSFER_KEY_HEX (ключ Кузнечик-MGM)
\`\`\`

Обязательные переменные:

| Переменная | Назначение |
| --- | --- |
| \`PUBLIC_DOMAIN\` | Публичный домен вики (например, \`wiki.company.ru\`) |
| \`PUBLIC_ORIGIN\` | Полный origin для CSRF (\`https://wiki.company.ru\`) |
| \`POSTGRES_PASSWORD\` | Пароль БД PostgreSQL 16 |
| \`REDIS_PASSWORD\` | Пароль Redis 7 (AOF \`everysec\`) |
| \`MFA_MASTER_KEY_HEX\` | Мастер-ключ шифрования TOTP-секретов |
| \`CLAMAV_ADDR\` | Адрес ClamAV TCP (\`clamav:3310\`, опционально) |
| \`SSO_ENABLED\` | \`false\` по умолчанию; \`true\` для входа через OIDC |

### Шаг 2. Выпуск TLS-сертификата (Let's Encrypt / корпоративный УЦ)

Поместите сертификат и ключ в каталог \`deploy/nginx/certs/\` (\`fullchain.pem\`, \`privkey.pem\`). Для автоматического выпуска через ACME:

\`\`\`bash
certbot certonly --standalone -d wiki.company.ru
ln -sf /etc/letsencrypt/live/wiki.company.ru/fullchain.pem deploy/nginx/certs/fullchain.pem
ln -sf /etc/letsencrypt/live/wiki.company.ru/privkey.pem   deploy/nginx/certs/privkey.pem
\`\`\`

Внутренний Nginx (\`deploy/nginx/wiki.conf.template\`) включает **TLS 1.2/1.3**, HSTS, \`server_tokens off\`, CSP \`script-src 'self'\` и edge rate limit на маршрутах аутентификации. Контейнеры \`app\`, \`postgres\` и \`redis\` изолированы во внутренней сети \`wiki_backend\` и **не публикуют порты наружу**.

### Шаг 3. Сборка, сканирование и запуск (включая WAF)

\`\`\`bash
# 1. Проверка зависимостей и контейнера перед публикацией
./scripts/security-scan.sh      # Trivy + cargo-audit + cargo-deny

# 2. Сборка и запуск стека вместе с автоматическим WAF (OWASP CRS 4)
docker compose -f docker-compose.yml -f deploy/waf/docker-compose.waf.yml up -d --build

# 3. Проверка готовности
curl -fsS https://wiki.company.ru/health
\`\`\`

### Шаг 4. Первоначальная инициализация администратора

Откройте \`https://wiki.company.ru\` и создайте первого администратора (пароль от **12 символов**). После создания маршрут \`POST /api/v1/setup/admin\` **блокируется навсегда (HTTP 409 Conflict)** на уровне транзакции PostgreSQL (\`FOR UPDATE\`). Сразу подключите MFA (TOTP) и сохраните 8 recovery-кодов.

## 3. Развёртывание в контейнере Proxmox VE (LXC)

В репозитории подготовлен комплект \`deploy/proxmox/\` для быстрого запуска на **непривилегированном** контейнере Debian 12 LXC с включённым PVE Firewall:

1. **На хосте Proxmox VE** создайте контейнер (ID \`210\`, \`nesting=1,keyctl=1\`, \`unprivileged=1\`, лимиты памяти и процессов):
   \`\`\`bash
   ./deploy/proxmox/create-lxc.sh 210 wiki.company.ru
   \`\`\`
2. **Примените правила межсетевого экрана Proxmox** (политика DROP по умолчанию, разрешены только 443, 80 и SSH из админской подсети):
   \`\`\`bash
   cp deploy/proxmox/oplot-wiki.fw.example /etc/pve/firewall/210.fw
   \`\`\`
3. **Внутри LXC-контейнера** запустите скрипт подготовки (ставит Docker Engine, UFW, \`fail2ban\`, \`unattended-upgrades\`, hardening ядра \`sysctl\` от SYN-flood и поднимает стек с WAF):
   \`\`\`bash
   ./deploy/proxmox/provision-wiki.sh wiki.company.ru
   \`\`\`

## 4. Anti-DDoS, WAF (OWASP ModSecurity CRS 4) и GeoIP

Все три контура настраиваются администратором прямо из веб-интерфейса во вкладке **Безопасность** (в Rust-бэкенде защищено \`RequireAdmin\`, маршруты \`GET/PATCH /api/v1/admin/edge-settings\`):

- **Anti-DDoS**: ограничение RPS, burst и одновременных соединений на IP с автоматическим временным баном (\`ip_bans\`, HTTP 429). На уровне ядра и PVE дополняется \`syncookies\`, лимитами соединений и \`fail2ban\`.
- **Автоматический open-source WAF**: контейнер \`owasp/modsecurity-crs:4-nginx-alpine\` (\`deploy/waf/docker-compose.waf.yml\`). В веб-интерфейсе доступны режимы \`blocking\` / \`detection\` / \`off\`, уровень строгости **Paranoia Level 1–4**, автообновление правил CRS и переключатели классов проверок (SQLi, XSS, Path Traversal, RCE, сканеры уязвимостей).
- **Блокировка по GeoIP**: фильтрация по кодам стран ISO-3166-1 alpha-2 в режиме **denylist** (чёрный список) или **allowlist** (белый список) и политика для неопределённой страны (\`allow\` / \`block\`). В промышленном контуре заголовок \`X-GeoIP-Country\` передаётся от базы MaxMind GeoLite2 / GeoIP2 (\`.mmdb\`) на Nginx edge.

Каждое изменение политик фиксируется в журнале аудита (\`admin.edge_settings_update\`).

## 5. Список посетителей сайта, устройств и 152-ФЗ

Таблица PostgreSQL \`visitors_log\` и панель **«Посетители сайта и их устройства»** во вкладке **Безопасность** фиксируют: время (UTC), IP-адрес, страну GeoIP, тип устройства (\`desktop\` / \`mobile\` / \`tablet\` / \`bot\`), ОС, браузер, путь, HTTP-статус и вердикт периметра (\`ALLOW\`, \`WAF BLOCK\`, \`DDOS BAN\`, \`GEO BLOCK\`, \`IP BAN\`).

- Администратор может фильтровать записи, задавать срок хранения (\`visitor_retention_days\`, по умолчанию **90 дней** в соответствии с принципом минимизации данных / 152-ФЗ) и выполнять быстрый **Бан IP / Разбанить** (\`DELETE /api/v1/admin/visitors/ban/:ip\`).

## 6. Политики доступа, ГОСТ и автопатчинг

- По умолчанию действует \`guest_visibility = closed\`: неавторизованные пользователи получают **HTTP 401** на просмотр и **запрет любых правок**. В режиме \`public_only\` гости могут только читать статьи с меткой *Публичная*.
- При компрометации учётной записи нажмите **«Отозвать сессии»** (CIS 6.2) — обновляется \`sessions_valid_after\`.
- Журнал событий (\`audit_logs\`) и лог изменений текста (\`content_change_logs\`) защищены append-only триггерами PostgreSQL и цепочкой **ГОСТ Р 34.11-2012 (Стрибог-512, RFC 6986)** — 256 бит квантовой стойкости к поиску прообраза (алгоритм Гровера). Экспорт доступен в **ECS 8.11 NDJSON** и **ArcSight CEF**.
- Симметричное шифрование в модуле ГОСТ использует **ГОСТ Р 34.12-2015 «Кузнечик»-MGM (RFC 9058)**. Для постквантовой асимметрики (ТК 26 / ML-KEM-1024 / SLH-DSA) на периметре подключается сертифицированное СКЗИ (TLS-шлюз/HSM).
- Скрипт \`scripts/auto-patch.sh\` обновляет пакеты и образы, обязательно прогоняя CI и Trivy до перезапуска контейнеров.
- См. также [[operations/backup-runbook|Регламент резервного копирования]] и [[guides/user-guide|Руководство пользователя]].`,
  },
  {
    id: 'p-user-guide',
    parentId: null,
    slug: 'guides/user-guide',
    title: 'Руководство пользователя',
    section: 'guides',
    visibility: 'public',
    tags: ['guides', 'users', 'markdown', 'transfer'],
    version: 1,
    viewCount: 83,
    updatedBy: 'elena',
    updatedAt: '2026-12-28T13:15:00Z',
    deletedAt: null,
    bodyMd: `# Руководство пользователя Oplot Wiki

Краткая инструкция по поиску, работе со статьями, безопасному переносу материалов и настройке внешнего вида интерфейса.

## 1. Роли и права доступа

| Роль | Просмотр | Создание и правка | Перенос статей | Аудит и пользователи |
| --- | --- | --- | --- | --- |
| **Гость** | Только при \`public_only\` | Запрещено (401) | Запрещено (401) | Запрещено (401) |
| **reader** | Разрешено (\`public\` / \`internal\`) | Запрещено (403) | Запрещено (403) | Запрещено (403) |
| **editor** | Все статьи | Разрешено | Разрешено (после проверки) | Запрещено (403) |
| **admin** | Все статьи | Разрешено | Разрешено (после проверки) | Разрешено |

Любая попытка изменить статью без прав блокируется сервером и фиксируется в журнале аудита безопасности.

## 2. Поиск, чтение и редактирование

- Используйте строку **«Поиск по статьям»** и фильтры по разделам/тегам в левой панели.
- Для ссылок на другие статьи используйте синтаксис \`[[razdel/slug|Название]]\` — обратные и битые ссылки видны в правой колонке **Оглавление**.
- При редактировании включена защита от перезаписи чужих правок (**optimistic locking**): если коллега успел сохранить новую версию, система вернёт понятное предупреждение **HTTP 409** и предложит принять свежую версию.
- Во вкладке **История** доступен построчный diff и безопасный откат (создаёт новую ревизию, не стирая историю).

## 3. Перенос статьи одной кнопкой (с проверкой на вредоносы)

Кнопка **«Перенести»** в шапке статьи (доступна ролям \`editor\` и \`admin\`) позволяет:

1. **Экспортировать пакет \`.oplot.json\`** для переноса на другой экземпляр Oplot Wiki — конверт запечатывается контрольной суммой **ГОСТ Р 34.11-2012 (Стрибог-512)**.
2. **Переместить статью в другой раздел** одним кликом с обновлением \`slug\` и сохранением истории.
3. **Импортировать пакет \`.oplot.json\`** с обязательной проверкой целостности ГОСТ.

> Перед каждым экспортом, перемещением и импортом запускается **обязательная проверка на вредоносы** (тестовая сигнатура антивируса, скрытые скрипты/XSS, SVG-инъекции, команды удалённой загрузки и запуска скриптов, закодированный PowerShell, Trojan Source BiDi-символы, утечки приватных ключей и токенов). При обнаружении угрозы перенос **жёстко блокируется**, а событие записывается в SIEM-журнал.

## 4. Настройка интерфейса («Оформление»)

Нажмите кнопку **«Оформление»** в верхней панели, чтобы настроить рабочее пространство под себя:

- **Тема**: *Светлая*, *Тёплая бумага (sepia)* или *Тёмная*.
- **Акцентный цвет**: *Сапфир*, *Изумруд*, *Графит* или *Бордо*.
- **Плотность**, **шрифт статей** (*Гротеск / Антиква / Моноширинный*), **размер текста** и **ширина полосы**.
- Показ или скрытие правой колонки оглавления и компактная боковая панель.

Все настройки сохраняются в браузере и применяются мгновенно. На периметре сайта работают автоматический WAF, защита Anti-DDoS и GeoIP-фильтрация; полный перечень мер опубликован в статье [[security/security-changelog|Что реализовано по безопасности (сводка)]]. См. также [[architecture/overview|Обзор архитектуры]] и [[operations/admin-guide|Руководство администратора]].`,
  },
  {
    id: 'p-security-changelog',
    parentId: null,
    slug: 'security/security-changelog',
    title: 'Что реализовано по безопасности (сводка)',
    section: 'security',
    visibility: 'internal',
    tags: ['security', 'cis', 'waf', 'gost', 'proxmox'],
    version: 1,
    viewCount: 71,
    updatedBy: 'admin',
    updatedAt: '2026-12-28T14:25:00Z',
    deletedAt: null,
    bodyMd: `# Что реализовано по безопасности в Oplot Wiki

Сводный документ перечисляет все защитные механизмы, внедрённые на уровне кода Rust, базы данных PostgreSQL, кэша Redis, веб-интерфейса и инфраструктуры развёртывания.

## 1. Безопасная разработка и разделение хранилищ

- Rust с директивой **forbid(unsafe_code)**, строгие newtype-обёртки для путей, тегов и ключей кэша.
- Параметризованный SQL (SQLx) и полнотекстовый поиск PostgreSQL FTS без конкатенации строк.
- Санитаризация Markdown (pulldown-cmark и ammonia), строгий CSP и защитные HTTP-заголовки.
- **PostgreSQL 16** — единственный источник истины; **Redis 7** (AOF everysec) хранит только сессии, кэш, счётчики и очереди. При отказе Redis контент не теряется, чтение переходит на БД.
- Оптимистичные блокировки (**HTTP 409**) против перезаписи чужих правок и мягкое удаление статей.

## 2. Аутентификация, RBAC, MFA и SSO

- Пароли и recovery-коды: **Argon2id** (64 МиБ) с dummy-проверкой от timing-атак.
- Cookie-сессии **HttpOnly, Secure, SameSite=Strict** (в Redis хранится только хеш токена); проверка Origin и constant-time сравнение CSRF-токена.
- Одноразовое создание первого администратора (транзакция **FOR UPDATE**, после завершения — **HTTP 409 навсегда**).
- Защита от снятия прав у последнего активного администратора.
- **MFA (TOTP RFC 6238)** с шифрованием секрета AES-256-GCM, 8 одноразовыми recovery-кодами и защитой от повторного использования в Redis.
- Опциональное **SSO (OIDC + PKCE S256)** с одноразовыми state и nonce в Redis, выключенное по умолчанию.
- **Запрет изменений неавторизованным пользователям**: гости получают **HTTP 401**, роль reader — **HTTP 403**, все попытки пишутся в аудит.
- Временная блокировка аккаунта при переборе пароля (**HTTP 423**, CIS 5.2) и мгновенный отзыв всех сессий пользователя (CIS 6.2).

## 3. Периметр, Proxmox VE LXC, Anti-DDoS, WAF и GeoIP

- Развёртывание за **Nginx TLS 1.2/1.3** (HSTS, server_tokens off, rate limit); контейнеры приложения, БД и Redis изолированы в сети **wiki_backend** без открытых host-портов.
- Комплект **deploy/proxmox/** для запуска в непривилегированном контейнере **Proxmox VE Debian 12 LXC** с PVE Firewall (DROP по умолчанию), UFW, fail2ban, sysctl-усилением и автоматическими обновлениями безопасности.
- **Anti-DDoS** (RPS, burst, лимит соединений, автоматический временный бан IP в таблице ip_bans).
- **Автоматический open-source WAF**: OWASP **ModSecurity v3 + CRS 4** (режимы blocking / detection / off, Paranoia Level 1–4, автообновление правил, защита от SQLi, XSS, Path Traversal, RCE и сканеров).
- **Блокировка по GeoIP**: списки ISO-3166-1 alpha-2 в режимах **denylist** / **allowlist** и политика для неопределённых стран.
- Все параметры Anti-DDoS, WAF и GeoIP настраиваются администратором через веб-интерфейс (маршруты защищены RequireAdmin).

## 4. Журнал посетителей, устройств и контроль контента

- Таблица **visitors_log**: фиксация IP, страны GeoIP, типа устройства (desktop / mobile / tablet / bot), ОС, браузера, HTTP-статуса и вердикта WAF/Anti-DDoS, с настройкой срока хранения (минимизация данных / 152-ФЗ) и быстрым баном IP.
- Проверка загружаемых вложений по сигнатуре **magic bytes** (запрет SVG, HTML, исполняемых файлов), отдача как attachment с nosniff.
- **Перенос статей одной кнопкой** строго после обязательной проверки на вредоносные паттерны (антивирусные тестовые сигнатуры, опасная разметка, команды удалённого запуска, закодированный PowerShell, BiDi-символы, утечки приватных ключей) и опционального ClamAV.

## 5. Аудит, SIEM, CIS Controls v8 и ГОСТ

- Append-only триггеры PostgreSQL для журналов безопасности, изменений текста и переносов статей (CIS 8.2 / 8.3).
- Метки времени UTC RFC 3339 с миллисекундами, экспорт в **ECS 8.11 NDJSON** и **ArcSight CEF** (CIS 8.5 / 8.9).
- Замена SHA-256 на **ГОСТ Р 34.11-2012 (Стрибог-512, RFC 6986)** — 256 бит квантовой стойкости к поиску прообраза (алгоритм Гровера) — в цепочках аудита, контрольных суммах текста и конвертах переноса статей.
- Симметричное шифрование **ГОСТ Р 34.12-2015 «Кузнечик»-MGM (RFC 9058)** в криптомодуле; для постквантовой асимметрики (ТК 26 / ML-KEM-1024 / SLH-DSA) предусмотрено подключение сертифицированного СКЗИ на периметре.
- Регулярное сканирование **Trivy** (vuln, secret, misconfig), cargo-audit, cargo-deny и гейтированный автопатчинг (Dependabot, Renovate, auto-patch.sh).

Подробные инструкции по настройке и публикации находятся в [[operations/admin-guide|Руководстве администратора]].`,
  },
  {
    id: 'p-sso-saml',
    parentId: 'p-auth',
    slug: 'security/sso-saml-v2',
    title: 'SSO SAML v2 (план)',
    section: 'security',
    visibility: 'internal',
    tags: ['security', 'sso', 'saml', 'oidc'],
    version: 1,
    viewCount: 38,
    updatedBy: 'admin',
    updatedAt: '2026-12-28T15:00:00Z',
    deletedAt: null,
    bodyMd: `# Интеграция внешнего IdP: SSO SAML v2 (план)

В текущей версии Oplot Wiki поддерживается опциональное **OIDC + PKCE S256** (выключено по умолчанию). Поддержка **SAML 2.0** запланирована как отдельный адаптер поверх общей таблицы \`sso_identities\`.

## Запланированные требования безопасности

- Строгая проверка подписи \`XMLDSig\` (запрет unsigned assertions и XXE-парсинга).
- Проверка \`InResponseTo\`, \`Audience\`, \`Recipient\` и окна времени \`NotBefore\` / \`NotOnOrAfter\`.
- Одноразовые идентификаторы утверждений (\`Assertion ID\`) в Redis для защиты от replay-атак.
- Принудительное сопоставление групп IdP к ролям \`reader\` / \`editor\` / \`admin\` по принципу deny-by-default.

## Связанные материалы

- Текущая схема сессий и RBAC: [[security/auth-and-rbac|Аутентификация и RBAC]].
- Общая архитектура: [[architecture/overview|Архитектура Oplot Wiki]].`,
  },
];

export const SEED_REVISIONS: PageRevision[] = [
  {
    id: 'rev-1',
    pageId: 'p-root-arch',
    version: 1,
    title: 'Архитектура Oplot Wiki',
    summary: 'Черновик архитектуры и стека',
    author: 'admin',
    createdAt: '2026-12-25T12:00:00Z',
    bodyMd: `# Архитектура Oplot Wiki

Внутренняя база знаний на Rust.

## Выбор стека

- Axum 0.7
- SQLx 0.8 + PostgreSQL
- Redis для кэша`,
  },
  {
    id: 'rev-2',
    pageId: 'p-root-arch',
    version: 2,
    title: 'Архитектура Oplot Wiki',
    summary: 'Добавлено обоснование стека и таблица слоёв',
    author: 'elena',
    createdAt: '2026-12-27T15:30:00Z',
    bodyMd: `# Архитектура Oplot Wiki

Внутренняя база знаний построена на Rust (\`#![forbid(unsafe_code)]\`).

## Выбор стека

- **Axum 0.7** вместо actix-web: минимальная поверхность зависимостей и строгие extractors.
- **SQLx 0.8** вместо Diesel: параметризованный SQL и \`tsvector + GIN\`.
- **Redis 7**: сессии, кэш и rate limiting.

| Слой | Технология | Ответственность |
| --- | --- | --- |
| API | Axum + Tower | Маршрутизация, лимиты тела |
| Данные | PostgreSQL 16 | Контент, ревизии, аудит |
| Кэш | Redis 7 | Сессии и кэш |

Подробнее: [[architecture/storage-boundaries|Границы PostgreSQL и Redis]].`,
  },
  {
    id: 'rev-3',
    pageId: 'p-root-arch',
    version: 3,
    title: 'Архитектура Oplot Wiki',
    summary: 'Добавлены ссылки на RBAC и план SAML v2',
    author: 'admin',
    createdAt: '2026-12-28T10:15:00Z',
    bodyMd: SEED_PAGES[0].bodyMd,
  },
  {
    id: 'rev-s1',
    pageId: 'p-storage',
    version: 1,
    title: 'Границы PostgreSQL и Redis',
    summary: 'Базовое описание границ хранилищ',
    author: 'elena',
    createdAt: '2026-12-26T08:00:00Z',
    bodyMd: '# Границы между хранилищами\n\nPostgreSQL хранит статьи и историю. Redis хранит кэш и сессии.',
  },
  {
    id: 'rev-s2',
    pageId: 'p-storage',
    version: 2,
    title: 'Границы PostgreSQL и Redis',
    summary: 'Добавлен код graceful degradation при отказе Redis',
    author: 'elena',
    createdAt: '2026-12-28T09:40:00Z',
    bodyMd: SEED_PAGES[1].bodyMd,
  },
  {
    id: 'rev-a1',
    pageId: 'p-auth',
    version: 1,
    title: 'Аутентификация и RBAC',
    summary: 'Параметры Argon2id и cookie-сессий',
    author: 'admin',
    createdAt: '2026-12-26T11:00:00Z',
    bodyMd: '# Аутентификация и авторизация\n\nПароли: Argon2id. Сессии в Redis с HttpOnly, Secure, SameSite=Strict.',
  },
  {
    id: 'rev-a2',
    pageId: 'p-auth',
    version: 2,
    title: 'Аутентификация и RBAC',
    summary: 'Добавлена матрица ролей и демонстрация XSS-защиты',
    author: 'admin',
    createdAt: '2026-12-28T11:20:00Z',
    bodyMd: SEED_PAGES[2].bodyMd,
  },
];

export const SEED_ATTACHMENTS: AttachmentItem[] = [
  {
    id: 'att-1',
    pageId: 'p-root-arch',
    originalName: 'oplot_context_diagram.png',
    detectedMime: 'image/png',
    sizeBytes: 184320,
    sha256Short: '9f84b2c1d0ae',
    uploadedBy: 'admin',
    createdAt: '2026-12-28T09:12:00Z',
  },
  {
    id: 'att-2',
    pageId: 'p-auth',
    originalName: 'session_threat_model.pdf',
    detectedMime: 'application/pdf',
    sizeBytes: 412890,
    sha256Short: '3c19e7a480f2',
    uploadedBy: 'elena',
    createdAt: '2026-12-27T18:45:00Z',
  },
];

export const SEED_AUDIT: AuditLogEntry[] = sealAuditChain([
  {
    id: 105,
    actor: 'admin',
    role: 'admin',
    action: 'auth.mfa_replay_blocked',
    entityType: 'user',
    entityId: 'admin',
    outcome: 'denied',
    sourceIp: '198.51.100.42',
    detail: 'Повторное использование TOTP-шага заблокировано Redis-ключом mfa:used (HTTP 401).',
    createdAt: '2026-12-28T11:34:12.418Z',
  },
  {
    id: 104,
    actor: 'admin',
    role: 'admin',
    action: 'page.update',
    entityType: 'page',
    entityId: 'security/auth-and-rbac',
    outcome: 'ok',
    sourceIp: '10.24.8.14',
    detail: 'Сохранена версия 2 (+14/-3 строк); инвалидированы ключи tree, recent, popular, page.',
    createdAt: '2026-12-28T11:20:04.205Z',
  },
  {
    id: 103,
    actor: 'admin',
    role: 'admin',
    action: 'page.update',
    entityType: 'page',
    entityId: 'architecture/overview',
    outcome: 'ok',
    sourceIp: '10.24.8.14',
    detail: 'Сохранена версия 3 (+8/-4 строк); поставлена задача в wiki:v1:jobs:reindex.',
    createdAt: '2026-12-28T10:15:11.092Z',
  },
  {
    id: 102,
    actor: 'dmitry',
    role: 'editor',
    action: 'attachment.upload',
    entityType: 'attachment',
    entityId: 'evil.svg',
    outcome: 'denied',
    sourceIp: '10.24.9.55',
    detail: 'Отклонено magic-byte проверкой (image/svg+xml запрещён, HTTP 415).',
    createdAt: '2026-12-28T09:51:22.710Z',
  },
  {
    id: 101,
    actor: 'guest_reader',
    role: 'reader',
    action: 'page.delete',
    entityType: 'page',
    entityId: 'operations/backup-runbook',
    outcome: 'denied',
    sourceIp: '10.24.12.31',
    detail: 'RequireEditor отклонил запрос для роли reader (HTTP 403 FORBIDDEN).',
    createdAt: '2026-12-28T08:30:05.004Z',
  },
]);

export const SEED_CONTENT_CHANGES: ContentChangeEntry[] = (() => {
  const c1 = buildContentChangeEntry([], {
    pageId: 'p-root-arch',
    pageSlug: 'architecture/overview',
    pageTitle: 'Архитектура Oplot Wiki',
    fromVersion: 1,
    toVersion: 2,
    actor: 'elena',
    role: 'editor',
    changeType: 'update',
    summary: 'Добавлено обоснование стека и таблица слоёв',
    bodyBefore: SEED_REVISIONS[0].bodyMd,
    bodyAfter: SEED_REVISIONS[1].bodyMd,
    visibilityBefore: 'public',
    visibilityAfter: 'public',
    timestampUtc: '2026-12-27T15:30:12.340Z',
  });
  const c2 = buildContentChangeEntry([c1], {
    pageId: 'p-root-arch',
    pageSlug: 'architecture/overview',
    pageTitle: 'Архитектура Oplot Wiki',
    fromVersion: 2,
    toVersion: 3,
    actor: 'admin',
    role: 'admin',
    changeType: 'update',
    summary: 'Добавлены ссылки на RBAC и план SAML v2',
    bodyBefore: SEED_REVISIONS[1].bodyMd,
    bodyAfter: SEED_REVISIONS[2].bodyMd,
    visibilityBefore: 'public',
    visibilityAfter: 'public',
    timestampUtc: '2026-12-28T10:15:11.092Z',
  });
  const c3 = buildContentChangeEntry([c2, c1], {
    pageId: 'p-auth',
    pageSlug: 'security/auth-and-rbac',
    pageTitle: 'Аутентификация и RBAC',
    fromVersion: 1,
    toVersion: 2,
    actor: 'admin',
    role: 'admin',
    changeType: 'update',
    summary: 'Добавлена матрица ролей и демонстрация XSS-защиты',
    bodyBefore: SEED_REVISIONS[5].bodyMd,
    bodyAfter: SEED_REVISIONS[6].bodyMd,
    visibilityBefore: 'internal',
    visibilityAfter: 'restricted',
    timestampUtc: '2026-12-28T11:20:04.205Z',
  });
  return [c3, c2, c1];
})();

export interface CisControlRow {
  id: string;
  group: string;
  ig: 'IG1' | 'IG2' | 'IG3';
  title: string;
  status: 'implemented' | 'configurable';
  implementation: string;
  location: string;
}

export const CIS_CONTROLS_V8: CisControlRow[] = [
  {
    id: 'CIS 3.10',
    group: 'CIS 3 · Защита данных',
    ig: 'IG2',
    title: 'Шифрование чувствительных данных при передаче',
    status: 'implemented',
    implementation: 'TLS 1.2/1.3 на Nginx, HSTS, Secure cookies и запрет открытого HTTP для OIDC.',
    location: 'deploy/nginx/wiki.conf.template, src/auth/sso.rs',
  },
  {
    id: 'CIS 3.11',
    group: 'CIS 3 · Защита данных',
    ig: 'IG2',
    title: 'Шифрование секретов в хранилище',
    status: 'implemented',
    implementation: 'TOTP-секреты шифруются AES-256-GCM; пароли и recovery-коды — Argon2id.',
    location: 'src/auth/mfa.rs, src/auth/password.rs',
  },
  {
    id: 'CIS 4.1',
    group: 'CIS 4 · Безопасная конфигурация',
    ig: 'IG1',
    title: 'Защищённые настройки по умолчанию',
    status: 'implemented',
    implementation: 'guest_visibility=closed, require_mfa_for_admins=true, SSO_ENABLED=false, server_tokens off.',
    location: 'migrations/202612280002_*, migrations/202612280003_*',
  },
  {
    id: 'CIS 4.8',
    group: 'CIS 4 · Безопасная конфигурация',
    ig: 'IG2',
    title: 'Минимизация открытых сервисов и портов',
    status: 'implemented',
    implementation: 'Контейнеры app/postgres/redis изолированы во внутренней сети wiki_backend без host-портов.',
    location: 'docker-compose.yml',
  },
  {
    id: 'CIS 5.1',
    group: 'CIS 5 · Управление аккаунтами',
    ig: 'IG1',
    title: 'Инвентаризация и управление учётными записями',
    status: 'implemented',
    implementation: 'Реестр пользователей, блокировка, аудит создания и изменения ролей.',
    location: 'src/api/admin.rs, src/storage_pg/users.rs',
  },
  {
    id: 'CIS 5.2',
    group: 'CIS 5 · Управление аккаунтами',
    ig: 'IG1',
    title: 'Стойкие пароли и блокировка перебора',
    status: 'implemented',
    implementation: 'Argon2id (64 MiB), пароль ≥12 символов для первого admin, lockout HTTP 423 после N попыток.',
    location: 'src/api/auth.rs, src/api/setup.rs',
  },
  {
    id: 'CIS 5.4',
    group: 'CIS 5 · Управление аккаунтами',
    ig: 'IG1',
    title: 'Контроль привилегированных аккаунтов',
    status: 'implemented',
    implementation: 'Одноразовый setup с FOR UPDATE (409 навсегда) и запрет удаления последнего активного admin.',
    location: 'src/api/setup.rs, src/storage_pg/users.rs',
  },
  {
    id: 'CIS 6.2',
    group: 'CIS 6 · Контроль доступа',
    ig: 'IG1',
    title: 'Немедленный отзыв доступа и сессий',
    status: 'implemented',
    implementation: 'POST /admin/users/:id/revoke-sessions (sessions_valid_after) проверяется в RequireAuth.',
    location: 'src/auth/extractor.rs, src/api/admin.rs',
  },
  {
    id: 'CIS 6.3',
    group: 'CIS 6 · Контроль доступа',
    ig: 'IG1',
    title: 'Многофакторная аутентификация (MFA)',
    status: 'implemented',
    implementation: 'TOTP RFC 6238, 8 одноразовых recovery-кодов, replay-защита в Redis, политика обязательности для admin.',
    location: 'src/auth/mfa.rs, src/api/auth.rs',
  },
  {
    id: 'CIS 6.8',
    group: 'CIS 6 · Контроль доступа',
    ig: 'IG3',
    title: 'Ролевой доступ на основе принципа наименьших привилегий',
    status: 'implemented',
    implementation: 'Deny-by-default extractors RequireAuth/RequireEditor/RequireAdmin и фильтр visibility страниц.',
    location: 'src/auth/extractor.rs, src/api/pages.rs',
  },
  {
    id: 'CIS 8.2',
    group: 'CIS 8 · Управление журналами аудита',
    ig: 'IG1',
    title: 'Сбор журналов безопасности и изменений текста',
    status: 'implemented',
    implementation: 'UTC RFC 3339 (мс), таблицы audit_logs и content_change_logs с ГОСТ Стрибог-512 до/после и diff.',
    location: 'src/security/siem.rs, src/security/gost.rs, src/storage_pg/audit.rs',
  },
  {
    id: 'CIS 8.3',
    group: 'CIS 8 · Управление журналами аудита',
    ig: 'IG1',
    title: 'Защита журналов от изменения и удаления',
    status: 'implemented',
    implementation: 'PostgreSQL append-only триггеры + цепочка ГОСТ Р 34.11-2012 (Стрибог-512) + GET /audit/verify.',
    location: 'migrations/202612280003_*, migrations/202612280004_*, src/api/audit.rs',
  },
  {
    id: 'CIS 8.5',
    group: 'CIS 8 · Управление журналами аудита',
    ig: 'IG2',
    title: 'Детализированные события для SIEM',
    status: 'implemented',
    implementation: 'Форматы ECS 8.11 NDJSON и ArcSight CEF с event_id, severity, category, source.ip, request_id и CIS-тегом.',
    location: 'src/security/siem.rs, deploy/siem/vector.toml.example',
  },
  {
    id: 'CIS 8.9',
    group: 'CIS 8 · Управление журналами аудита',
    ig: 'IG2',
    title: 'Централизованный сбор и контроль экспорта логов',
    status: 'configurable',
    implementation: 'Встроенный экспорт ECS/CEF (GET /audit/export с самологированием audit.export) и Vector shipper.',
    location: 'src/api/audit.rs, deploy/siem/vector.toml.example',
  },
  {
    id: 'CIS 10.5',
    group: 'CIS 10 · Защита от вредоносного ПО',
    ig: 'IG2',
    title: 'Контроль вложений и антивирус-скан при переносе статей',
    status: 'implemented',
    implementation: 'Magic-byte проверка (infer), запрет SVG/HTML/ELF/EXE, обязательный скан EICAR/XSS/Trojan Source + опционально ClamAV.',
    location: 'src/security/upload.rs, src/security/malware.rs',
  },
  {
    id: 'CIS 16.11',
    group: 'CIS 16 · Безопасность приложений',
    ig: 'IG2',
    title: 'Сканирование уязвимостей и автопатчинг',
    status: 'implemented',
    implementation: 'Trivy (vuln/secret/misconfig), cargo-audit, cargo-deny, Dependabot, Renovate и auto-patch.sh.',
    location: 'trivy.yaml, .github/workflows/security.yml, scripts/auto-patch.sh',
  },
  {
    id: 'CIS 13.4',
    group: 'CIS 13 · Сетевой мониторинг и защита',
    ig: 'IG2',
    title: 'Периметральная фильтрация трафика (WAF, Anti-DDoS, GeoIP)',
    status: 'implemented',
    implementation: 'OWASP ModSecurity v3 + CRS 4, Anti-DDoS лимиты RPS/conn с ip_bans, GeoIP allowlist/denylist и настройка из веб-панели.',
    location: 'deploy/waf/*, src/security/edge.rs, src/api/edge.rs',
  },
  {
    id: 'CIS 13.10',
    group: 'CIS 13 · Сетевой мониторинг и защита',
    ig: 'IG2',
    title: 'Учёт посетителей, устройств и сетевых аномалий',
    status: 'implemented',
    implementation: 'Таблица visitors_log (IP, GeoIP, устройство, ОС, браузер, вердикт WAF/DDoS) с retention (152-ФЗ) и баном IP.',
    location: 'migrations/202612280005_*, src/api/edge.rs, deploy/proxmox/*',
  },
];

export interface RedisKeySpec {
  key: string;
  type: string;
  ttl: string;
  purpose: string;
  onLoss: string;
}

export const REDIS_KEYS: RedisKeySpec[] = [
  {
    key: 'wiki:v1:session:<sha256>',
    type: 'String (JSON)',
    ttl: '8 ч (env)',
    purpose: 'Сессия пользователя (role, user_id, csrf_token)',
    onLoss: 'Разлогин (401), данные в PG не затронуты',
  },
  {
    key: 'wiki:v1:page:<slug>',
    type: 'String (JSON)',
    ttl: '300 с',
    purpose: 'Кэш отрендеренной страницы с TOC и backlinks',
    onLoss: 'Промах кэша, чтение напрямую из PostgreSQL',
  },
  {
    key: 'wiki:v1:tree:all',
    type: 'String (JSON)',
    ttl: '600 с',
    purpose: 'Кэш дерева разделов для сайдбара',
    onLoss: 'Пересборка из таблицы pages',
  },
  {
    key: 'wiki:v1:list:recent',
    type: 'String (JSON)',
    ttl: '120 с',
    purpose: 'Список «Недавно изменённые»',
    onLoss: 'Запрос ORDER BY updated_at DESC в PG',
  },
  {
    key: 'wiki:v1:list:popular',
    type: 'String (JSON)',
    ttl: '180 с',
    purpose: 'Список «Популярные»',
    onLoss: 'Запрос ORDER BY view_count DESC в PG',
  },
  {
    key: 'wiki:v1:rl:<bucket>:<hash>:<min>',
    type: 'String (INCR)',
    ttl: '120 с',
    purpose: 'Оконный rate limiter (login, mutation, read)',
    onLoss: 'Чтение: fail-open; логин/правка: in-memory fallback',
  },
  {
    key: 'wiki:v1:jobs:reindex',
    type: 'List (FIFO)',
    ttl: 'без TTL',
    purpose: 'Фоновая очередь переиндексации page_links',
    onLoss: 'Связи уже записаны в транзакции PG',
  },
  {
    key: 'wiki:v1:mfa:challenge:<sha256>',
    type: 'String (JSON)',
    ttl: '300 с',
    purpose: 'Одноразовый challenge второго шага входа (TOTP MFA)',
    onLoss: 'Пользователь заново вводит логин и пароль',
  },
  {
    key: 'wiki:v1:mfa:used:<uid>:<step>',
    type: 'String (1)',
    ttl: '90 с',
    purpose: 'Защита от повторного использования (replay) TOTP-кода',
    onLoss: 'Окно шага всего 30 с; базовый MFA остаётся активным',
  },
  {
    key: 'wiki:v1:sso:state:<sha256>',
    type: 'String (JSON)',
    ttl: '300 с',
    purpose: 'Одноразовый OIDC state + nonce + PKCE code_verifier',
    onLoss: 'Повторный редирект на IdP',
  },
];

export interface ThreatRow {
  threat: string;
  mitigation: string;
  location: string;
}

export const THREAT_MODEL: ThreatRow[] = [
  {
    threat: 'Хранимый XSS через Markdown / SVG',
    mitigation: 'Рендер pulldown-cmark + санитайзер ammonia + CSP script-src \'self\' + запрет SVG/HTML при загрузке.',
    location: 'src/domain/markdown.rs, src/security/headers.rs, src/security/upload.rs',
  },
  {
    threat: 'SQL-инъекции в поиске и фильтрах',
    mitigation: 'Только параметризованные запросы sqlx ($1..$N) и websearch_to_tsquery; никакой конкатенации строк.',
    location: 'src/storage_pg/pages.rs, src/storage_pg/search.rs',
  },
  {
    threat: 'CSRF на мутирующих cookie-эндпоинтах',
    mitigation: 'Cookie SameSite=Strict + проверка заголовка Origin + constant-time сравнение X-CSRF-Token.',
    location: 'src/security/csrf.rs, src/auth/extractor.rs',
  },
  {
    threat: 'Обход авторизации / эскалация привилегий',
    mitigation: 'Deny-by-default Axum extractors RequireAuth, RequireEditor, RequireAdmin на каждом маршруте.',
    location: 'src/auth/extractor.rs, src/api/*.rs',
  },
  {
    threat: 'Brute-force логина и перебор имён',
    mitigation: 'Argon2id (64 MiB), dummy_verify() от timing-атак, rate limiter в Redis + in-memory fallback.',
    location: 'src/auth/password.rs, src/security/rate_limit.rs, src/api/auth.rs',
  },
  {
    threat: 'Кража сессий из дампа Redis',
    mitigation: 'CSPRNG-токен 256 бит; в Redis хранится только SHA-256-хеш токена; ротация при логине.',
    location: 'src/auth/session.rs',
  },
  {
    threat: 'Инъекция ключей Redis и Path Traversal',
    mitigation: 'Строгие newtype-обёртки (Slug, TagName, SectionName), RedisKey и проверка starts_with(base_dir).',
    location: 'src/domain/types.rs, src/cache_redis/keys.rs, src/security/upload.rs',
  },
  {
    threat: 'Подмена MIME-типа и загрузка бинарников',
    mitigation: 'Проверка сигнатуры файла (infer) по байтам, белый список MIME, Content-Disposition: attachment.',
    location: 'src/security/upload.rs, src/api/attachments.rs',
  },
  {
    threat: 'Потеря правок при параллельном редактировании',
    mitigation: 'Optimistic locking: UPDATE ... WHERE id = $1 AND version = $expected с ответом HTTP 409.',
    location: 'src/storage_pg/pages.rs, migrations/202612280001_init.sql',
  },
  {
    threat: 'Утечка секретов и stack trace в ответах/логах',
    mitigation: 'Секреты только из env, кастомный Debug [REDACTED], единый ErrorResponse без SQL-деталей.',
    location: 'src/config.rs, src/error.rs',
  },
  {
    threat: 'Прямой доступ к приложению и L7 DDoS на auth',
    mitigation: 'Nginx TLS 1.2/1.3, HSTS/CSP, server_tokens off, edge rate limit, app только в wiki_backend.',
    location: 'deploy/nginx/wiki.conf.template, docker-compose.yml',
  },
  {
    threat: 'Компрометация пароля / перехват TOTP-кода',
    mitigation: 'MFA TOTP (RFC 6238), секреты под AES-256-GCM, 8 Argon2 recovery-кодов, replay-защита в Redis.',
    location: 'src/auth/mfa.rs, src/api/auth.rs',
  },
  {
    threat: 'CSRF / SSRF / подмена state при SSO (OIDC)',
    mitigation: 'Опциональный OIDC только по HTTPS, PKCE S256, одноразовые state/nonce в Redis, без редиректов.',
    location: 'src/auth/sso.rs, src/api/auth.rs',
  },
  {
    threat: 'Перехват первого запуска / потеря последнего админа',
    mitigation: 'Атомарный setup с FOR UPDATE (блокировка навсегда), защита последнего активного admin в транзакции.',
    location: 'src/api/setup.rs, src/storage_pg/users.rs',
  },
  {
    threat: 'Уязвимости в зависимостях и базовых образах',
    mitigation: 'Trivy (vuln + secret + misconfig), cargo-audit/deny, Dependabot, Renovate и гейтированный auto-patch.sh.',
    location: 'trivy.yaml, .github/workflows/security.yml, scripts/auto-patch.sh',
  },
  {
    threat: 'Утечка внутренних статей неавторизованным гостям',
    mitigation: 'По умолчанию guest_visibility=closed (401); в public_only — фильтр SQL и отказ от общего кэша.',
    location: 'src/auth/extractor.rs, src/api/pages.rs, src/storage_pg/search.rs',
  },
  {
    threat: 'Подмена или удаление журналов аудита / CRLF log injection',
    mitigation: 'Append-only триггеры PostgreSQL, цепочка ГОСТ Р 34.11-2012 (Стрибог-512), санитайзинг CRLF, ECS/CEF.',
    location: 'migrations/202612280004_*, src/security/gost.rs, src/security/siem.rs',
  },
  {
    threat: 'Перенос вредоносного контента (EICAR, XSS, Trojan Source, утечки ключей)',
    mitigation: 'Жёсткая блокировка экспорта/перемещения/импорта до прохождения статического скана (+ ClamAV).',
    location: 'src/security/malware.rs, src/api/pages.rs',
  },
  {
    threat: 'Повторное использование украденной сессии / brute-force пароля',
    mitigation: 'Временный lockout (HTTP 423) после N ошибок + глобальный отзыв сессий (sessions_valid_after).',
    location: 'src/api/auth.rs, src/auth/extractor.rs, src/api/admin.rs',
  },
  {
    threat: 'L7 DDoS-флуд, автоматизированные сканеры и веб-атаки (SQLi/XSS/RCE)',
    mitigation: 'Anti-DDoS лимиты (RPS/burst/conn + ip_bans), OWASP ModSecurity v3 + CRS 4 (PL1–4), fail2ban и sysctl syncookies.',
    location: 'deploy/waf/*, deploy/proxmox/provision-wiki.sh, src/security/edge.rs',
  },
  {
    threat: 'Нежелательный трафик из сторонних юрисдикций / бот-сети',
    mitigation: 'Фильтрация GeoIP (ISO-3166-1 allowlist/denylist), учёт устройств в visitors_log и ручной/авто бан IP.',
    location: 'src/security/edge.rs, src/api/edge.rs, migrations/202612280005_*',
  },
];

export interface OpenApiEndpoint {
  method: 'GET' | 'POST' | 'PATCH' | 'DELETE';
  path: string;
  role: string;
  description: string;
  responses: string;
}

export const OPENAPI_ENDPOINTS: OpenApiEndpoint[] = [
  { method: 'GET', path: '/api/v1/setup/status', role: 'public', description: 'Проверка, завершено ли создание первого администратора', responses: '200' },
  { method: 'POST', path: '/api/v1/setup/admin', role: 'one-time bootstrap', description: 'Атомарное создание первого admin (после чего 409 навсегда)', responses: '201, 400, 409' },
  { method: 'POST', path: '/api/v1/auth/login', role: 'public (rate-limit)', description: 'Вход, Argon2id, lockout (423), выдача сессии или MFA challenge', responses: '200, 401, 423, 429' },
  { method: 'POST', path: '/api/v1/auth/mfa/verify', role: 'mfa challenge', description: 'Подтверждение TOTP-кода (с replay-логированием) или recovery-кода', responses: '200, 401, 429' },
  { method: 'POST', path: '/api/v1/auth/mfa/setup', role: 'auth + CSRF', description: 'Генерация TOTP-секрета (AES-256-GCM) и 8 recovery-кодов', responses: '200, 401' },
  { method: 'POST', path: '/api/v1/auth/mfa/confirm', role: 'auth + CSRF', description: 'Подтверждение привязки MFA кодом из аутентификатора', responses: '200, 401' },
  { method: 'POST', path: '/api/v1/auth/mfa/disable', role: 'auth + CSRF', description: 'Отключение MFA (403 для admin при require_mfa_for_admins)', responses: '200, 403' },
  { method: 'GET', path: '/api/v1/auth/sso/login', role: 'optional OIDC', description: 'Редирект на IdP с PKCE S256 и одноразовым state в Redis', responses: '302, 404' },
  { method: 'GET', path: '/api/v1/auth/sso/callback', role: 'optional OIDC', description: 'Проверка state/nonce, обмен кода, создание сессии', responses: '302, 401, 404' },
  { method: 'POST', path: '/api/v1/auth/logout', role: 'auth + CSRF', description: 'Удаление сессии из Redis и очистка cookie', responses: '200, 401' },
  { method: 'GET', path: '/api/v1/auth/me', role: 'auth', description: 'Текущий пользователь, роль, статус MFA и CSRF-токен', responses: '200, 401' },
  { method: 'GET', path: '/api/v1/pages/tree', role: 'maybe-auth', description: 'Иерархия разделов с учётом guest_visibility и visibility', responses: '200, 401' },
  { method: 'GET', path: '/api/v1/pages/recent', role: 'maybe-auth', description: 'Недавно изменённые (кэш 120 с для editor/admin)', responses: '200, 401' },
  { method: 'GET', path: '/api/v1/pages/popular', role: 'maybe-auth', description: 'Популярные статьи (кэш 180 с для editor/admin)', responses: '200, 401' },
  { method: 'GET', path: '/api/v1/pages/{slug}', role: 'maybe-auth', description: 'Страница, HTML, TOC, breadcrumbs, backlinks, visibility', responses: '200, 401, 404' },
  { method: 'POST', path: '/api/v1/pages', role: 'editor / admin + CSRF', description: 'Создание страницы + ревизия 1 + лог изменений текста', responses: '201, 403, 409, 413' },
  { method: 'PATCH', path: '/api/v1/pages/by-id/{id}', role: 'editor / admin + CSRF', description: 'Правка (optimistic locking) + Стрибог-512 и diff в content_change_logs', responses: '200, 403, 409, 413' },
  { method: 'DELETE', path: '/api/v1/pages/by-id/{id}', role: 'editor / admin + CSRF', description: 'Мягкое удаление (deleted_at) + лог изменений + сброс кэша', responses: '204, 403, 404' },
  { method: 'POST', path: '/api/v1/pages/by-id/{id}/transfer', role: 'editor / admin + CSRF', description: 'Экспорт пакета после антивирус-проверки (конверт ГОСТ Стрибог-512)', responses: '200, 403, 422' },
  { method: 'POST', path: '/api/v1/pages/import-transfer', role: 'editor / admin + CSRF', description: 'Импорт пакета с проверкой Стрибог-512 и сканом на вредоносы', responses: '201, 403, 409, 422' },
  { method: 'GET', path: '/api/v1/pages/by-id/{id}/revisions', role: 'auth', description: 'История ревизий из PostgreSQL', responses: '200, 401' },
  { method: 'GET', path: '/api/v1/pages/by-id/{id}/diff?from=&to=', role: 'auth', description: 'Построчный diff между двумя версиями', responses: '200, 404' },
  { method: 'POST', path: '/api/v1/pages/by-id/{id}/rollback', role: 'editor / admin + CSRF', description: 'Откат создаёт новую ревизию и запись в content_change_logs', responses: '200, 403, 409' },
  { method: 'GET', path: '/api/v1/search?q=&section=&tag=&page=', role: 'maybe-auth', description: 'PostgreSQL FTS с фильтром visibility для гостей и reader', responses: '200, 400, 401' },
  { method: 'POST', path: '/api/v1/pages/by-id/{id}/attachments', role: 'editor / admin + CSRF', description: 'Multipart загрузка с проверкой magic bytes', responses: '201, 413, 415' },
  { method: 'GET', path: '/api/v1/attachments/{id}', role: 'auth', description: 'Отдача с Content-Disposition: attachment и nosniff', responses: '200, 404' },
  { method: 'GET', path: '/api/v1/audit', role: 'admin', description: 'SIEM-события (фильтры severity, category, outcome, since)', responses: '200, 403' },
  { method: 'GET', path: '/api/v1/audit/export?format=ecs_json|cef', role: 'admin', description: 'Экспорт в ECS 8.11 NDJSON или ArcSight CEF (CIS 8.9)', responses: '200, 403' },
  { method: 'GET', path: '/api/v1/audit/verify', role: 'admin', description: 'Проверка целостности ГОСТ Стрибог-512 цепочек обеих таблиц (CIS 8.3)', responses: '200, 403' },
  { method: 'GET', path: '/api/v1/audit/content-changes', role: 'admin', description: 'Неизменяемый лог изменений текста с Стрибог-512 и diff', responses: '200, 403' },
  { method: 'GET', path: '/api/v1/admin/users', role: 'admin', description: 'Список пользователей, ролей, MFA, lockout и провайдера', responses: '200, 403' },
  { method: 'POST', path: '/api/v1/admin/users', role: 'admin + CSRF', description: 'Создание пользователя (reader/editor/admin)', responses: '201, 403, 409' },
  { method: 'PATCH', path: '/api/v1/admin/users/{id}/role', role: 'admin + CSRF', description: 'Назначение роли/админа (защита последнего admin)', responses: '204, 403, 409' },
  { method: 'PATCH', path: '/api/v1/admin/users/{id}/active', role: 'admin + CSRF', description: 'Блокировка/активация (защита последнего admin)', responses: '204, 403, 409' },
  { method: 'POST', path: '/api/v1/admin/users/{id}/revoke-sessions', role: 'admin + CSRF', description: 'Мгновенный отзыв всех сессий пользователя (CIS 6.2)', responses: '204, 403, 404' },
  { method: 'GET', path: '/api/v1/admin/settings', role: 'admin', description: 'Политики гостей, MFA, lockout, хранения и формата SIEM', responses: '200, 403' },
  { method: 'PATCH', path: '/api/v1/admin/settings', role: 'admin + CSRF', description: 'Обновление политик безопасности и формата SIEM', responses: '200, 403' },
  { method: 'GET', path: '/api/v1/admin/edge-settings', role: 'admin', description: 'Параметры Anti-DDoS, OWASP CRS WAF, GeoIP и хранения посетителей', responses: '200, 403' },
  { method: 'PATCH', path: '/api/v1/admin/edge-settings', role: 'admin + CSRF', description: 'Сохранение политик Anti-DDoS, WAF и GeoIP из веб-интерфейса', responses: '200, 403' },
  { method: 'GET', path: '/api/v1/admin/visitors', role: 'admin', description: 'Список посетителей сайта, устройств, стран GeoIP и вердиктов WAF', responses: '200, 403' },
  { method: 'DELETE', path: '/api/v1/admin/visitors/ban/{ip}', role: 'admin + CSRF', description: 'Снятие временной или ручной блокировки IP-адреса', responses: '204, 403, 404' },
];
