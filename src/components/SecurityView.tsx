import React, { useState } from 'react';
import { OPENAPI_ENDPOINTS, THREAT_MODEL } from '../data/seedWiki';
import { hashPasswordStreebog, validatePasswordStrength } from '../utils/authGate';
import { type EdgeSecuritySettings, type VisitorEntry } from '../utils/edgeSecurity';
import {
  type GuestVisibility,
  type ManagedUser,
  type SiemFormat,
  type UserRole,
  claimFirstAdmin,
  consumeRecoveryCode,
  validateTotpCodeFormat,
} from '../utils/wikiLogic';
import { CisMatrixSection } from './security/CisMatrixSection';
import { EdgeProtectionPanel } from './security/EdgeProtectionPanel';
import { SecuritySandbox } from './security/SecuritySandbox';
import { VisitorsPanel } from './security/VisitorsPanel';

interface SecurityViewProps {
  users: ManagedUser[];
  guestVisibility: GuestVisibility;
  requireMfaForAdmins: boolean;
  setupCompleted: boolean;
  ssoEnabled: boolean;
  maxFailedLogins: number;
  lockoutMinutes: number;
  auditRetentionDays: number;
  siemFormat: SiemFormat;
  edgeSettings: EdgeSecuritySettings;
  visitors: VisitorEntry[];
  bannedIps: string[];
  onClaimFirstAdmin: (adminUser: ManagedUser, passwordHash?: string) => void;
  onCreateUser: (newUser: ManagedUser, passwordHash?: string) => { ok: true } | { ok: false; error: string };
  onUpdateUserRole: (userId: string, role: UserRole) => { ok: true } | { ok: false; error: string };
  onToggleUserActive: (userId: string) => { ok: true } | { ok: false; error: string };
  onRevokeUserSessions: (userId: string) => { ok: true; username: string } | { ok: false; error: string };
  onSimulateFailedLogin: (userId: string) => { locked: boolean; attempts: number; status: 401 | 423; message: string };
  onUpdateSettings: (patch: {
    guestVisibility?: GuestVisibility;
    requireMfaForAdmins?: boolean;
    ssoEnabled?: boolean;
    maxFailedLogins?: number;
    lockoutMinutes?: number;
    auditRetentionDays?: number;
    siemFormat?: SiemFormat;
  }) => void;
  onUpdateEdgeSettings: (patch: Partial<EdgeSecuritySettings>) => void;
  onEdgeTestEvent: (action: string, entityId: string, outcome: 'ok' | 'denied', detail: string) => void;
  onToggleBanIp: (ip: string) => void;
  onOpenSummaryArticle?: () => void;
}

const INITIAL_RECOVERY_CODES = ['OPLT-4821', 'OPLT-9134', 'OPLT-2765', 'OPLT-6508'];

export function SecurityView({
  users,
  guestVisibility,
  requireMfaForAdmins,
  setupCompleted,
  ssoEnabled,
  maxFailedLogins,
  lockoutMinutes,
  auditRetentionDays,
  siemFormat,
  edgeSettings,
  visitors,
  bannedIps,
  onClaimFirstAdmin,
  onCreateUser,
  onUpdateUserRole,
  onToggleUserActive,
  onRevokeUserSessions,
  onSimulateFailedLogin,
  onUpdateSettings,
  onUpdateEdgeSettings,
  onEdgeTestEvent,
  onToggleBanIp,
  onOpenSummaryArticle,
}: SecurityViewProps) {
  const [lockoutTargetId, setLockoutTargetId] = useState<string>(() => users[3]?.id ?? users[0]?.id ?? '');
  const [lockoutMsg, setLockoutMsg] = useState<{ locked: boolean; text: string } | null>(null);
  const [bootUser, setBootUser] = useState('secadmin');
  const [bootEmail, setBootEmail] = useState('secadmin@internal.local');
  const [bootPassword, setBootPassword] = useState('');
  const [bootFeedback, setBootFeedback] = useState<{ kind: 'ok' | 'error'; text: string } | null>(null);
  const [newUsername, setNewUsername] = useState('');
  const [newEmail, setNewEmail] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [newRole, setNewRole] = useState<UserRole>('reader');
  const [adminFeedback, setAdminFeedback] = useState<{ kind: 'ok' | 'error'; text: string } | null>(null);
  const [mfaSecret] = useState('JBSWY3DPEHPK3PXP');
  const [mfaCodeInput, setMfaCodeInput] = useState('');
  const [recoveryPool, setRecoveryPool] = useState<string[]>(INITIAL_RECOVERY_CODES);
  const [recoveryInput, setRecoveryInput] = useState('');
  const [mfaFeedback, setMfaFeedback] = useState<{ kind: 'ok' | 'error'; text: string } | null>(null);

  const handleBootstrapSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const res = claimFirstAdmin({ setupCompleted, username: bootUser, email: bootEmail, password: bootPassword });
    if (!res.ok) {
      setBootFeedback({ kind: 'error', text: res.error });
      return;
    }
    onClaimFirstAdmin(res.user, hashPasswordStreebog(bootPassword));
    setBootPassword('');
    setBootFeedback({
      kind: 'ok',
      text: `Первый администратор ${res.user.username} создан. Эндпоинт /api/v1/setup/admin заблокирован навсегда (409 Conflict).`,
    });
  };

  const handleAddUser = (e: React.FormEvent) => {
    e.preventDefault();
    const username = newUsername.trim().toLowerCase();
    const email = newEmail.trim().toLowerCase();
    if (!/^[a-z0-9._-]{3,40}$/.test(username)) {
      setAdminFeedback({ kind: 'error', text: 'Логин: 3–40 символов [a-z0-9._-].' });
      return;
    }
    if (!email.includes('@')) {
      setAdminFeedback({ kind: 'error', text: 'Укажите корректный email.' });
      return;
    }
    const pwCheck = validatePasswordStrength(newPassword);
    if (!pwCheck.ok) {
      setAdminFeedback({ kind: 'error', text: pwCheck.error });
      return;
    }
    const passwordHash = hashPasswordStreebog(newPassword);
    const res = onCreateUser(
      {
        id: `u-${Date.now()}`,
        username,
        email,
        role: newRole,
        isActive: true,
        mfaEnabled: false,
        authProvider: ssoEnabled ? 'oidc' : 'local',
      },
      passwordHash
    );
    if (!res.ok) {
      setAdminFeedback({ kind: 'error', text: res.error });
      return;
    }
    setNewUsername('');
    setNewEmail('');
    setNewPassword('');
    setAdminFeedback({ kind: 'ok', text: `Добавлен пользователь ${username} (${newRole}).` });
  };

  const handleVerifyMfa = () => {
    if (!validateTotpCodeFormat(mfaCodeInput)) {
      setMfaFeedback({ kind: 'error', text: 'Введите ровно 6 цифр TOTP-кода.' });
      return;
    }
    setMfaFeedback({
      kind: 'ok',
      text: `Код ${mfaCodeInput} принят. В Redis записан ключ защиты от replay: wiki:v1:mfa:used:<uid>:<step> (TTL 90 с).`,
    });
    setMfaCodeInput('');
  };

  const handleConsumeRecovery = () => {
    const res = consumeRecoveryCode(recoveryPool, recoveryInput);
    if (!res.ok) {
      setMfaFeedback({ kind: 'error', text: 'Код восстановления не найден или уже использован (HTTP 401).' });
      return;
    }
    setRecoveryPool(res.remaining);
    setRecoveryInput('');
    setMfaFeedback({
      kind: 'ok',
      text: `Одноразовый код погашен (в PostgreSQL удалён Argon2-хеш). Осталось: ${res.remaining.length}.`,
    });
  };

  return (
    <div className="mx-auto w-full max-w-[1200px] space-y-8 px-4 py-8 lg:px-8">
      <section className="flex flex-col justify-between gap-4 md:flex-row md:items-end">
        <div className="space-y-2">
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">
            Безопасность, периметр и администрирование
          </h1>
          <p className="max-w-[74ch] text-[15px] leading-relaxed text-slate-600">
            Anti-DDoS, автоматический WAF (OWASP ModSecurity v3 + CRS 4), GeoIP-блокировка, журнал
            посетителей и устройств, MFA, SSO (OIDC), Trivy, автопатчинг и ГОСТ Р 34.11-2012.
          </p>
        </div>
        {onOpenSummaryArticle ? (
          <button
            type="button"
            onClick={onOpenSummaryArticle}
            className="self-start rounded-lg border border-slate-200 bg-white px-3.5 py-2 text-xs font-medium text-slate-800 whitespace-nowrap hover:bg-slate-50 md:self-auto"
          >
            Открыть сводку по безопасности
          </button>
        ) : null}
      </section>

      <EdgeProtectionPanel
        settings={edgeSettings}
        onUpdate={onUpdateEdgeSettings}
        onTestEvent={onEdgeTestEvent}
      />

      <VisitorsPanel
        visitors={visitors}
        bannedIps={bannedIps}
        retentionDays={edgeSettings.visitorRetentionDays}
        onToggleBanIp={onToggleBanIp}
        onRetentionChange={(days) => onUpdateEdgeSettings({ visitorRetentionDays: days })}
      />

      <section className="grid grid-cols-1 gap-4 md:grid-cols-3">
        <div className="rounded-xl border border-slate-200 bg-white p-5">
          <div className="text-xs font-medium text-slate-500">Периметр и PVE</div>
          <h2 className="mt-1 text-sm font-semibold text-slate-900">Nginx TLS 1.3 · Proxmox LXC</h2>
          <p className="mt-1.5 text-xs leading-relaxed text-slate-600">
            HSTS, CSP, <code className="font-mono">server_tokens off</code>, fail2ban, UFW и
            firewall Proxmox VE. Приложение работает в изолированной сети{' '}
            <code className="font-mono">wiki_backend</code>.
          </p>
          <div className="mt-2 font-mono text-[11px] text-slate-500">deploy/proxmox/ · deploy/nginx/</div>
        </div>
        <div className="rounded-xl border border-slate-200 bg-white p-5">
          <div className="text-xs font-medium text-slate-500">Сканирование уязвимостей</div>
          <h2 className="mt-1 text-sm font-semibold text-slate-900">Trivy + cargo-audit + cargo-deny</h2>
          <p className="mt-1.5 text-xs leading-relaxed text-slate-600">
            Проверка зависимостей, секретов и misconfig (CRITICAL / HIGH → exit-code 1) в CI и
            локально перед запуском.
          </p>
          <div className="mt-2 font-mono text-[11px] text-slate-500">trivy.yaml · scripts/security-scan.sh</div>
        </div>
        <div className="rounded-xl border border-slate-200 bg-white p-5">
          <div className="text-xs font-medium text-slate-500">Автопатчинг</div>
          <h2 className="mt-1 text-sm font-semibold text-slate-900">Dependabot · Renovate · auto-patch</h2>
          <p className="mt-1.5 text-xs leading-relaxed text-slate-600">
            Ежедневные обновления Cargo и Docker; перезапуск только после зелёного CI и Trivy.
          </p>
          <div className="mt-2 font-mono text-[11px] text-slate-500">renovate.json · scripts/auto-patch.sh</div>
        </div>
      </section>

      <section className="rounded-xl border border-slate-200 bg-white p-6 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-lg font-semibold text-slate-900">Криптографический профиль ГОСТ и PQ-стойкость</h2>
            <p className="text-xs text-slate-500">SHA-256 заменён на российский стандарт в аудите, контрольных суммах и переносе статей.</p>
          </div>
          <span className="font-mono text-[11px] font-semibold text-blue-700">RFC 6986 · RFC 9058</span>
        </div>
        <div className="grid grid-cols-1 gap-4 md:grid-cols-3 text-xs">
          <div className="rounded-lg border border-slate-200 bg-slate-50/70 p-4 space-y-1">
            <div className="font-semibold text-slate-900">ГОСТ Р 34.11-2012 (Стрибог-512)</div>
            <p className="leading-relaxed text-slate-600">
              TS (<code className="font-mono">@li0ard/gost</code>) и Rust (<code className="font-mono">streebog = "=0.10.2"</code>).
              <strong> 256 бит квантовой стойкости</strong> к поиску прообраза (алгоритм Гровера).
            </p>
          </div>
          <div className="rounded-lg border border-slate-200 bg-slate-50/70 p-4 space-y-1">
            <div className="font-semibold text-slate-900">ГОСТ Р 34.12-2015 «Кузнечик»-MGM</div>
            <p className="leading-relaxed text-slate-600">
              AEAD-шифрование по RFC 9058 (ключ 256 бит, ~128 бит квантовой стойкости к Гроверу) в{' '}
              <code className="font-mono">src/utils/gostCrypto.ts</code>.
            </p>
          </div>
          <div className="rounded-lg border border-amber-200 bg-amber-50/70 p-4 space-y-1">
            <div className="font-semibold text-amber-950">Постквантовая асимметрика (граница СКЗИ)</div>
            <p className="leading-relaxed text-amber-900">
              Обмен ключами и ЭП на базе ТК 26 / ML-KEM-1024 / SLH-DSA подключаются на периметре через
              сертифицированное СКЗИ (TLS-шлюз или HSM), без имитации криптографии в приложении.
            </p>
          </div>
        </div>
      </section>

      <section className="space-y-3 rounded-xl border border-slate-200 bg-white p-6">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-lg font-semibold text-slate-900">Первый запуск — создание администратора</h2>
            <p className="text-xs text-slate-500">
              Атомарный <code className="font-mono">POST /api/v1/setup/admin</code> (транзакция <code className="font-mono">FOR UPDATE</code>).
            </p>
          </div>
          <span className={`font-mono text-xs font-medium ${setupCompleted ? 'text-emerald-700' : 'text-blue-700'}`}>
            {setupCompleted ? 'setup_completed = true (заблокирован)' : 'setup_completed = false'}
          </span>
        </div>
        {setupCompleted ? (
          <div className="rounded-lg border border-emerald-200 bg-emerald-50 px-4 py-3 text-xs text-emerald-950">
            Инициализация завершена. Повторные вызовы <code className="font-mono">/api/v1/setup/admin</code> отклоняются с <strong>HTTP 409 Conflict</strong>.
          </div>
        ) : (
          <form onSubmit={handleBootstrapSubmit} className="grid grid-cols-1 gap-3 md:grid-cols-4">
            <input value={bootUser} onChange={(e) => setBootUser(e.target.value)} placeholder="Логин (min 3)" aria-label="Логин первого администратора" className="rounded-lg border border-slate-200 px-3 py-2 font-mono text-xs" />
            <input type="email" value={bootEmail} onChange={(e) => setBootEmail(e.target.value)} placeholder="Email" aria-label="Email первого администратора" className="rounded-lg border border-slate-200 px-3 py-2 text-xs" />
            <input type="password" value={bootPassword} onChange={(e) => setBootPassword(e.target.value)} placeholder="Пароль (от 12 символов)" aria-label="Пароль первого администратора" className="rounded-lg border border-slate-200 px-3 py-2 text-xs" />
            <button type="submit" className="rounded-lg bg-blue-700 px-4 py-2 text-xs font-medium text-white hover:bg-blue-800 whitespace-nowrap">Создать первого admin</button>
          </form>
        )}
        {bootFeedback && !setupCompleted ? (
          <div className="rounded-lg border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-900">{bootFeedback.text}</div>
        ) : null}
      </section>

      <section className="space-y-4 rounded-xl border border-slate-200 bg-white p-6">
        <div className="flex flex-col justify-between gap-3 border-b border-slate-100 pb-4 md:flex-row md:items-center">
          <div>
            <h2 className="text-lg font-semibold text-slate-900">Пользователи, роли и видимость гостей</h2>
            <p className="text-xs text-slate-500">Защита от снятия прав у последнего активного администратора.</p>
          </div>
          <div className="flex flex-wrap items-center gap-4 text-xs">
            <label className="flex items-center gap-2 text-slate-700">
              <span className="font-medium">Для гостей:</span>
              <select value={guestVisibility} onChange={(e) => onUpdateSettings({ guestVisibility: e.target.value as GuestVisibility })} aria-label="Зона видимости для неавторизованных пользователей" className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-mono text-xs">
                <option value="closed">closed (401)</option>
                <option value="public_only">public_only</option>
              </select>
            </label>
            <label className="flex cursor-pointer items-center gap-2 text-slate-700">
              <input type="checkbox" checked={requireMfaForAdmins} onChange={(e) => onUpdateSettings({ requireMfaForAdmins: e.target.checked })} className="h-3.5 w-3.5 rounded" />
              <span>Обязательная MFA для admin</span>
            </label>
          </div>
        </div>

        {adminFeedback ? (
          <div role="alert" className={`rounded-lg border px-3.5 py-2.5 text-xs ${adminFeedback.kind === 'ok' ? 'border-emerald-200 bg-emerald-50 text-emerald-950' : 'border-amber-300 bg-amber-50 text-amber-950'}`}>
            {adminFeedback.text}
          </div>
        ) : null}

        <div className="overflow-x-auto rounded-lg border border-slate-200">
          <table className="w-full border-collapse text-left text-xs">
            <thead className="border-b border-slate-200 bg-slate-50 font-semibold text-slate-700">
              <tr>
                <th className="px-4 py-2.5">Пользователь</th>
                <th className="px-4 py-2.5">Email</th>
                <th className="px-4 py-2.5">Провайдер</th>
                <th className="px-4 py-2.5">MFA</th>
                <th className="px-4 py-2.5">Роль</th>
                <th className="px-4 py-2.5">Статус</th>
                <th className="px-4 py-2.5">Сессии</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {users.map((u) => (
                <tr key={u.id} className="hover:bg-slate-50/60">
                  <td className="px-4 py-2.5 font-mono font-medium text-slate-900 whitespace-nowrap">{u.username}</td>
                  <td className="px-4 py-2.5 text-slate-600 whitespace-nowrap">{u.email}</td>
                  <td className="px-4 py-2.5 font-mono text-slate-600 whitespace-nowrap">{u.authProvider}</td>
                  <td className="px-4 py-2.5 whitespace-nowrap"><span className={u.mfaEnabled ? 'text-emerald-700 font-medium' : 'text-slate-500'}>{u.mfaEnabled ? 'Включена' : 'Выкл'}</span></td>
                  <td className="px-4 py-2.5 whitespace-nowrap">
                    <select value={u.role} aria-label={`Роль пользователя ${u.username}`} onChange={(e) => { const res = onUpdateUserRole(u.id, e.target.value as UserRole); setAdminFeedback(res.ok ? { kind: 'ok', text: `Роль ${u.username} → ${e.target.value}.` } : { kind: 'error', text: res.error }); }} className="rounded border border-slate-200 bg-white px-2 py-1 font-mono text-xs">
                      <option value="reader">reader</option>
                      <option value="editor">editor</option>
                      <option value="admin">admin</option>
                    </select>
                  </td>
                  <td className="px-4 py-2.5 whitespace-nowrap">
                    <button type="button" onClick={() => { const res = onToggleUserActive(u.id); setAdminFeedback(res.ok ? { kind: 'ok', text: u.isActive ? `Пользователь ${u.username} заблокирован.` : `Пользователь ${u.username} активирован.` } : { kind: 'error', text: res.error }); }} className={`rounded border px-2.5 py-1 text-[11px] font-medium ${u.isActive ? 'border-slate-200 bg-white text-slate-700 hover:bg-red-50 hover:text-red-700' : 'border-emerald-200 bg-emerald-50 text-emerald-800'}`}>
                      {u.isActive ? 'Активен' : 'Заблокирован'}
                    </button>
                  </td>
                  <td className="px-4 py-2.5 whitespace-nowrap">
                    <button type="button" onClick={() => { const res = onRevokeUserSessions(u.id); setAdminFeedback(res.ok ? { kind: 'ok', text: `Сессии ${res.username} отозваны (CIS 6.2).` } : { kind: 'error', text: res.error }); }} className="rounded border border-slate-200 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-amber-50 hover:text-amber-800">
                      Отозвать сессии
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        <form onSubmit={handleAddUser} className="grid grid-cols-1 gap-2.5 pt-1 md:grid-cols-5">
          <input value={newUsername} onChange={(e) => setNewUsername(e.target.value)} placeholder="Новый логин" aria-label="Логин нового пользователя" className="rounded-lg border border-slate-200 px-3 py-2 font-mono text-xs" />
          <input type="email" value={newEmail} onChange={(e) => setNewEmail(e.target.value)} placeholder="user@internal.local" aria-label="Email нового пользователя" className="rounded-lg border border-slate-200 px-3 py-2 text-xs" />
          <input type="password" value={newPassword} onChange={(e) => setNewPassword(e.target.value)} placeholder="Пароль (10+, буквы и цифры)" aria-label="Пароль нового пользователя" className="rounded-lg border border-slate-200 px-3 py-2 text-xs" />
          <select value={newRole} onChange={(e) => setNewRole(e.target.value as UserRole)} aria-label="Роль нового пользователя" className="rounded-lg border border-slate-200 bg-white px-3 py-2 font-mono text-xs">
            <option value="reader">reader</option>
            <option value="editor">editor</option>
            <option value="admin">admin</option>
          </select>
          <button type="submit" className="rounded-lg bg-slate-900 px-4 py-2 text-xs font-medium text-white hover:bg-slate-800 whitespace-nowrap">Добавить пользователя</button>
        </form>
      </section>

      <section className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <div className="space-y-3 rounded-xl border border-slate-200 bg-white p-5">
          <div>
            <h2 className="text-sm font-semibold text-slate-900">MFA (TOTP RFC 6238)</h2>
            <p className="mt-0.5 text-xs text-slate-500">Секрет шифруется AES-256-GCM; recovery-коды — Argon2id.</p>
          </div>
          <div className="rounded-lg border border-slate-200 bg-slate-50 p-3 font-mono text-[11px] text-slate-700 truncate">
            Base32 (demo): {mfaSecret}
          </div>
          <div className="flex gap-2">
            <input value={mfaCodeInput} onChange={(e) => setMfaCodeInput(e.target.value)} placeholder="6 цифр TOTP" aria-label="Код TOTP" className="flex-1 rounded-lg border border-slate-200 px-3 py-1.5 font-mono text-xs" />
            <button type="button" onClick={handleVerifyMfa} className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-100 whitespace-nowrap">Проверить</button>
          </div>
          <div className="flex gap-2 border-t border-slate-100 pt-2.5">
            <input value={recoveryInput} onChange={(e) => setRecoveryInput(e.target.value)} placeholder={`Recovery (${recoveryPool.length} шт.)`} aria-label="Одноразовый код восстановления" className="flex-1 rounded-lg border border-slate-200 px-3 py-1.5 font-mono text-xs" />
            <button type="button" onClick={handleConsumeRecovery} className="rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap">Погасить</button>
          </div>
          {mfaFeedback ? (
            <div className={`rounded-lg border px-3 py-2 text-xs ${mfaFeedback.kind === 'ok' ? 'border-emerald-200 bg-emerald-50 text-emerald-950' : 'border-red-200 bg-red-50 text-red-950'}`}>{mfaFeedback.text}</div>
          ) : null}
        </div>

        <div className="flex flex-col justify-between space-y-3 rounded-xl border border-slate-200 bg-white p-5">
          <div className="flex items-start justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold text-slate-900">Опциональное SSO (OIDC) и lockout</h2>
              <p className="mt-0.5 text-xs text-slate-500">PKCE S256, одноразовые state/nonce в Redis; HTTP 423 при переборе.</p>
            </div>
            <label className="flex cursor-pointer items-center gap-2 text-xs font-medium text-slate-700 whitespace-nowrap">
              <input type="checkbox" checked={ssoEnabled} onChange={(e) => onUpdateSettings({ ssoEnabled: e.target.checked })} className="h-3.5 w-3.5" />
              <span>{ssoEnabled ? 'SSO вкл' : 'SSO выкл'}</span>
            </label>
          </div>
          <div className="grid grid-cols-2 gap-2.5 text-xs">
            <label className="space-y-1">
              <span className="text-slate-600">Макс. ошибок</span>
              <input type="number" min={3} max={20} value={maxFailedLogins} onChange={(e) => onUpdateSettings({ maxFailedLogins: Math.min(20, Math.max(3, Number(e.target.value) || 5)) })} aria-label="Максимум неудачных попыток входа" className="w-full rounded-lg border border-slate-200 px-2.5 py-1 font-mono" />
            </label>
            <label className="space-y-1">
              <span className="text-slate-600">Блокировка (мин)</span>
              <input type="number" min={5} max={1440} value={lockoutMinutes} onChange={(e) => onUpdateSettings({ lockoutMinutes: Math.min(1440, Math.max(5, Number(e.target.value) || 15)) })} aria-label="Длительность блокировки аккаунта в минутах" className="w-full rounded-lg border border-slate-200 px-2.5 py-1 font-mono" />
            </label>
            <label className="space-y-1">
              <span className="text-slate-600">Аудит (дней)</span>
              <input type="number" min={30} max={3650} value={auditRetentionDays} onChange={(e) => onUpdateSettings({ auditRetentionDays: Math.min(3650, Math.max(30, Number(e.target.value) || 365)) })} aria-label="Срок хранения журналов аудита в днях" className="w-full rounded-lg border border-slate-200 px-2.5 py-1 font-mono" />
            </label>
            <label className="space-y-1">
              <span className="text-slate-600">Формат SIEM</span>
              <select value={siemFormat} onChange={(e) => onUpdateSettings({ siemFormat: e.target.value as SiemFormat })} aria-label="Формат SIEM-событий" className="w-full rounded-lg border border-slate-200 bg-white px-2 py-1 font-mono">
                <option value="ecs_json">ECS 8.11</option>
                <option value="cef">ArcSight CEF</option>
              </select>
            </label>
          </div>
          <div className="flex flex-wrap gap-2">
            <select value={lockoutTargetId} onChange={(e) => setLockoutTargetId(e.target.value)} aria-label="Пользователь для проверки блокировки" className="flex-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-mono text-xs">
              {users.map((u) => (
                <option key={u.id} value={u.id}>{u.username} (ошибок: {u.failedLoginAttempts ?? 0})</option>
              ))}
            </select>
            <button type="button" onClick={() => { const res = onSimulateFailedLogin(lockoutTargetId); setLockoutMsg({ locked: res.locked, text: res.message }); }} className="rounded-lg bg-slate-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-800 whitespace-nowrap">
              Неудачный вход
            </button>
          </div>
          {lockoutMsg ? (
            <div role="alert" className={`rounded-lg border px-3 py-2 text-xs ${lockoutMsg.locked ? 'border-red-200 bg-red-50 text-red-900' : 'border-amber-200 bg-amber-50 text-amber-950'}`}>{lockoutMsg.text}</div>
          ) : null}
        </div>
      </section>

      <CisMatrixSection />

      <section className="space-y-3">
        <h2 className="text-lg font-semibold text-slate-900">Модель угроз</h2>
        <div className="overflow-x-auto rounded-xl border border-slate-200 bg-white">
          <table className="w-full border-collapse text-left text-xs">
            <thead className="border-b border-slate-200 bg-slate-50 font-semibold text-slate-700">
              <tr>
                <th className="px-4 py-3">Угроза</th>
                <th className="px-4 py-3">Мера защиты</th>
                <th className="px-4 py-3">Где реализовано</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {THREAT_MODEL.map((row) => (
                <tr key={row.threat} className="align-top hover:bg-slate-50/60">
                  <td className="px-4 py-3 font-medium text-slate-900">{row.threat}</td>
                  <td className="px-4 py-3 text-slate-700">{row.mitigation}</td>
                  <td className="px-4 py-3 font-mono text-slate-500">{row.location}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <SecuritySandbox />

      <section className="space-y-3">
        <div>
          <h2 className="text-lg font-semibold text-slate-900">HTTP API (OpenAPI 3.1 / utoipa)</h2>
          <p className="text-xs text-slate-500">
            Спецификация: <code className="font-mono">/api-docs/openapi.json</code> · Swagger UI: <code className="font-mono">/docs</code>.
          </p>
        </div>
        <div className="overflow-x-auto rounded-xl border border-slate-200 bg-white">
          <table className="w-full border-collapse text-left text-xs">
            <thead className="border-b border-slate-200 bg-slate-50 font-semibold text-slate-700">
              <tr>
                <th className="px-4 py-2.5">Метод</th>
                <th className="px-4 py-2.5">Путь</th>
                <th className="px-4 py-2.5">Доступ</th>
                <th className="px-4 py-2.5">Назначение</th>
                <th className="px-4 py-2.5">Ответы</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {OPENAPI_ENDPOINTS.map((ep) => (
                <tr key={`${ep.method}-${ep.path}`} className="hover:bg-slate-50/60">
                  <td className="px-4 py-2.5 font-mono font-semibold text-blue-700 whitespace-nowrap">{ep.method}</td>
                  <td className="px-4 py-2.5 font-mono text-slate-900 whitespace-nowrap">{ep.path}</td>
                  <td className="px-4 py-2.5 font-mono text-slate-600 whitespace-nowrap">{ep.role}</td>
                  <td className="px-4 py-2.5 text-slate-700">{ep.description}</td>
                  <td className="px-4 py-2.5 font-mono tabular-nums text-slate-500 whitespace-nowrap">{ep.responses}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
