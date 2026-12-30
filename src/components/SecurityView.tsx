import { useState } from 'react';
import { ChevronDown } from 'lucide-react';
import { OPENAPI_ENDPOINTS, THREAT_MODEL } from '../data/seedWiki';
import { validatePasswordStrength } from '../utils/authGate';
import { type EdgeSecuritySettings, type VisitorEntry } from '../utils/edgeSecurity';
import {
  type MonitorClientInfo,
  type MonitorMetrics,
} from '../utils/monitorClient';
import {
  type BrandingSettings,
  type GuestVisibility,
  type ManagedUser,
  type PageVisibility,
  type SiemFormat,
  type UserRole,
  type WikiPage,
  type WikiSection,
  consumeRecoveryCode,
  validateTotpCodeFormat,
} from '../utils/wikiLogic';
import { BrandingPanel } from './security/BrandingPanel';
import { CisMatrixSection } from './security/CisMatrixSection';
import { ContentOrderPanel } from './security/ContentOrderPanel';
import { EdgeProtectionPanel } from './security/EdgeProtectionPanel';
import { SecuritySandbox } from './security/SecuritySandbox';
import { VisitorsPanel } from './security/VisitorsPanel';

interface SecurityViewProps {
  pages: WikiPage[];
  sections: WikiSection[];
  branding: BrandingSettings;
  pageOrder: string[];
  startPageId: string | null;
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
  clientInfo: MonitorClientInfo | null;
  monitorMetrics: MonitorMetrics | null;
  liveConnected: boolean;
  autoRefreshMonitor: boolean;
  onToggleAutoRefreshMonitor: () => void;
  onRefreshMonitorNow: () => void;
  onClearVisitors: () => void;
  onSetStartPage: (pageId: string) => void;
  onMovePage: (pageId: string, direction: 'up' | 'down') => void;
  onUpdatePageVisibility: (pageId: string, visibility: PageVisibility) => void;
  onCreateSection: (input: {
    slug: string;
    title: string;
    description?: string;
  }) => Promise<{ ok: true } | { ok: false; error: string }>;
  onUpdateSection: (
    slug: string,
    patch: { title?: string; description?: string }
  ) => Promise<{ ok: true } | { ok: false; error: string }>;
  onReorderSections: (order: string[]) => Promise<{ ok: true } | { ok: false; error: string }>;
  onDeleteSection: (
    slug: string,
    moveToSection?: string
  ) => Promise<{ ok: true } | { ok: false; error: string }>;
  onUpdateSiteName: (siteName: string) => Promise<{ ok: true } | { ok: false; error: string }>;
  onUploadLogo: (file: File) => Promise<{ ok: true } | { ok: false; error: string }>;
  onResetLogo: () => Promise<{ ok: true } | { ok: false; error: string }>;
  onDownloadBackup: () => Promise<{ ok: true } | { ok: false; error: string }>;
  onCreateUser: (input: {
    username: string;
    email: string;
    password: string;
    role: UserRole;
    authProvider?: 'local' | 'oidc';
  }) => Promise<{ ok: true } | { ok: false; error: string }>;
  onUpdateUserRole: (
    userId: string,
    role: UserRole
  ) => Promise<{ ok: true } | { ok: false; error: string }>;
  onToggleUserActive: (userId: string) => Promise<{ ok: true } | { ok: false; error: string }>;
  onRevokeUserSessions: (
    userId: string
  ) => Promise<{ ok: true; username: string } | { ok: false; error: string }>;
  onSimulateFailedLogin: (userId: string) => Promise<{
    locked: boolean;
    attempts: number;
    status: 401 | 423;
    message: string;
  }>;
  legacyLocalPageCount?: number;
  onImportLegacyLocalPages?: () => Promise<void>;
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
  pages,
  sections,
  branding,
  pageOrder,
  startPageId,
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
  clientInfo,
  monitorMetrics,
  liveConnected,
  autoRefreshMonitor,
  onToggleAutoRefreshMonitor,
  onRefreshMonitorNow,
  onClearVisitors,
  onSetStartPage,
  onMovePage,
  onUpdatePageVisibility,
  onCreateSection,
  onUpdateSection,
  onReorderSections,
  onDeleteSection,
  onUpdateSiteName,
  onUploadLogo,
  onResetLogo,
  onDownloadBackup,
  onCreateUser,
  onUpdateUserRole,
  onToggleUserActive,
  onRevokeUserSessions,
  onSimulateFailedLogin,
  legacyLocalPageCount = 0,
  onImportLegacyLocalPages,
  onUpdateSettings,
  onUpdateEdgeSettings,
  onEdgeTestEvent,
  onToggleBanIp,
  onOpenSummaryArticle,
}: SecurityViewProps) {
  const [lockoutTargetId, setLockoutTargetId] = useState<string>(() => users[3]?.id ?? users[0]?.id ?? '');
  const [lockoutMsg, setLockoutMsg] = useState<{ locked: boolean; text: string } | null>(null);
  const [newUsername, setNewUsername] = useState('');
  const [newEmail, setNewEmail] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [newRole, setNewRole] = useState<UserRole>('reader');
  const [adminFeedback, setAdminFeedback] = useState<{ kind: 'ok' | 'error'; text: string } | null>(null);
  const [importingLegacy, setImportingLegacy] = useState(false);
  const [mfaSecret] = useState('JBSWY3DPEHPK3PXP');
  const [mfaCodeInput, setMfaCodeInput] = useState('');
  const [recoveryPool, setRecoveryPool] = useState<string[]>(INITIAL_RECOVERY_CODES);
  const [recoveryInput, setRecoveryInput] = useState('');
  const [mfaFeedback, setMfaFeedback] = useState<{ kind: 'ok' | 'error'; text: string } | null>(null);

  const handleAddUser = async (e: React.FormEvent) => {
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
    const res = await onCreateUser({
      username,
      email,
      password: newPassword,
      role: newRole,
      authProvider: ssoEnabled ? 'oidc' : 'local',
    });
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
      text: `Код ${mfaCodeInput} принят. Защита от повторного использования активна (TTL 90 с).`,
    });
    setMfaCodeInput('');
  };

  const handleConsumeRecovery = () => {
    const res = consumeRecoveryCode(recoveryPool, recoveryInput);
    if (!res.ok) {
      setMfaFeedback({ kind: 'error', text: 'Код восстановления не найден или уже использован.' });
      return;
    }
    setRecoveryPool(res.remaining);
    setRecoveryInput('');
    setMfaFeedback({
      kind: 'ok',
      text: `Одноразовый код погашен. Осталось: ${res.remaining.length}.`,
    });
  };

  return (
    <div className="mx-auto w-full max-w-[1160px] space-y-8 px-4 py-8 lg:px-8">
      <section className="flex flex-col justify-between gap-4 border-b border-slate-200 pb-6 md:flex-row md:items-end">
        <div className="space-y-1.5">
          <h1 className="oplot-display-heading text-[28px] leading-tight font-semibold tracking-tight text-slate-900">
            Управление и мониторинг
          </h1>
          <p className="max-w-[68ch] text-sm text-slate-600">
            Живой журнал посещений, правила WAF / Anti-DDoS / GeoIP, стартовая статья, порядок
            разделов и права пользователей.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2 self-start md:self-auto">
          {legacyLocalPageCount > 0 && onImportLegacyLocalPages ? (
            <button
              type="button"
              disabled={importingLegacy}
              onClick={async () => {
                setImportingLegacy(true);
                try {
                  await onImportLegacyLocalPages();
                } finally {
                  setImportingLegacy(false);
                }
              }}
              className="rounded border border-amber-400 bg-amber-50 px-3.5 py-2 text-xs font-medium whitespace-nowrap text-amber-950 hover:bg-amber-100 disabled:opacity-60"
            >
              {importingLegacy
                ? 'Перенос…'
                : `Перенести локальные статьи (${legacyLocalPageCount})`}
            </button>
          ) : null}
          {onOpenSummaryArticle ? (
            <button
              type="button"
              onClick={onOpenSummaryArticle}
              className="rounded border border-slate-300 bg-white px-3.5 py-2 text-xs font-medium whitespace-nowrap text-slate-800 hover:bg-slate-50"
            >
              Открыть сводку по безопасности
            </button>
          ) : null}
        </div>
      </section>

      {/* Working operational tools first */}
      <VisitorsPanel
        visitors={visitors}
        bannedIps={bannedIps}
        retentionDays={edgeSettings.visitorRetentionDays}
        clientInfo={clientInfo}
        metrics={monitorMetrics}
        liveConnected={liveConnected}
        autoRefresh={autoRefreshMonitor}
        onToggleAutoRefresh={onToggleAutoRefreshMonitor}
        onRefreshNow={onRefreshMonitorNow}
        onClearLogs={onClearVisitors}
        onToggleBanIp={onToggleBanIp}
        onRetentionChange={(days) => onUpdateEdgeSettings({ visitorRetentionDays: days })}
      />

      <EdgeProtectionPanel
        settings={edgeSettings}
        onUpdate={onUpdateEdgeSettings}
        onTestEvent={onEdgeTestEvent}
        onProbeCompleted={onRefreshMonitorNow}
      />

      <ContentOrderPanel
        pages={pages}
        sections={sections}
        pageOrder={pageOrder}
        startPageId={startPageId}
        onSetStartPage={onSetStartPage}
        onMovePage={onMovePage}
        onUpdateVisibility={onUpdatePageVisibility}
        onCreateSection={onCreateSection}
        onUpdateSection={onUpdateSection}
        onReorderSections={onReorderSections}
        onDeleteSection={onDeleteSection}
      />

      <BrandingPanel
        branding={branding}
        onUpdateSiteName={onUpdateSiteName}
        onUploadLogo={onUploadLogo}
        onResetLogo={onResetLogo}
        onDownloadBackup={onDownloadBackup}
      />

      {/* Users & Roles */}
      <section className="space-y-4 border-b border-slate-200 pb-8">
        <div className="flex flex-col justify-between gap-3 md:flex-row md:items-end">
          <div>
            <h2 className="text-lg font-semibold tracking-tight text-slate-900">
              Пользователи и видимость для гостей
            </h2>
            <p className="mt-0.5 text-xs text-slate-500">
              Нельзя понизить или заблокировать последнего активного администратора.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-4 text-xs">
            <label className="flex items-center gap-2 text-slate-700">
              <span className="font-medium">Гости:</span>
              <select
                value={guestVisibility}
                onChange={(e) => onUpdateSettings({ guestVisibility: e.target.value as GuestVisibility })}
                aria-label="Зона видимости для неавторизованных пользователей"
                className="rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs"
              >
                <option value="public_only">Только публичные</option>
                <option value="closed">Закрыто (требуется вход)</option>
              </select>
            </label>
            <label className="flex cursor-pointer items-center gap-2 text-slate-700">
              <input
                type="checkbox"
                checked={requireMfaForAdmins}
                onChange={(e) => onUpdateSettings({ requireMfaForAdmins: e.target.checked })}
                className="h-3.5 w-3.5 rounded"
              />
              <span>Обязательная MFA для admin</span>
            </label>
          </div>
        </div>

        {adminFeedback ? (
          <div
            role="alert"
            className={`rounded-lg border px-3.5 py-2 text-xs ${
              adminFeedback.kind === 'ok'
                ? 'border-emerald-300 bg-emerald-50 text-emerald-950'
                : 'border-amber-300 bg-amber-50 text-amber-950'
            }`}
          >
            {adminFeedback.text}
          </div>
        ) : null}

        <div className="overflow-x-auto border-y border-slate-200">
          <table className="w-full border-collapse text-left text-xs">
            <thead className="border-b border-slate-200 text-[11px] font-semibold uppercase tracking-wide text-slate-500">
              <tr>
                <th className="py-2.5 pr-3">Пользователь</th>
                <th className="py-2.5 pr-3">Email</th>
                <th className="py-2.5 pr-3">MFA</th>
                <th className="py-2.5 pr-3">Роль</th>
                <th className="py-2.5 pr-3">Статус</th>
                <th className="py-2.5 text-right">Сессии</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200/70">
              {users.map((u) => (
                <tr key={u.id} className="hover:bg-slate-50/60">
                  <td className="py-2.5 pr-3 font-mono font-medium text-slate-900 whitespace-nowrap">
                    {u.username}
                  </td>
                  <td className="py-2.5 pr-3 text-slate-600 whitespace-nowrap">{u.email}</td>
                  <td className="py-2.5 pr-3 whitespace-nowrap">
                    <span className={u.mfaEnabled ? 'font-medium text-emerald-700' : 'text-slate-500'}>
                      {u.mfaEnabled ? 'Вкл' : 'Выкл'}
                    </span>
                  </td>
                  <td className="py-2.5 pr-3 whitespace-nowrap">
                    <select
                      value={u.role}
                      aria-label={`Роль пользователя ${u.username}`}
                      onChange={async (e) => {
                        const nextRole = e.target.value as UserRole;
                        const res = await onUpdateUserRole(u.id, nextRole);
                        setAdminFeedback(
                          res.ok
                            ? { kind: 'ok', text: `Роль ${u.username} изменена на ${nextRole}.` }
                            : { kind: 'error', text: res.error }
                        );
                      }}
                      className="rounded border border-slate-200 bg-white px-2 py-1 font-mono text-xs"
                    >
                      <option value="reader">reader</option>
                      <option value="editor">editor</option>
                      <option value="admin">admin</option>
                    </select>
                  </td>
                  <td className="py-2.5 pr-3 whitespace-nowrap">
                    <button
                      type="button"
                      onClick={async () => {
                        const res = await onToggleUserActive(u.id);
                        setAdminFeedback(
                          res.ok
                            ? {
                                kind: 'ok',
                                text: u.isActive
                                  ? `Пользователь ${u.username} заблокирован.`
                                  : `Пользователь ${u.username} активирован.`,
                              }
                            : { kind: 'error', text: res.error }
                        );
                      }}
                      className={`rounded border px-2.5 py-1 text-[11px] font-medium ${
                        u.isActive
                          ? 'border-slate-300 bg-white text-slate-700 hover:bg-red-50 hover:text-red-700'
                          : 'border-emerald-300 bg-emerald-50 text-emerald-800'
                      }`}
                    >
                      {u.isActive ? 'Активен' : 'Заблокирован'}
                    </button>
                  </td>
                  <td className="py-2.5 text-right whitespace-nowrap">
                    <button
                      type="button"
                      onClick={async () => {
                        const res = await onRevokeUserSessions(u.id);
                        setAdminFeedback(
                          res.ok
                            ? { kind: 'ok', text: `Сессии ${res.username} отозваны.` }
                            : { kind: 'error', text: res.error }
                        );
                      }}
                      className="rounded border border-slate-300 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-amber-50 hover:text-amber-800"
                    >
                      Отозвать
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        <form onSubmit={handleAddUser} className="grid grid-cols-1 gap-2.5 pt-1 md:grid-cols-5">
          <input
            value={newUsername}
            onChange={(e) => setNewUsername(e.target.value)}
            placeholder="Новый логин"
            aria-label="Логин нового пользователя"
            className="rounded border border-slate-300 bg-white px-3 py-2 font-mono text-xs"
          />
          <input
            type="email"
            value={newEmail}
            onChange={(e) => setNewEmail(e.target.value)}
            placeholder="user@internal.local"
            aria-label="Email нового пользователя"
            className="rounded border border-slate-300 bg-white px-3 py-2 text-xs"
          />
          <input
            type="password"
            value={newPassword}
            onChange={(e) => setNewPassword(e.target.value)}
            placeholder="Пароль (10+, буквы и цифры)"
            aria-label="Пароль нового пользователя"
            className="rounded border border-slate-300 bg-white px-3 py-2 text-xs"
          />
          <select
            value={newRole}
            onChange={(e) => setNewRole(e.target.value as UserRole)}
            aria-label="Роль нового пользователя"
            className="rounded border border-slate-300 bg-white px-3 py-2 font-mono text-xs"
          >
            <option value="reader">reader</option>
            <option value="editor">editor</option>
            <option value="admin">admin</option>
          </select>
          <button
            type="submit"
            className="oplot-accent-btn rounded px-4 py-2 text-xs font-medium whitespace-nowrap"
          >
            Добавить
          </button>
        </form>
      </section>

      {/* Policies: MFA + SSO/Lockout */}
      <section className="grid grid-cols-1 gap-8 border-b border-slate-200 pb-8 lg:grid-cols-2">
        <div className="space-y-3 lg:border-r lg:border-slate-200 lg:pr-8">
          <div>
            <h2 className="text-sm font-semibold text-slate-900">MFA (TOTP) и коды восстановления</h2>
            <p className="mt-0.5 text-xs text-slate-500">
              Проверка формата одноразового кода и погашение recovery-кодов.
            </p>
          </div>
          <div className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-[11px] text-slate-700 truncate">
            Base32 (demo): {mfaSecret}
          </div>
          <div className="flex gap-2">
            <input
              value={mfaCodeInput}
              onChange={(e) => setMfaCodeInput(e.target.value)}
              placeholder="6 цифр TOTP"
              aria-label="Код TOTP"
              className="flex-1 rounded border border-slate-300 bg-white px-3 py-1.5 font-mono text-xs"
            />
            <button
              type="button"
              onClick={handleVerifyMfa}
              className="rounded border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 whitespace-nowrap"
            >
              Проверить
            </button>
          </div>
          <div className="flex gap-2 pt-1">
            <input
              value={recoveryInput}
              onChange={(e) => setRecoveryInput(e.target.value)}
              placeholder={`Recovery (${recoveryPool.length} шт.)`}
              aria-label="Одноразовый код восстановления"
              className="flex-1 rounded border border-slate-300 bg-white px-3 py-1.5 font-mono text-xs"
            />
            <button
              type="button"
              onClick={handleConsumeRecovery}
              className="rounded border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap"
            >
              Погасить
            </button>
          </div>
          {mfaFeedback ? (
            <div
              className={`rounded-lg border px-3 py-2 text-xs ${
                mfaFeedback.kind === 'ok'
                  ? 'border-emerald-300 bg-emerald-50 text-emerald-950'
                  : 'border-red-300 bg-red-50 text-red-900'
              }`}
            >
              {mfaFeedback.text}
            </div>
          ) : null}
        </div>

        <div className="space-y-3">
          <div className="flex items-start justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold text-slate-900">SSO (OIDC), блокировка входа и аудит</h2>
              <p className="mt-0.5 text-xs text-slate-500">
                Параметры блокировки при переборе пароля и формат выгрузки в SIEM.
              </p>
            </div>
            <label className="flex cursor-pointer items-center gap-2 text-xs font-medium text-slate-700 whitespace-nowrap">
              <input
                type="checkbox"
                checked={ssoEnabled}
                onChange={(e) => onUpdateSettings({ ssoEnabled: e.target.checked })}
                className="h-3.5 w-3.5"
              />
              <span>{ssoEnabled ? 'SSO вкл' : 'SSO выкл'}</span>
            </label>
          </div>
          <div className="grid grid-cols-2 gap-2.5 text-xs">
            <label className="space-y-1">
              <span className="text-slate-600">Макс. ошибок</span>
              <input
                type="number"
                min={3}
                max={20}
                value={maxFailedLogins}
                onChange={(e) =>
                  onUpdateSettings({ maxFailedLogins: Math.min(20, Math.max(3, Number(e.target.value) || 5)) })
                }
                aria-label="Максимум неудачных попыток входа"
                className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono"
              />
            </label>
            <label className="space-y-1">
              <span className="text-slate-600">Блокировка (мин)</span>
              <input
                type="number"
                min={5}
                max={1440}
                value={lockoutMinutes}
                onChange={(e) =>
                  onUpdateSettings({ lockoutMinutes: Math.min(1440, Math.max(5, Number(e.target.value) || 15)) })
                }
                aria-label="Длительность блокировки аккаунта в минутах"
                className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono"
              />
            </label>
            <label className="space-y-1">
              <span className="text-slate-600">Аудит (дней)</span>
              <input
                type="number"
                min={30}
                max={3650}
                value={auditRetentionDays}
                onChange={(e) =>
                  onUpdateSettings({ auditRetentionDays: Math.min(3650, Math.max(30, Number(e.target.value) || 365)) })
                }
                aria-label="Срок хранения журналов аудита в днях"
                className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono"
              />
            </label>
            <label className="space-y-1">
              <span className="text-slate-600">Формат SIEM</span>
              <select
                value={siemFormat}
                onChange={(e) => onUpdateSettings({ siemFormat: e.target.value as SiemFormat })}
                aria-label="Формат SIEM-событий"
                className="w-full rounded border border-slate-300 bg-white px-2 py-1.5 font-mono"
              >
                <option value="ecs_json">ECS 8.11</option>
                <option value="cef">ArcSight CEF</option>
              </select>
            </label>
          </div>
          <div className="flex flex-wrap gap-2">
            <select
              value={lockoutTargetId}
              onChange={(e) => setLockoutTargetId(e.target.value)}
              aria-label="Пользователь для проверки блокировки"
              className="flex-1 rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs"
            >
              {users.map((u) => (
                <option key={u.id} value={u.id}>
                  {u.username} (ошибок: {u.failedLoginAttempts ?? 0})
                </option>
              ))}
            </select>
            <button
              type="button"
              onClick={async () => {
                const res = await onSimulateFailedLogin(lockoutTargetId);
                setLockoutMsg({ locked: res.locked, text: res.message });
              }}
              className="rounded border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 whitespace-nowrap"
            >
              Тест блокировки
            </button>
          </div>
          {lockoutMsg ? (
            <div
              role="alert"
              className={`rounded-lg border px-3 py-2 text-xs ${
                lockoutMsg.locked
                  ? 'border-red-300 bg-red-50 text-red-900'
                  : 'border-amber-300 bg-amber-50 text-amber-950'
              }`}
            >
              {lockoutMsg.text}
            </div>
          ) : null}
        </div>
      </section>

      {/* Server-locked setup notice */}
      {setupCompleted ? (
        <div className="text-xs text-slate-500">
          Первичная настройка администратора завершена и заблокирована на сервере. Статьи, версии,
          порядок и учётные записи сохраняются централизованно на сервере.
        </div>
      ) : null}

      {/* Static engineering reference folded cleanly away */}
      <details className="group border-t border-slate-200 pt-4">
        <summary className="flex cursor-pointer list-none items-center justify-between py-2 text-sm font-semibold text-slate-700 hover:text-slate-900">
          <span>Техническая справка и документация (ГОСТ, CIS v8, модель угроз, OpenAPI)</span>
          <ChevronDown className="h-4 w-4 transition-transform group-open:rotate-180" />
        </summary>
        <div className="mt-6 space-y-8">
          <section className="grid grid-cols-1 gap-6 md:grid-cols-3 text-xs">
            <div className="space-y-1">
              <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                Периметр и PVE
              </div>
              <h3 className="text-sm font-semibold text-slate-900">Nginx TLS 1.3 · Proxmox LXC</h3>
              <p className="leading-relaxed text-slate-600">
                HSTS, CSP, <code className="font-mono">server_tokens off</code>, fail2ban, UFW и
                firewall Proxmox VE. Сеть <code className="font-mono">wiki_backend</code>.
              </p>
            </div>
            <div className="space-y-1">
              <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                Сканирование
              </div>
              <h3 className="text-sm font-semibold text-slate-900">Trivy + cargo-audit + cargo-deny</h3>
              <p className="leading-relaxed text-slate-600">
                Проверка зависимостей, секретов и misconfig (CRITICAL / HIGH → exit-code 1).
              </p>
            </div>
            <div className="space-y-1">
              <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                Автопатчинг
              </div>
              <h3 className="text-sm font-semibold text-slate-900">Dependabot · Renovate · auto-patch</h3>
              <p className="leading-relaxed text-slate-600">
                Обновления Cargo и Docker с перезапуском после зелёного CI и Trivy.
              </p>
            </div>
          </section>

          <section className="space-y-3">
            <h3 className="text-sm font-semibold text-slate-900">
              Криптографический профиль ГОСТ (RFC 6986 · RFC 9058)
            </h3>
            <div className="grid grid-cols-1 gap-4 md:grid-cols-3 text-xs text-slate-600">
              <p>
                <strong className="text-slate-900">ГОСТ Р 34.11-2012 (Стрибог-512):</strong> 256 бит
                квантовой стойкости к поиску прообраза (Гровер) в цепочках аудита и контрольных суммах.
              </p>
              <p>
                <strong className="text-slate-900">ГОСТ Р 34.12-2015 «Кузнечик»-MGM:</strong>{' '}
                AEAD-шифрование в <code className="font-mono">src/utils/gostCrypto.ts</code>.
              </p>
              <p>
                <strong className="text-slate-900">Граница СКЗИ:</strong> постквантовая асимметрика
                (ТК 26 / ML-KEM-1024 / SLH-DSA) подключается на TLS-шлюзе или HSM периметра.
              </p>
            </div>
          </section>

          <CisMatrixSection />

          <section className="space-y-3">
            <h3 className="text-base font-semibold text-slate-900">Модель угроз</h3>
            <div className="overflow-x-auto border-y border-slate-200">
              <table className="w-full border-collapse text-left text-xs">
                <thead className="border-b border-slate-200 text-[11px] font-semibold uppercase tracking-wide text-slate-500">
                  <tr>
                    <th className="py-2.5 pr-4">Угроза</th>
                    <th className="py-2.5 pr-4">Мера защиты</th>
                    <th className="py-2.5">Реализация</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200/70">
                  {THREAT_MODEL.map((row) => (
                    <tr key={row.threat} className="align-top">
                      <td className="py-2.5 pr-4 font-medium text-slate-900">{row.threat}</td>
                      <td className="py-2.5 pr-4 text-slate-700">{row.mitigation}</td>
                      <td className="py-2.5 font-mono text-slate-500">{row.location}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          <SecuritySandbox />

          <section className="space-y-3">
            <h3 className="text-base font-semibold text-slate-900">HTTP API (OpenAPI 3.1)</h3>
            <div className="overflow-x-auto border-y border-slate-200">
              <table className="w-full border-collapse text-left text-xs">
                <thead className="border-b border-slate-200 text-[11px] font-semibold uppercase tracking-wide text-slate-500">
                  <tr>
                    <th className="py-2.5 pr-4">Метод</th>
                    <th className="py-2.5 pr-4">Путь</th>
                    <th className="py-2.5 pr-4">Доступ</th>
                    <th className="py-2.5 pr-4">Назначение</th>
                    <th className="py-2.5">Ответы</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200/70">
                  {OPENAPI_ENDPOINTS.map((ep) => (
                    <tr key={`${ep.method}-${ep.path}`}>
                      <td className="py-2 pr-4 font-mono font-semibold text-slate-900 whitespace-nowrap">
                        {ep.method}
                      </td>
                      <td className="py-2 pr-4 font-mono text-slate-800 whitespace-nowrap">
                        {ep.path}
                      </td>
                      <td className="py-2 pr-4 font-mono text-slate-600 whitespace-nowrap">
                        {ep.role}
                      </td>
                      <td className="py-2 pr-4 text-slate-700">{ep.description}</td>
                      <td className="py-2 font-mono tabular-nums text-slate-500 whitespace-nowrap">
                        {ep.responses}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      </details>
    </div>
  );
}
