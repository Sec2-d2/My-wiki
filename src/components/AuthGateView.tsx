import React, { useState } from 'react';
import { Eye, EyeOff, Lock, ShieldCheck } from 'lucide-react';
import {
  type BootstrapValidationResult,
  validateBootstrapCredentials,
} from '../utils/authGate';
import { type GuestVisibility, type ManagedUser } from '../utils/wikiLogic';

interface AuthGateViewProps {
  setupCompleted: boolean;
  guestVisibility: GuestVisibility;
  onBootstrapAdmin: (result: Extract<BootstrapValidationResult, { ok: true }>) => void;
  onLogin: (username: string, password: string) => { ok: true; user: ManagedUser } | { ok: false; error: string };
  onContinueAsGuest: () => void;
}

export function AuthGateView({
  setupCompleted,
  guestVisibility,
  onBootstrapAdmin,
  onLogin,
  onContinueAsGuest,
}: AuthGateViewProps) {
  const [username, setUsername] = useState('');
  const [fullName, setFullName] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    if (!setupCompleted) {
      const res = validateBootstrapCredentials({
        setupCompleted,
        username,
        fullName,
        password,
      });
      if (!res.ok) {
        setError(res.error);
        return;
      }
      setPassword('');
      onBootstrapAdmin(res);
      return;
    }

    const res = onLogin(username, password);
    if (!res.ok) {
      setError(res.error);
      return;
    }
    setPassword('');
  };

  return (
    <div className="oplot-auth-shell flex flex-1 items-center justify-center px-4 py-10">
      <div className="oplot-auth-card w-full max-w-[420px] rounded-xl border p-6 shadow-sm sm:p-7">
        {/* Callout Banner matching the screenshot */}
        {!setupCompleted ? (
          <div className="oplot-auth-callout mb-6 rounded-lg border px-4 py-3.5 text-[14px] leading-relaxed">
            Первый запуск системы: создайте учётную запись администратора. После этого форма
            первичной настройки будет автоматически заблокирована.
          </div>
        ) : (
          <div className="oplot-auth-callout mb-6 flex items-start gap-2.5 rounded-lg border px-4 py-3.5 text-[13.5px] leading-relaxed">
            <Lock className="mt-0.5 h-4 w-4 shrink-0 opacity-80" />
            <span>
              Вход в <strong>Oplot Wiki</strong>. Первичная настройка администратора завершена и
              заблокирована.
            </span>
          </div>
        )}

        {error ? (
          <div
            role="alert"
            className="mb-4 rounded-lg border border-red-300/70 bg-red-50 px-3.5 py-2.5 text-xs font-medium text-red-900"
          >
            {error}
          </div>
        ) : null}

        <form onSubmit={handleSubmit} className="space-y-4" noValidate>
          <div className="space-y-1.5">
            <label htmlFor="auth-username" className="oplot-auth-label block text-sm font-semibold">
              Логин
            </label>
            <input
              id="auth-username"
              type="text"
              autoComplete="username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="ivan.petrov"
              className="oplot-auth-input w-full rounded-lg border px-3.5 py-2.5 text-[15px] focus:outline-none"
            />
          </div>

          {!setupCompleted ? (
            <div className="space-y-1.5">
              <label htmlFor="auth-fullname" className="oplot-auth-label block text-sm font-semibold">
                Имя и фамилия
              </label>
              <input
                id="auth-fullname"
                type="text"
                autoComplete="name"
                value={fullName}
                onChange={(e) => setFullName(e.target.value)}
                placeholder="Иван Петров"
                className="oplot-auth-input w-full rounded-lg border px-3.5 py-2.5 text-[15px] focus:outline-none"
              />
            </div>
          ) : null}

          <div className="space-y-1.5">
            <label htmlFor="auth-password" className="oplot-auth-label block text-sm font-semibold">
              Пароль
            </label>
            <div className="relative">
              <input
                id="auth-password"
                type={showPassword ? 'text' : 'password'}
                autoComplete={setupCompleted ? 'current-password' : 'new-password'}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder={setupCompleted ? 'Введите пароль' : 'Минимум 10 символов, буквы и цифры'}
                className="oplot-auth-input w-full rounded-lg border py-2.5 pr-11 pl-3.5 text-[15px] placeholder:text-[12.5px] focus:outline-none sm:placeholder:text-[14.5px]"
              />
              <button
                type="button"
                onClick={() => setShowPassword((v) => !v)}
                aria-label={showPassword ? 'Скрыть пароль' : 'Показать пароль'}
                className="oplot-auth-muted absolute top-1/2 right-2.5 -translate-y-1/2 rounded p-1 hover:opacity-100"
              >
                {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
              </button>
            </div>
          </div>

          <button
            type="submit"
            className="oplot-auth-submit mt-2 flex w-full items-center justify-center gap-2 rounded-lg px-4 py-3 text-[15px] font-semibold text-white transition-colors"
          >
            <ShieldCheck className="h-4 w-4 shrink-0" />
            <span>{setupCompleted ? 'Войти' : 'Создать администратора'}</span>
          </button>
        </form>

        <p className="oplot-auth-muted mt-5 text-[12.5px] leading-relaxed">
          Пароли хранятся в виде стойкого криптографического хеша, сессии защищены HttpOnly-cookie
          и проверкой CSRF-токена.
        </p>

        <div className="mt-4 border-t border-slate-200/20 pt-3.5 text-center">
          <button
            type="button"
            onClick={onContinueAsGuest}
            className="oplot-auth-link text-xs font-medium hover:underline"
          >
            {guestVisibility === 'public_only'
              ? '← Вернуться к общим статьям (без входа)'
              : '← Вернуться к базе знаний'}
          </button>
        </div>
      </div>
    </div>
  );
}
