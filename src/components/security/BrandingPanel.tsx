import { useEffect, useRef, useState } from 'react';
import { Download, RotateCcw, ShieldCheck, Upload } from 'lucide-react';
import { MAX_LOGO_IMAGE_BYTES } from '../../utils/mediaValidation';
import type { BrandingSettings } from '../../utils/wikiLogic';

interface BrandingPanelProps {
  branding: BrandingSettings;
  onUpdateSiteName: (siteName: string) => Promise<{ ok: true } | { ok: false; error: string }>;
  onUploadLogo: (file: File) => Promise<{ ok: true } | { ok: false; error: string }>;
  onResetLogo: () => Promise<{ ok: true } | { ok: false; error: string }>;
  onDownloadBackup: () => Promise<{ ok: true } | { ok: false; error: string }>;
}

export function BrandingPanel({
  branding,
  onUpdateSiteName,
  onUploadLogo,
  onResetLogo,
  onDownloadBackup,
}: BrandingPanelProps) {
  const [siteName, setSiteName] = useState(branding.siteName);
  const [logoBroken, setLogoBroken] = useState(false);
  const [savingName, setSavingName] = useState(false);
  const [uploadingLogo, setUploadingLogo] = useState(false);
  const [downloadingBackup, setDownloadingBackup] = useState(false);
  const [feedback, setFeedback] = useState<{ kind: 'ok' | 'error'; text: string } | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    setSiteName(branding.siteName);
  }, [branding.siteName]);

  useEffect(() => {
    setLogoBroken(false);
  }, [branding.logoUrl]);

  const handleSaveName = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = siteName.trim();
    if (trimmed.length < 2 || trimmed.length > 48) {
      setFeedback({ kind: 'error', text: 'Название должно содержать от 2 до 48 символов.' });
      return;
    }
    setSavingName(true);
    setFeedback(null);
    try {
      const res = await onUpdateSiteName(trimmed);
      setFeedback(
        res.ok
          ? { kind: 'ok', text: `Название базы знаний обновлено: «${trimmed}».` }
          : { kind: 'error', text: res.error }
      );
    } finally {
      setSavingName(false);
    }
  };

  const handleFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    if (file.size === 0) {
      setFeedback({ kind: 'error', text: 'Файл логотипа пуст.' });
      return;
    }
    if (file.size > MAX_LOGO_IMAGE_BYTES) {
      setFeedback({
        kind: 'error',
        text: 'Размер логотипа превышает 1 МБ. Уменьшите изображение и повторите загрузку.',
      });
      return;
    }
    setUploadingLogo(true);
    setFeedback(null);
    try {
      const res = await onUploadLogo(file);
      setFeedback(
        res.ok
          ? { kind: 'ok', text: 'Логотип проверен по сигнатуре байтов и обновлён.' }
          : { kind: 'error', text: res.error }
      );
    } finally {
      setUploadingLogo(false);
    }
  };

  const handleReset = async () => {
    setUploadingLogo(true);
    setFeedback(null);
    try {
      const res = await onResetLogo();
      setFeedback(
        res.ok
          ? { kind: 'ok', text: 'Восстановлен стандартный логотип Oplot Wiki.' }
          : { kind: 'error', text: res.error }
      );
    } finally {
      setUploadingLogo(false);
    }
  };

  const handleBackup = async () => {
    setDownloadingBackup(true);
    setFeedback(null);
    try {
      const res = await onDownloadBackup();
      setFeedback(
        res.ok
          ? { kind: 'ok', text: 'Безопасная JSON-копия скачана (без хешей паролей и токенов сессий).' }
          : { kind: 'error', text: res.error }
      );
    } finally {
      setDownloadingBackup(false);
    }
  };

  const showImageLogo = Boolean(branding.logoUrl) && !logoBroken;

  return (
    <section className="space-y-5 border-b border-slate-200 pb-8">
      <div>
        <h2 className="text-lg font-semibold tracking-tight text-slate-900">
          Оформление бренда, логотип и резервное копирование
        </h2>
        <p className="mt-0.5 text-xs text-slate-500">
          Название и логотип отображаются в шапке и на экране входа для всех пользователей.
          Настройки сохраняются на сервере и не сбрасываются при обновлении кода.
        </p>
      </div>

      {feedback ? (
        <div
          role="status"
          className={`rounded-lg border px-3.5 py-2.5 text-xs ${
            feedback.kind === 'ok'
              ? 'border-emerald-300 bg-emerald-50 text-emerald-950'
              : 'border-red-300 bg-red-50 text-red-900'
          }`}
        >
          {feedback.text}
        </div>
      ) : null}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <div className="space-y-4 rounded-xl border border-slate-200 bg-slate-50/50 p-4">
          <div className="flex items-center gap-4">
            <div className="flex h-14 w-14 shrink-0 items-center justify-center overflow-hidden rounded-xl border border-slate-200 bg-white">
              {showImageLogo ? (
                <img
                  src={branding.logoUrl!}
                  alt="Текущий логотип"
                  referrerPolicy="no-referrer"
                  onError={() => setLogoBroken(true)}
                  className="h-11 w-11 object-contain"
                />
              ) : (
                <ShieldCheck className="h-7 w-7 text-slate-700" />
              )}
            </div>
            <div className="min-w-0 space-y-1">
              <div className="text-sm font-semibold text-slate-900">Логотип портала</div>
              <p className="text-[11px] leading-relaxed text-slate-500">
                Допустимы PNG, JPEG, WebP и GIF до 1 МБ. Форматы SVG, HTML и исполняемые файлы
                отклоняются сервером при проверке содержимого.
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <input
              ref={fileInputRef}
              type="file"
              accept="image/png,image/jpeg,image/webp,image/gif"
              onChange={(e) => void handleFileChange(e)}
              className="hidden"
            />
            <button
              type="button"
              disabled={uploadingLogo}
              onClick={() => fileInputRef.current?.click()}
              className="oplot-accent-btn inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-medium disabled:opacity-60"
            >
              <Upload className="h-3.5 w-3.5" />
              {uploadingLogo ? 'Проверка и загрузка…' : 'Загрузить логотип'}
            </button>
            {branding.logoUrl ? (
              <button
                type="button"
                disabled={uploadingLogo}
                onClick={() => void handleReset()}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-100 disabled:opacity-60"
              >
                <RotateCcw className="h-3.5 w-3.5" />
                Сбросить
              </button>
            ) : null}
          </div>
        </div>

        <div className="flex flex-col justify-between gap-4 rounded-xl border border-slate-200 bg-slate-50/50 p-4">
          <form onSubmit={handleSaveName} className="space-y-2.5">
            <label className="block space-y-1.5">
              <span className="text-sm font-semibold text-slate-900">Название базы знаний</span>
              <div className="flex gap-2">
                <input
                  value={siteName}
                  onChange={(e) => setSiteName(e.target.value)}
                  maxLength={48}
                  placeholder="Oplot Wiki"
                  aria-label="Название базы знаний"
                  className="min-w-0 flex-1 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900"
                />
                <button
                  type="submit"
                  disabled={savingName}
                  className="shrink-0 rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-xs font-medium text-slate-800 hover:bg-slate-100 disabled:opacity-60"
                >
                  {savingName ? 'Сохранение…' : 'Сохранить'}
                </button>
              </div>
            </label>
          </form>

          <div className="space-y-2 border-t border-slate-200 pt-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="text-xs font-semibold text-slate-900">Резервная копия данных</div>
              <button
                type="button"
                disabled={downloadingBackup}
                onClick={() => void handleBackup()}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-100 disabled:opacity-60"
              >
                <Download className="h-3.5 w-3.5" />
                {downloadingBackup ? 'Выгрузка…' : 'Скачать JSON'}
              </button>
            </div>
            <p className="text-[11px] leading-relaxed text-slate-500">
              JSON-экспорт содержит статьи, разделы, ревизии, настройки и список пользователей без
              хешей паролей и токенов. Для полного переноса вместе с паролями и файлами изображений
              копируйте каталог <code className="font-mono">data/</code> или Docker-том{' '}
              <code className="font-mono">oplot_data</code>.
            </p>
          </div>
        </div>
      </div>
    </section>
  );
}
