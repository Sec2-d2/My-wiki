import { RotateCcw, X } from 'lucide-react';
import {
  DEFAULT_UI_PREFS,
  type UiAccent,
  type UiContentWidth,
  type UiDensity,
  type UiFontFamily,
  type UiFontSize,
  type UiPreferences,
  type UiTheme,
} from '../utils/wikiLogic';

interface UiCustomizerModalProps {
  prefs: UiPreferences;
  onChange: (next: UiPreferences) => void;
  onClose: () => void;
}

export function UiCustomizerModal({ prefs, onChange, onClose }: UiCustomizerModalProps) {
  const update = <K extends keyof UiPreferences>(key: K, value: UiPreferences[K]) => {
    onChange({ ...prefs, [key]: value });
  };

  const themes: { id: UiTheme; label: string; previewBg: string; previewBar: string; border: string }[] = [
    { id: 'light', label: 'Тёплый белый', previewBg: '#fafaf8', previewBar: '#efefe9', border: '#d6d6ce' },
    { id: 'paper', label: 'Чистый лист', previewBg: '#ffffff', previewBar: '#f1f5f9', border: '#cbd5e1' },
    { id: 'sepia', label: 'Бумага (Сепия)', previewBg: '#faf4e7', previewBar: '#ebe0c9', border: '#cbb68d' },
    { id: 'ocean', label: 'Светлый сланец', previewBg: '#f8fbfd', previewBar: '#e2ecf3', border: '#b6ccd9' },
    { id: 'nord', label: 'Север (Nord)', previewBg: '#2e3440', previewBar: '#3b4252', border: '#4c566a' },
    { id: 'dark', label: 'Тёмная', previewBg: '#181a1d', previewBar: '#23262b', border: '#383d44' },
  ];

  const accents: { id: UiAccent; label: string; swatch: string }[] = [
    { id: 'blue', label: 'Сапфир', swatch: '#1d4e73' },
    { id: 'emerald', label: 'Изумруд', swatch: '#1f5c4a' },
    { id: 'slate', label: 'Графит', swatch: '#2f353d' },
    { id: 'rose', label: 'Бордо', swatch: '#8c2f39' },
    { id: 'indigo', label: 'Индиго', swatch: '#394085' },
    { id: 'amber', label: 'Янтарь', swatch: '#8f4f12' },
  ];

  const densities: { id: UiDensity; label: string }[] = [
    { id: 'compact', label: 'Компактно' },
    { id: 'comfortable', label: 'Обычно' },
    { id: 'spacious', label: 'Просторно' },
  ];

  const fonts: { id: UiFontFamily; label: string }[] = [
    { id: 'sans', label: 'Гротеск' },
    { id: 'serif', label: 'Антиква' },
    { id: 'mono', label: 'Моно' },
  ];

  const sizes: { id: UiFontSize; label: string }[] = [
    { id: 'sm', label: '14 px' },
    { id: 'md', label: '15.5 px' },
    { id: 'lg', label: '17 px' },
  ];

  const widths: { id: UiContentWidth; label: string }[] = [
    { id: 'normal', label: 'Стандарт' },
    { id: 'wide', label: 'Широкая' },
    { id: 'full', label: 'Весь экран' },
  ];

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Настройка оформления интерфейса"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
      className="fixed inset-0 z-50 flex items-center justify-end bg-slate-900/40"
    >
      <div className="flex h-full w-full max-w-[380px] flex-col justify-between overflow-y-auto border-l border-slate-200 bg-white p-6 shadow-2xl">
        <div className="space-y-6">
          <div className="flex items-start justify-between gap-3">
            <div>
              <h2 className="text-base font-semibold text-slate-900">Оформление</h2>
              <p className="mt-0.5 text-xs text-slate-500">
                Настройки сохраняются в этом браузере и применяются сразу.
              </p>
            </div>
            <button
              type="button"
              onClick={onClose}
              aria-label="Закрыть настройки оформления"
              className="rounded-md p-1.5 text-slate-500 hover:bg-slate-100 hover:text-slate-800"
            >
              <X className="h-4 w-4" />
            </button>
          </div>

          {/* 6 Themes */}
          <div className="space-y-2">
            <div className="text-xs font-semibold text-slate-700">Тема оформления</div>
            <div className="grid grid-cols-2 gap-2">
              {themes.map((t) => {
                const active = prefs.theme === t.id;
                return (
                  <button
                    key={t.id}
                    type="button"
                    onClick={() => update('theme', t.id)}
                    className={`flex items-center gap-2.5 rounded-lg border p-2.5 text-left text-xs font-medium transition-colors ${
                      active
                        ? 'oplot-option-active'
                        : 'border-slate-200 text-slate-700 hover:bg-slate-50'
                    }`}
                  >
                    <span
                      className="flex h-6 w-8 shrink-0 flex-col overflow-hidden rounded border"
                      style={{ backgroundColor: t.previewBg, borderColor: t.border }}
                    >
                      <span className="h-2 w-full" style={{ backgroundColor: t.previewBar }} />
                    </span>
                    <span className="truncate">{t.label}</span>
                  </button>
                );
              })}
            </div>
          </div>

          {/* 6 Accents */}
          <div className="space-y-2">
            <div className="text-xs font-semibold text-slate-700">Акцентный цвет</div>
            <div className="grid grid-cols-3 gap-2">
              {accents.map((a) => {
                const active = prefs.accent === a.id;
                return (
                  <button
                    key={a.id}
                    type="button"
                    onClick={() => update('accent', a.id)}
                    className={`flex items-center gap-2 rounded-lg border px-2.5 py-2 text-xs font-medium transition-colors ${
                      active
                        ? 'oplot-option-active'
                        : 'border-slate-200 text-slate-700 hover:bg-slate-50'
                    }`}
                  >
                    <span
                      className="h-3 w-3 shrink-0 rounded-full"
                      style={{ backgroundColor: a.swatch }}
                    />
                    <span className="truncate">{a.label}</span>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Density */}
          <div className="space-y-2">
            <div className="text-xs font-semibold text-slate-700">Отступы и плотность</div>
            <div className="grid grid-cols-3 gap-1.5 text-xs">
              {densities.map((d) => (
                <button
                  key={d.id}
                  type="button"
                  onClick={() => update('density', d.id)}
                  className={`rounded-lg border px-2 py-2 font-medium whitespace-nowrap transition-colors ${
                    prefs.density === d.id
                      ? 'oplot-option-active'
                      : 'border-slate-200 text-slate-700 hover:bg-slate-50'
                  }`}
                >
                  {d.label}
                </button>
              ))}
            </div>
          </div>

          {/* Font family */}
          <div className="space-y-2">
            <div className="text-xs font-semibold text-slate-700">Шрифт статей</div>
            <div className="grid grid-cols-3 gap-1.5 text-xs">
              {fonts.map((f) => (
                <button
                  key={f.id}
                  type="button"
                  onClick={() => update('fontFamily', f.id)}
                  className={`rounded-lg border px-2 py-2 font-medium whitespace-nowrap transition-colors ${
                    prefs.fontFamily === f.id
                      ? 'oplot-option-active'
                      : 'border-slate-200 text-slate-700 hover:bg-slate-50'
                  }`}
                >
                  {f.label}
                </button>
              ))}
            </div>
          </div>

          {/* Font size */}
          <div className="space-y-2">
            <div className="text-xs font-semibold text-slate-700">Размер текста</div>
            <div className="grid grid-cols-3 gap-1.5 text-xs">
              {sizes.map((s) => (
                <button
                  key={s.id}
                  type="button"
                  onClick={() => update('fontSize', s.id)}
                  className={`rounded-lg border px-2 py-2 font-medium tabular-nums whitespace-nowrap transition-colors ${
                    prefs.fontSize === s.id
                      ? 'oplot-option-active'
                      : 'border-slate-200 text-slate-700 hover:bg-slate-50'
                  }`}
                >
                  {s.label}
                </button>
              ))}
            </div>
          </div>

          {/* Content Width */}
          <div className="space-y-2">
            <div className="text-xs font-semibold text-slate-700">Ширина страницы</div>
            <div className="grid grid-cols-3 gap-1.5 text-xs">
              {widths.map((w) => (
                <button
                  key={w.id}
                  type="button"
                  onClick={() => update('contentWidth', w.id)}
                  className={`rounded-lg border px-2 py-2 font-medium whitespace-nowrap transition-colors ${
                    prefs.contentWidth === w.id
                      ? 'oplot-option-active'
                      : 'border-slate-200 text-slate-700 hover:bg-slate-50'
                  }`}
                >
                  {w.label}
                </button>
              ))}
            </div>
          </div>

          {/* Layout Toggles */}
          <div className="space-y-3 border-t border-slate-200 pt-4 text-xs">
            <label className="flex cursor-pointer items-center justify-between gap-3">
              <span className="text-slate-700">Показывать оглавление и обратные ссылки</span>
              <input
                type="checkbox"
                checked={prefs.showToc}
                onChange={(e) => update('showToc', e.target.checked)}
                className="h-4 w-4 rounded border-slate-300"
              />
            </label>
            <label className="flex cursor-pointer items-center justify-between gap-3">
              <span className="text-slate-700">Компактная боковая панель</span>
              <input
                type="checkbox"
                checked={prefs.compactSidebar}
                onChange={(e) => update('compactSidebar', e.target.checked)}
                className="h-4 w-4 rounded border-slate-300"
              />
            </label>
          </div>
        </div>

        <div className="mt-6 flex items-center justify-between gap-2 border-t border-slate-200 pt-4">
          <button
            type="button"
            onClick={() => onChange(DEFAULT_UI_PREFS)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50"
          >
            <RotateCcw className="h-3.5 w-3.5" />
            Сбросить
          </button>
          <button
            type="button"
            onClick={onClose}
            className="oplot-accent-btn rounded-lg px-4 py-2 text-xs font-medium"
          >
            Готово
          </button>
        </div>
      </div>
    </div>
  );
}
