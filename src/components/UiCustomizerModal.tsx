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

  const themes: { id: UiTheme; label: string; swatch: string }[] = [
    { id: 'light', label: 'Светлая', swatch: 'bg-white border-slate-300' },
    { id: 'sepia', label: 'Тёплая бумага', swatch: 'bg-[#F5EFE2] border-[#D6C7A9]' },
    { id: 'dark', label: 'Тёмная', swatch: 'bg-slate-900 border-slate-700' },
  ];

  const accents: { id: UiAccent; label: string; swatch: string }[] = [
    { id: 'blue', label: 'Сапфир', swatch: 'bg-blue-700' },
    { id: 'emerald', label: 'Изумруд', swatch: 'bg-emerald-700' },
    { id: 'slate', label: 'Графит', swatch: 'bg-slate-800' },
    { id: 'rose', label: 'Бордо', swatch: 'bg-rose-700' },
  ];

  const densities: { id: UiDensity; label: string }[] = [
    { id: 'compact', label: 'Компактная' },
    { id: 'comfortable', label: 'Стандартная' },
    { id: 'spacious', label: 'Просторная' },
  ];

  const fonts: { id: UiFontFamily; label: string }[] = [
    { id: 'sans', label: 'Гротеск' },
    { id: 'serif', label: 'Антиква' },
    { id: 'mono', label: 'Моноширинный' },
  ];

  const sizes: { id: UiFontSize; label: string }[] = [
    { id: 'sm', label: 'Мелкий (14px)' },
    { id: 'md', label: 'Средний (15.5px)' },
    { id: 'lg', label: 'Крупный (17px)' },
  ];

  const widths: { id: UiContentWidth; label: string }[] = [
    { id: 'normal', label: 'Стандарт' },
    { id: 'wide', label: 'Широкая' },
    { id: 'full', label: 'На весь экран' },
  ];

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Настройка оформления интерфейса"
      className="fixed inset-0 z-50 flex items-center justify-end bg-slate-900/40"
    >
      <div className="flex h-full w-full max-w-sm flex-col justify-between overflow-y-auto border-l border-slate-200 bg-white p-6 shadow-2xl">
        <div className="space-y-6">
          <div className="flex items-start justify-between gap-3">
            <div>
              <h2 className="text-base font-semibold text-slate-900">Настройка интерфейса</h2>
              <p className="mt-0.5 text-xs text-slate-500">
                Параметры сохраняются локально в браузере и применяются мгновенно.
              </p>
            </div>
            <button
              type="button"
              onClick={onClose}
              aria-label="Закрыть настройки оформления"
              className="rounded-md p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-700"
            >
              <X className="h-4 w-4" />
            </button>
          </div>

          {/* Theme */}
          <div className="space-y-2">
            <div className="text-xs font-semibold text-slate-700">Тема оформления</div>
            <div className="grid grid-cols-3 gap-2">
              {themes.map((t) => (
                <button
                  key={t.id}
                  type="button"
                  onClick={() => update('theme', t.id)}
                  className={`flex flex-col items-center gap-1.5 rounded-lg border p-2.5 text-[11px] font-medium transition-colors ${
                    prefs.theme === t.id
                      ? 'border-blue-700 bg-blue-50 text-blue-900'
                      : 'border-slate-200 text-slate-700 hover:bg-slate-50'
                  }`}
                >
                  <span className={`h-5 w-8 rounded border ${t.swatch}`} />
                  <span className="whitespace-nowrap">{t.label}</span>
                </button>
              ))}
            </div>
          </div>

          {/* Accent */}
          <div className="space-y-2">
            <div className="text-xs font-semibold text-slate-700">Акцентный цвет</div>
            <div className="grid grid-cols-2 gap-2">
              {accents.map((a) => (
                <button
                  key={a.id}
                  type="button"
                  onClick={() => update('accent', a.id)}
                  className={`flex items-center gap-2 rounded-lg border px-3 py-2 text-xs font-medium transition-colors ${
                    prefs.accent === a.id
                      ? 'border-slate-900 bg-slate-100 text-slate-900'
                      : 'border-slate-200 text-slate-700 hover:bg-slate-50'
                  }`}
                >
                  <span className={`h-3.5 w-3.5 rounded-full ${a.swatch}`} />
                  <span>{a.label}</span>
                </button>
              ))}
            </div>
          </div>

          {/* Density */}
          <div className="space-y-2">
            <div className="text-xs font-semibold text-slate-700">Плотность интерфейса</div>
            <div className="grid grid-cols-3 gap-1 rounded-lg border border-slate-200 bg-slate-100 p-0.5 text-xs">
              {densities.map((d) => (
                <button
                  key={d.id}
                  type="button"
                  onClick={() => update('density', d.id)}
                  className={`rounded-md px-2 py-1.5 font-medium whitespace-nowrap transition-colors ${
                    prefs.density === d.id
                      ? 'bg-white text-slate-900 shadow-sm'
                      : 'text-slate-600 hover:text-slate-900'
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
            <div className="grid grid-cols-3 gap-1 rounded-lg border border-slate-200 bg-slate-100 p-0.5 text-xs">
              {fonts.map((f) => (
                <button
                  key={f.id}
                  type="button"
                  onClick={() => update('fontFamily', f.id)}
                  className={`rounded-md px-2 py-1.5 font-medium whitespace-nowrap transition-colors ${
                    prefs.fontFamily === f.id
                      ? 'bg-white text-slate-900 shadow-sm'
                      : 'text-slate-600 hover:text-slate-900'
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
            <div className="grid grid-cols-3 gap-1.5 text-[11px]">
              {sizes.map((s) => (
                <button
                  key={s.id}
                  type="button"
                  onClick={() => update('fontSize', s.id)}
                  className={`rounded-lg border px-2 py-2 font-medium transition-colors ${
                    prefs.fontSize === s.id
                      ? 'border-blue-700 bg-blue-50 text-blue-900'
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
            <div className="text-xs font-semibold text-slate-700">Ширина рабочего поля</div>
            <div className="grid grid-cols-3 gap-1 rounded-lg border border-slate-200 bg-slate-100 p-0.5 text-xs">
              {widths.map((w) => (
                <button
                  key={w.id}
                  type="button"
                  onClick={() => update('contentWidth', w.id)}
                  className={`rounded-md px-2 py-1.5 font-medium whitespace-nowrap transition-colors ${
                    prefs.contentWidth === w.id
                      ? 'bg-white text-slate-900 shadow-sm'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  {w.label}
                </button>
              ))}
            </div>
          </div>

          {/* Layout Toggles */}
          <div className="space-y-2.5 border-t border-slate-100 pt-4 text-xs">
            <label className="flex cursor-pointer items-center justify-between gap-3">
              <span className="text-slate-700">Показывать оглавление и связи</span>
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

        <div className="mt-6 flex items-center justify-between gap-2 border-t border-slate-100 pt-4">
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
            className="rounded-lg bg-slate-900 px-4 py-2 text-xs font-medium text-white hover:bg-slate-800"
          >
            Готово
          </button>
        </div>
      </div>
    </div>
  );
}
