import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  FolderInput,
  ShieldAlert,
  ShieldCheck,
  Upload,
  X,
} from 'lucide-react';
import {
  type PageVisibility,
  type WikiPage,
  validateSlug,
} from '../utils/wikiLogic';
import {
  GOST_HASH_SHORT_LABEL,
  GOST_PQ_PROFILE_LABEL,
} from '../utils/gostCrypto';
import {
  type MalwareScanReport,
  type TransferPackage,
  buildTransferPackage,
  scanContentForMalware,
  verifyTransferPackage,
} from '../utils/transferAndScan';

interface TransferArticleModalProps {
  page: WikiPage;
  sections: string[];
  existingSlugs: Set<string>;
  onClose: () => void;
  onMoveSection: (nextSection: string, nextSlug: string, report: MalwareScanReport) => void;
  onExportSuccess: (pkg: TransferPackage, report: MalwareScanReport) => void;
  onImportPackage: (pkg: TransferPackage, report: MalwareScanReport) => void;
  onMalwareBlocked: (direction: 'export' | 'move' | 'import', slug: string, report: MalwareScanReport) => void;
}

type ModalMode = 'transfer' | 'import';

export function TransferArticleModal({
  page,
  sections,
  existingSlugs,
  onClose,
  onMoveSection,
  onExportSuccess,
  onImportPackage,
  onMalwareBlocked,
}: TransferArticleModalProps) {
  const [mode, setMode] = useState<ModalMode>('transfer');
  const [targetSection, setTargetSection] = useState(
    sections.find((s) => s !== page.section) ?? page.section
  );
  const [scanReport, setScanReport] = useState<MalwareScanReport | null>(null);
  const [exportedPkg, setExportedPkg] = useState<TransferPackage | null>(null);
  const [importText, setImportText] = useState('');
  const [feedback, setFeedback] = useState<{ kind: 'ok' | 'error'; text: string } | null>(null);

  const slugSuffix = useMemo(() => {
    const parts = page.slug.split('/');
    return parts[parts.length - 1] || page.slug;
  }, [page.slug]);

  const proposedSlug = `${targetSection.trim().toLowerCase()}/${slugSuffix}`;

  const runMandatoryScan = (direction: 'export' | 'move'): MalwareScanReport => {
    const report = scanContentForMalware({
      title: page.title,
      slug: direction === 'move' ? proposedSlug : page.slug,
      bodyMd: page.bodyMd,
      tags: page.tags,
    });
    setScanReport(report);
    if (!report.clean) {
      onMalwareBlocked(direction, page.slug, report);
      setFeedback({
        kind: 'error',
        text: `Перенос заблокирован: обнаружено угроз (${report.findings.length}). Устраните замечания перед переносом.`,
      });
    }
    return report;
  };

  const handleOneClickExport = () => {
    setFeedback(null);
    const built = buildTransferPackage({
      slug: page.slug,
      title: page.title,
      section: page.section,
      visibility: page.visibility,
      tags: page.tags,
      bodyMd: page.bodyMd,
      version: page.version,
      author: page.updatedBy,
    });
    if (!built.ok) {
      setScanReport(built.report);
      setExportedPkg(null);
      onMalwareBlocked('export', page.slug, built.report);
      setFeedback({
        kind: 'error',
        text: `Экспорт заблокирован антивирус-проверкой: найдено угроз (${built.report.findings.length}).`,
      });
      return;
    }

    setScanReport(built.pkg.scanReport);
    setExportedPkg(built.pkg);
    const blob = new Blob([JSON.stringify(built.pkg, null, 2)], {
      type: 'application/json;charset=utf-8',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${page.slug.replace(/\//g, '__')}.oplot.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    onExportSuccess(built.pkg, built.pkg.scanReport);
    setFeedback({
      kind: 'ok',
      text: `Проверка пройдена чисто. Пакет запечатан ${GOST_HASH_SHORT_LABEL} и скачан.`,
    });
  };

  const handleOneClickMove = () => {
    setFeedback(null);
    const cleanSection = targetSection.trim().toLowerCase();
    const check = validateSlug(proposedSlug);
    if (!check.ok) {
      setFeedback({ kind: 'error', text: check.error });
      return;
    }
    if (cleanSection === page.section) {
      setFeedback({ kind: 'error', text: 'Выберите другой раздел для перемещения статьи.' });
      return;
    }
    if (existingSlugs.has(check.value)) {
      setFeedback({ kind: 'error', text: `Slug ${check.value} уже занят другой статьёй.` });
      return;
    }
    const report = runMandatoryScan('move');
    if (!report.clean) return;
    onMoveSection(cleanSection, check.value, report);
    setFeedback({
      kind: 'ok',
      text: `Проверка пройдена чисто. Статья перенесена в ${check.value}.`,
    });
  };

  const handleImportFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    setImportText(text);
    e.target.value = '';
  };

  const handleVerifyAndImport = () => {
    setFeedback(null);
    const res = verifyTransferPackage(importText);
    if (!res.ok) {
      if (res.report) {
        setScanReport(res.report);
        onMalwareBlocked('import', 'import-package', res.report);
      }
      setFeedback({ kind: 'error', text: res.error });
      return;
    }
    setScanReport(res.report);
    if (existingSlugs.has(res.pkg.article.slug)) {
      setFeedback({
        kind: 'error',
        text: `Статья со slug ${res.pkg.article.slug} уже существует. Переименуйте slug перед импортом.`,
      });
      return;
    }
    onImportPackage(res.pkg, res.report);
    setFeedback({
      kind: 'ok',
      text: `Целостность ${GOST_HASH_SHORT_LABEL} подтверждена, вредоносов нет. Статья ${res.pkg.article.slug} импортирована.`,
    });
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Безопасный перенос статьи"
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/45 p-4"
    >
      <div className="max-h-[90vh] w-full max-w-2xl overflow-y-auto rounded-xl border border-slate-200 bg-white p-6 shadow-xl">
        <div className="mb-4 flex items-start justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900">
              Безопасный перенос статьи одной кнопкой
            </h2>
            <p className="mt-0.5 text-xs text-slate-500">
              Строго после проверки на вредоносный код, XSS, Trojan Source, утечки секретов и EICAR.
              Конверт защищён <strong>{GOST_HASH_SHORT_LABEL}</strong>.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Закрыть окно переноса"
            className="rounded-md p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-700"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="mb-4 inline-flex rounded-lg border border-slate-200 bg-slate-100 p-0.5 text-xs">
          <button
            type="button"
            onClick={() => {
              setMode('transfer');
              setFeedback(null);
            }}
            className={`rounded-md px-3 py-1.5 font-medium transition-colors ${
              mode === 'transfer' ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600'
            }`}
          >
            Перенос / экспорт статьи
          </button>
          <button
            type="button"
            onClick={() => {
              setMode('import');
              setFeedback(null);
            }}
            className={`rounded-md px-3 py-1.5 font-medium transition-colors ${
              mode === 'import' ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600'
            }`}
          >
            Импорт пакета (.oplot.json)
          </button>
        </div>

        {mode === 'transfer' ? (
          <div className="space-y-4">
            <div className="rounded-lg border border-slate-200 bg-slate-50 p-3.5 text-xs">
              <div className="font-semibold text-slate-900">{page.title}</div>
              <div className="mt-1 font-mono text-[11px] text-slate-500">
                {page.slug} · v{page.version} · {visibilityShortRu(page.visibility)}
              </div>
              <div className="mt-1 text-[11px] text-slate-500">
                Профиль защиты: <span className="font-mono">{GOST_PQ_PROFILE_LABEL}</span>
              </div>
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="space-y-2.5 rounded-lg border border-slate-200 p-4">
                <div className="flex items-center gap-2 text-xs font-semibold text-slate-900">
                  <Download className="h-4 w-4 text-blue-700" />
                  Экспорт пакета (.oplot.json)
                </div>
                <p className="text-[11px] leading-relaxed text-slate-500">
                  Запускает полную проверку на вредоносы и скачивает переносимый пакет с дайджестом{' '}
                  {GOST_HASH_SHORT_LABEL}.
                </p>
                <button
                  type="button"
                  onClick={handleOneClickExport}
                  className="w-full rounded-lg bg-slate-900 px-3 py-2 text-xs font-medium text-white hover:bg-slate-800"
                >
                  Проверить и перенести (экспорт)
                </button>
              </div>

              <div className="space-y-2.5 rounded-lg border border-slate-200 p-4">
                <div className="flex items-center gap-2 text-xs font-semibold text-slate-900">
                  <FolderInput className="h-4 w-4 text-blue-700" />
                  Переместить в другой раздел
                </div>
                <div className="space-y-1.5">
                  <input
                    value={targetSection}
                    onChange={(e) => setTargetSection(e.target.value)}
                    list="oplot-transfer-sections"
                    aria-label="Целевой раздел для переноса"
                    className="w-full rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono text-xs focus:border-blue-600 focus:outline-none"
                  />
                  <datalist id="oplot-transfer-sections">
                    {sections.map((s) => (
                      <option key={s} value={s} />
                    ))}
                  </datalist>
                  <div className="truncate font-mono text-[10px] text-slate-500">
                    → {proposedSlug}
                  </div>
                </div>
                <button
                  type="button"
                  onClick={handleOneClickMove}
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-800 hover:bg-slate-100"
                >
                  Проверить и переместить
                </button>
              </div>
            </div>
          </div>
        ) : (
          <div className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-600">
              <span>Загрузите файл <code className="font-mono">.oplot.json</code> или вставьте JSON пакета:</span>
              <label className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50">
                <Upload className="h-3.5 w-3.5" />
                Выбрать файл
                <input
                  type="file"
                  accept=".json,.oplot.json"
                  onChange={handleImportFile}
                  className="sr-only"
                />
              </label>
            </div>
            <textarea
              rows={7}
              value={importText}
              onChange={(e) => setImportText(e.target.value)}
              placeholder='{"format":"oplot-wiki-transfer-v1", ...}'
              aria-label="JSON пакета переноса статьи"
              className="w-full rounded-lg border border-slate-200 bg-slate-50 p-3 font-mono text-[11px] focus:border-blue-600 focus:bg-white focus:outline-none"
            />
            <button
              type="button"
              onClick={handleVerifyAndImport}
              disabled={!importText.trim()}
              className="rounded-lg bg-slate-900 px-4 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50"
            >
              Проверить ГОСТ + вредоносы и импортировать
            </button>
          </div>
        )}

        {/* Scan Report */}
        {scanReport ? (
          <div
            className={`mt-4 rounded-lg border p-3.5 text-xs ${
              scanReport.clean
                ? 'border-emerald-200 bg-emerald-50 text-emerald-950'
                : 'border-red-200 bg-red-50 text-red-900'
            }`}
          >
            <div className="flex items-center gap-2 font-semibold">
              {scanReport.clean ? (
                <>
                  <ShieldCheck className="h-4 w-4 text-emerald-700" />
                  <span>Антивирус-проверка пройдена: угроз не обнаружено</span>
                </>
              ) : (
                <>
                  <ShieldAlert className="h-4 w-4 text-red-700" />
                  <span>ПЕРЕНОС ЗАБЛОКИРОВАН: обнаружены угрозы ({scanReport.findings.length})</span>
                </>
              )}
            </div>
            <div className="mt-1 font-mono text-[10px] opacity-80">
              {scanReport.engine} · проверено {scanReport.bytesScanned} байт · {scanReport.scannedAt}
            </div>
            {scanReport.findings.length > 0 ? (
              <ul className="mt-2 space-y-1.5">
                {scanReport.findings.map((f) => (
                  <li key={`${f.code}-${f.evidence}`} className="rounded bg-white/70 p-2 text-[11px]">
                    <div className="font-semibold text-red-800">
                      [{f.severity.toUpperCase()}] {f.code} — {f.title}
                    </div>
                    <div className="font-mono text-[10px] text-slate-600">{f.evidence}</div>
                  </li>
                ))}
              </ul>
            ) : null}
          </div>
        ) : null}

        {exportedPkg ? (
          <div className="mt-3 rounded-lg border border-slate-200 bg-slate-50 p-3 font-mono text-[10px] text-slate-600">
            <div>contentDigest ({GOST_HASH_SHORT_LABEL}): {exportedPkg.contentDigest.slice(0, 48)}…</div>
            <div>packageDigest ({GOST_HASH_SHORT_LABEL}): {exportedPkg.packageDigest.slice(0, 48)}…</div>
          </div>
        ) : null}

        {feedback ? (
          <div
            role="alert"
            className={`mt-3 flex items-start gap-2 rounded-lg border px-3 py-2 text-xs ${
              feedback.kind === 'ok'
                ? 'border-emerald-200 bg-emerald-50 text-emerald-950'
                : 'border-red-200 bg-red-50 text-red-900'
            }`}
          >
            {feedback.kind === 'ok' ? (
              <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-700" />
            ) : (
              <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-red-700" />
            )}
            <span>{feedback.text}</span>
          </div>
        ) : null}

        <p className="mt-4 border-t border-slate-100 pt-3 text-[11px] text-slate-400">
          Примечание: в браузере работает встроенный детерминированный сканер (EICAR, XSS, Trojan
          Source, download-cradle, утечки ключей). В продакшен-сборке Rust (<code className="font-mono">wiki-rs/src/security/malware.rs</code>)
          дополнительно подключается ClamAV (<code className="font-mono">CLAMAV_ADDR</code>).
        </p>
      </div>
    </div>
  );
}

function visibilityShortRu(v: PageVisibility): string {
  return v === 'public' ? 'Публичная' : v === 'restricted' ? 'Ограниченная' : 'Внутренняя';
}
