import { useMemo, useState } from 'react';
import { Check, Copy, Download, FileCode2, Search } from 'lucide-react';
import repoFilesRaw from '../data/rustRepoBundle.json';
import { formatBytes } from '../utils/wikiLogic';

interface RepoFile {
  path: string;
  content: string;
  bytes: number;
  lines: number;
}

const repoFiles = repoFilesRaw as RepoFile[];

function pluralRu(n: number, one: string, few: string, many: string): string {
  const mod100 = n % 100;
  const mod10 = n % 10;
  if (mod100 >= 11 && mod100 <= 14) return many;
  if (mod10 === 1) return one;
  if (mod10 >= 2 && mod10 <= 4) return few;
  return many;
}

export function RustCodeBrowser() {
  const [filter, setFilter] = useState('');
  const [selectedPath, setSelectedPath] = useState<string>(
    repoFiles.find((f) => f.path === 'src/storage_pg/pages.rs')?.path ?? repoFiles[0]?.path ?? ''
  );
  const [copied, setCopied] = useState(false);

  const filtered = useMemo(() => {
    const q = filter.trim().toLowerCase();
    if (!q) return repoFiles;
    return repoFiles.filter(
      (f) => f.path.toLowerCase().includes(q) || f.content.toLowerCase().includes(q)
    );
  }, [filter]);

  const activeFile = repoFiles.find((f) => f.path === selectedPath) ?? filtered[0] ?? repoFiles[0];

  const handleCopy = async () => {
    if (!activeFile) return;
    try {
      await navigator.clipboard.writeText(activeFile.content);
      setCopied(true);
      setTimeout(() => setCopied(false), 1600);
    } catch {
      setCopied(false);
    }
  };

  const handleDownload = () => {
    if (!activeFile) return;
    const blob = new Blob([activeFile.content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = activeFile.path.split('/').pop() ?? 'file.rs';
    a.click();
    URL.revokeObjectURL(url);
  };

  const totalLines = useMemo(() => repoFiles.reduce((acc, f) => acc + f.lines, 0), []);

  return (
    <div className="mx-auto w-full max-w-[1440px] space-y-4 px-4 py-6 lg:px-8">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold tracking-tight text-slate-900">
            Исходный код Rust MVP (wiki-rs/)
          </h1>
          <p className="mt-0.5 text-xs text-slate-500 tabular-nums">
            {repoFiles.length} {pluralRu(repoFiles.length, 'файл', 'файла', 'файлов')} ·{' '}
            {totalLines.toLocaleString('ru-RU')}{' '}
            {pluralRu(totalLines, 'строка', 'строки', 'строк')} · без заглушек TODO ·{' '}
            <code className="font-mono">#![forbid(unsafe_code)]</code>
          </p>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-[310px_minmax(0,1fr)]">
        {/* File Tree */}
        <aside className="flex h-[calc(100vh-200px)] min-h-[480px] flex-col rounded-xl border border-slate-200 bg-white">
          <div className="border-b border-slate-100 p-3">
            <div className="relative">
              <Search className="pointer-events-none absolute top-2.5 left-2.5 h-3.5 w-3.5 text-slate-400" />
              <input
                type="search"
                value={filter}
                onChange={(e) => setFilter(e.target.value)}
                placeholder="Фильтр файлов или текста"
                aria-label="Поиск по файлам Rust проекта"
                className="w-full rounded-lg border border-slate-200 bg-slate-50 py-1.5 pr-2.5 pl-8 text-xs focus:border-blue-600 focus:bg-white focus:outline-none"
              />
            </div>
          </div>
          <ul className="thin-scroll flex-1 divide-y divide-slate-50 overflow-y-auto p-1.5">
            {filtered.map((f) => {
              const selected = activeFile?.path === f.path;
              return (
                <li key={f.path}>
                  <button
                    type="button"
                    onClick={() => setSelectedPath(f.path)}
                    className={`flex w-full items-center justify-between gap-2 rounded-md px-2.5 py-2 text-left transition-colors ${
                      selected
                        ? 'bg-blue-50 text-blue-900 font-medium'
                        : 'text-slate-700 hover:bg-slate-50'
                    }`}
                  >
                    <span className="flex min-w-0 items-center gap-2">
                      <FileCode2 className="h-3.5 w-3.5 shrink-0 text-slate-400" />
                      <span className="truncate font-mono text-[11.5px]">{f.path}</span>
                    </span>
                    <span className="shrink-0 font-mono text-[10px] tabular-nums text-slate-400">
                      {f.lines}
                    </span>
                  </button>
                </li>
              );
            })}
          </ul>
        </aside>

        {/* Code Viewer */}
        <section className="flex h-[calc(100vh-200px)] min-h-[480px] flex-col overflow-hidden rounded-xl border border-slate-200 bg-slate-950 text-slate-100">
          {activeFile ? (
            <>
              <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 bg-slate-900 px-4 py-2.5">
                <div className="min-w-0">
                  <div className="truncate font-mono text-xs font-medium text-white">
                    {activeFile.path.startsWith('wiki-rs/') ? activeFile.path : `wiki-rs/${activeFile.path}`}
                  </div>
                  <div className="font-mono text-[11px] tabular-nums text-slate-400">
                    {activeFile.lines} {pluralRu(activeFile.lines, 'строка', 'строки', 'строк')} · {formatBytes(activeFile.bytes)}
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={handleCopy}
                    className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700 whitespace-nowrap"
                  >
                    {copied ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
                    {copied ? 'Скопировано' : 'Копировать'}
                  </button>
                  <button
                    type="button"
                    onClick={handleDownload}
                    className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700 whitespace-nowrap"
                  >
                    <Download className="h-3.5 w-3.5" />
                    Скачать
                  </button>
                </div>
              </div>
              <div className="thin-scroll flex-1 overflow-auto p-4">
                <pre className="font-mono text-[12.5px] leading-relaxed">
                  {activeFile.content.split('\n').map((line, idx) => (
                    <div key={idx} className="grid grid-cols-[44px_minmax(0,1fr)]">
                      <span className="select-none pr-3 text-right text-slate-600 tabular-nums">
                        {idx + 1}
                      </span>
                      <code className="whitespace-pre text-slate-100">{line || ' '}</code>
                    </div>
                  ))}
                </pre>
              </div>
            </>
          ) : null}
        </section>
      </div>
    </div>
  );
}
