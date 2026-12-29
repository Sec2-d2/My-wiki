import React from 'react';
import { FileUp } from 'lucide-react';
import {
  type AttachmentItem,
  type MagicInspectResult,
  formatBytes,
} from '../../utils/wikiLogic';

interface AttachmentsTabProps {
  attachments: AttachmentItem[];
  inspectResult: MagicInspectResult | null;
  inspectedName: string;
  onRealFileUpload: (e: React.ChangeEvent<HTMLInputElement>) => void;
  onRunSample: (label: string, bytes: Uint8Array, filename: string) => void;
}

export function AttachmentsTab({
  attachments,
  inspectResult,
  inspectedName,
  onRealFileUpload,
  onRunSample,
}: AttachmentsTabProps) {
  return (
    <div className="space-y-5 p-6">
      <div className="rounded-lg border border-slate-200 bg-slate-50 p-4">
        <div className="mb-1 text-sm font-semibold text-slate-900">
          Проверка MIME по сигнатуре файла (magic bytes)
        </div>
        <p className="mb-3 text-xs text-slate-600">
          Загрузите свой файл или запустите тестовый образец. Имя файла и расширение
          игнорируются — решение принимает проверка первых байтов.
        </p>
        <div className="flex flex-wrap items-center gap-2">
          <label className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg bg-blue-700 px-3.5 py-2 text-xs font-medium text-white hover:bg-blue-800 whitespace-nowrap">
            <FileUp className="h-3.5 w-3.5" />
            Проверить файл
            <input type="file" onChange={onRealFileUpload} className="sr-only" />
          </label>
          <button
            type="button"
            onClick={() =>
              onRunSample(
                'Валидный diagram.png',
                new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d]),
                'diagram.png'
              )
            }
            className="rounded-lg border border-slate-200 bg-white px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-100 whitespace-nowrap"
          >
            Тест: PNG
          </button>
          <button
            type="button"
            onClick={() =>
              onRunSample(
                'Подмена avatar.png (ELF-бинарник)',
                new Uint8Array([0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00]),
                'avatar.png'
              )
            }
            className="rounded-lg border border-slate-200 bg-white px-3 py-2 text-xs font-medium text-red-700 hover:bg-red-50 whitespace-nowrap"
          >
            Тест: ELF как .png
          </button>
          <button
            type="button"
            onClick={() =>
              onRunSample(
                'Опасный icon.svg (XSS)',
                new TextEncoder().encode('<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"></svg>'),
                'icon.svg'
              )
            }
            className="rounded-lg border border-slate-200 bg-white px-3 py-2 text-xs font-medium text-red-700 hover:bg-red-50 whitespace-nowrap"
          >
            Тест: SVG с JS
          </button>
        </div>

        {inspectResult ? (
          <div
            className={`mt-4 rounded-lg border px-4 py-3 text-xs ${
              inspectResult.allowed
                ? 'border-emerald-200 bg-emerald-50 text-emerald-950'
                : 'border-red-200 bg-red-50 text-red-950'
            }`}
          >
            <div className="font-semibold">
              {inspectResult.allowed ? 'Принято' : 'Заблокировано'} — {inspectedName}
            </div>
            <div className="mt-1 space-y-0.5 font-mono">
              <div>Сигнатура (hex): {inspectResult.hexSignature}</div>
              <div>Определённый MIME: {inspectResult.detectedMime}</div>
              <div>Безопасное имя: {inspectResult.safeFilename}</div>
            </div>
            <div className="mt-1">{inspectResult.reason}</div>
          </div>
        ) : null}
      </div>

      <div className="overflow-x-auto rounded-lg border border-slate-200">
        <table className="w-full border-collapse text-left text-xs">
          <thead className="border-b border-slate-200 bg-slate-50 font-semibold text-slate-700">
            <tr>
              <th className="px-3.5 py-2.5">Файл</th>
              <th className="px-3.5 py-2.5">MIME (проверен)</th>
              <th className="px-3.5 py-2.5 text-right">Размер</th>
              <th className="px-3.5 py-2.5">Дайджест</th>
              <th className="px-3.5 py-2.5">Заголовки отдачи</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {attachments.length === 0 ? (
              <tr>
                <td colSpan={5} className="px-3.5 py-6 text-center text-slate-400">
                  К этой статье пока не прикреплены файлы.
                </td>
              </tr>
            ) : (
              attachments.map((att) => (
                <tr key={att.id}>
                  <td className="px-3.5 py-2.5 font-medium text-slate-900">{att.originalName}</td>
                  <td className="px-3.5 py-2.5 font-mono text-slate-600">{att.detectedMime}</td>
                  <td className="px-3.5 py-2.5 text-right font-mono tabular-nums text-slate-600">
                    {formatBytes(att.sizeBytes)}
                  </td>
                  <td className="px-3.5 py-2.5 font-mono text-slate-500">{att.sha256Short}…</td>
                  <td className="px-3.5 py-2.5 font-mono text-slate-500">attachment · nosniff</td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
