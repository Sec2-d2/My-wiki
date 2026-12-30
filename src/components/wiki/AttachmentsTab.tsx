import React, { useState } from 'react';
import { ChevronDown, Copy, ImagePlus, Trash2 } from 'lucide-react';
import {
  type AttachmentItem,
  type MagicInspectResult,
  type MediaItem,
  formatBytes,
} from '../../utils/wikiLogic';

interface AttachmentsTabProps {
  attachments: AttachmentItem[];
  mediaItems: MediaItem[];
  canMutate: boolean;
  uploadingImage: boolean;
  inspectResult: MagicInspectResult | null;
  inspectedName: string;
  onImageUpload: (e: React.ChangeEvent<HTMLInputElement>) => void;
  onInsertImageMarkdown: (media: MediaItem) => void;
  onDeleteMedia: (mediaId: string) => void;
  onRunSample: (label: string, bytes: Uint8Array, filename: string) => void;
}

export function AttachmentsTab({
  attachments,
  mediaItems,
  canMutate,
  uploadingImage,
  inspectResult,
  inspectedName,
  onImageUpload,
  onInsertImageMarkdown,
  onDeleteMedia,
  onRunSample,
}: AttachmentsTabProps) {
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const handleCopyMarkdown = (media: MediaItem) => {
    const md = `![${media.originalName}](${media.url})`;
    void navigator.clipboard?.writeText(md);
    setCopiedId(media.id);
    window.setTimeout(() => setCopiedId((prev) => (prev === media.id ? null : prev)), 2000);
  };

  return (
    <div className="space-y-6 py-4">
      {/* Upload box */}
      <div className="rounded-xl border border-slate-200 bg-slate-50 p-5">
        <div className="mb-1 text-sm font-semibold text-slate-900">
          Изображения и файлы статьи
        </div>
        <p className="mb-3.5 text-xs text-slate-600">
          Поддерживаются только проверенные изображения <strong>PNG, JPEG, WebP и GIF</strong> до 5 МБ.
          Перед сохранением сервер проверяет реальные первые байты файла (magic bytes) и отклоняет
          SVG, HTML, скрипты и исполняемые файлы.
        </p>

        <div className="flex flex-wrap items-center gap-2">
          {canMutate ? (
            <label className="oplot-accent-btn inline-flex cursor-pointer items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-medium whitespace-nowrap">
              <ImagePlus className="h-3.5 w-3.5" />
              {uploadingImage ? 'Проверка и загрузка…' : 'Загрузить картинку'}
              <input
                type="file"
                accept="image/png,image/jpeg,image/webp,image/gif"
                disabled={uploadingImage}
                onChange={onImageUpload}
                className="sr-only"
              />
            </label>
          ) : (
            <span className="text-xs text-slate-500">
              Загрузка изображений доступна редакторам и администраторам.
            </span>
          )}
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
              {inspectResult.allowed ? 'Проверено и принято' : 'Заблокировано'} — {inspectedName}
            </div>
            <div className="mt-1 space-y-0.5 font-mono text-[11px]">
              <div>Сигнатура (hex): {inspectResult.hexSignature}</div>
              <div>MIME: {inspectResult.detectedMime}</div>
            </div>
            <div className="mt-1">{inspectResult.reason}</div>
          </div>
        ) : null}

        <details className="group mt-4 border-t border-slate-200 pt-3">
          <summary className="flex cursor-pointer list-none items-center gap-1.5 text-xs font-medium text-slate-500 hover:text-slate-800">
            <ChevronDown className="h-3.5 w-3.5 transition-transform group-open:rotate-180" />
            Проверить защиту на тестовых образцах
          </summary>
          <div className="mt-2.5 flex flex-wrap gap-2">
            <button
              type="button"
              onClick={() =>
                onRunSample(
                  'Подмена avatar.png (ELF-бинарник)',
                  new Uint8Array([0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00]),
                  'avatar.png'
                )
              }
              className="rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-red-700 hover:bg-red-50 whitespace-nowrap"
            >
              ELF под видом .png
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
              className="rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-red-700 hover:bg-red-50 whitespace-nowrap"
            >
              SVG с JavaScript
            </button>
            <button
              type="button"
              onClick={() =>
                onRunSample(
                  'Валидный diagram.png',
                  new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d]),
                  'diagram.png'
                )
              }
              className="rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-100 whitespace-nowrap"
            >
              Валидный PNG
            </button>
          </div>
        </details>
      </div>

      {/* Uploaded image gallery */}
      {mediaItems.length > 0 ? (
        <div className="space-y-2.5">
          <div className="text-xs font-semibold uppercase tracking-wider text-slate-500">
            Загруженные картинки ({mediaItems.length})
          </div>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
            {mediaItems.map((m) => (
              <div
                key={m.id}
                className="flex flex-col overflow-hidden rounded-lg border border-slate-200 bg-white"
              >
                <div className="flex h-36 items-center justify-center overflow-hidden bg-slate-50 p-2">
                  <img
                    src={m.url}
                    alt={m.originalName}
                    loading="lazy"
                    referrerPolicy="no-referrer"
                    className="max-h-full max-w-full object-contain"
                  />
                </div>
                <div className="space-y-2 border-t border-slate-200 p-3 text-xs">
                  <div className="truncate font-medium text-slate-900" title={m.originalName}>
                    {m.originalName}
                  </div>
                  <div className="font-mono text-[11px] tabular-nums text-slate-500">
                    {m.detectedMime} · {formatBytes(m.sizeBytes)}
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5 pt-1">
                    {canMutate ? (
                      <button
                        type="button"
                        onClick={() => onInsertImageMarkdown(m)}
                        className="oplot-accent-btn rounded px-2.5 py-1 text-[11px] font-medium"
                      >
                        Вставить в статью
                      </button>
                    ) : null}
                    <button
                      type="button"
                      onClick={() => handleCopyMarkdown(m)}
                      className="inline-flex items-center gap-1 rounded border border-slate-200 bg-white px-2 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50"
                    >
                      <Copy className="h-3 w-3" />
                      {copiedId === m.id ? 'Скопировано' : 'Markdown'}
                    </button>
                    {canMutate ? (
                      <button
                        type="button"
                        onClick={() => onDeleteMedia(m.id)}
                        aria-label={`Удалить ${m.originalName}`}
                        className="ml-auto rounded border border-slate-200 p-1 text-red-700 hover:bg-red-50"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    ) : null}
                  </div>
                </div>
              </div>
            ))}
          </div>
        </div>
      ) : null}

      {/* Metadata table */}
      <div className="overflow-x-auto rounded-lg border border-slate-200">
        <table className="w-full border-collapse text-left text-xs">
          <thead className="border-b border-slate-200 bg-slate-50 font-semibold text-slate-700">
            <tr>
              <th className="px-3.5 py-2.5">Файл</th>
              <th className="px-3.5 py-2.5">MIME (проверен)</th>
              <th className="px-3.5 py-2.5 text-right">Размер</th>
              <th className="px-3.5 py-2.5">SHA-256</th>
              <th className="px-3.5 py-2.5">Защита</th>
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
                  <td className="px-3.5 py-2.5 font-mono text-slate-500">sandbox · nosniff</td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
