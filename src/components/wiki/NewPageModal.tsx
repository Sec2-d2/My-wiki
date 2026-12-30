import React, { useState } from 'react';
import { X } from 'lucide-react';
import { slugifyRussianTitle } from '../../utils/mediaValidation';
import {
  type PageVisibility,
  type WikiPage,
  type WikiSection,
  validateSlug,
} from '../../utils/wikiLogic';

interface NewPageModalProps {
  pages: WikiPage[];
  sections: WikiSection[];
  authorName: string;
  onClose: () => void;
  onCreate: (page: WikiPage) => void;
}

export function NewPageModal({
  pages,
  sections,
  authorName,
  onClose,
  onCreate,
}: NewPageModalProps) {
  const defaultSection = sections[0]?.slug ?? 'general';
  const [title, setTitle] = useState('');
  const [slug, setSlug] = useState('');
  const [slugTouched, setSlugTouched] = useState(false);
  const [section, setSection] = useState(defaultSection);
  const [visibility, setVisibility] = useState<PageVisibility>('internal');
  const [parentId, setParentId] = useState('');
  const [tags, setTags] = useState('');
  const [body, setBody] = useState('# Новая статья\n\nКраткое описание и основные шаги.');
  const [error, setError] = useState('');

  const handleTitleChange = (val: string) => {
    setTitle(val);
    if (!slugTouched) {
      const part = slugifyRussianTitle(val);
      setSlug(val.trim() ? `${section}/${part}` : '');
    }
  };

  const handleSectionChange = (nextSec: string) => {
    setSection(nextSec);
    if (!slugTouched && title.trim()) {
      setSlug(`${nextSec}/${slugifyRussianTitle(title)}`);
    }
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const check = validateSlug(slug);
    if (!check.ok) {
      setError(check.error);
      return;
    }
    if (!title.trim()) {
      setError('Укажите заголовок статьи.');
      return;
    }
    if (pages.some((p) => p.deletedAt === null && p.slug === check.value)) {
      setError('Статья с таким адресом (slug) уже существует.');
      return;
    }
    const now = new Date().toISOString();
    onCreate({
      id: `p-${Date.now()}`,
      parentId: parentId || null,
      slug: check.value,
      title: title.trim(),
      section: section || 'general',
      visibility,
      tags: tags
        .split(',')
        .map((t) => t.trim().toLowerCase())
        .filter(Boolean),
      bodyMd: body,
      version: 1,
      viewCount: 1,
      updatedBy: authorName,
      updatedAt: now,
      deletedAt: null,
    });
    onClose();
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="new-page-title"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/45 p-4"
    >
      <form
        onSubmit={handleSubmit}
        className="w-full max-w-xl space-y-4 rounded-xl border border-slate-200 bg-white p-6 shadow-xl"
      >
        <div className="flex items-center justify-between">
          <h2 id="new-page-title" className="text-lg font-semibold text-slate-900">
            Новая статья
          </h2>
          <button
            type="button"
            onClick={onClose}
            aria-label="Закрыть"
            className="rounded-md p-1 text-slate-500 hover:bg-slate-100 hover:text-slate-900"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
        {error ? (
          <div className="rounded-lg border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-900">
            {error}
          </div>
        ) : null}
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <div className="sm:col-span-2">
            <label htmlFor="np-title" className="mb-1 block text-xs font-medium text-slate-600">
              Заголовок
            </label>
            <input
              id="np-title"
              value={title}
              onChange={(e) => handleTitleChange(e.target.value)}
              placeholder="Например: Настройка TLS и сертификатов"
              className="w-full rounded-lg border border-slate-200 px-3 py-2 text-sm focus:border-slate-400 focus:outline-none"
            />
          </div>
          <div>
            <label htmlFor="np-section" className="mb-1 block text-xs font-medium text-slate-600">
              Раздел
            </label>
            <select
              id="np-section"
              value={section}
              onChange={(e) => handleSectionChange(e.target.value)}
              className="w-full rounded-lg border border-slate-200 bg-white px-3 py-2 text-xs focus:border-slate-400 focus:outline-none"
            >
              {sections.map((s) => (
                <option key={s.slug} value={s.slug}>
                  {s.title}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label htmlFor="np-slug" className="mb-1 block text-xs font-medium text-slate-600">
              Адрес (slug)
            </label>
            <input
              id="np-slug"
              value={slug}
              onChange={(e) => {
                setSlugTouched(true);
                setSlug(e.target.value);
              }}
              placeholder="guides/my-article"
              className="w-full rounded-lg border border-slate-200 px-3 py-2 font-mono text-xs focus:border-slate-400 focus:outline-none"
            />
          </div>
          <div>
            <label htmlFor="np-parent" className="mb-1 block text-xs font-medium text-slate-600">
              Родительская статья
            </label>
            <select
              id="np-parent"
              value={parentId}
              onChange={(e) => setParentId(e.target.value)}
              className="w-full rounded-lg border border-slate-200 bg-white px-3 py-2 text-xs focus:border-slate-400 focus:outline-none"
            >
              <option value="">Корневой уровень</option>
              {pages
                .filter((p) => p.deletedAt === null)
                .map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.title}
                  </option>
                ))}
            </select>
          </div>
          <div>
            <label htmlFor="np-tags" className="mb-1 block text-xs font-medium text-slate-600">
              Теги через запятую
            </label>
            <input
              id="np-tags"
              value={tags}
              onChange={(e) => setTags(e.target.value)}
              placeholder="security, tls"
              className="w-full rounded-lg border border-slate-200 px-3 py-2 font-mono text-xs focus:border-slate-400 focus:outline-none"
            />
          </div>
          <div className="sm:col-span-2">
            <label htmlFor="np-visibility" className="mb-1 block text-xs font-medium text-slate-600">
              Кто видит статью
            </label>
            <select
              id="np-visibility"
              value={visibility}
              onChange={(e) => setVisibility(e.target.value as PageVisibility)}
              className="w-full rounded-lg border border-slate-200 bg-white px-3 py-2 text-xs focus:border-slate-400 focus:outline-none"
            >
              <option value="public">Публичная (доступна гостям без входа)</option>
              <option value="internal">Внутренняя (только авторизованным)</option>
              <option value="restricted">Ограниченная (только редакторам и администраторам)</option>
            </select>
          </div>
        </div>
        <div>
          <label htmlFor="np-body" className="mb-1 block text-xs font-medium text-slate-600">
            Текст (Markdown)
          </label>
          <textarea
            id="np-body"
            rows={5}
            value={body}
            onChange={(e) => setBody(e.target.value)}
            className="w-full rounded-lg border border-slate-200 bg-slate-50 p-3 font-mono text-xs focus:border-slate-400 focus:bg-white focus:outline-none"
          />
          <p className="mt-1 text-[11px] text-slate-500">
            После создания статьи вы сможете загружать и вставлять проверенные изображения (PNG, JPEG, WebP, GIF).
          </p>
        </div>
        <div className="flex justify-end gap-2 pt-2">
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg border border-slate-200 px-4 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50"
          >
            Отмена
          </button>
          <button
            type="submit"
            className="oplot-accent-btn rounded-lg px-4 py-2 text-xs font-medium"
          >
            Создать статью
          </button>
        </div>
      </form>
    </div>
  );
}
