import React, { useState } from 'react';
import { type PageVisibility, type WikiPage, validateSlug } from '../../utils/wikiLogic';

interface NewPageModalProps {
  pages: WikiPage[];
  authorName: string;
  onClose: () => void;
  onCreate: (page: WikiPage) => void;
}

export function NewPageModal({ pages, authorName, onClose, onCreate }: NewPageModalProps) {
  const [title, setTitle] = useState('');
  const [slug, setSlug] = useState('');
  const [section, setSection] = useState('architecture');
  const [visibility, setVisibility] = useState<PageVisibility>('internal');
  const [parentId, setParentId] = useState('');
  const [tags, setTags] = useState('');
  const [body, setBody] = useState(
    '# Новая статья\n\nДобавьте описание и [[architecture/overview|ссылки на смежные разделы]].'
  );
  const [error, setError] = useState('');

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
      setError('HTTP 409 DUPLICATE: страница с таким slug уже существует.');
      return;
    }
    const now = new Date().toISOString();
    onCreate({
      id: `p-${Date.now()}`,
      parentId: parentId || null,
      slug: check.value,
      title: title.trim(),
      section: section.trim().toLowerCase() || 'general',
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
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 p-4"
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
            className="text-xs font-medium text-slate-500 hover:text-slate-900"
          >
            Закрыть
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
              onChange={(e) => setTitle(e.target.value)}
              placeholder="Например: Настройка TLS и mTLS"
              className="w-full rounded-lg border border-slate-200 px-3 py-2 text-sm focus:border-blue-600 focus:outline-none"
            />
          </div>
          <div>
            <label htmlFor="np-slug" className="mb-1 block text-xs font-medium text-slate-600">
              Slug (валидация newtype)
            </label>
            <input
              id="np-slug"
              value={slug}
              onChange={(e) => setSlug(e.target.value)}
              placeholder="security/sso-saml-v2"
              className="w-full rounded-lg border border-slate-200 px-3 py-2 font-mono text-xs focus:border-blue-600 focus:outline-none"
            />
          </div>
          <div>
            <label htmlFor="np-section" className="mb-1 block text-xs font-medium text-slate-600">
              Раздел
            </label>
            <input
              id="np-section"
              value={section}
              onChange={(e) => setSection(e.target.value)}
              className="w-full rounded-lg border border-slate-200 px-3 py-2 font-mono text-xs focus:border-blue-600 focus:outline-none"
            />
          </div>
          <div>
            <label htmlFor="np-parent" className="mb-1 block text-xs font-medium text-slate-600">
              Родительская страница
            </label>
            <select
              id="np-parent"
              value={parentId}
              onChange={(e) => setParentId(e.target.value)}
              className="w-full rounded-lg border border-slate-200 bg-white px-3 py-2 text-xs focus:border-blue-600 focus:outline-none"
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
              Теги
            </label>
            <input
              id="np-tags"
              value={tags}
              onChange={(e) => setTags(e.target.value)}
              placeholder="security, tls"
              className="w-full rounded-lg border border-slate-200 px-3 py-2 font-mono text-xs focus:border-blue-600 focus:outline-none"
            />
          </div>
          <div className="sm:col-span-2">
            <label htmlFor="np-visibility" className="mb-1 block text-xs font-medium text-slate-600">
              Уровень видимости
            </label>
            <select
              id="np-visibility"
              value={visibility}
              onChange={(e) => setVisibility(e.target.value as PageVisibility)}
              className="w-full rounded-lg border border-slate-200 bg-white px-3 py-2 text-xs focus:border-blue-600 focus:outline-none"
            >
              <option value="public">Публичная (доступна гостям в режиме public_only)</option>
              <option value="internal">Внутренняя (только авторизованные пользователи)</option>
              <option value="restricted">Ограниченная (только editor и admin)</option>
            </select>
          </div>
        </div>
        <div>
          <label htmlFor="np-body" className="mb-1 block text-xs font-medium text-slate-600">
            Текст (Markdown)
          </label>
          <textarea
            id="np-body"
            rows={6}
            value={body}
            onChange={(e) => setBody(e.target.value)}
            className="w-full rounded-lg border border-slate-200 bg-slate-50 p-3 font-mono text-xs focus:border-blue-600 focus:bg-white focus:outline-none"
          />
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
            className="rounded-lg bg-blue-700 px-4 py-2 text-xs font-medium text-white hover:bg-blue-800"
          >
            Создать статью
          </button>
        </div>
      </form>
    </div>
  );
}
