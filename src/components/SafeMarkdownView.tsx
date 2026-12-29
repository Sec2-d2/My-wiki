import React from 'react';
import type { InlineToken, MdBlock } from '../utils/wikiLogic';

interface SafeMarkdownViewProps {
  blocks: MdBlock[];
  existingSlugs: Set<string>;
  onNavigateSlug: (slug: string) => void;
}

function renderInline(
  tokens: InlineToken[],
  existingSlugs: Set<string>,
  onNavigateSlug: (slug: string) => void
): React.ReactNode {
  return tokens.map((tok, idx) => {
    switch (tok.kind) {
      case 'text':
        return <React.Fragment key={idx}>{tok.value}</React.Fragment>;
      case 'strong':
        return (
          <strong key={idx} className="font-semibold text-slate-900">
            {tok.value}
          </strong>
        );
      case 'em':
        return (
          <em key={idx} className="italic">
            {tok.value}
          </em>
        );
      case 'code':
        return (
          <code
            key={idx}
            className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[13px] text-slate-800"
          >
            {tok.value}
          </code>
        );
      case 'link':
        return (
          <a
            key={idx}
            href={tok.href}
            target="_blank"
            rel="noopener noreferrer nofollow"
            className="text-blue-700 underline decoration-blue-300 underline-offset-2 hover:text-blue-900"
          >
            {tok.value}
          </a>
        );
      case 'wikilink': {
        const slug = tok.slug ?? '';
        const exists = existingSlugs.has(slug);
        return (
          <button
            key={idx}
            type="button"
            onClick={() => onNavigateSlug(slug)}
            title={exists ? `Перейти к ${slug}` : `Битая ссылка: страница ${slug} не найдена`}
            className={
              exists
                ? 'cursor-pointer font-medium text-blue-700 underline decoration-blue-300 underline-offset-2 hover:text-blue-900 focus-visible:outline-2 focus-visible:outline-blue-600'
                : 'cursor-pointer font-medium text-red-700 underline decoration-dashed decoration-red-400 underline-offset-2 hover:text-red-900 focus-visible:outline-2 focus-visible:outline-red-600'
            }
          >
            {tok.value}
            {!exists ? ' (нет страницы)' : ''}
          </button>
        );
      }
      default:
        return null;
    }
  });
}

export function SafeMarkdownView({
  blocks,
  existingSlugs,
  onNavigateSlug,
}: SafeMarkdownViewProps) {
  return (
    <div className="space-y-4 text-[15px] leading-relaxed text-slate-700">
      {blocks.map((block, idx) => {
        switch (block.kind) {
          case 'heading': {
            const sizes: Record<number, string> = {
              1: 'text-2xl font-bold tracking-tight text-slate-900 pt-1',
              2: 'text-lg font-semibold tracking-tight text-slate-900 pt-4 border-t border-slate-100',
              3: 'text-base font-semibold text-slate-900 pt-2',
              4: 'text-sm font-semibold text-slate-800 pt-2',
            };
            const Tag = `h${Math.min(Math.max(block.level, 1), 4)}` as 'h1' | 'h2' | 'h3' | 'h4';
            return (
              <Tag key={idx} id={block.id} className={`group scroll-mt-20 ${sizes[block.level] ?? sizes[2]}`}>
                {block.text}
                <a
                  href={`#${block.id}`}
                  aria-label={`Якорная ссылка на раздел ${block.text}`}
                  className="ml-2 font-mono text-xs font-normal text-slate-400 opacity-0 transition-opacity hover:text-blue-700 group-hover:opacity-100"
                >
                  #
                </a>
              </Tag>
            );
          }
          case 'paragraph':
            return (
              <p key={idx} className="max-w-[72ch]">
                {renderInline(block.tokens, existingSlugs, onNavigateSlug)}
              </p>
            );
          case 'code':
            return (
              <div key={idx} className="overflow-hidden rounded-lg border border-slate-200 bg-slate-950">
                {block.lang ? (
                  <div className="flex items-center justify-between border-b border-slate-800 px-3.5 py-1.5 text-xs text-slate-400">
                    <span className="font-mono">{block.lang}</span>
                  </div>
                ) : null}
                <pre className="thin-scroll overflow-x-auto p-3.5 font-mono text-[13px] leading-relaxed text-slate-100">
                  <code>{block.code}</code>
                </pre>
              </div>
            );
          case 'list': {
            const ListTag = block.ordered ? 'ol' : 'ul';
            return (
              <ListTag
                key={idx}
                className={`space-y-1.5 pl-5 ${block.ordered ? 'list-decimal' : 'list-disc'}`}
              >
                {block.items.map((item, itemIdx) => (
                  <li key={itemIdx} className="max-w-[70ch]">
                    {renderInline(item, existingSlugs, onNavigateSlug)}
                  </li>
                ))}
              </ListTag>
            );
          }
          case 'blockquote':
            return (
              <blockquote
                key={idx}
                className="rounded-lg border border-slate-200 bg-slate-50 px-4 py-3 text-slate-600"
              >
                {renderInline(block.tokens, existingSlugs, onNavigateSlug)}
              </blockquote>
            );
          case 'table':
            return (
              <div key={idx} className="overflow-x-auto rounded-lg border border-slate-200">
                <table className="w-full border-collapse text-left text-sm">
                  <thead className="border-b border-slate-200 bg-slate-50 text-xs font-semibold text-slate-700">
                    <tr>
                      {block.headers.map((h, hi) => (
                        <th key={hi} className="px-3.5 py-2.5 whitespace-nowrap">
                          {h}
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 bg-white">
                    {block.rows.map((row, ri) => (
                      <tr key={ri} className="hover:bg-slate-50/70">
                        {row.map((cell, ci) => (
                          <td key={ci} className="px-3.5 py-2.5 text-slate-700">
                            {cell}
                          </td>
                        ))}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            );
          case 'hr':
            return <hr key={idx} className="my-4 border-slate-200" />;
          default:
            return null;
        }
      })}
    </div>
  );
}
