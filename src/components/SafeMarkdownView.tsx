import React, { useState } from 'react';
import { ImageOff, Lock } from 'lucide-react';
import { classifyWikiLink } from '../utils/edgeSecurity';
import type { InlineToken, MdBlock } from '../utils/wikiLogic';

function SafeImageFigure({ src, alt, caption }: { src: string; alt: string; caption?: string }) {
  const [failed, setFailed] = useState(false);

  return (
    <figure className="my-4 space-y-1.5">
      {failed ? (
        <div className="flex items-center gap-2.5 rounded-lg border border-slate-200 bg-slate-50 px-4 py-6 text-xs text-slate-500">
          <ImageOff className="h-4 w-4 shrink-0 opacity-70" />
          <span>Не удалось загрузить изображение «{alt}»</span>
        </div>
      ) : (
        <div className="overflow-hidden rounded-lg border border-slate-200 bg-slate-50">
          <img
            src={src}
            alt={alt}
            loading="lazy"
            referrerPolicy="no-referrer"
            onError={() => setFailed(true)}
            className="block max-h-[540px] w-auto max-w-full object-contain"
          />
        </div>
      )}
      {caption || alt ? (
        <figcaption className="text-xs text-slate-500">{caption || alt}</figcaption>
      ) : null}
    </figure>
  );
}

interface SafeMarkdownViewProps {
  blocks: MdBlock[];
  existingSlugs: Set<string>;
  allExistingSlugs?: Set<string>;
  onNavigateSlug: (slug: string) => void;
  onRestrictedSlugClick?: (slug: string) => void;
}

function renderInline(
  tokens: InlineToken[],
  existingSlugs: Set<string>,
  allExistingSlugs: Set<string>,
  onNavigateSlug: (slug: string) => void,
  onRestrictedSlugClick?: (slug: string) => void
): React.ReactNode {
  return tokens.map((tok, idx) => {
    switch (tok.kind) {
      case 'text':
        return <React.Fragment key={idx}>{tok.value}</React.Fragment>;
      case 'strong':
        return (
          <strong key={idx} className="font-semibold text-slate-900">
            {tok.children
              ? renderInline(tok.children, existingSlugs, allExistingSlugs, onNavigateSlug, onRestrictedSlugClick)
              : tok.value}
          </strong>
        );
      case 'em':
        return (
          <em key={idx} className="italic">
            {tok.children
              ? renderInline(tok.children, existingSlugs, allExistingSlugs, onNavigateSlug, onRestrictedSlugClick)
              : tok.value}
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
            className="oplot-inline-link underline underline-offset-3 transition-opacity hover:opacity-80"
          >
            {tok.value}
          </a>
        );
      case 'wikilink': {
        const slug = tok.slug ?? '';
        const status = classifyWikiLink(slug, existingSlugs, allExistingSlugs);
        if (status === 'accessible') {
          return (
            <button
              key={idx}
              type="button"
              onClick={() => onNavigateSlug(slug)}
              title={`Открыть статью «${tok.value}»`}
              className="oplot-inline-link cursor-pointer font-medium underline underline-offset-3 transition-opacity hover:opacity-80"
            >
              {tok.value}
            </button>
          );
        }
        if (status === 'restricted') {
          return (
            <button
              key={idx}
              type="button"
              onClick={() =>
                onRestrictedSlugClick ? onRestrictedSlugClick(slug) : onNavigateSlug(slug)
              }
              title={`Статья «${tok.value}» доступна после входа`}
              className="inline-flex cursor-pointer items-center gap-1 font-medium text-slate-600 underline decoration-dotted underline-offset-3 transition-colors hover:text-slate-900"
            >
              <Lock className="inline h-3 w-3 shrink-0 opacity-70" />
              <span>{tok.value}</span>
              <span className="text-[11px] font-normal text-slate-500">(нужен вход)</span>
            </button>
          );
        }
        return (
          <button
            key={idx}
            type="button"
            onClick={() => onNavigateSlug(slug)}
            title={`Страница ${slug} пока не создана`}
            className="cursor-pointer font-medium text-red-700 underline decoration-dashed decoration-red-400 underline-offset-3 hover:text-red-900"
          >
            {tok.value} (нет страницы)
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
  allExistingSlugs,
  onNavigateSlug,
  onRestrictedSlugClick,
}: SafeMarkdownViewProps) {
  const knownSlugs = allExistingSlugs ?? existingSlugs;

  return (
    <div className="space-y-4 text-[15.5px] leading-[1.7] text-slate-700">
      {blocks.map((block, idx) => {
        switch (block.kind) {
          case 'heading': {
            const sizes: Record<number, string> = {
              1: 'oplot-display-heading text-[28px] leading-[1.2] font-semibold tracking-tight text-slate-900 pt-0.5 pb-1',
              2: 'text-[19px] leading-[1.35] font-semibold tracking-tight text-slate-900 pt-6 border-t border-slate-200/80',
              3: 'text-[15.5px] font-semibold text-slate-900 pt-3',
              4: 'text-sm font-semibold text-slate-800 pt-2',
            };
            const Tag = `h${Math.min(Math.max(block.level, 1), 4)}` as 'h1' | 'h2' | 'h3' | 'h4';
            return (
              <Tag
                key={idx}
                id={block.id}
                className={`group scroll-mt-20 ${sizes[block.level] ?? sizes[2]}`}
              >
                {block.text}
                <a
                  href={`#${block.id}`}
                  aria-label={`Якорная ссылка на раздел ${block.text}`}
                  className="ml-2 font-mono text-xs font-normal text-slate-400 opacity-0 transition-opacity hover:text-slate-700 group-hover:opacity-100"
                >
                  #
                </a>
              </Tag>
            );
          }
          case 'paragraph':
            return (
              <p key={idx} className="max-w-[70ch]">
                {renderInline(
                  block.tokens,
                  existingSlugs,
                  knownSlugs,
                  onNavigateSlug,
                  onRestrictedSlugClick
                )}
              </p>
            );
          case 'image':
            return (
              <SafeImageFigure
                key={idx}
                src={block.src}
                alt={block.alt}
                caption={block.caption}
              />
            );
          case 'code':
            return (
              <div key={idx} className="overflow-hidden rounded-md border border-slate-200 bg-[#14171a]">
                {block.lang ? (
                  <div className="flex items-center justify-between border-b border-slate-800 px-3.5 py-1.5 text-[11px] text-slate-400">
                    <span className="font-mono uppercase tracking-wider">{block.lang}</span>
                  </div>
                ) : null}
                <pre className="thin-scroll overflow-x-auto p-4 font-mono text-[13px] leading-relaxed text-slate-100">
                  <code>{block.code}</code>
                </pre>
              </div>
            );
          case 'list': {
            const ListTag = block.ordered ? 'ol' : 'ul';
            return (
              <ListTag
                key={idx}
                className={`space-y-2 pl-5 ${block.ordered ? 'list-decimal' : 'list-disc marker:text-slate-400'}`}
              >
                {block.items.map((item, itemIdx) => (
                  <li key={itemIdx} className="max-w-[68ch] pl-0.5">
                    {renderInline(
                      item,
                      existingSlugs,
                      knownSlugs,
                      onNavigateSlug,
                      onRestrictedSlugClick
                    )}
                  </li>
                ))}
              </ListTag>
            );
          }
          case 'blockquote':
            return (
              <blockquote
                key={idx}
                className="rounded-lg border border-slate-200 bg-slate-50/70 px-4 py-3 text-slate-700"
              >
                {renderInline(
                  block.tokens,
                  existingSlugs,
                  knownSlugs,
                  onNavigateSlug,
                  onRestrictedSlugClick
                )}
              </blockquote>
            );
          case 'table':
            return (
              <div key={idx} className="overflow-x-auto border-y border-slate-200">
                <table className="w-full border-collapse text-left text-[14px]">
                  <thead className="border-b border-slate-200 text-xs font-semibold uppercase tracking-wide text-slate-500">
                    <tr>
                      {block.headers.map((h, hi) => (
                        <th key={hi} className="px-3 py-2.5 whitespace-nowrap first:pl-0">
                          {block.headerTokens?.[hi]
                            ? renderInline(
                                block.headerTokens[hi],
                                existingSlugs,
                                knownSlugs,
                                onNavigateSlug,
                                onRestrictedSlugClick
                              )
                            : h}
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200/70">
                    {block.rows.map((row, ri) => (
                      <tr key={ri}>
                        {row.map((cell, ci) => (
                          <td key={ci} className="px-3 py-2.5 text-slate-800 first:pl-0 first:font-medium">
                            {block.rowTokens?.[ri]?.[ci]
                              ? renderInline(
                                  block.rowTokens[ri][ci],
                                  existingSlugs,
                                  knownSlugs,
                                  onNavigateSlug,
                                  onRestrictedSlugClick
                                )
                              : cell}
                          </td>
                        ))}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            );
          case 'hr':
            return <hr key={idx} className="my-6 border-slate-200" />;
          default:
            return null;
        }
      })}
    </div>
  );
}
