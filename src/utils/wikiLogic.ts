import {
  GOST_GENESIS_HASH,
  GOST_HASH_ALGORITHM_ID,
  streebog512HexSync,
} from './gostCrypto.ts';
import { isSafeImageUrl } from './mediaValidation.ts';

export type UserRole = 'reader' | 'editor' | 'admin';
export type EffectiveViewerRole = UserRole | 'guest';
export type PageVisibility = 'public' | 'internal' | 'restricted';
export type GuestVisibility = 'closed' | 'public_only';

export type UiTheme = 'light' | 'paper' | 'sepia' | 'ocean' | 'nord' | 'dark';
export type UiAccent = 'blue' | 'emerald' | 'slate' | 'rose' | 'indigo' | 'amber';
export type UiDensity = 'compact' | 'comfortable' | 'spacious';
export type UiFontFamily = 'sans' | 'serif' | 'mono';
export type UiFontSize = 'sm' | 'md' | 'lg';
export type UiContentWidth = 'normal' | 'wide' | 'full';

export interface UiPreferences {
  theme: UiTheme;
  accent: UiAccent;
  density: UiDensity;
  fontFamily: UiFontFamily;
  fontSize: UiFontSize;
  contentWidth: UiContentWidth;
  showToc: boolean;
  compactSidebar: boolean;
}

export const UI_PREFS_STORAGE_KEY = 'oplot_wiki_ui_prefs_v1';

export const DEFAULT_UI_PREFS: UiPreferences = {
  theme: 'light',
  accent: 'blue',
  density: 'comfortable',
  fontFamily: 'sans',
  fontSize: 'md',
  contentWidth: 'normal',
  showToc: true,
  compactSidebar: false,
};

export function loadUiPreferences(): UiPreferences {
  try {
    const raw = localStorage.getItem(UI_PREFS_STORAGE_KEY);
    if (!raw) return DEFAULT_UI_PREFS;
    const p = JSON.parse(raw) as Partial<UiPreferences>;
    const allowedThemes: UiTheme[] = ['light', 'paper', 'sepia', 'ocean', 'nord', 'dark'];
    const allowedAccents: UiAccent[] = ['blue', 'emerald', 'slate', 'rose', 'indigo', 'amber'];
    return {
      theme: allowedThemes.includes(p.theme as UiTheme) ? (p.theme as UiTheme) : 'light',
      accent: allowedAccents.includes(p.accent as UiAccent) ? (p.accent as UiAccent) : 'blue',
      density:
        p.density === 'compact' || p.density === 'spacious' ? p.density : 'comfortable',
      fontFamily: p.fontFamily === 'serif' || p.fontFamily === 'mono' ? p.fontFamily : 'sans',
      fontSize: p.fontSize === 'sm' || p.fontSize === 'lg' ? p.fontSize : 'md',
      contentWidth:
        p.contentWidth === 'wide' || p.contentWidth === 'full' ? p.contentWidth : 'normal',
      showToc: typeof p.showToc === 'boolean' ? p.showToc : true,
      compactSidebar: typeof p.compactSidebar === 'boolean' ? p.compactSidebar : false,
    };
  } catch {
    return DEFAULT_UI_PREFS;
  }
}

export type SiemSeverity = 'info' | 'low' | 'medium' | 'high' | 'critical';
export type SiemCategory =
  | 'authentication'
  | 'iam'
  | 'configuration'
  | 'web'
  | 'file'
  | 'content'
  | 'security'
  | 'system';
export type SiemFormat = 'ecs_json' | 'cef';

export interface ManagedUser {
  id: string;
  username: string;
  email: string;
  role: UserRole;
  isActive: boolean;
  mfaEnabled: boolean;
  authProvider: 'local' | 'oidc';
  failedLoginAttempts?: number;
  lockedUntil?: string | null;
  sessionsValidAfter?: string;
}

export interface WikiPage {
  id: string;
  parentId: string | null;
  slug: string;
  title: string;
  section: string;
  visibility: PageVisibility;
  tags: string[];
  bodyMd: string;
  version: number;
  viewCount: number;
  updatedBy: string;
  updatedAt: string;
  deletedAt: string | null;
}

export interface PageRevision {
  id: string;
  pageId: string;
  version: number;
  title: string;
  bodyMd: string;
  summary: string;
  author: string;
  createdAt: string;
}

export interface AuditLogEntry {
  id: number;
  eventId?: string;
  actor: string;
  role: UserRole;
  action: string;
  category?: SiemCategory;
  severity?: SiemSeverity;
  cisControl?: string;
  entityType: string;
  entityId: string;
  outcome: 'ok' | 'denied' | 'conflict' | 'degraded';
  detail: string;
  sourceIp?: string;
  requestId?: string;
  prevHash?: string;
  entryHash?: string;
  hashAlg?: string;
  createdAt: string;
}

export interface ContentChangeEntry {
  id: number;
  eventId: string;
  timestampUtc: string;
  pageId: string;
  pageSlug: string;
  pageTitle: string;
  fromVersion: number | null;
  toVersion: number;
  actor: string;
  role: UserRole;
  changeType: 'create' | 'update' | 'rollback' | 'soft_delete' | 'transfer_move' | 'transfer_import';
  summary: string;
  linesAdded: number;
  linesRemoved: number;
  sha256Before: string | null;
  sha256After: string;
  visibilityBefore: PageVisibility | null;
  visibilityAfter: PageVisibility | null;
  diffLines: DiffLine[];
  requestId: string;
  hashAlg?: string;
  prevHash: string;
  entryHash: string;
}

export interface ChainVerifyReport {
  intact: boolean;
  checkedCount: number;
  firstInvalidId: number | null;
  reason: string | null;
}

export interface AttachmentItem {
  id: string;
  pageId: string;
  originalName: string;
  detectedMime: string;
  sizeBytes: number;
  sha256Short: string;
  uploadedBy: string;
  createdAt: string;
  mediaId?: string;
  url?: string;
}

export interface WikiSection {
  slug: string;
  title: string;
  description: string;
  order: number;
}

export interface MediaItem {
  id: string;
  pageId: string | null;
  kind: 'image' | 'logo';
  originalName: string;
  detectedMime: 'image/png' | 'image/jpeg' | 'image/webp' | 'image/gif';
  extension: 'png' | 'jpg' | 'webp' | 'gif';
  sizeBytes: number;
  sha256: string;
  uploadedBy: string;
  createdAt: string;
  url: string;
}

export interface BrandingSettings {
  siteName: string;
  logoMediaId: string | null;
  logoUpdatedAt: string | null;
  logoUrl?: string | null;
}

export interface TocItem {
  level: number;
  id: string;
  text: string;
}

export interface InlineToken {
  kind: 'text' | 'strong' | 'em' | 'code' | 'wikilink' | 'link' | 'blocked';
  value: string;
  href?: string;
  slug?: string;
  children?: InlineToken[];
}

export type MdBlock =
  | { kind: 'heading'; level: number; id: string; text: string }
  | { kind: 'paragraph'; tokens: InlineToken[] }
  | { kind: 'image'; alt: string; src: string; caption?: string }
  | { kind: 'code'; lang: string; code: string }
  | { kind: 'list'; ordered: boolean; items: InlineToken[][] }
  | {
      kind: 'table';
      headers: string[];
      rows: string[][];
      headerTokens?: InlineToken[][];
      rowTokens?: InlineToken[][][];
    }
  | { kind: 'blockquote'; tokens: InlineToken[] }
  | { kind: 'hr' };

export interface ParsedMarkdown {
  blocks: MdBlock[];
  toc: TocItem[];
  wikiLinks: string[];
  neutralizedThreats: string[];
}

export interface DiffLine {
  kind: 'equal' | 'insert' | 'delete';
  oldLine: number | null;
  newLine: number | null;
  content: string;
}

export interface MagicInspectResult {
  allowed: boolean;
  detectedMime: string;
  hexSignature: string;
  reason: string;
  safeFilename: string;
}

const SLUG_RE = /^[a-z0-9]+(?:-[a-z0-9]+)*(?:\/[a-z0-9]+(?:-[a-z0-9]+)*)*$/;
const TAG_RE = /^[a-z0-9][a-z0-9-]{0,39}$/;
const SECTION_RE = /^[a-z0-9-]{1,48}$/;
const WIKI_LINK_RE = /\[\[([a-z0-9][a-z0-9/_-]{0,179})(?:\|([^\]]{1,120}))?\]\]/g;

export function validateSlug(raw: string): { ok: true; value: string } | { ok: false; error: string } {
  const candidate = raw.trim().toLowerCase();
  if (!candidate || candidate.length > 180) {
    return { ok: false, error: 'Slug должен содержать от 1 до 180 символов.' };
  }
  if (candidate.includes('..')) {
    return { ok: false, error: 'Slug не может содержать "..".' };
  }
  if (!SLUG_RE.test(candidate)) {
    return { ok: false, error: 'Допустимы только латиница [a-z0-9], дефис и "/".' };
  }
  return { ok: true, value: candidate };
}

export function validateTag(raw: string): boolean {
  return TAG_RE.test(raw.trim().toLowerCase());
}

export function validateSection(raw: string): boolean {
  return SECTION_RE.test(raw.trim().toLowerCase());
}

export function headingAnchor(text: string): string {
  const normalized = text
    .toLowerCase()
    .replace(/[^\p{L}\p{N}]+/gu, '-')
    .replace(/^-+|-+$/g, '');
  return normalized || 'section';
}

export function extractWikiLinks(source: string): string[] {
  // Ignore syntax examples inside fenced code blocks and inline code spans
  const withoutCode = source
    .replace(/```[\s\S]*?```/g, ' ')
    .replace(/`[^`\n]+`/g, ' ');
  const set = new Set<string>();
  const re = new RegExp(WIKI_LINK_RE.source, 'g');
  let m: RegExpExecArray | null;
  while ((m = re.exec(withoutCode)) !== null) {
    const slug = m[1].trim().toLowerCase();
    if (!slug.includes('..') && slug.length <= 180) {
      set.add(slug);
    }
  }
  return Array.from(set).sort();
}

function tokenizeInline(line: string, neutralized: string[]): InlineToken[] {
  // Neutralize dangerous raw HTML tags & inline handlers before tokenizing
  let safeLine = line;
  const scriptRe = /<\s*script[^>]*>[\s\S]*?<\s*\/\s*script\s*>/gi;
  if (scriptRe.test(safeLine)) {
    neutralized.push('<script> тег удалён');
    safeLine = safeLine.replace(scriptRe, '');
  }
  const styleRe = /<\s*style[^>]*>[\s\S]*?<\s*\/\s*style\s*>/gi;
  if (styleRe.test(safeLine)) {
    neutralized.push('<style> тег удалён');
    safeLine = safeLine.replace(styleRe, '');
  }
  const dangerousMetaRe = /<\s*(meta|link|base|form)[^>]*>/gi;
  if (dangerousMetaRe.test(safeLine)) {
    neutralized.push('Опасный HTML-тег (meta/link/base/form) удалён');
    safeLine = safeLine.replace(dangerousMetaRe, '');
  }
  const eventTagRe = /<\s*(img|svg|iframe|object|embed|body|a)[^>]*\bon[a-z]+\s*=[^>]*>/gi;
  if (eventTagRe.test(safeLine)) {
    neutralized.push('HTML-тег с event-handler (on*) удалён');
    safeLine = safeLine.replace(eventTagRe, '');
  }
  const dangerousHrefTagRe = /<\s*a[^>]*href\s*=\s*["']?\s*(javascript:|data:|vbscript:)[^>]*>[\s\S]*?(<\s*\/\s*a\s*>)?/gi;
  if (dangerousHrefTagRe.test(safeLine)) {
    neutralized.push('HTML-ссылка с опасной схемой (javascript:/data:) удалена');
    safeLine = safeLine.replace(dangerousHrefTagRe, '');
  }
  const iframeRe = /<\s*(iframe|object|embed)[^>]*>[\s\S]*?(<\s*\/\s*(iframe|object|embed)\s*>)?/gi;
  if (iframeRe.test(safeLine)) {
    neutralized.push('Небезопасный встраиваемый тег удалён');
    safeLine = safeLine.replace(iframeRe, '');
  }
  const inlineJsLinkRe = /!?\[([^\]]*)\]\(\s*(javascript:|data:|vbscript:|file:|\/\/)[^)]*\)/gi;
  if (inlineJsLinkRe.test(safeLine)) {
    neutralized.push('Опасная схема ссылки или изображения заблокирована');
    safeLine = safeLine.replace(inlineJsLinkRe, '$1');
  }

  const tokens: InlineToken[] = [];
  const pattern = /(\[\[([a-z0-9][a-z0-9/_-]{0,179})(?:\|([^\]]{1,120}))?\]\]|`([^`]+)`|\*\*([^*]+)\*\*|\*([^*]+)\*|\[([^\]]+)\]\((https?:\/\/[^\s)]+|mailto:[^\s)]+)\))/g;

  let last = 0;
  let match: RegExpExecArray | null;
  while ((match = pattern.exec(safeLine)) !== null) {
    if (match.index > last) {
      tokens.push({ kind: 'text', value: safeLine.slice(last, match.index) });
    }
    if (match[2]) {
      const slug = match[2].toLowerCase();
      const label = match[3] || slug;
      tokens.push({ kind: 'wikilink', value: label, slug });
    } else if (match[4]) {
      tokens.push({ kind: 'code', value: match[4] });
    } else if (match[5]) {
      const inner = match[5];
      const children = inner.includes('`') ? tokenizeInline(inner, neutralized) : undefined;
      tokens.push({ kind: 'strong', value: inner, children });
    } else if (match[6]) {
      const inner = match[6];
      const children = inner.includes('`') ? tokenizeInline(inner, neutralized) : undefined;
      tokens.push({ kind: 'em', value: inner, children });
    } else if (match[7] && match[8]) {
      tokens.push({ kind: 'link', value: match[7], href: match[8] });
    }
    last = pattern.lastIndex;
  }

  if (last < safeLine.length) {
    tokens.push({ kind: 'text', value: safeLine.slice(last) });
  }
  return tokens;
}

/**
 * Pure React-AST Markdown parser. Never produces raw HTML strings for DOM injection.
 */
export function parseMarkdownSafe(source: string): ParsedMarkdown {
  const neutralizedThreats: string[] = [];
  const blocks: MdBlock[] = [];
  const toc: TocItem[] = [];
  const anchorCounts = new Map<string, number>();

  const lines = source.replace(/\r\n/g, '\n').split('\n');
  let i = 0;

  while (i < lines.length) {
    const rawLine = lines[i];
    const trimmed = rawLine.trim();

    if (!trimmed) {
      i += 1;
      continue;
    }

    // Fenced code block
    if (trimmed.startsWith('```')) {
      const lang = trimmed.slice(3).trim();
      const codeLines: string[] = [];
      i += 1;
      while (i < lines.length && !lines[i].trim().startsWith('```')) {
        codeLines.push(lines[i]);
        i += 1;
      }
      i += 1;
      blocks.push({ kind: 'code', lang, code: codeLines.join('\n') });
      continue;
    }

    // Heading
    const hMatch = rawLine.match(/^(#{1,4})\s+(.+)$/);
    if (hMatch) {
      const level = hMatch[1].length;
      const text = hMatch[2].trim();
      const base = headingAnchor(text);
      const count = (anchorCounts.get(base) ?? 0) + 1;
      anchorCounts.set(base, count);
      const id = count === 1 ? base : `${base}-${count}`;
      toc.push({ level, id, text });
      blocks.push({ kind: 'heading', level, id, text });
      i += 1;
      continue;
    }

    // Horizontal rule
    if (/^(-{3,}|\*{3,})$/.test(trimmed)) {
      blocks.push({ kind: 'hr' });
      i += 1;
      continue;
    }

    // Blockquote
    if (trimmed.startsWith('> ')) {
      const quoteLines: string[] = [];
      while (i < lines.length && lines[i].trim().startsWith('> ')) {
        quoteLines.push(lines[i].trim().slice(2));
        i += 1;
      }
      blocks.push({ kind: 'blockquote', tokens: tokenizeInline(quoteLines.join(' '), neutralizedThreats) });
      continue;
    }

    // Pipe table
    if (trimmed.includes('|') && i + 1 < lines.length && /^\|?[\s:-]+\|[\s|:-]+$/.test(lines[i + 1].trim())) {
      const splitRow = (r: string) =>
        r
          .trim()
          .replace(/^\|/, '')
          .replace(/\|$/, '')
          .split('|')
          .map((c) => c.trim());
      const headers = splitRow(rawLine);
      i += 2;
      const rows: string[][] = [];
      while (i < lines.length && lines[i].trim().includes('|') && lines[i].trim().length > 0) {
        rows.push(splitRow(lines[i]));
        i += 1;
      }
      const headerTokens = headers.map((cell) => tokenizeInline(cell, neutralizedThreats));
      const rowTokens = rows.map((row) => row.map((cell) => tokenizeInline(cell, neutralizedThreats)));
      blocks.push({ kind: 'table', headers, rows, headerTokens, rowTokens });
      continue;
    }

    // Unordered or ordered list
    if (/^[-*]\s+/.test(trimmed) || /^\d+\.\s+/.test(trimmed)) {
      const ordered = /^\d+\.\s+/.test(trimmed);
      const items: InlineToken[][] = [];
      while (
        i < lines.length &&
        (ordered ? /^\d+\.\s+/.test(lines[i].trim()) : /^[-*]\s+/.test(lines[i].trim()))
      ) {
        const itemText = lines[i].trim().replace(ordered ? /^\d+\.\s+/ : /^[-*]\s+/, '');
        items.push(tokenizeInline(itemText, neutralizedThreats));
        i += 1;
      }
      blocks.push({ kind: 'list', ordered, items });
      continue;
    }

    // Standalone Markdown image: ![alt](url) or ![alt](url "caption")
    const imgMatch = trimmed.match(/^!\[([^\]]*)\]\(([^\s)"]+)(?:\s+"([^"]{0,200})")?\)$/);
    if (imgMatch) {
      const alt = imgMatch[1].trim() || 'Изображение';
      const src = imgMatch[2].trim();
      const caption = imgMatch[3]?.trim();
      if (isSafeImageUrl(src)) {
        blocks.push({ kind: 'image', alt, src, caption });
      } else {
        neutralizedThreats.push('Изображение с недопустимым URL заблокировано');
      }
      i += 1;
      continue;
    }

    // Standalone paragraph (collect contiguous lines)
    const paraLines: string[] = [];
    while (
      i < lines.length &&
      lines[i].trim() &&
      !lines[i].trim().startsWith('#') &&
      !lines[i].trim().startsWith('```') &&
      !lines[i].trim().startsWith('> ') &&
      !/^!\[[^\]]*\]\([^)]+\)$/.test(lines[i].trim()) &&
      !/^[-*]\s+/.test(lines[i].trim()) &&
      !/^\d+\.\s+/.test(lines[i].trim())
    ) {
      paraLines.push(lines[i].trim());
      i += 1;
    }
    const tokens = tokenizeInline(paraLines.join(' '), neutralizedThreats);
    if (tokens.length > 0) {
      blocks.push({ kind: 'paragraph', tokens });
    }
  }

  return {
    blocks,
    toc,
    wikiLinks: extractWikiLinks(source),
    neutralizedThreats: Array.from(new Set(neutralizedThreats)),
  };
}

/**
 * Deterministic LCS line-by-line diff between two revisions.
 */
export function computeLineDiff(oldText: string, newText: string): DiffLine[] {
  const a = oldText.replace(/\r\n/g, '\n').split('\n');
  const b = newText.replace(/\r\n/g, '\n').split('\n');
  const m = a.length;
  const n = b.length;

  const dp: number[][] = Array.from({ length: m + 1 }, () => new Array<number>(n + 1).fill(0));
  for (let i = m - 1; i >= 0; i -= 1) {
    for (let j = n - 1; j >= 0; j -= 1) {
      if (a[i] === b[j]) dp[i][j] = dp[i + 1][j + 1] + 1;
      else dp[i][j] = Math.max(dp[i + 1][j], dp[i][j + 1]);
    }
  }

  const out: DiffLine[] = [];
  let i = 0;
  let j = 0;
  let oldNum = 1;
  let newNum = 1;
  while (i < m && j < n) {
    if (a[i] === b[j]) {
      out.push({ kind: 'equal', oldLine: oldNum, newLine: newNum, content: a[i] });
      i += 1;
      j += 1;
      oldNum += 1;
      newNum += 1;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      out.push({ kind: 'delete', oldLine: oldNum, newLine: null, content: a[i] });
      i += 1;
      oldNum += 1;
    } else {
      out.push({ kind: 'insert', oldLine: null, newLine: newNum, content: b[j] });
      j += 1;
      newNum += 1;
    }
  }
  while (i < m) {
    out.push({ kind: 'delete', oldLine: oldNum, newLine: null, content: a[i] });
    i += 1;
    oldNum += 1;
  }
  while (j < n) {
    out.push({ kind: 'insert', oldLine: null, newLine: newNum, content: b[j] });
    j += 1;
    newNum += 1;
  }
  return out;
}

export function sanitizeFilename(raw: string): string {
  const base = raw.split(/[/\\]/).pop() ?? 'file';
  const cleaned = base.replace(/[^a-zA-Z0-9._-]/g, '_').replace(/^\.+/, '').slice(0, 120);
  return cleaned || 'attachment';
}

export function inspectFileMagicBytes(
  bytes: Uint8Array,
  filename: string,
  maxBytes = 10 * 1024 * 1024
): MagicInspectResult {
  const safeFilename = sanitizeFilename(filename);
  const hexSignature = Array.from(bytes.slice(0, 8))
    .map((b) => b.toString(16).padStart(2, '0').toUpperCase())
    .join(' ');

  if (bytes.length === 0) {
    return { allowed: false, detectedMime: 'empty', hexSignature: '—', reason: 'Файл пуст.', safeFilename };
  }
  if (bytes.length > maxBytes) {
    return {
      allowed: false,
      detectedMime: 'oversized',
      hexSignature,
      reason: `Превышен лимит ${(maxBytes / (1024 * 1024)).toFixed(0)} МБ (HTTP 413).`,
      safeFilename,
    };
  }

  const startsWith = (sig: number[]) => sig.every((v, idx) => bytes[idx] === v);

  // Allowed binary signatures
  if (startsWith([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])) {
    return { allowed: true, detectedMime: 'image/png', hexSignature, reason: 'Подтверждена сигнатура PNG.', safeFilename };
  }
  if (startsWith([0xff, 0xd8, 0xff])) {
    return { allowed: true, detectedMime: 'image/jpeg', hexSignature, reason: 'Подтверждена сигнатура JPEG.', safeFilename };
  }
  if (startsWith([0x47, 0x49, 0x46, 0x38])) {
    return { allowed: true, detectedMime: 'image/gif', hexSignature, reason: 'Подтверждена сигнатура GIF.', safeFilename };
  }
  if (startsWith([0x25, 0x50, 0x44, 0x46, 0x2d])) {
    return { allowed: true, detectedMime: 'application/pdf', hexSignature, reason: 'Подтверждена сигнатура PDF.', safeFilename };
  }
  if (
    bytes.length >= 12 &&
    startsWith([0x52, 0x49, 0x46, 0x46]) &&
    bytes[8] === 0x57 &&
    bytes[9] === 0x45 &&
    bytes[10] === 0x42 &&
    bytes[11] === 0x50
  ) {
    return { allowed: true, detectedMime: 'image/webp', hexSignature, reason: 'Подтверждена сигнатура WebP.', safeFilename };
  }

  // Blocked executable signatures
  if (startsWith([0x7f, 0x45, 0x4c, 0x46])) {
    return {
      allowed: false,
      detectedMime: 'application/x-elf',
      hexSignature,
      reason: 'Обнаружен исполняемый файл ELF (подмена расширения заблокирована, HTTP 415).',
      safeFilename,
    };
  }
  if (startsWith([0x4d, 0x5a])) {
    return {
      allowed: false,
      detectedMime: 'application/x-dosexec',
      hexSignature,
      reason: 'Обнаружен исполняемый файл PE/EXE (HTTP 415).',
      safeFilename,
    };
  }

  // Check UTF-8 text vs active markup
  const hasNull = bytes.slice(0, 512).includes(0);
  if (!hasNull) {
    const text = new TextDecoder('utf-8', { fatal: false }).decode(bytes.slice(0, 512)).trimStart().toLowerCase();
    if (text.startsWith('<svg') || text.startsWith('<?xml') && text.includes('<svg')) {
      return {
        allowed: false,
        detectedMime: 'image/svg+xml',
        hexSignature,
        reason: 'SVG запрещён из-за риска встроенного XSS (HTTP 415).',
        safeFilename,
      };
    }
    if (text.startsWith('<!doctype') || text.startsWith('<html') || text.startsWith('<script')) {
      return {
        allowed: false,
        detectedMime: 'text/html',
        hexSignature,
        reason: 'HTML/скрипты запрещены к загрузке (HTTP 415).',
        safeFilename,
      };
    }
    return { allowed: true, detectedMime: 'text/plain', hexSignature, reason: 'Безопасный текст без активной разметки.', safeFilename };
  }

  return {
    allowed: false,
    detectedMime: 'application/octet-stream',
    hexSignature,
    reason: 'Неизвестная бинарная сигнатура вне белого списка (HTTP 415).',
    safeFilename,
  };
}

export type WikiAction =
  | 'page.read'
  | 'page.create'
  | 'page.edit'
  | 'page.delete'
  | 'page.rollback'
  | 'attachment.upload'
  | 'audit.read'
  | 'role.manage';

export function checkPermission(role: UserRole, action: WikiAction): boolean {
  switch (action) {
    case 'page.read':
      return true;
    case 'page.create':
    case 'page.edit':
    case 'page.delete':
    case 'page.rollback':
    case 'attachment.upload':
      return role === 'editor' || role === 'admin';
    case 'audit.read':
    case 'role.manage':
      return role === 'admin';
  }
}

export function verifyCsrfSimulation(params: {
  method: string;
  origin: string;
  expectedOrigin: string;
  token: string;
  sessionToken: string;
}): { ok: boolean; reason: string } {
  if (['GET', 'HEAD', 'OPTIONS'].includes(params.method.toUpperCase())) {
    return { ok: true, reason: 'Безопасный метод (GET/HEAD/OPTIONS) не требует CSRF-токена.' };
  }
  if (params.origin.trim() !== params.expectedOrigin.trim()) {
    return { ok: false, reason: 'Заголовок Origin не совпадает с ALLOWED_ORIGIN (HTTP 403 CSRF_INVALID).' };
  }
  if (!params.token || params.token.trim() !== params.sessionToken) {
    return { ok: false, reason: 'X-CSRF-Token отсутствует или не совпадает с токеном сессии (HTTP 403 CSRF_INVALID).' };
  }
  return { ok: true, reason: 'Origin и constant-time проверка X-CSRF-Token пройдены.' };
}

export function applyOptimisticUpdate(
  currentVersion: number,
  expectedVersion: number
): { ok: true; newVersion: number } | { ok: false; status: 409; expected: number; current: number } {
  if (expectedVersion !== currentVersion) {
    return { ok: false, status: 409, expected: expectedVersion, current: currentVersion };
  }
  return { ok: true, newVersion: currentVersion + 1 };
}

export function buildBreadcrumbs(page: WikiPage, allPages: WikiPage[]): WikiPage[] {
  const byId = new Map(allPages.map((p) => [p.id, p]));
  const chain: WikiPage[] = [];
  let cursor: WikiPage | undefined = page;
  let guard = 0;
  while (cursor && guard < 12) {
    chain.unshift(cursor);
    cursor = cursor.parentId ? byId.get(cursor.parentId) : undefined;
    guard += 1;
  }
  return chain;
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} Б`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} КБ`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} МБ`;
}

export function visibilityLabelRu(visibility: PageVisibility): string {
  switch (visibility) {
    case 'public':
      return 'Публичная';
    case 'internal':
      return 'Внутренняя';
    case 'restricted':
      return 'Ограниченная';
  }
}

export function canViewPage(
  role: EffectiveViewerRole,
  pageVisibility: PageVisibility,
  guestVisibility: GuestVisibility
): boolean {
  if (role === 'guest') {
    return guestVisibility === 'public_only' && pageVisibility === 'public';
  }
  if (role === 'reader') {
    return pageVisibility === 'public' || pageVisibility === 'internal';
  }
  // editor and admin can view all active pages
  return true;
}

export function canChangeAdminStatus(
  users: ManagedUser[],
  targetId: string,
  nextRole: UserRole,
  nextActive: boolean
): { ok: true } | { ok: false; error: string } {
  const target = users.find((u) => u.id === targetId);
  if (!target) {
    return { ok: false, error: 'Пользователь не найден.' };
  }
  const activeAdmins = users.filter((u) => u.role === 'admin' && u.isActive);
  const losingAdmin = target.role === 'admin' && target.isActive && (nextRole !== 'admin' || !nextActive);
  if (losingAdmin && activeAdmins.length <= 1) {
    return {
      ok: false,
      error: 'Нельзя понизить или деактивировать последнего активного администратора (HTTP 409).',
    };
  }
  return { ok: true };
}

export function claimFirstAdmin(params: {
  setupCompleted: boolean;
  username: string;
  email: string;
  password: string;
}): { ok: true; user: ManagedUser } | { ok: false; status: 400 | 409; error: string } {
  if (params.setupCompleted) {
    return {
      ok: false,
      status: 409,
      error: 'Первоначальная настройка уже завершена и заблокирована навсегда (HTTP 409).',
    };
  }
  const username = params.username.trim().toLowerCase();
  const email = params.email.trim().toLowerCase();
  if (!/^[a-z0-9._-]{3,40}$/.test(username)) {
    return { ok: false, status: 400, error: 'Логин: 3–40 символов [a-z0-9._-].' };
  }
  if (!email.includes('@') || email.length < 5) {
    return { ok: false, status: 400, error: 'Укажите корректный email.' };
  }
  if (params.password.length < 12) {
    return { ok: false, status: 400, error: 'Пароль первого администратора должен быть не короче 12 символов.' };
  }
  return {
    ok: true,
    user: {
      id: `u-bootstrap-${username}`,
      username,
      email,
      role: 'admin',
      isActive: true,
      mfaEnabled: false,
      authProvider: 'local',
    },
  };
}

export function validateTotpCodeFormat(code: string): boolean {
  return /^\d{6}$/.test(code.trim());
}

export function consumeRecoveryCode(
  codes: string[],
  input: string
): { ok: boolean; remaining: string[] } {
  const normalized = input.trim().toUpperCase().replace(/[^A-Z0-9-]/g, '');
  const idx = codes.findIndex((c) => c.toUpperCase() === normalized);
  if (idx === -1) {
    return { ok: false, remaining: codes };
  }
  return {
    ok: true,
    remaining: codes.filter((_, i) => i !== idx),
  };
}

export const GENESIS_HASH = GOST_GENESIS_HASH;

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

/**
 * Pure synchronous FIPS 180-4 SHA-256 hex digest (zero external deps, browser + Node compatible).
 */
export function sha256HexSync(input: string): string {
  const bytes = new TextEncoder().encode(input);
  const bitLen = bytes.length * 8;
  const paddedLen = Math.ceil((bytes.length + 9) / 64) * 64;
  const buf = new Uint8Array(paddedLen);
  buf.set(bytes);
  buf[bytes.length] = 0x80;
  const view = new DataView(buf.buffer);
  view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
  view.setUint32(paddedLen - 4, bitLen >>> 0, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);
  const rotr = (v: number, n: number) => (v >>> n) | (v << (32 - n));

  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i += 1) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i += 1) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i += 1) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  return [h0, h1, h2, h3, h4, h5, h6, h7]
    .map((x) => x.toString(16).padStart(8, '0'))
    .join('');
}

export function formatUtcTimestampMs(input: string | Date): string {
  const d = typeof input === 'string' ? new Date(input) : input;
  if (Number.isNaN(d.getTime())) return new Date(0).toISOString();
  return d.toISOString();
}

export function sanitizeSiemField(raw: string, maxLen = 256): string {
  return raw
    .replace(/[\u0000-\u001f\u007f]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, maxLen);
}

export function classifyAuditAction(action: string): {
  category: SiemCategory;
  severity: SiemSeverity;
  cisControl: string;
} {
  switch (action) {
    case 'auth.account_locked':
    case 'auth.mfa_replay_blocked':
      return { category: 'security', severity: 'high', cisControl: 'CIS 5.2' };
    case 'security.malware_blocked':
      return { category: 'security', severity: 'critical', cisControl: 'CIS 10.1' };
    case 'auth.login_failed':
    case 'auth.mfa_failed':
      return { category: 'authentication', severity: 'medium', cisControl: 'CIS 8.5' };
    case 'auth.login_success':
    case 'auth.sso_login':
    case 'auth.logout':
      return { category: 'authentication', severity: 'info', cisControl: 'CIS 6.2' };
    case 'setup.first_admin':
      return { category: 'iam', severity: 'high', cisControl: 'CIS 5.4' };
    case 'admin.user_create':
    case 'admin.user_role':
    case 'admin.user_active':
    case 'admin.sessions_revoked':
      return { category: 'iam', severity: 'medium', cisControl: 'CIS 5.1' };
    case 'admin.settings_update':
      return { category: 'configuration', severity: 'medium', cisControl: 'CIS 4.1' };
    case 'page.create_attempt':
    case 'page.create_denied':
    case 'page.update_denied':
    case 'page.delete_denied':
    case 'page.rollback_denied':
    case 'page.transfer_denied':
    case 'attachment.upload_denied':
    case 'page.delete':
    case 'audit.read':
      return { category: 'security', severity: 'high', cisControl: 'CIS 6.8' };
    case 'page.create':
    case 'page.update':
    case 'page.rollback':
    case 'page.soft_delete':
    case 'page.transfer_move':
    case 'page.transfer_import':
      return { category: 'content', severity: 'info', cisControl: 'CIS 8.2' };
    case 'page.transfer_export':
      return { category: 'content', severity: 'low', cisControl: 'CIS 3.12' };
    case 'attachment.upload':
      return { category: 'file', severity: 'low', cisControl: 'CIS 10.5' };
    case 'redis.outage_simulated':
    case 'redis.recovered':
      return { category: 'system', severity: 'medium', cisControl: 'CIS 13.1' };
    case 'audit.export':
      return { category: 'security', severity: 'low', cisControl: 'CIS 8.9' };
    case 'audit.verify':
      return { category: 'security', severity: 'info', cisControl: 'CIS 8.3' };
    case 'ui.preferences_update':
      return { category: 'configuration', severity: 'info', cisControl: 'CIS 4.1' };
    default:
      return { category: 'system', severity: 'info', cisControl: 'CIS 8.2' };
  }
}

export function severityToNumeric(severity: SiemSeverity): number {
  switch (severity) {
    case 'info':
      return 2;
    case 'low':
      return 4;
    case 'medium':
      return 6;
    case 'high':
      return 8;
    case 'critical':
      return 10;
  }
}

export function computeAuditEntryHash(
  prevHash: string,
  entry: {
    id: number;
    createdAt: string;
    actor: string;
    action: string;
    entityType: string;
    entityId: string;
    outcome: string;
    detail: string;
  }
): string {
  const payload = [
    prevHash,
    entry.id,
    formatUtcTimestampMs(entry.createdAt),
    sanitizeSiemField(entry.actor, 64),
    sanitizeSiemField(entry.action, 64),
    sanitizeSiemField(entry.entityType, 48),
    sanitizeSiemField(entry.entityId, 180),
    entry.outcome,
    sanitizeSiemField(entry.detail, 512),
  ].join('|');
  return streebog512HexSync(payload);
}

/**
 * Normalizes and seals an array of audit logs (newest-first in UI) into a linear SHA-256 chain
 * starting from `GENESIS_HASH` at the oldest entry.
 */
export function sealAuditChain(entriesNewestFirst: AuditLogEntry[]): AuditLogEntry[] {
  const asc = [...entriesNewestFirst].sort((a, b) => a.id - b.id);
  let prev = GENESIS_HASH;
  const sealedAsc = asc.map((item) => {
    const meta = classifyAuditAction(item.action);
    const createdAt = formatUtcTimestampMs(item.createdAt);
    const category = item.category ?? meta.category;
    const severity =
      item.outcome === 'denied' && meta.severity === 'info'
        ? 'high'
        : item.severity ?? meta.severity;
    const cisControl = item.cisControl ?? meta.cisControl;
    const entryHash = computeAuditEntryHash(prev, {
      id: item.id,
      createdAt,
      actor: item.actor,
      action: item.action,
      entityType: item.entityType,
      entityId: item.entityId,
      outcome: item.outcome,
      detail: item.detail,
    });
    const out: AuditLogEntry = {
      ...item,
      eventId: item.eventId ?? `evt-${String(item.id).padStart(6, '0')}`,
      createdAt,
      category,
      severity,
      cisControl,
      sourceIp: item.sourceIp ?? '10.24.8.14',
      requestId: item.requestId ?? `req-${streebog512HexSync(`${item.id}:${createdAt}`).slice(0, 12)}`,
      hashAlg: GOST_HASH_ALGORITHM_ID,
      prevHash: prev,
      entryHash,
    };
    prev = entryHash;
    return out;
  });
  return sealedAsc.reverse();
}

export function appendChainedAuditEntry(
  prevNewestFirst: AuditLogEntry[],
  draft: Omit<AuditLogEntry, 'id' | 'createdAt' | 'prevHash' | 'entryHash'> & { createdAt?: string }
): AuditLogEntry[] {
  const newest = prevNewestFirst[0];
  const nextId = (newest?.id ?? 100) + 1;
  const createdAt = formatUtcTimestampMs(draft.createdAt ?? new Date());
  const prevHash = newest?.entryHash ?? GENESIS_HASH;
  const meta = classifyAuditAction(draft.action);
  const category = draft.category ?? meta.category;
  const severity =
    draft.severity ??
    (draft.outcome === 'denied' ? 'high' : draft.outcome === 'conflict' ? 'medium' : meta.severity);
  const cisControl = draft.cisControl ?? meta.cisControl;
  const entryHash = computeAuditEntryHash(prevHash, {
    id: nextId,
    createdAt,
    actor: draft.actor,
    action: draft.action,
    entityType: draft.entityType,
    entityId: draft.entityId,
    outcome: draft.outcome,
    detail: draft.detail,
  });
  const entry: AuditLogEntry = {
    ...draft,
    id: nextId,
    eventId: draft.eventId ?? `evt-${String(nextId).padStart(6, '0')}`,
    createdAt,
    category,
    severity,
    cisControl,
    sourceIp: draft.sourceIp ?? '10.24.8.14',
    requestId: draft.requestId ?? `req-${streebog512HexSync(`${nextId}:${createdAt}`).slice(0, 12)}`,
    hashAlg: GOST_HASH_ALGORITHM_ID,
    prevHash,
    entryHash,
  };
  return [entry, ...prevNewestFirst].slice(0, 150);
}

export function verifyAuditChain(entriesNewestFirst: AuditLogEntry[]): ChainVerifyReport {
  const asc = [...entriesNewestFirst].sort((a, b) => a.id - b.id);
  let expectedPrev = GENESIS_HASH;
  for (const item of asc) {
    if (!item.prevHash || !item.entryHash) {
      return {
        intact: false,
        checkedCount: asc.length,
        firstInvalidId: item.id,
        reason: `У записи #${item.id} отсутствуют поля prevHash/entryHash.`,
      };
    }
    if (item.prevHash !== expectedPrev) {
      return {
        intact: false,
        checkedCount: asc.length,
        firstInvalidId: item.id,
        reason: `Разрыв цепочки на записи #${item.id} (prev_hash не совпадает).`,
      };
    }
    const recomputed = computeAuditEntryHash(item.prevHash, {
      id: item.id,
      createdAt: item.createdAt,
      actor: item.actor,
      action: item.action,
      entityType: item.entityType,
      entityId: item.entityId,
      outcome: item.outcome,
      detail: item.detail,
    });
    if (recomputed !== item.entryHash) {
      return {
        intact: false,
        checkedCount: asc.length,
        firstInvalidId: item.id,
        reason: `Нарушена целостность записи #${item.id} (ГОСТ Р 34.11-2012 Стрибог-512 не совпадает — данные изменены).`,
      };
    }
    expectedPrev = item.entryHash;
  }
  return { intact: true, checkedCount: asc.length, firstInvalidId: null, reason: null };
}

export function computeContentChangeHash(
  prevHash: string,
  entry: {
    id: number;
    timestampUtc: string;
    pageSlug: string;
    fromVersion: number | null;
    toVersion: number;
    actor: string;
    changeType: string;
    sha256Before: string | null;
    sha256After: string;
  }
): string {
  const payload = [
    prevHash,
    entry.id,
    formatUtcTimestampMs(entry.timestampUtc),
    entry.pageSlug,
    entry.fromVersion ?? '',
    entry.toVersion,
    entry.actor,
    entry.changeType,
    entry.sha256Before ?? '',
    entry.sha256After,
  ].join('|');
  return streebog512HexSync(payload);
}

export function buildContentChangeEntry(
  prevNewestFirst: ContentChangeEntry[],
  params: {
    pageId: string;
    pageSlug: string;
    pageTitle: string;
    fromVersion: number | null;
    toVersion: number;
    actor: string;
    role: UserRole;
    changeType:
      | 'create'
      | 'update'
      | 'rollback'
      | 'soft_delete'
      | 'transfer_move'
      | 'transfer_import';
    summary: string;
    bodyBefore: string | null;
    bodyAfter: string;
    visibilityBefore: PageVisibility | null;
    visibilityAfter: PageVisibility | null;
    timestampUtc?: string;
  }
): ContentChangeEntry {
  const newest = prevNewestFirst[0];
  const id = (newest?.id ?? 0) + 1;
  const timestampUtc = formatUtcTimestampMs(params.timestampUtc ?? new Date());
  const prevHash = newest?.entryHash ?? GENESIS_HASH;
  const diffAll = computeLineDiff(params.bodyBefore ?? '', params.bodyAfter);
  const linesAdded = diffAll.filter((d) => d.kind === 'insert').length;
  const linesRemoved =
    params.bodyBefore === null ? 0 : diffAll.filter((d) => d.kind === 'delete').length;
  const diffLines = diffAll.filter((d) => d.kind !== 'equal').slice(0, 40);
  const sha256Before = params.bodyBefore === null ? null : streebog512HexSync(params.bodyBefore);
  const sha256After = streebog512HexSync(params.bodyAfter);
  const entryHash = computeContentChangeHash(prevHash, {
    id,
    timestampUtc,
    pageSlug: params.pageSlug,
    fromVersion: params.fromVersion,
    toVersion: params.toVersion,
    actor: params.actor,
    changeType: params.changeType,
    sha256Before,
    sha256After,
  });

  return {
    id,
    eventId: `chg-${String(id).padStart(5, '0')}`,
    timestampUtc,
    pageId: params.pageId,
    pageSlug: params.pageSlug,
    pageTitle: params.pageTitle,
    fromVersion: params.fromVersion,
    toVersion: params.toVersion,
    actor: params.actor,
    role: params.role,
    changeType: params.changeType,
    summary: sanitizeSiemField(params.summary, 240),
    linesAdded,
    linesRemoved,
    sha256Before,
    sha256After,
    visibilityBefore: params.visibilityBefore,
    visibilityAfter: params.visibilityAfter,
    diffLines,
    requestId: `req-${streebog512HexSync(`chg:${id}:${timestampUtc}`).slice(0, 12)}`,
    hashAlg: GOST_HASH_ALGORITHM_ID,
    prevHash,
    entryHash,
  };
}

export function formatAuditAsEcsJson(entry: AuditLogEntry): string {
  const meta = classifyAuditAction(entry.action);
  const sev = entry.severity ?? meta.severity;
  const outcomeMap: Record<AuditLogEntry['outcome'], string> = {
    ok: 'success',
    denied: 'failure',
    conflict: 'failure',
    degraded: 'unknown',
  };
  return JSON.stringify({
    '@timestamp': formatUtcTimestampMs(entry.createdAt),
    ecs: { version: '8.11.0' },
    service: { name: 'oplot-wiki', type: 'wiki' },
    event: {
      id: entry.eventId ?? `evt-${String(entry.id).padStart(6, '0')}`,
      kind: 'event',
      category: [entry.category ?? meta.category],
      action: sanitizeSiemField(entry.action, 64),
      outcome: outcomeMap[entry.outcome],
      severity: severityToNumeric(sev),
      risk_score: severityToNumeric(sev) * 10,
    },
    user: {
      name: sanitizeSiemField(entry.actor, 64),
      roles: [entry.role],
    },
    source: { ip: entry.sourceIp ?? '10.24.8.14' },
    http: { request: { id: entry.requestId ?? `req-${entry.id}` } },
    resource: {
      type: sanitizeSiemField(entry.entityType, 48),
      id: sanitizeSiemField(entry.entityId, 180),
    },
    labels: {
      cis_control: entry.cisControl ?? meta.cisControl,
      hash_algorithm: entry.hashAlg ?? GOST_HASH_ALGORITHM_ID,
      prev_hash: entry.prevHash ?? GENESIS_HASH,
      entry_hash: entry.entryHash ?? GENESIS_HASH,
    },
    message: sanitizeSiemField(entry.detail, 512),
  });
}

function escapeCefHeader(raw: string): string {
  return sanitizeSiemField(raw, 128).replace(/\\/g, '\\\\').replace(/\|/g, '\\|');
}

function escapeCefExt(raw: string): string {
  return sanitizeSiemField(raw, 512).replace(/\\/g, '\\\\').replace(/=/g, '\\=');
}

export function formatAuditAsCef(entry: AuditLogEntry): string {
  const meta = classifyAuditAction(entry.action);
  const sev = entry.severity ?? meta.severity;
  const tsMs = new Date(formatUtcTimestampMs(entry.createdAt)).getTime();
  const ext = [
    `rt=${tsMs}`,
    `eventId=${escapeCefExt(entry.eventId ?? `evt-${entry.id}`)}`,
    `cat=${escapeCefExt(entry.category ?? meta.category)}`,
    `act=${escapeCefExt(entry.action)}`,
    `outcome=${escapeCefExt(entry.outcome)}`,
    `suser=${escapeCefExt(entry.actor)}`,
    `src=${escapeCefExt(entry.sourceIp ?? '10.24.8.14')}`,
    `dhost=oplot-wiki`,
    `cs1Label=entityType cs1=${escapeCefExt(entry.entityType)}`,
    `cs2Label=entityId cs2=${escapeCefExt(entry.entityId)}`,
    `cs3Label=cisControl cs3=${escapeCefExt(entry.cisControl ?? meta.cisControl)}`,
    `cs4Label=requestId cs4=${escapeCefExt(entry.requestId ?? `req-${entry.id}`)}`,
    `cs5Label=entryHash cs5=${escapeCefExt(entry.entryHash ?? GENESIS_HASH)}`,
    `cs6Label=hashAlg cs6=${escapeCefExt(entry.hashAlg ?? GOST_HASH_ALGORITHM_ID)}`,
    `msg=${escapeCefExt(entry.detail)}`,
  ].join(' ');
  return `CEF:0|Oplot|Wiki|1.2.0|${escapeCefHeader(entry.action)}|${escapeCefHeader(`${entry.action} ${entry.outcome}`)}|${severityToNumeric(sev)}|${ext}`;
}

export function evaluateLoginLockout(params: {
  currentAttempts: number;
  lockedUntilMs: number | null;
  nowMs: number;
  maxAttempts: number;
  lockoutMinutes: number;
}): {
  locked: boolean;
  attempts: number;
  lockedUntilMs: number | null;
  status: 401 | 423;
} {
  if (params.lockedUntilMs && params.lockedUntilMs > params.nowMs) {
    return {
      locked: true,
      attempts: params.currentAttempts,
      lockedUntilMs: params.lockedUntilMs,
      status: 423,
    };
  }
  const attempts = params.currentAttempts + 1;
  if (attempts >= params.maxAttempts) {
    return {
      locked: true,
      attempts,
      lockedUntilMs: params.nowMs + params.lockoutMinutes * 60_000,
      status: 423,
    };
  }
  return {
    locked: false,
    attempts,
    lockedUntilMs: null,
    status: 401,
  };
}


