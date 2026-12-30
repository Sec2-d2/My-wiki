export type AllowedImageMime = 'image/png' | 'image/jpeg' | 'image/webp' | 'image/gif';

export const MAX_ARTICLE_IMAGE_BYTES = 5 * 1024 * 1024; // 5 MiB
export const MAX_LOGO_IMAGE_BYTES = 1 * 1024 * 1024; // 1 MiB

export const MEDIA_ID_RE = /^[a-zA-Z0-9_-]{8,64}$/;

export interface ImageInspectResult {
  allowed: boolean;
  detectedMime: AllowedImageMime | 'unknown';
  extension: 'png' | 'jpg' | 'webp' | 'gif' | null;
  hexSignature: string;
  reason: string;
  safeFilename: string;
}

const MIME_TO_EXT: Record<AllowedImageMime, 'png' | 'jpg' | 'webp' | 'gif'> = {
  'image/png': 'png',
  'image/jpeg': 'jpg',
  'image/webp': 'webp',
  'image/gif': 'gif',
};

const ACTIVE_MARKUP_NEEDLES = [
  '<svg',
  '<script',
  '<!doctype',
  '<html',
  '<iframe',
  '<object',
  '<embed',
  'javascript:',
  'onload=',
  'onerror=',
];

function sanitizeImageFilename(raw: string): string {
  const base = raw.split(/[/\\]/).pop() ?? 'image';
  const cleaned = base
    .replace(/[\u0000-\u001f\u007f]/g, '')
    .replace(/[^a-zA-Z0-9а-яА-ЯёЁ._-]/g, '_')
    .replace(/^\.+/, '')
    .slice(0, 120);
  return cleaned || 'image';
}

function bytesToHex(bytes: Uint8Array, len = 12): string {
  return Array.from(bytes.slice(0, len))
    .map((b) => b.toString(16).padStart(2, '0').toUpperCase())
    .join(' ');
}

function containsActiveMarkupSnippet(bytes: Uint8Array): string | null {
  const head = new TextDecoder('latin1').decode(bytes.slice(0, 2048)).toLowerCase();
  for (const needle of ACTIVE_MARKUP_NEEDLES) {
    if (head.includes(needle)) {
      return needle;
    }
  }
  return null;
}

function startsWith(bytes: Uint8Array, sig: number[]): boolean {
  if (bytes.length < sig.length) return false;
  return sig.every((v, idx) => bytes[idx] === v);
}

/**
 * Strict magic-bytes validation for user-uploaded images and logos.
 * Only PNG, JPEG, WebP, and GIF are permitted.
 * SVG, HTML, XML, executables (ELF/PE), and polyglots containing active markup are rejected.
 */
export function inspectImageBuffer(
  bytes: Uint8Array,
  filename: string,
  maxBytes = MAX_ARTICLE_IMAGE_BYTES
): ImageInspectResult {
  const safeFilename = sanitizeImageFilename(filename);
  const hexSignature = bytesToHex(bytes, 12);

  if (bytes.length === 0) {
    return {
      allowed: false,
      detectedMime: 'unknown',
      extension: null,
      hexSignature: '—',
      reason: 'Файл пуст.',
      safeFilename,
    };
  }

  if (bytes.length > maxBytes) {
    const limitMb = maxBytes >= 1024 * 1024
      ? `${(maxBytes / (1024 * 1024)).toFixed(0)} МБ`
      : `${Math.round(maxBytes / 1024)} КБ`;
    return {
      allowed: false,
      detectedMime: 'unknown',
      extension: null,
      hexSignature,
      reason: `Превышен допустимый размер файла (${limitMb}).`,
      safeFilename,
    };
  }

  // Explicitly block executable binaries
  if (startsWith(bytes, [0x7f, 0x45, 0x4c, 0x46])) {
    return {
      allowed: false,
      detectedMime: 'unknown',
      extension: null,
      hexSignature,
      reason: 'Обнаружен исполняемый файл ELF — загрузка заблокирована.',
      safeFilename,
    };
  }
  if (startsWith(bytes, [0x4d, 0x5a])) {
    return {
      allowed: false,
      detectedMime: 'unknown',
      extension: null,
      hexSignature,
      reason: 'Обнаружен исполняемый файл PE/EXE — загрузка заблокирована.',
      safeFilename,
    };
  }

  let detected: AllowedImageMime | null = null;

  // PNG: 8-byte signature + IHDR chunk type at offset 12..16
  if (
    bytes.length >= 24 &&
    startsWith(bytes, [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]) &&
    bytes[12] === 0x49 &&
    bytes[13] === 0x48 &&
    bytes[14] === 0x44 &&
    bytes[15] === 0x52
  ) {
    detected = 'image/png';
  }
  // JPEG: SOI marker FF D8 FF
  else if (bytes.length >= 4 && startsWith(bytes, [0xff, 0xd8, 0xff])) {
    detected = 'image/jpeg';
  }
  // GIF: GIF87a or GIF89a
  else if (
    bytes.length >= 10 &&
    (startsWith(bytes, [0x47, 0x49, 0x46, 0x38, 0x37, 0x61]) ||
      startsWith(bytes, [0x47, 0x49, 0x46, 0x38, 0x39, 0x61]))
  ) {
    detected = 'image/gif';
  }
  // WebP: RIFF????WEBP
  else if (
    bytes.length >= 16 &&
    startsWith(bytes, [0x52, 0x49, 0x46, 0x46]) &&
    bytes[8] === 0x57 &&
    bytes[9] === 0x45 &&
    bytes[10] === 0x42 &&
    bytes[11] === 0x50
  ) {
    detected = 'image/webp';
  }

  if (!detected) {
    const headText = new TextDecoder('latin1').decode(bytes.slice(0, 512)).trimStart().toLowerCase();
    if (headText.startsWith('<svg') || (headText.startsWith('<?xml') && headText.includes('<svg'))) {
      return {
        allowed: false,
        detectedMime: 'unknown',
        extension: null,
        hexSignature,
        reason: 'SVG-файлы запрещены из-за риска встроенных скриптов (XSS). Используйте PNG, JPEG, WebP или GIF.',
        safeFilename,
      };
    }
    if (headText.startsWith('<!doctype') || headText.startsWith('<html') || headText.startsWith('<script')) {
      return {
        allowed: false,
        detectedMime: 'unknown',
        extension: null,
        hexSignature,
        reason: 'HTML и скрипты запрещены к загрузке. Разрешены только PNG, JPEG, WebP и GIF.',
        safeFilename,
      };
    }
    return {
      allowed: false,
      detectedMime: 'unknown',
      extension: null,
      hexSignature,
      reason: 'Формат файла не распознан. Разрешены только проверенные изображения PNG, JPEG, WebP и GIF.',
      safeFilename,
    };
  }

  // Reject polyglots that embed active HTML/SVG/JS in file headers/metadata
  const markupHit = containsActiveMarkupSnippet(bytes);
  if (markupHit) {
    return {
      allowed: false,
      detectedMime: 'unknown',
      extension: null,
      hexSignature,
      reason: `Обнаружена подозрительная активная разметка (${markupHit}) внутри изображения — файл отклонён.`,
      safeFilename,
    };
  }

  return {
    allowed: true,
    detectedMime: detected,
    extension: MIME_TO_EXT[detected],
    hexSignature,
    reason: `Подтверждена сигнатура ${MIME_TO_EXT[detected].toUpperCase()} (${detected}).`,
    safeFilename,
  };
}

/**
 * Validates image URLs allowed inside Markdown (![alt](url)).
 * Only same-origin `/api/media/<id>` paths and absolute http(s) URLs are allowed.
 * Explicitly blocks javascript:, data:, vbscript:, file:, and protocol-relative // URLs.
 */
export function isSafeImageUrl(raw: string): boolean {
  const url = raw.trim();
  if (!url || url.length > 512) return false;
  if (/[\u0000-\u001f\u007f\s\\]/.test(url)) return false;

  if (url.startsWith('/api/media/')) {
    const id = url.slice('/api/media/'.length);
    return MEDIA_ID_RE.test(id);
  }

  if (url.startsWith('//')) return false;

  if (url.startsWith('https://') || url.startsWith('http://')) {
    try {
      const parsed = new URL(url);
      return (parsed.protocol === 'https:' || parsed.protocol === 'http:') && Boolean(parsed.host);
    } catch {
      return false;
    }
  }

  return false;
}

export function slugifyRussianTitle(title: string): string {
  const map: Record<string, string> = {
    а: 'a', б: 'b', в: 'v', г: 'g', д: 'd', е: 'e', ё: 'e', ж: 'zh', з: 'z',
    и: 'i', й: 'y', к: 'k', л: 'l', м: 'm', н: 'n', о: 'o', п: 'p', р: 'r',
    с: 's', т: 't', у: 'u', ф: 'f', х: 'h', ц: 'ts', ч: 'ch', ш: 'sh', щ: 'sch',
    ъ: '', ы: 'y', ь: '', э: 'e', ю: 'yu', я: 'ya',
  };
  const translit = title
    .trim()
    .toLowerCase()
    .split('')
    .map((ch) => (map[ch] !== undefined ? map[ch] : ch))
    .join('');
  const slug = translit
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 64);
  return slug || 'article';
}

export function fileBytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const slice = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...slice);
  }
  return btoa(binary);
}
