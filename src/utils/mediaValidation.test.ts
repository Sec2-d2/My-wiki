import assert from 'node:assert/strict';
import test from 'node:test';
import {
  MAX_ARTICLE_IMAGE_BYTES,
  MAX_LOGO_IMAGE_BYTES,
  inspectImageBuffer,
  isSafeImageUrl,
  slugifyRussianTitle,
} from './mediaValidation.ts';
import { parseMarkdownSafe } from './wikiLogic.ts';

// Minimal valid 1x1 PNG (IHDR + IDAT + IEND)
const VALID_PNG = Buffer.from(
  '89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c4890000000a49444154789c63000100000500010d0a2db40000000049454e44ae426082',
  'hex'
);

// Minimal valid GIF89a header + trailer
const VALID_GIF = Buffer.from('4749463839610100010000000021f90401000000002c00000000010001000002024401003b', 'hex');

// Minimal valid JPEG SOI + APP0 + EOI
const VALID_JPEG = Buffer.from('ffd8ffe000104a46494600010100000100010000ffd9', 'hex');

// Minimal valid WebP RIFF container (RIFF + size + WEBP + VP8 chunk)
const VALID_WEBP = Buffer.concat([
  Buffer.from('RIFF'),
  Buffer.from([0x14, 0x00, 0x00, 0x00]),
  Buffer.from('WEBP'),
  Buffer.from('VP8 '),
  Buffer.from([0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
]);

test('inspectImageBuffer accepts valid PNG, JPEG, GIF, and WebP buffers', () => {
  const png = inspectImageBuffer(VALID_PNG, 'diagram.png');
  assert.equal(png.allowed, true);
  assert.equal(png.detectedMime, 'image/png');
  assert.equal(png.extension, 'png');

  const jpg = inspectImageBuffer(VALID_JPEG, 'photo.jpg');
  assert.equal(jpg.allowed, true);
  assert.equal(jpg.detectedMime, 'image/jpeg');

  const gif = inspectImageBuffer(VALID_GIF, 'anim.gif');
  assert.equal(gif.allowed, true);
  assert.equal(gif.detectedMime, 'image/gif');

  const webp = inspectImageBuffer(VALID_WEBP, 'banner.webp');
  assert.equal(webp.allowed, true);
  assert.equal(webp.detectedMime, 'image/webp');
});

test('inspectImageBuffer blocks SVG, HTML, scripts, ELF, PE, polyglots, and oversized files', () => {
  const svg = Buffer.from('<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"></svg>', 'utf8');
  assert.equal(inspectImageBuffer(svg, 'logo.png').allowed, false);

  const html = Buffer.from('<!doctype html><script>alert(1)</script>', 'utf8');
  assert.equal(inspectImageBuffer(html, 'pic.jpg').allowed, false);

  const elf = Buffer.concat([Buffer.from([0x7f, 0x45, 0x4c, 0x46]), Buffer.alloc(32)]);
  assert.equal(inspectImageBuffer(elf, 'evil.png').allowed, false);

  const pe = Buffer.concat([Buffer.from('MZ'), Buffer.alloc(32)]);
  assert.equal(inspectImageBuffer(pe, 'evil.jpg').allowed, false);

  const polyglot = Buffer.concat([VALID_PNG, Buffer.from('<script>alert(1)</script>')]);
  assert.equal(inspectImageBuffer(polyglot, 'poly.png').allowed, false);

  const tooBig = Buffer.concat([VALID_PNG, Buffer.alloc(MAX_ARTICLE_IMAGE_BYTES + 1)]);
  assert.equal(inspectImageBuffer(tooBig, 'huge.png').allowed, false);

  const logoTooBig = Buffer.concat([VALID_PNG, Buffer.alloc(MAX_LOGO_IMAGE_BYTES + 1)]);
  assert.equal(inspectImageBuffer(logoTooBig, 'logo.png', MAX_LOGO_IMAGE_BYTES).allowed, false);
});

test('isSafeImageUrl allows local /api/media/ IDs and https/http, rejects dangerous schemes', () => {
  assert.equal(isSafeImageUrl('/api/media/img_abcdef1234567890'), true);
  assert.equal(isSafeImageUrl('https://example.org/pic.png'), true);
  assert.equal(isSafeImageUrl('http://intranet.local/a.jpg'), true);

  assert.equal(isSafeImageUrl('javascript:alert(1)'), false);
  assert.equal(isSafeImageUrl('data:image/svg+xml;base64,PHN2Zz4='), false);
  assert.equal(isSafeImageUrl('vbscript:msgbox(1)'), false);
  assert.equal(isSafeImageUrl('file:///etc/passwd'), false);
  assert.equal(isSafeImageUrl('//evil.example/x.png'), false);
  assert.equal(isSafeImageUrl('/api/media/../../etc/passwd'), false);
});

test('parseMarkdownSafe renders safe images and neutralizes unsafe images and HTML tags', () => {
  const md = [
    '# Статья',
    '',
    '![Схема сети](/api/media/img_1234567890abcdef)',
    '',
    '![XSS](javascript:alert(1))',
    '',
    '<style>body{display:none}</style><meta http-equiv="refresh" content="0">',
    '',
    '[Клик](javascript:alert(1)) и [Безопасно](https://example.org)',
  ].join('\n');

  const parsed = parseMarkdownSafe(md);
  const imageBlocks = parsed.blocks.filter((b) => b.kind === 'image');
  assert.equal(imageBlocks.length, 1);
  if (imageBlocks[0].kind === 'image') {
    assert.equal(imageBlocks[0].src, '/api/media/img_1234567890abcdef');
    assert.equal(imageBlocks[0].alt, 'Схема сети');
  }

  const allTokens = parsed.blocks
    .flatMap((b) => (b.kind === 'paragraph' ? b.tokens : []))
    .filter((t) => t.kind === 'link');
  assert.equal(allTokens.length, 1);
  if (allTokens[0].kind === 'link') {
    assert.equal(allTokens[0].href, 'https://example.org');
  }
});

test('slugifyRussianTitle transliterates Russian section titles into clean slugs', () => {
  assert.equal(slugifyRussianTitle('Инструкции и регламенты'), 'instruktsii-i-reglamenty');
  assert.equal(slugifyRussianTitle('Безопасность (ИБ) 2026!'), 'bezopasnost-ib-2026');
  assert.equal(slugifyRussianTitle(''), 'article');
});
