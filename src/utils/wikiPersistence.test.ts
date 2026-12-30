import assert from 'node:assert/strict';
import test from 'node:test';
import {
  type SeedBundle,
  buildBootstrapPayload,
  createDefaultServerWikiState,
  normalizeServerWikiState,
  sanitizePageDraft,
} from './wikiPersistence.ts';
import type { ManagedUser, WikiPage } from './wikiLogic.ts';

function makePage(overrides: Partial<WikiPage>): WikiPage {
  return {
    id: overrides.id ?? 'p-1',
    parentId: null,
    slug: overrides.slug ?? 'guides/start',
    title: overrides.title ?? 'Старт',
    section: overrides.section ?? 'guides',
    visibility: overrides.visibility ?? 'public',
    tags: overrides.tags ?? ['docs'],
    bodyMd: overrides.bodyMd ?? '# Привет',
    version: overrides.version ?? 1,
    viewCount: overrides.viewCount ?? 1,
    updatedBy: overrides.updatedBy ?? 'admin',
    updatedAt: overrides.updatedAt ?? '2026-12-29T00:00:00.000Z',
    deletedAt: overrides.deletedAt ?? null,
  };
}

const seedUsers: ManagedUser[] = [
  {
    id: 'u-admin',
    username: 'admin',
    email: 'admin@internal.local',
    role: 'admin',
    isActive: true,
    mfaEnabled: true,
    authProvider: 'local',
  },
  {
    id: 'u-reader',
    username: 'igor',
    email: 'igor@internal.local',
    role: 'reader',
    isActive: true,
    mfaEnabled: false,
    authProvider: 'local',
  },
];

const seedBundle: SeedBundle = {
  pages: [
    makePage({ id: 'p-pub', slug: 'general/public', title: 'Публичная', visibility: 'public' }),
    makePage({ id: 'p-int', slug: 'guides/internal', title: 'Внутренняя', visibility: 'internal' }),
    makePage({ id: 'p-sec', slug: 'security/secret', title: 'Секретная', visibility: 'restricted' }),
  ],
  revisions: [
    {
      id: 'r-1',
      pageId: 'p-pub',
      version: 1,
      title: 'Публичная',
      bodyMd: 'ok',
      summary: 'init',
      author: 'admin',
      createdAt: '2026-12-29T00:00:00.000Z',
    },
    {
      id: 'r-2',
      pageId: 'p-sec',
      version: 1,
      title: 'Секретная',
      bodyMd: 'secret',
      summary: 'init',
      author: 'admin',
      createdAt: '2026-12-29T00:00:00.000Z',
    },
  ],
  attachments: [],
  auditLogs: [
    {
      id: 1,
      actor: 'admin',
      role: 'admin',
      action: 'setup.admin_bootstrap',
      entityType: 'user',
      entityId: 'admin',
      outcome: 'ok',
      detail: 'created',
      createdAt: '2026-12-29T00:00:00.000Z',
    },
  ],
  contentChanges: [],
  users: seedUsers,
  userFullNames: { admin: 'Администратор', igor: 'Игорь Новиков' },
};

test('normalizeServerWikiState preserves edited/custom articles and appends only new seeds', () => {
  const saved = createDefaultServerWikiState(seedBundle);
  saved.pages[0] = {
    ...saved.pages[0],
    title: 'Моя отредактированная статья',
    bodyMd: 'Важный текст, который нельзя потерять при обновлении',
    version: 4,
  };
  saved.pages.push(makePage({ id: 'p-custom', slug: 'ops/custom', title: 'Личная статья' }));
  saved.setupCompleted = true;
  saved.passwordHashes = { admin: 'scrypt-v1$abc$def' };
  saved.startPageId = 'p-custom';
  saved.pageOrder = ['p-custom', 'p-pub'];

  const updatedSeed: SeedBundle = {
    ...seedBundle,
    pages: [
      ...seedBundle.pages,
      makePage({ id: 'p-new-seed', slug: 'guides/new-after-update', title: 'Новая после обновления' }),
    ],
  };

  const merged = normalizeServerWikiState(saved, updatedSeed, false);

  const edited = merged.pages.find((p) => p.id === 'p-pub');
  assert.equal(edited?.title, 'Моя отредактированная статья');
  assert.equal(edited?.version, 4);
  assert.ok(merged.pages.some((p) => p.id === 'p-custom'));
  assert.ok(merged.pages.some((p) => p.id === 'p-new-seed'));
  assert.equal(merged.setupCompleted, true);
  assert.equal(merged.startPageId, 'p-custom');
  assert.equal(merged.pageOrder[0], 'p-custom');
});

test('normalizeServerWikiState locks setupCompleted when envAdminConfigured is true', () => {
  const state = createDefaultServerWikiState(seedBundle);
  state.setupCompleted = false;
  state.passwordHashes = {};

  const merged = normalizeServerWikiState(state, seedBundle, true);
  assert.equal(merged.setupCompleted, true);
});

test('buildBootstrapPayload strips passwordHashes and enforces role visibility', () => {
  const state = createDefaultServerWikiState(seedBundle);
  state.setupCompleted = true;
  state.passwordHashes = { admin: 'scrypt-v1$salt$secret' };

  const guestPayload = buildBootstrapPayload(state, null, false);
  assert.equal('passwordHashes' in guestPayload, false);
  assert.equal(guestPayload.setupCompleted, true);
  assert.deepEqual(
    guestPayload.pages.map((p) => p.id),
    ['p-pub']
  );
  assert.deepEqual(guestPayload.revisions.map((r) => r.id), ['r-1']);
  assert.equal(guestPayload.users.length, 0);
  assert.equal(guestPayload.auditLogs.length, 0);

  const readerPayload = buildBootstrapPayload(state, seedUsers[1], false);
  assert.deepEqual(
    readerPayload.pages.map((p) => p.id),
    ['p-pub', 'p-int']
  );
  assert.equal(readerPayload.users.length, 1);
  assert.equal(readerPayload.auditLogs.length, 0);

  const adminPayload = buildBootstrapPayload(state, seedUsers[0], false);
  assert.equal('passwordHashes' in adminPayload, false);
  assert.equal(adminPayload.pages.length, 3);
  assert.equal(adminPayload.users.length, 2);
  assert.equal(adminPayload.auditLogs.length, 1);
});

test('sanitizePageDraft validates slug, section, and trims title', () => {
  const bad = sanitizePageDraft({ slug: '../evil', title: 'Test', section: 'guides', bodyMd: 'x' });
  assert.equal(bad.ok, false);

  const ok = sanitizePageDraft({
    slug: 'Guides/My-Doc',
    title: '  Моя статья  ',
    section: 'GUIDES',
    visibility: 'public',
    tags: ['Info', 'BAD TAG', 'sec-1'],
    bodyMd: '# Заголовок',
  });
  assert.equal(ok.ok, true);
  if (ok.ok) {
    assert.equal(ok.slug, 'guides/my-doc');
    assert.equal(ok.title, 'Моя статья');
    assert.equal(ok.section, 'guides');
    assert.deepEqual(ok.tags, ['info', 'sec-1']);
  }
});

test('normalizeServerWikiState preserves custom sections, media, branding, users, and hashes across updates', () => {
  const saved = createDefaultServerWikiState(seedBundle);
  saved.sections = [
    ...saved.sections,
    { slug: 'incidents', title: 'Инциденты', description: 'Разбор ИБ-событий', order: 10 },
  ];
  saved.branding = {
    siteName: 'Корп Вики',
    logoMediaId: 'logo_abc123456789',
    logoUpdatedAt: '2026-12-30T00:00:00.000Z',
    logoUrl: '/api/media/logo_abc123456789',
  };
  saved.media = [
    {
      id: 'img_abc123456789',
      kind: 'image',
      pageId: 'p-pub',
      originalName: 'schema.png',
      detectedMime: 'image/png',
      extension: 'png',
      sizeBytes: 128,
      sha256: 'deadbeef',
      uploadedBy: 'admin',
      createdAt: '2026-12-30T00:00:00.000Z',
      url: '/api/media/img_abc123456789',
    },
    {
      id: 'logo_abc123456789',
      kind: 'logo',
      pageId: null,
      originalName: 'logo.png',
      detectedMime: 'image/png',
      extension: 'png',
      sizeBytes: 256,
      sha256: 'cafebabe',
      uploadedBy: 'admin',
      createdAt: '2026-12-30T00:00:00.000Z',
      url: '/api/media/logo_abc123456789',
    },
  ];
  saved.passwordHashes = { admin: 'scrypt-v1$salt$hash1', igor: 'scrypt-v1$salt$hash2' };

  const merged = normalizeServerWikiState(saved, seedBundle, false);
  assert.ok(merged.sections.some((s) => s.slug === 'incidents' && s.title === 'Инциденты'));
  assert.equal(merged.branding.siteName, 'Корп Вики');
  assert.equal(merged.branding.logoUrl, '/api/media/logo_abc123456789');
  assert.equal(merged.media.length, 2);
  assert.equal(merged.media[0].id, 'img_abc123456789');
  assert.equal(merged.passwordHashes.admin, 'scrypt-v1$salt$hash1');
  assert.equal(merged.passwordHashes.igor, 'scrypt-v1$salt$hash2');

  const guestPayload = buildBootstrapPayload(merged, null, false);
  assert.equal(guestPayload.branding.siteName, 'Корп Вики');
  assert.equal(guestPayload.branding.logoUrl, '/api/media/logo_abc123456789');
  assert.equal(guestPayload.media.length, 2);
  assert.equal(guestPayload.sections.some((s) => s.slug === 'incidents'), false);

  const adminPayload = buildBootstrapPayload(merged, seedUsers[0], false);
  assert.ok(adminPayload.sections.some((s) => s.slug === 'incidents'));
});

