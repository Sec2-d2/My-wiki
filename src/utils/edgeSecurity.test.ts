import assert from 'node:assert/strict';
import test from 'node:test';
import {
  DEFAULT_EDGE_SETTINGS,
  checkGeoIp,
  evaluateAntiDdos,
  inspectWafRequest,
  normalizeIsoCountry,
  parseDeviceFromUserAgent,
} from './edgeSecurity';

test('normalizeIsoCountry validates ISO 3166-1 alpha-2 codes', () => {
  assert.equal(normalizeIsoCountry('ru'), 'RU');
  assert.equal(normalizeIsoCountry(' DE '), 'DE');
  assert.equal(normalizeIsoCountry('RUS'), null);
  assert.equal(normalizeIsoCountry('12'), null);
});

test('checkGeoIp enforces denylist, allowlist, and unknown country policy', () => {
  const denySettings = {
    ...DEFAULT_EDGE_SETTINGS,
    geoipEnabled: true,
    geoipMode: 'denylist' as const,
    geoipCountries: ['KP', 'IR'],
  };
  assert.equal(checkGeoIp('RU', denySettings).allowed, true);
  assert.equal(checkGeoIp('KP', denySettings).allowed, false);
  assert.equal(checkGeoIp('KP', denySettings).action, 'geoip_blocked');

  const allowSettings = {
    ...DEFAULT_EDGE_SETTINGS,
    geoipEnabled: true,
    geoipMode: 'allowlist' as const,
    geoipCountries: ['RU', 'BY', 'KZ'],
    geoipUnknownAction: 'block' as const,
  };
  assert.equal(checkGeoIp('BY', allowSettings).allowed, true);
  assert.equal(checkGeoIp('US', allowSettings).allowed, false);
  assert.equal(checkGeoIp('ZZ', allowSettings).allowed, false);
});

test('inspectWafRequest blocks SQLi, XSS, traversal, RCE, and bad bots or runs in detection mode', () => {
  const sqli = inspectWafRequest("/search?q=' OR 1=1 --", 'Mozilla/5.0', '', DEFAULT_EDGE_SETTINGS);
  assert.equal(sqli.allowed, false);
  assert.equal(sqli.ruleId, 'CRS-942100');

  const xss = inspectWafRequest('/pages', 'Mozilla/5.0', '<script>alert(1)</script>', DEFAULT_EDGE_SETTINGS);
  assert.equal(xss.allowed, false);
  assert.equal(xss.ruleId, 'CRS-941100');

  const bot = inspectWafRequest('/', 'sqlmap/1.8', '', DEFAULT_EDGE_SETTINGS);
  assert.equal(bot.allowed, false);
  assert.equal(bot.ruleId, 'CRS-913100');

  const detectOnly = inspectWafRequest('/', 'Mozilla/5.0', '../../etc/passwd', {
    ...DEFAULT_EDGE_SETTINGS,
    wafMode: 'detection',
  });
  assert.equal(detectOnly.allowed, true);
  assert.equal(detectOnly.action, 'waf_detected');

  const clean = inspectWafRequest('/api/v1/pages/overview', 'Mozilla/5.0', '# Привет мир', DEFAULT_EDGE_SETTINGS);
  assert.equal(clean.allowed, true);
  assert.equal(clean.action, 'allow');
});

test('evaluateAntiDdos triggers ban on burst or concurrent limit overflow', () => {
  assert.equal(evaluateAntiDdos({ rps: 10, concurrent: 5, settings: DEFAULT_EDGE_SETTINGS }).allowed, true);
  const flood = evaluateAntiDdos({ rps: 200, concurrent: 5, settings: DEFAULT_EDGE_SETTINGS });
  assert.equal(flood.allowed, false);
  assert.equal(flood.ruleId, 'DDOS-RPS');
  const slow = evaluateAntiDdos({ rps: 5, concurrent: 40, settings: DEFAULT_EDGE_SETTINGS });
  assert.equal(slow.allowed, false);
  assert.equal(slow.ruleId, 'DDOS-CONN');
});

test('parseDeviceFromUserAgent classifies desktop, mobile, tablet, and bot accurately', () => {
  const mob = parseDeviceFromUserAgent('Mozilla/5.0 (iPhone; CPU iPhone OS 18_0) Safari/604.1 Mobile');
  assert.deepEqual(mob, { deviceType: 'mobile', osName: 'iOS', browserName: 'Safari' });
  const desk = parseDeviceFromUserAgent('Mozilla/5.0 (Windows NT 10.0; Win64) Chrome/131.0 Safari/537.36');
  assert.deepEqual(desk, { deviceType: 'desktop', osName: 'Windows', browserName: 'Chrome' });
  const bot = parseDeviceFromUserAgent('nuclei - Open-source vulnerability scanner');
  assert.equal(bot.deviceType, 'bot');
});

test('resolveHonestCountryCode never invents random countries', async () => {
  const {
    cleanIpAddress,
    resolveHonestCountryCode,
    sortPagesByOrder,
    resolveStartPage,
    classifyWikiLink,
  } = await import('./edgeSecurity');

  assert.equal(cleanIpAddress('::ffff:127.0.0.1'), '127.0.0.1');
  assert.equal(cleanIpAddress('203.0.113.10, 10.0.0.1'), '203.0.113.10');
  assert.equal(resolveHonestCountryCode({ 'cf-ipcountry': 'DE' }, '203.0.113.10'), 'DE');
  assert.equal(resolveHonestCountryCode({ 'x-geoip-country': 'ru' }, '127.0.0.1'), 'RU');
  assert.equal(resolveHonestCountryCode({}, '127.0.0.1'), 'LOCAL');
  assert.equal(resolveHonestCountryCode({}, '192.168.1.15'), 'LOCAL');
  assert.equal(resolveHonestCountryCode({}, '203.0.113.10'), 'XX');

  const pages = [{ id: 'a' }, { id: 'b' }, { id: 'c' }];
  assert.deepEqual(
    sortPagesByOrder(pages, ['c', 'a']).map((p) => p.id),
    ['c', 'a', 'b']
  );
  assert.equal(resolveStartPage(pages, 'b')?.id, 'b');
  assert.equal(resolveStartPage(pages, 'missing')?.id, 'a');

  assert.equal(
    classifyWikiLink('pub', new Set(['pub']), new Set(['pub', 'sec'])),
    'accessible'
  );
  assert.equal(
    classifyWikiLink('sec', new Set(['pub']), new Set(['pub', 'sec'])),
    'restricted'
  );
  assert.equal(
    classifyWikiLink('nope', new Set(['pub']), new Set(['pub', 'sec'])),
    'missing'
  );
});

