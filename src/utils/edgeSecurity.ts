export type WafMode = 'off' | 'detection' | 'blocking';
export type GeoIpMode = 'allowlist' | 'denylist';
export type DeviceType = 'desktop' | 'mobile' | 'tablet' | 'bot';
export type EdgeAction =
  | 'allow'
  | 'waf_detected'
  | 'waf_blocked'
  | 'ddos_banned'
  | 'geoip_blocked'
  | 'ip_banned';

export interface EdgeSecuritySettings {
  ddosEnabled: boolean;
  ddosRpsLimit: number;
  ddosBurst: number;
  ddosMaxConcurrent: number;
  ddosBanMinutes: number;
  wafEnabled: boolean;
  wafMode: WafMode;
  wafParanoiaLevel: 1 | 2 | 3 | 4;
  wafAutoUpdateCrs: boolean;
  wafBlockSqli: boolean;
  wafBlockXss: boolean;
  wafBlockTraversal: boolean;
  wafBlockRce: boolean;
  wafBlockBadBots: boolean;
  geoipEnabled: boolean;
  geoipMode: GeoIpMode;
  geoipCountries: string[];
  geoipUnknownAction: 'allow' | 'block';
  visitorLogEnabled: boolean;
  visitorRetentionDays: number;
}

export interface VisitorEntry {
  id: number;
  eventTime: string;
  ipAddr: string;
  countryCode: string;
  deviceType: DeviceType;
  osName: string;
  browserName: string;
  userAgent: string;
  method: string;
  path: string;
  statusCode: number;
  edgeAction: EdgeAction;
  ruleId: string | null;
}

export interface EdgeVerdict {
  allowed: boolean;
  action: EdgeAction;
  ruleId: string | null;
  reason: string;
}

export interface ParsedDevice {
  deviceType: DeviceType;
  osName: string;
  browserName: string;
}

export const DEFAULT_EDGE_SETTINGS: EdgeSecuritySettings = {
  ddosEnabled: true,
  ddosRpsLimit: 25,
  ddosBurst: 50,
  ddosMaxConcurrent: 20,
  ddosBanMinutes: 15,
  wafEnabled: true,
  wafMode: 'blocking',
  wafParanoiaLevel: 2,
  wafAutoUpdateCrs: true,
  wafBlockSqli: true,
  wafBlockXss: true,
  wafBlockTraversal: true,
  wafBlockRce: true,
  wafBlockBadBots: true,
  geoipEnabled: false,
  geoipMode: 'denylist',
  geoipCountries: ['KP', 'IR'],
  geoipUnknownAction: 'allow',
  visitorLogEnabled: true,
  visitorRetentionDays: 90,
};

export const COUNTRY_PRESETS: { code: string; label: string }[] = [
  { code: 'RU', label: 'Россия' },
  { code: 'BY', label: 'Беларусь' },
  { code: 'KZ', label: 'Казахстан' },
  { code: 'DE', label: 'Германия' },
  { code: 'NL', label: 'Нидерланды' },
  { code: 'US', label: 'США' },
  { code: 'CN', label: 'Китай' },
  { code: 'TR', label: 'Турция' },
  { code: 'IR', label: 'Иран' },
  { code: 'KP', label: 'КНДР' },
];

export const SEED_VISITORS: VisitorEntry[] = [
  {
    id: 501,
    eventTime: '2026-12-28T13:18:44.112Z',
    ipAddr: '10.24.8.14',
    countryCode: 'RU',
    deviceType: 'desktop',
    osName: 'Linux',
    browserName: 'Firefox',
    userAgent: 'Mozilla/5.0 (X11; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0',
    method: 'GET',
    path: '/api/v1/pages/operations/admin-guide',
    statusCode: 200,
    edgeAction: 'allow',
    ruleId: null,
  },
  {
    id: 502,
    eventTime: '2026-12-28T13:15:10.305Z',
    ipAddr: '10.24.9.55',
    countryCode: 'RU',
    deviceType: 'mobile',
    osName: 'iOS',
    browserName: 'Safari',
    userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 Mobile Safari/604.1',
    method: 'GET',
    path: '/api/v1/pages/guides/user-guide',
    statusCode: 200,
    edgeAction: 'allow',
    ruleId: null,
  },
  {
    id: 503,
    eventTime: '2026-12-28T13:12:08.920Z',
    ipAddr: '198.51.100.42',
    countryCode: 'NL',
    deviceType: 'bot',
    osName: 'Linux',
    browserName: 'Other',
    userAgent: 'sqlmap/1.8.11#stable (https://sqlmap.org)',
    method: 'GET',
    path: "/api/v1/search?q=' OR 1=1 --",
    statusCode: 403,
    edgeAction: 'waf_blocked',
    ruleId: 'CRS-913100',
  },
  {
    id: 504,
    eventTime: '2026-12-28T13:09:51.014Z',
    ipAddr: '203.0.113.77',
    countryCode: 'US',
    deviceType: 'desktop',
    osName: 'Windows',
    browserName: 'Chrome',
    userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36',
    method: 'POST',
    path: '/api/v1/auth/login',
    statusCode: 429,
    edgeAction: 'ddos_banned',
    ruleId: 'DDOS-RPS',
  },
  {
    id: 505,
    eventTime: '2026-12-28T13:04:22.640Z',
    ipAddr: '10.24.12.31',
    countryCode: 'BY',
    deviceType: 'tablet',
    osName: 'Android',
    browserName: 'Chrome',
    userAgent: 'Mozilla/5.0 (Linux; Android 14; Tablet) AppleWebKit/537.36 Chrome/130.0.0.0 Safari/537.36',
    method: 'GET',
    path: '/api/v1/pages/architecture/overview',
    statusCode: 200,
    edgeAction: 'allow',
    ruleId: null,
  },
];

export function normalizeIsoCountry(raw: string): string | null {
  const code = raw.trim().toUpperCase();
  return /^[A-Z]{2}$/.test(code) ? code : null;
}

export function checkGeoIp(countryCode: string, settings: EdgeSecuritySettings): EdgeVerdict {
  if (!settings.geoipEnabled) {
    return { allowed: true, action: 'allow', ruleId: null, reason: 'GeoIP-фильтр выключен.' };
  }
  const cc = countryCode.trim().toUpperCase();
  if (!/^[A-Z]{2}$/.test(cc) || cc === 'ZZ' || cc === 'XX') {
    const block = settings.geoipUnknownAction === 'block';
    return {
      allowed: !block,
      action: block ? 'geoip_blocked' : 'allow',
      ruleId: block ? 'GEOIP-UNKNOWN' : null,
      reason: block
        ? 'Страна не определена — доступ запрещён политикой GeoIP.'
        : 'Страна не определена — доступ разрешён политикой GeoIP.',
    };
  }
  const listed = settings.geoipCountries.some((c) => c.toUpperCase() === cc);
  if (settings.geoipMode === 'denylist' && listed) {
    return {
      allowed: false,
      action: 'geoip_blocked',
      ruleId: 'GEOIP-DENY',
      reason: `Доступ из страны ${cc} заблокирован (чёрный список GeoIP).`,
    };
  }
  if (settings.geoipMode === 'allowlist' && !listed) {
    return {
      allowed: false,
      action: 'geoip_blocked',
      ruleId: 'GEOIP-ALLOW-ONLY',
      reason: `Страна ${cc} не входит в белый список GeoIP.`,
    };
  }
  return {
    allowed: true,
    action: 'allow',
    ruleId: null,
    reason: `Страна ${cc} разрешена политикой GeoIP.`,
  };
}

export function inspectWafRequest(
  pathAndQuery: string,
  userAgent: string,
  bodySnippet: string,
  settings: EdgeSecuritySettings
): EdgeVerdict {
  if (!settings.wafEnabled || settings.wafMode === 'off') {
    return { allowed: true, action: 'allow', ruleId: null, reason: 'WAF выключен.' };
  }
  const combined = `${pathAndQuery}\n${bodySnippet}`.toLowerCase();
  const ua = userAgent.toLowerCase();

  let hit: { ruleId: string; msg: string } | null = null;
  if (
    settings.wafBlockBadBots &&
    ['sqlmap', 'nikto', 'masscan', 'nuclei', 'acunetix', 'dirbuster'].some((b) => ua.includes(b))
  ) {
    hit = { ruleId: 'CRS-913100', msg: 'Обнаружен сканер уязвимостей в User-Agent' };
  } else if (
    settings.wafBlockTraversal &&
    (combined.includes('../') ||
      combined.includes('..\\') ||
      combined.includes('%2e%2e%2f') ||
      combined.includes('/etc/passwd'))
  ) {
    hit = { ruleId: 'CRS-930110', msg: 'Обнаружена попытка Path Traversal' };
  } else if (
    settings.wafBlockSqli &&
    (combined.includes('union select') ||
      combined.includes("' or 1=1") ||
      combined.includes('" or 1=1') ||
      combined.includes('drop table') ||
      combined.includes('sleep('))
  ) {
    hit = { ruleId: 'CRS-942100', msg: 'Обнаружена сигнатура SQL-инъекции' };
  } else if (
    settings.wafBlockXss &&
    (combined.includes('<script') ||
      combined.includes('javascript:') ||
      combined.includes('onerror=') ||
      combined.includes('onload='))
  ) {
    hit = { ruleId: 'CRS-941100', msg: 'Обнаружена XSS-нагрузка' };
  } else if (
    settings.wafBlockRce &&
    (combined.includes(';cat ') ||
      combined.includes('|sh') ||
      combined.includes('$(curl') ||
      combined.includes('/bin/bash'))
  ) {
    hit = { ruleId: 'CRS-932100', msg: 'Обнаружена попытка инъекции команд (RCE)' };
  } else if (settings.wafParanoiaLevel >= 3 && (combined.includes('<!--') || combined.includes('${'))) {
    hit = { ruleId: 'CRS-921110', msg: `Повышенный уровень паранойи PL${settings.wafParanoiaLevel}: подозрительный шаблон` };
  }

  if (!hit) {
    return { allowed: true, action: 'allow', ruleId: null, reason: 'Запрос прошёл проверку OWASP CRS.' };
  }
  if (settings.wafMode === 'detection') {
    return {
      allowed: true,
      action: 'waf_detected',
      ruleId: hit.ruleId,
      reason: `Режим обнаружения (${hit.ruleId}): ${hit.msg}.`,
    };
  }
  return {
    allowed: false,
    action: 'waf_blocked',
    ruleId: hit.ruleId,
    reason: `Заблокировано WAF (${hit.ruleId}): ${hit.msg}.`,
  };
}

export function evaluateAntiDdos(params: {
  rps: number;
  concurrent: number;
  settings: EdgeSecuritySettings;
}): EdgeVerdict {
  if (!params.settings.ddosEnabled) {
    return { allowed: true, action: 'allow', ruleId: null, reason: 'Anti-DDoS выключен.' };
  }
  if (params.concurrent > params.settings.ddosMaxConcurrent) {
    return {
      allowed: false,
      action: 'ddos_banned',
      ruleId: 'DDOS-CONN',
      reason: `Превышен лимит соединений (${params.concurrent} > ${params.settings.ddosMaxConcurrent}). IP временно заблокирован на ${params.settings.ddosBanMinutes} мин.`,
    };
  }
  const threshold = params.settings.ddosRpsLimit + params.settings.ddosBurst;
  if (params.rps > threshold) {
    return {
      allowed: false,
      action: 'ddos_banned',
      ruleId: 'DDOS-RPS',
      reason: `Превышен порог Anti-DDoS (${params.rps} rps > ${threshold}). IP временно заблокирован на ${params.settings.ddosBanMinutes} мин.`,
    };
  }
  return { allowed: true, action: 'allow', ruleId: null, reason: 'Трафик в пределах нормы.' };
}

export function parseDeviceFromUserAgent(userAgent: string): ParsedDevice {
  const ua = userAgent.toLowerCase();
  const isBot = ['bot', 'crawl', 'spider', 'sqlmap', 'nikto', 'curl', 'python-requests', 'nuclei'].some(
    (k) => ua.includes(k)
  );
  const deviceType: DeviceType = isBot
    ? 'bot'
    : ua.includes('ipad') || ua.includes('tablet')
    ? 'tablet'
    : ua.includes('mobile') || ua.includes('iphone') || ua.includes('android')
    ? 'mobile'
    : 'desktop';

  const osName = ua.includes('windows')
    ? 'Windows'
    : ua.includes('android')
    ? 'Android'
    : ua.includes('iphone') || ua.includes('ipad')
    ? 'iOS'
    : ua.includes('mac os') || ua.includes('macintosh')
    ? 'macOS'
    : ua.includes('linux')
    ? 'Linux'
    : 'Unknown';

  const browserName = ua.includes('edg/')
    ? 'Edge'
    : ua.includes('firefox/')
    ? 'Firefox'
    : ua.includes('opr/') || ua.includes('opera')
    ? 'Opera'
    : ua.includes('chrome/')
    ? 'Chrome'
    : ua.includes('safari/')
    ? 'Safari'
    : ua.includes('curl')
    ? 'curl'
    : 'Other';

  return { deviceType, osName, browserName };
}

export function cleanIpAddress(raw: string | undefined | null): string {
  if (!raw) return '127.0.0.1';
  const first = raw.split(',')[0]?.trim() ?? '';
  const stripped = first.startsWith('::ffff:') ? first.slice(7) : first;
  if (!stripped || stripped.length > 64) return 'unknown';
  // Allow IPv4, IPv6, and localhost chars only
  return /^[0-9a-fA-F:.]+$/.test(stripped) ? stripped : 'unknown';
}

export function isPrivateOrLoopbackIp(ip: string): boolean {
  const addr = cleanIpAddress(ip).toLowerCase();
  if (addr === '::1' || addr === '127.0.0.1' || addr.startsWith('127.')) return true;
  if (addr.startsWith('10.') || addr.startsWith('192.168.')) return true;
  if (/^172\.(1[6-9]|2\d|3[0-1])\./.test(addr)) return true;
  if (addr.startsWith('fc') || addr.startsWith('fd') || addr.startsWith('fe80:')) return true;
  return false;
}

export function resolveHonestCountryCode(
  headers: Record<string, string | string[] | undefined>,
  ipAddr: string
): string {
  const candidates = [
    headers['cf-ipcountry'],
    headers['x-geoip-country'],
    headers['x-country-code'],
  ];
  for (const val of candidates) {
    const raw = Array.isArray(val) ? val[0] : val;
    if (typeof raw !== 'string') continue;
    const code = normalizeIsoCountry(raw);
    if (code && code !== 'XX' && code !== 'T1' && code !== 'ZZ') {
      return code;
    }
  }
  return isPrivateOrLoopbackIp(ipAddr) ? 'LOCAL' : 'XX';
}

export function sortPagesByOrder<T extends { id: string }>(
  pages: T[],
  pageOrder: string[]
): T[] {
  if (!Array.isArray(pageOrder) || pageOrder.length === 0) return pages;
  const rank = new Map<string, number>();
  pageOrder.forEach((id, idx) => {
    if (!rank.has(id)) rank.set(id, idx);
  });
  return [...pages].sort((a, b) => {
    const ra = rank.has(a.id) ? rank.get(a.id)! : Number.MAX_SAFE_INTEGER;
    const rb = rank.has(b.id) ? rank.get(b.id)! : Number.MAX_SAFE_INTEGER;
    if (ra !== rb) return ra - rb;
    return 0;
  });
}

export function resolveStartPage<T extends { id: string }>(
  visiblePages: T[],
  startPageId: string | null | undefined
): T | undefined {
  if (visiblePages.length === 0) return undefined;
  if (startPageId) {
    const match = visiblePages.find((p) => p.id === startPageId);
    if (match) return match;
  }
  return visiblePages[0];
}

export type WikiLinkStatus = 'accessible' | 'restricted' | 'missing';

export function classifyWikiLink(
  slug: string,
  accessibleSlugs: Set<string>,
  allExistingSlugs: Set<string>
): WikiLinkStatus {
  if (accessibleSlugs.has(slug)) return 'accessible';
  if (allExistingSlugs.has(slug)) return 'restricted';
  return 'missing';
}

