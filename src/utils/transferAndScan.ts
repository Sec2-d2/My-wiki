/**
 * Malware/threat scanner and portable article transfer package helpers.
 * Transfer is strictly blocked whenever any threat or secret leak is detected.
 *
 * Production note: in the Rust backend (`wiki-rs/src/security/malware.rs`),
 * this deterministic scanner runs together with an optional ClamAV (`clamd`) socket scan
 * before persisting, exporting, or importing any article bundle.
 */

import {
  GOST_HASH_ALGORITHM_ID,
  GOST_PQ_PROFILE_LABEL,
  streebog512HexSync,
} from './gostCrypto';

export type ScanSeverity = 'critical' | 'high' | 'medium';

export interface MalwareFinding {
  code: string;
  severity: ScanSeverity;
  title: string;
  evidence: string;
}

export interface MalwareScanReport {
  clean: boolean;
  scannedAt: string;
  engine: string;
  bytesScanned: number;
  findings: MalwareFinding[];
}

export interface TransferPackage {
  format: 'oplot-wiki-transfer-v1';
  exportedAt: string;
  hashAlgorithm: typeof GOST_HASH_ALGORITHM_ID;
  pqProfile: string;
  contentDigest: string;
  packageDigest: string;
  scanReport: MalwareScanReport;
  article: {
    slug: string;
    title: string;
    section: string;
    visibility: 'public' | 'internal' | 'restricted';
    tags: string[];
    bodyMd: string;
    version: number;
    author: string;
  };
}

const EICAR_MARKER =
  'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';

interface SignatureRule {
  code: string;
  severity: ScanSeverity;
  title: string;
  pattern: RegExp;
}

const CONTENT_RULES: SignatureRule[] = [
  {
    code: 'XSS_SCRIPT_TAG',
    severity: 'critical',
    title: 'Обнаружен исполняемый тег <script>',
    pattern: /<\s*script\b[^>]*>/i,
  },
  {
    code: 'XSS_EVENT_HANDLER',
    severity: 'high',
    title: 'Обнаружен встроенный обработчик JS-события (on*=)',
    pattern: /<\s*[a-z][^>]*\bon(?:error|load|click|mouseover|focus|animationstart)\s*=/i,
  },
  {
    code: 'XSS_DANGEROUS_URI',
    severity: 'high',
    title: 'Обнаружена опасная схема URI (javascript: / data:text/html)',
    pattern: /\b(?:javascript|vbscript)\s*:|data\s*:\s*text\/html/i,
  },
  {
    code: 'ACTIVE_EMBED',
    severity: 'high',
    title: 'Обнаружен активный встраиваемый объект (iframe/object/embed)',
    pattern: /<\s*(?:iframe|object|embed|applet)\b/i,
  },
  {
    code: 'SVG_ACTIVE_PAYLOAD',
    severity: 'high',
    title: 'Обнаружен потенциально опасный встроенный SVG с активным кодом',
    pattern: /<\s*svg\b[\s\S]{0,240}(?:onload|onerror|<\s*script|<\s*foreignObject)/i,
  },
  {
    code: 'CMD_DOWNLOAD_CRADLE',
    severity: 'critical',
    title: 'Обнаружена сигнатура удалённой загрузки и запуска скрипта (curl/wget | sh)',
    pattern: /\b(?:curl|wget)\b[^\n|]{0,120}\|\s*(?:sh|bash|zsh|pwsh|powershell)\b/i,
  },
  {
    code: 'POWERSHELL_ENCODED',
    severity: 'critical',
    title: 'Обнаружен обфусцированный вызов PowerShell / Invoke-Expression',
    pattern: /\b(?:Invoke-Expression|IEX\s*\(|powershell\s+-enc(?:odedcommand)?)\b/i,
  },
  {
    code: 'DYNAMIC_CODE_EXEC',
    severity: 'high',
    title: 'Обнаружен опасный динамический вызов eval/Function',
    pattern: /\b(?:eval\s*\(\s*(?:atob|decodeURI|Buffer)|new\s+Function\s*\()/i,
  },
  {
    code: 'PATH_TRAVERSAL',
    severity: 'high',
    title: 'Обнаружен паттерн обхода директорий (path traversal)',
    pattern: /(?:\.\.[/\\]){2,}|%2e%2e%2f/i,
  },
  {
    code: 'SQL_INJECTION_DESTRUCTIVE',
    severity: 'high',
    title: 'Обнаружена деструктивная SQL-команда в теле/заголовке',
    pattern: /;\s*(?:DROP\s+TABLE|TRUNCATE\s+TABLE|DELETE\s+FROM\s+\w+\s*;)/i,
  },
  {
    code: 'SECRET_PRIVATE_KEY',
    severity: 'critical',
    title: 'Обнаружен закрытый криптографический ключ (PEM Private Key)',
    pattern: /-----BEGIN\s+(?:RSA|EC|OPENSSH|DSA|PGP|ENCRYPTED)?\s*PRIVATE KEY-----/i,
  },
  {
    code: 'SECRET_TOKEN_LEAK',
    severity: 'medium',
    title: 'Обнаружен вероятный токен доступа (AWS/GitHub/API key)',
    pattern: /\b(?:AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{30,}|xox[baprs]-[A-Za-z0-9-]{20,})\b/,
  },
];

// Trojan Source BiDi / invisible control characters
const BIDI_TROJAN_REGEX = /[\u202A-\u202E\u2066-\u2069]/;
const ZERO_WIDTH_REGEX = /[\u200B-\u200F\uFEFF]/;

function clipEvidence(raw: string): string {
  return raw.replace(/[\r\n\t]+/g, ' ').trim().slice(0, 72);
}

/**
 * Runs deterministic multi-stage security & malware checks on article fields and optional binary header.
 */
export function scanContentForMalware(input: {
  title: string;
  slug: string;
  bodyMd: string;
  tags?: string[];
  rawBytes?: Uint8Array;
}): MalwareScanReport {
  const findings: MalwareFinding[] = [];
  const combined = `${input.title}\n${input.slug}\n${(input.tags ?? []).join(' ')}\n${input.bodyMd}`;

  if (combined.includes(EICAR_MARKER)) {
    findings.push({
      code: 'MALWARE_EICAR',
      severity: 'critical',
      title: 'Обнаружена антивирусная тестовая сигнатура EICAR',
      evidence: 'EICAR-STANDARD-ANTIVIRUS-TEST-FILE',
    });
  }

  for (const rule of CONTENT_RULES) {
    const match = combined.match(rule.pattern);
    if (match) {
      findings.push({
        code: rule.code,
        severity: rule.severity,
        title: rule.title,
        evidence: clipEvidence(match[0]),
      });
    }
  }

  if (BIDI_TROJAN_REGEX.test(combined)) {
    findings.push({
      code: 'TROJAN_SOURCE_BIDI',
      severity: 'critical',
      title: 'Обнаружены управляющие BiDi-символы (атака Trojan Source)',
      evidence: 'Unicode U+202A..U+202E / U+2066..U+2069',
    });
  }

  if (ZERO_WIDTH_REGEX.test(input.title) || ZERO_WIDTH_REGEX.test(input.slug)) {
    findings.push({
      code: 'HOMOGLYPH_ZERO_WIDTH',
      severity: 'medium',
      title: 'Обнаружены невидимые символы нулевой ширины в заголовке или slug',
      evidence: 'Unicode U+200B..U+200F / U+FEFF',
    });
  }

  if (input.rawBytes && input.rawBytes.length >= 4) {
    const b = input.rawBytes;
    const isMz = b[0] === 0x4d && b[1] === 0x5a;
    const isElf = b[0] === 0x7f && b[1] === 0x45 && b[2] === 0x4c && b[3] === 0x46;
    const isMachO =
      (b[0] === 0xfe && b[1] === 0xed && b[2] === 0xfa && (b[3] === 0xce || b[3] === 0xcf)) ||
      (b[0] === 0xcf && b[1] === 0xfa && b[2] === 0xed && b[3] === 0xfe);
    if (isMz || isElf || isMachO) {
      findings.push({
        code: 'BINARY_EXECUTABLE_MAGIC',
        severity: 'critical',
        title: 'Обнаружена сигнатура исполняемого файла (PE/ELF/Mach-O)',
        evidence: Array.from(b.slice(0, 4))
          .map((x) => x.toString(16).padStart(2, '0'))
          .join(' '),
      });
    }
  }

  return {
    clean: findings.length === 0,
    scannedAt: new Date().toISOString(),
    engine: 'oplot-malware-guard/2.0 (static+EICAR+TrojanSource)',
    bytesScanned: new TextEncoder().encode(combined).length + (input.rawBytes?.length ?? 0),
    findings,
  };
}

function canonicalPackagePayload(pkg: Omit<TransferPackage, 'packageDigest'>): string {
  return [
    pkg.format,
    pkg.exportedAt,
    pkg.hashAlgorithm,
    pkg.contentDigest,
    pkg.article.slug,
    pkg.article.title,
    pkg.article.section,
    pkg.article.visibility,
    pkg.article.version,
    pkg.article.tags.join(','),
    pkg.article.bodyMd,
  ].join('|');
}

/**
 * Builds a GOST Streebog-512 sealed transfer package.
 * Throws if the mandatory malware scan reports any threat.
 */
export function buildTransferPackage(article: TransferPackage['article']):
  | { ok: true; pkg: TransferPackage }
  | { ok: false; report: MalwareScanReport } {
  const report = scanContentForMalware({
    title: article.title,
    slug: article.slug,
    bodyMd: article.bodyMd,
    tags: article.tags,
  });

  if (!report.clean) {
    return { ok: false, report };
  }

  const contentDigest = streebog512HexSync(article.bodyMd);
  const partial: Omit<TransferPackage, 'packageDigest'> = {
    format: 'oplot-wiki-transfer-v1',
    exportedAt: new Date().toISOString(),
    hashAlgorithm: GOST_HASH_ALGORITHM_ID,
    pqProfile: GOST_PQ_PROFILE_LABEL,
    contentDigest,
    scanReport: report,
    article: { ...article, tags: [...article.tags] },
  };
  const packageDigest = streebog512HexSync(canonicalPackagePayload(partial));

  return {
    ok: true,
    pkg: {
      ...partial,
      packageDigest,
    },
  };
}

/**
 * Verifies an imported transfer package: JSON shape, GOST Streebog-512 integrity digests,
 * AND re-runs the full malware scan (zero trust towards incoming packages).
 */
export function verifyTransferPackage(rawJson: string):
  | { ok: true; pkg: TransferPackage; report: MalwareScanReport }
  | { ok: false; error: string; report?: MalwareScanReport } {
  let parsed: Partial<TransferPackage>;
  try {
    parsed = JSON.parse(rawJson) as Partial<TransferPackage>;
  } catch {
    return { ok: false, error: 'Некорректный JSON-пакет переноса.' };
  }

  if (
    parsed.format !== 'oplot-wiki-transfer-v1' ||
    !parsed.article ||
    typeof parsed.article.slug !== 'string' ||
    typeof parsed.article.title !== 'string' ||
    typeof parsed.article.bodyMd !== 'string' ||
    typeof parsed.article.section !== 'string'
  ) {
    return { ok: false, error: 'Неверный формат или отсутствуют обязательные поля пакета.' };
  }

  if (parsed.hashAlgorithm !== GOST_HASH_ALGORITHM_ID) {
    return {
      ok: false,
      error: `Ожидался алгоритм целостности ${GOST_HASH_ALGORITHM_ID}.`,
    };
  }

  const recomputedContent = streebog512HexSync(parsed.article.bodyMd);
  if (recomputedContent !== parsed.contentDigest) {
    return {
      ok: false,
      error: 'Нарушена целостность содержимого: дайджест ГОСТ Стрибог-512 не совпадает.',
    };
  }

  const partial: Omit<TransferPackage, 'packageDigest'> = {
    format: parsed.format,
    exportedAt: String(parsed.exportedAt ?? ''),
    hashAlgorithm: parsed.hashAlgorithm,
    pqProfile: String(parsed.pqProfile ?? GOST_PQ_PROFILE_LABEL),
    contentDigest: parsed.contentDigest,
    scanReport: parsed.scanReport as MalwareScanReport,
    article: {
      slug: parsed.article.slug,
      title: parsed.article.title,
      section: parsed.article.section,
      visibility:
        parsed.article.visibility === 'public' || parsed.article.visibility === 'restricted'
          ? parsed.article.visibility
          : 'internal',
      tags: Array.isArray(parsed.article.tags) ? parsed.article.tags.map(String) : [],
      bodyMd: parsed.article.bodyMd,
      version: typeof parsed.article.version === 'number' ? parsed.article.version : 1,
      author: String(parsed.article.author ?? 'import'),
    },
  };
  const recomputedPkg = streebog512HexSync(canonicalPackagePayload(partial));
  if (recomputedPkg !== parsed.packageDigest) {
    return {
      ok: false,
      error: 'Нарушена целостность конверта: packageDigest ГОСТ Стрибог-512 не совпадает.',
    };
  }

  const report = scanContentForMalware({
    title: partial.article.title,
    slug: partial.article.slug,
    bodyMd: partial.article.bodyMd,
    tags: partial.article.tags,
  });
  if (!report.clean) {
    return {
      ok: false,
      error: `Импорт заблокирован: найдено угроз (${report.findings.length}).`,
      report,
    };
  }

  return {
    ok: true,
    pkg: { ...partial, scanReport: report, packageDigest: recomputedPkg },
    report,
  };
}
