import {
  type DeviceType,
  type EdgeAction,
  type EdgeSecuritySettings,
  type VisitorEntry,
  parseDeviceFromUserAgent,
} from './edgeSecurity';
import { getAuthHeaders } from './wikiApiClient';

export interface MonitorClientInfo {
  ipAddr: string;
  countryCode: string;
  deviceType: DeviceType;
  osName: string;
  browserName: string;
  userAgent: string;
  acceptLanguage: string;
  isBanned: boolean;
  banReason: string | null;
  serverTimeUtc: string;
}

export interface MonitorMetrics {
  liveRps: number;
  activeTrackedIps: number;
  totalLogged: number;
  activeTempBans: number;
}

export interface MonitorSnapshot {
  visitors: VisitorEntry[];
  bannedIps: string[];
  tempBans: Record<string, { untilMs: number; reason: string }>;
  settings: EdgeSecuritySettings;
  metrics: MonitorMetrics;
  serverTimeUtc: string;
  source: 'server' | 'fallback';
}

export interface ProbeResponse {
  ok: boolean;
  verdict: {
    allowed: boolean;
    statusCode: number;
    edgeAction: EdgeAction;
    ruleId: string | null;
    reason: string;
  };
  entry?: VisitorEntry;
}

export async function fetchMonitorClientInfo(): Promise<MonitorClientInfo> {
  try {
    const res = await fetch('/api/monitor/client-info', {
      cache: 'no-store',
      credentials: 'same-origin',
      headers: getAuthHeaders(),
    });
    if (res.ok) {
      return (await res.json()) as MonitorClientInfo;
    }
  } catch {
    // Fallback to honest browser metadata if monitor endpoint is unreachable
  }
  const ua = typeof navigator !== 'undefined' ? navigator.userAgent : 'Unknown';
  const parsed = parseDeviceFromUserAgent(ua);
  return {
    ipAddr: 'local-browser',
    countryCode: 'LOCAL',
    ...parsed,
    userAgent: ua,
    acceptLanguage: typeof navigator !== 'undefined' ? navigator.language : '',
    isBanned: false,
    banReason: null,
    serverTimeUtc: new Date().toISOString(),
  };
}

export async function fetchMonitorSnapshot(): Promise<MonitorSnapshot | null> {
  try {
    const res = await fetch('/api/monitor/visitors', {
      cache: 'no-store',
      credentials: 'same-origin',
      headers: getAuthHeaders(),
    });
    if (!res.ok) return null;
    const data = (await res.json()) as Omit<MonitorSnapshot, 'source'>;
    return { ...data, source: 'server' };
  } catch {
    return null;
  }
}

export async function reportMonitorHit(
  path: string,
  method: 'GET' | 'POST' | 'PATCH' | 'DELETE' = 'GET'
): Promise<{ ok: boolean; entry?: VisitorEntry; allowed?: boolean }> {
  try {
    const res = await fetch('/api/monitor/hit', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', ...getAuthHeaders() },
      body: JSON.stringify({ path, method }),
    });
    const data = (await res.json()) as { allowed?: boolean; entry?: VisitorEntry };
    return { ok: true, allowed: data.allowed, entry: data.entry };
  } catch {
    return { ok: false };
  }
}

export async function syncMonitorSettings(
  patch: Partial<EdgeSecuritySettings>
): Promise<boolean> {
  try {
    const res = await fetch('/api/monitor/settings', {
      method: 'PATCH',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', ...getAuthHeaders() },
      body: JSON.stringify(patch),
    });
    return res.ok;
  } catch {
    return false;
  }
}

export async function toggleServerIpBan(
  ip: string,
  action: 'toggle' | 'ban' | 'unban' = 'toggle'
): Promise<{
  ok: boolean;
  bannedIps?: string[];
  tempBans?: Record<string, { untilMs: number; reason: string }>;
}> {
  try {
    const res = await fetch('/api/monitor/ban', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', ...getAuthHeaders() },
      body: JSON.stringify({ ip, action }),
    });
    if (!res.ok) return { ok: false };
    const data = (await res.json()) as {
      ok: boolean;
      bannedIps: string[];
      tempBans: Record<string, { untilMs: number; reason: string }>;
    };
    return data;
  } catch {
    return { ok: false };
  }
}

export async function clearServerVisitors(): Promise<boolean> {
  try {
    const res = await fetch('/api/monitor/clear', {
      method: 'POST',
      credentials: 'same-origin',
      headers: getAuthHeaders(),
    });
    return res.ok;
  } catch {
    return false;
  }
}

export async function runServerEdgeProbe(params: {
  kind: 'waf' | 'ddos' | 'geoip';
  path?: string;
  userAgent?: string;
  countryCode?: string;
}): Promise<ProbeResponse | null> {
  try {
    const res = await fetch('/api/monitor/probe', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', ...getAuthHeaders() },
      body: JSON.stringify(params),
    });
    if (!res.ok) return null;
    return (await res.json()) as ProbeResponse;
  } catch {
    return null;
  }
}
