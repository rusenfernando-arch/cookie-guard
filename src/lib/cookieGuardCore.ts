export type CookieSameSite = 'strict' | 'lax' | 'no_restriction' | 'unspecified';
export type CookieSeverity = 'high' | 'medium' | 'pass';

export interface CookieRecord {
  id: string;
  name: string;
  domain: string;
  path: string;
  secure: boolean;
  httpOnly: boolean;
  sameSite: CookieSameSite;
  session: boolean;
  expirationDate?: number | null;
}

export interface CookieAuditResult extends CookieRecord {
  normalizedDomain: string;
  registrableDomain: string;
  missing: Array<'Secure' | 'HttpOnly' | 'SameSite'>;
  warnings: string[];
  severity: CookieSeverity;
}

export interface MatchedToken {
  param: string;
  kind: 'hex' | 'base64-like';
  length: number;
  entropy: number;
  preview: string;
}

export interface ExfiltrationAnalysis {
  flagged: boolean;
  reason: string;
  destHost: string;
  destSite: string;
  sourceHost: string;
  sourceSite: string;
  crossSite: boolean;
  resourceType: string;
  matchedParams: MatchedToken[];
  allParams: Array<{ param: string; length: number; preview: string }>;
}

export interface FlaggedRequestEntry {
  id: string;
  timestamp: number;
  requestUrl: string;
  destHost: string;
  destSite: string;
  sourceHost: string;
  sourceSite: string;
  resourceType: string;
  matchedParams: MatchedToken[];
  note: string;
}

export interface BlocklistEntry {
  domain: string;
  ruleId: number;
  blockedAt: number;
  reason: string;
}

export interface DynamicRule {
  id: number;
  priority: number;
  action: { type: 'block' };
  condition: {
    urlFilter: string;
    resourceTypes: string[];
  };
}

export interface SimulatedTab {
  id: number;
  title: string;
  url: string;
  host: string;
  site: string;
}

export interface CleanupPlan {
  toRemove: CookieRecord[];
  keptOpenTab: CookieRecord[];
  keptAllowlist: CookieRecord[];
}

export const MIN_HEX_LENGTH = 24;
export const MIN_BASE64_LENGTH = 28;
export const MAX_DYNAMIC_RULES = 500;

const TWO_LEVEL_SUFFIXES = new Set([
  'co.uk', 'org.uk', 'gov.uk', 'ac.uk',
  'com.au', 'net.au', 'org.au',
  'co.nz', 'co.jp', 'co.in', 'com.br',
  'co.za', 'com.mx', 'com.sg', 'com.hk',
]);

export function normalizeHost(rawHost: string): string {
  if (!rawHost || typeof rawHost !== 'string') return '';
  return rawHost.trim().toLowerCase().replace(/^\.+/, '').replace(/\.+$/, '');
}

export function getHostFromUrl(rawUrl: string): string {
  if (!rawUrl || typeof rawUrl !== 'string') return '';
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return '';
    return normalizeHost(parsed.hostname);
  } catch {
    return '';
  }
}

export function getRegistrableDomain(rawHost: string): string {
  const host = normalizeHost(rawHost);
  if (!host) return '';
  if (host === 'localhost' || /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(':')) {
    return host;
  }
  const parts = host.split('.').filter(Boolean);
  if (parts.length <= 2) return host;
  const lastTwo = parts.slice(-2).join('.');
  if (TWO_LEVEL_SUFFIXES.has(lastTwo) && parts.length >= 3) {
    return parts.slice(-3).join('.');
  }
  return lastTwo;
}

export function isDomainMatch(candidateHost: string, ruleDomain: string): boolean {
  const host = normalizeHost(candidateHost);
  const target = normalizeHost(ruleDomain);
  if (!host || !target) return false;
  return host === target || host.endsWith(`.${target}`);
}

export function auditCookie(cookie: CookieRecord): CookieAuditResult {
  const missing: Array<'Secure' | 'HttpOnly' | 'SameSite'> = [];
  const warnings: string[] = [];

  if (!cookie.secure) missing.push('Secure');
  if (!cookie.httpOnly) missing.push('HttpOnly');

  const sameSite = (cookie.sameSite || 'unspecified').toLowerCase() as CookieSameSite;
  if (sameSite === 'unspecified') {
    missing.push('SameSite');
  } else if (sameSite === 'no_restriction' && !cookie.secure) {
    warnings.push('SameSite=None requires Secure');
  }

  let severity: CookieSeverity = 'pass';
  if (missing.includes('Secure') && missing.includes('HttpOnly')) {
    severity = 'high';
  } else if (missing.length > 0 || warnings.length > 0) {
    severity = 'medium';
  }

  const normalizedDomain = normalizeHost(cookie.domain);
  return {
    ...cookie,
    sameSite,
    normalizedDomain,
    registrableDomain: getRegistrableDomain(normalizedDomain),
    missing,
    warnings,
    severity,
  };
}

export function shannonEntropy(value: string): number {
  if (!value) return 0;
  const counts = new Map<string, number>();
  for (const ch of value) {
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / value.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

export function inspectTokenValue(rawValue: string): Omit<MatchedToken, 'param'> | null {
  if (!rawValue || typeof rawValue !== 'string') return null;

  let decoded = rawValue;
  try {
    decoded = decodeURIComponent(rawValue);
  } catch {
    decoded = rawValue;
  }

  const trimmed = decoded.trim();
  if (trimmed.length < MIN_HEX_LENGTH) return null;

  const isHex = /^[a-fA-F0-9]+$/.test(trimmed);
  if (isHex) {
    const entropy = shannonEntropy(trimmed);
    if (entropy >= 2.7) {
      return {
        kind: 'hex',
        length: trimmed.length,
        entropy: Number(entropy.toFixed(2)),
        preview: trimmed.length > 18 ? `${trimmed.slice(0, 10)}...${trimmed.slice(-6)}` : trimmed,
      };
    }
  }

  const isBase64Like =
    trimmed.length >= MIN_BASE64_LENGTH &&
    /^[A-Za-z0-9+/=_-]+$/.test(trimmed) &&
    /[A-Za-z]/.test(trimmed) &&
    /\d/.test(trimmed);

  if (isBase64Like) {
    const entropy = shannonEntropy(trimmed);
    if (entropy >= 3.4) {
      return {
        kind: 'base64-like',
        length: trimmed.length,
        entropy: Number(entropy.toFixed(2)),
        preview: trimmed.length > 18 ? `${trimmed.slice(0, 10)}...${trimmed.slice(-6)}` : trimmed,
      };
    }
  }

  return null;
}

export function analyzeRequestForExfiltration(
  requestUrl: string,
  initiatorUrl: string,
  resourceType: string
): ExfiltrationAnalysis {
  const destHost = getHostFromUrl(requestUrl);
  const sourceHost = getHostFromUrl(initiatorUrl);
  const destSite = getRegistrableDomain(destHost);
  const sourceSite = getRegistrableDomain(sourceHost);

  if (!destHost || !sourceHost) {
    return {
      flagged: false,
      reason: 'Both request URL and initiator URL must use http:// or https://.',
      destHost,
      destSite,
      sourceHost,
      sourceSite,
      crossSite: false,
      resourceType,
      matchedParams: [],
      allParams: [],
    };
  }

  let parsed: URL;
  try {
    parsed = new URL(requestUrl);
  } catch {
    return {
      flagged: false,
      reason: 'Request URL could not be parsed.',
      destHost,
      destSite,
      sourceHost,
      sourceSite,
      crossSite: false,
      resourceType,
      matchedParams: [],
      allParams: [],
    };
  }

  const allParams: Array<{ param: string; length: number; preview: string }> = [];
  const matchedParams: MatchedToken[] = [];

  for (const [param, value] of parsed.searchParams.entries()) {
    allParams.push({
      param,
      length: value.length,
      preview: value.length > 26 ? `${value.slice(0, 14)}...${value.slice(-8)}` : value,
    });
    const token = inspectTokenValue(value);
    if (token) {
      matchedParams.push({ param, ...token });
    }
  }

  const crossSite = Boolean(destSite && sourceSite && destSite !== sourceSite);

  if (!crossSite) {
    return {
      flagged: false,
      reason: `Same-site request (${sourceSite}); ignored by cross-site exfiltration detector.`,
      destHost,
      destSite,
      sourceHost,
      sourceSite,
      crossSite: false,
      resourceType,
      matchedParams,
      allParams,
    };
  }

  if (matchedParams.length === 0) {
    return {
      flagged: false,
      reason:
        allParams.length === 0
          ? 'Cross-site request contains no URL query parameters (note: POST-body or WebSocket leaks are not visible to this heuristic).'
          : 'No query parameter matched high-entropy hex (24+ chars) or base64-like (28+ chars) thresholds.',
      destHost,
      destSite,
      sourceHost,
      sourceSite,
      crossSite: true,
      resourceType,
      matchedParams: [],
      allParams,
    };
  }

  return {
    flagged: true,
    reason: `Cross-site ${resourceType} to ${destSite} carries ${matchedParams.length} high-entropy token parameter(s). Verify before blocking — may be a legitimate analytics or CDN token.`,
    destHost,
    destSite,
    sourceHost,
    sourceSite,
    crossSite: true,
    resourceType,
    matchedParams,
    allParams,
  };
}

export function allocateRuleId(blocklist: BlocklistEntry[]): number {
  const used = new Set(blocklist.map((entry) => entry.ruleId));
  let candidate = 1;
  while (used.has(candidate) && candidate <= MAX_DYNAMIC_RULES) {
    candidate += 1;
  }
  return candidate;
}

export function buildDynamicBlockRule(domain: string, ruleId: number): DynamicRule {
  return {
    id: ruleId,
    priority: 1,
    action: { type: 'block' },
    condition: {
      urlFilter: `||${normalizeHost(domain)}^`,
      resourceTypes: [
        'main_frame',
        'sub_frame',
        'stylesheet',
        'script',
        'image',
        'font',
        'object',
        'xmlhttprequest',
        'ping',
        'media',
        'websocket',
        'other',
      ],
    },
  };
}

export function planInactiveCookieCleanup(
  cookies: CookieRecord[],
  openTabs: SimulatedTab[],
  allowlist: string[]
): CleanupPlan {
  const openHosts = new Set(openTabs.map((tab) => normalizeHost(tab.host)));
  const openSites = new Set(openTabs.map((tab) => getRegistrableDomain(tab.host)));

  const toRemove: CookieRecord[] = [];
  const keptOpenTab: CookieRecord[] = [];
  const keptAllowlist: CookieRecord[] = [];

  for (const cookie of cookies) {
    const cookieHost = normalizeHost(cookie.domain);
    const cookieSite = getRegistrableDomain(cookieHost);
    if (!cookieHost || !cookieSite) continue;

    const isOpen =
      openSites.has(cookieSite) ||
      Array.from(openHosts).some((openHost) => isDomainMatch(openHost, cookieHost));

    if (isOpen) {
      keptOpenTab.push(cookie);
      continue;
    }

    const isAllowlisted = allowlist.some((allowed) => isDomainMatch(cookieHost, allowed));
    if (isAllowlisted) {
      keptAllowlist.push(cookie);
      continue;
    }

    toRemove.push(cookie);
  }

  return { toRemove, keptOpenTab, keptAllowlist };
}
