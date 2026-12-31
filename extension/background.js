/**
 * Cookie Guard — Manifest V3 Background Service Worker
 *
 * All state stays strictly inside chrome.storage.local; nothing leaves the browser.
 *
 * HONEST LIMITATIONS (read carefully):
 * 1. Cookie flags cannot be patched retroactively: Secure, HttpOnly, and SameSite
 *    are enforced by the origin server via the Set-Cookie HTTP header. An extension
 *    cannot safely or reliably add HttpOnly/Secure to cookies after they are set —
 *    Cookie Guard only audits and reports missing attributes.
 * 2. Heuristic exfiltration detection only inspects outgoing request URL query
 *    parameters via chrome.webRequest.onBeforeRequest (observation-only in MV3).
 *    It WILL miss POST-body payloads, custom HTTP header leaks, and WebSocket
 *    exfiltration, and it CAN false-positive on legitimate long analytics, CDN,
 *    cache-busting, or OAuth state/code tokens.
 * 3. Blocking is reactive: MV3 forbids blocking webRequest for remote hosts, so
 *    a flagged request is observed first and future requests to that domain are
 *    blocked via chrome.declarativeNetRequest.updateDynamicRules only after the
 *    user confirms a block.
 */

'use strict';

const STORAGE_KEYS = {
  ALLOWLIST: 'allowlist',
  BLOCKLIST: 'blocklist',
  FLAGGED_COOKIES: 'flaggedCookies',
  ACTIVITY_LOG: 'activityLog',
  CLEANUP_STATS: 'cleanupStats',
  NOTIFICATIONS_ENABLED: 'notificationsEnabled',
};

const MAX_LOG_ENTRIES = 60;
const MAX_FLAGGED_COOKIES = 300;
const MIN_HEX_LENGTH = 24;
const MIN_BASE64_LENGTH = 28;
const MAX_DYNAMIC_RULES = 500;

// Common two-label public suffixes for dependency-free registrable domain heuristic.
// Note: This is a lightweight subset, not the full Mozilla Public Suffix List.
const TWO_LEVEL_SUFFIXES = new Set([
  'co.uk', 'org.uk', 'gov.uk', 'ac.uk',
  'com.au', 'net.au', 'org.au',
  'co.nz', 'co.jp', 'co.in', 'com.br',
  'co.za', 'com.mx', 'com.sg', 'com.hk',
]);

const WATCHED_RESOURCE_TYPES = [
  'image',
  'xmlhttprequest',
  'ping',
  'beacon',
  'script',
  'sub_frame',
  'other',
];

const DEFAULT_STATE = {
  [STORAGE_KEYS.ALLOWLIST]: [],
  [STORAGE_KEYS.BLOCKLIST]: [], // Array<{ domain: string, ruleId: number, blockedAt: number, reason: string }>
  [STORAGE_KEYS.FLAGGED_COOKIES]: {}, // Keyed by `${domain}|${name}|${path}`
  [STORAGE_KEYS.ACTIVITY_LOG]: [], // Array<FlaggedRequestEntry>
  [STORAGE_KEYS.CLEANUP_STATS]: { lastRunAt: null, lastRemoved: 0, totalRemoved: 0 },
  [STORAGE_KEYS.NOTIFICATIONS_ENABLED]: true,
};

// Track open tab hostnames in memory while awake, always re-querying chrome.tabs.query
// before cleanup because MV3 service workers can sleep and lose memory between events.
let lastNotificationTime = 0;

/**
 * Normalize a cookie or URL hostname (lowercase, strip leading dot and trailing dot).
 */
function normalizeHost(rawHost) {
  if (!rawHost || typeof rawHost !== 'string') return '';
  return rawHost.trim().toLowerCase().replace(/^\.+/, '').replace(/\.+$/, '');
}

/**
 * Extract hostname from a full HTTP/HTTPS URL, returning empty string otherwise.
 */
function getHostFromUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== 'string') return '';
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return '';
    return normalizeHost(parsed.hostname);
  } catch {
    return '';
  }
}

/**
 * Lightweight eTLD+1 registrable domain extractor (no external PSL bundle).
 * Returns empty string for invalid hosts. Leaves IP addresses and localhost intact.
 */
function getRegistrableDomain(rawHost) {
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

/**
 * Check whether two hostnames match the same host or subdomain hierarchy.
 */
function isDomainMatch(candidateHost, ruleDomain) {
  const host = normalizeHost(candidateHost);
  const target = normalizeHost(ruleDomain);
  if (!host || !target) return false;
  return host === target || host.endsWith(`.${target}`);
}

/**
 * Audit a single Chrome cookie object for missing Secure, HttpOnly, or SameSite attributes.
 * Note: Cookie Guard cannot retroactively add these attributes; they are set server-side.
 */
function auditCookie(cookie) {
  const missing = [];
  const warnings = [];

  if (!cookie.secure) {
    missing.push('Secure');
  }
  if (!cookie.httpOnly) {
    missing.push('HttpOnly');
  }

  const sameSite = (cookie.sameSite || 'unspecified').toLowerCase();
  if (sameSite === 'unspecified' || sameSite === '') {
    missing.push('SameSite');
  } else if (sameSite === 'no_restriction' && !cookie.secure) {
    warnings.push('SameSite=None requires Secure');
  }

  let severity = 'pass';
  if (missing.includes('Secure') && missing.includes('HttpOnly')) {
    severity = 'high';
  } else if (missing.length > 0 || warnings.length > 0) {
    severity = 'medium';
  }

  return {
    key: `${normalizeHost(cookie.domain)}|${cookie.name}|${cookie.path || '/'}`,
    domain: normalizeHost(cookie.domain),
    name: cookie.name,
    path: cookie.path || '/',
    secure: Boolean(cookie.secure),
    httpOnly: Boolean(cookie.httpOnly),
    sameSite,
    session: Boolean(cookie.session),
    expirationDate: cookie.expirationDate || null,
    missing,
    warnings,
    severity,
    auditedAt: Date.now(),
  };
}

/**
 * Compute Shannon entropy (bits per character) to reduce false positives on repeated chars.
 */
function shannonEntropy(value) {
  if (!value) return 0;
  const counts = new Map();
  for (const ch of value) {
    counts.set(ch, (counts.get(ch) || 0) + 1);
  }
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / value.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

/**
 * Detect whether a query parameter value looks like a long hex or base64-like token.
 */
function inspectTokenValue(rawValue) {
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
  const isBase64Like =
    trimmed.length >= MIN_BASE64_LENGTH &&
    /^[A-Za-z0-9+/=_-]+$/.test(trimmed) &&
    /[A-Za-z]/.test(trimmed) &&
    /\d/.test(trimmed);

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

/**
 * Heuristic detector for outgoing cross-site URL token exfiltration.
 * Misses POST-body/header/WebSocket exfiltration and can false-positive on benign CDN/analytics IDs.
 */
function detectExfiltrationPattern(requestUrl, initiatorUrl, resourceType) {
  const destHost = getHostFromUrl(requestUrl);
  const sourceHost = getHostFromUrl(initiatorUrl);
  if (!destHost || !sourceHost) return null;

  const destSite = getRegistrableDomain(destHost);
  const sourceSite = getRegistrableDomain(sourceHost);
  if (!destSite || !sourceSite || destSite === sourceSite) {
    return null;
  }

  let parsed;
  try {
    parsed = new URL(requestUrl);
  } catch {
    return null;
  }

  const matchedParams = [];
  for (const [param, value] of parsed.searchParams.entries()) {
    const token = inspectTokenValue(value);
    if (token) {
      matchedParams.push({ param, ...token });
    }
  }

  if (matchedParams.length === 0) return null;

  return {
    id: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
    timestamp: Date.now(),
    requestUrl: requestUrl.slice(0, 240),
    destHost,
    destSite,
    sourceHost,
    sourceSite,
    resourceType: resourceType || 'other',
    matchedParams,
    note: 'Heuristic match — verify before blocking; may be a legitimate analytics or CDN token.',
  };
}

/**
 * Read extension state from chrome.storage.local with safe defaults.
 */
async function readState() {
  const stored = await chrome.storage.local.get(Object.keys(DEFAULT_STATE));
  return {
    allowlist: Array.isArray(stored.allowlist) ? stored.allowlist : [],
    blocklist: Array.isArray(stored.blocklist) ? stored.blocklist : [],
    flaggedCookies:
      stored.flaggedCookies && typeof stored.flaggedCookies === 'object'
        ? stored.flaggedCookies
        : {},
    activityLog: Array.isArray(stored.activityLog) ? stored.activityLog : [],
    cleanupStats: stored.cleanupStats || DEFAULT_STATE.cleanupStats,
    notificationsEnabled:
      typeof stored.notificationsEnabled === 'boolean' ? stored.notificationsEnabled : true,
  };
}

/**
 * Pick an unused positive integer rule ID for declarativeNetRequest.
 */
function allocateRuleId(blocklist) {
  const used = new Set(blocklist.map((entry) => entry.ruleId));
  let candidate = 1;
  while (used.has(candidate) && candidate <= MAX_DYNAMIC_RULES) {
    candidate += 1;
  }
  return candidate;
}

/**
 * Build a declarativeNetRequest dynamic block rule for a domain.
 */
function buildBlockRule(domain, ruleId) {
  return {
    id: ruleId,
    priority: 1,
    action: { type: 'block' },
    condition: {
      urlFilter: `||${domain}^`,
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

/**
 * Reconcile chrome.declarativeNetRequest dynamic rules with stored blocklist.
 */
async function syncDynamicRules(blocklist) {
  const existing = await chrome.declarativeNetRequest.getDynamicRules();
  const removeRuleIds = existing.map((rule) => rule.id);
  const addRules = blocklist.map((entry) => buildBlockRule(entry.domain, entry.ruleId));
  await chrome.declarativeNetRequest.updateDynamicRules({
    removeRuleIds,
    addRules,
  });
}

/**
 * Block a domain outright via declarativeNetRequest dynamic rules and persist locally.
 */
async function blockDomain(rawDomain, reason = 'Flagged outgoing request') {
  const domain = getRegistrableDomain(rawDomain) || normalizeHost(rawDomain);
  if (!domain) {
    return { ok: false, error: 'Invalid domain.' };
  }

  const state = await readState();
  const alreadyBlocked = state.blocklist.some((item) => item.domain === domain);
  if (alreadyBlocked) {
    return { ok: true, domain, alreadyBlocked: true, blocklist: state.blocklist };
  }
  if (state.blocklist.length >= MAX_DYNAMIC_RULES) {
    return { ok: false, error: `Dynamic rule limit (${MAX_DYNAMIC_RULES}) reached.` };
  }

  const ruleId = allocateRuleId(state.blocklist);
  const entry = {
    domain,
    ruleId,
    blockedAt: Date.now(),
    reason,
  };
  const nextBlocklist = [entry, ...state.blocklist];

  await chrome.declarativeNetRequest.updateDynamicRules({
    removeRuleIds: [ruleId],
    addRules: [buildBlockRule(domain, ruleId)],
  });

  await chrome.storage.local.set({ [STORAGE_KEYS.BLOCKLIST]: nextBlocklist });
  return { ok: true, domain, ruleId, blocklist: nextBlocklist };
}

/**
 * Remove a domain block and its declarativeNetRequest dynamic rule.
 */
async function unblockDomain(rawDomain) {
  const domain = normalizeHost(rawDomain);
  const state = await readState();
  const target = state.blocklist.find((item) => item.domain === domain);
  if (!target) {
    return { ok: true, blocklist: state.blocklist };
  }

  const nextBlocklist = state.blocklist.filter((item) => item.domain !== domain);
  await chrome.declarativeNetRequest.updateDynamicRules({
    removeRuleIds: [target.ruleId],
  });
  await chrome.storage.local.set({ [STORAGE_KEYS.BLOCKLIST]: nextBlocklist });
  return { ok: true, blocklist: nextBlocklist };
}

/**
 * Toggle allowlist status for a registrable site domain.
 */
async function toggleAllowlist(rawDomain) {
  const domain = getRegistrableDomain(rawDomain) || normalizeHost(rawDomain);
  if (!domain) return { ok: false, error: 'Invalid domain.' };

  const state = await readState();
  const exists = state.allowlist.includes(domain);
  const nextAllowlist = exists
    ? state.allowlist.filter((d) => d !== domain)
    : [...state.allowlist, domain].sort();

  await chrome.storage.local.set({ [STORAGE_KEYS.ALLOWLIST]: nextAllowlist });
  return { ok: true, domain, allowlisted: !exists, allowlist: nextAllowlist };
}

/**
 * Gather registrable domains and exact hosts currently open in any browser tab.
 */
async function getOpenTabDomains() {
  const tabs = await chrome.tabs.query({});
  const hosts = new Set();
  const sites = new Set();
  for (const tab of tabs) {
    const host = getHostFromUrl(tab.url || tab.pendingUrl || '');
    if (host) {
      hosts.add(host);
      sites.add(getRegistrableDomain(host));
    }
  }
  return { hosts, sites };
}

/**
 * Build the exact cookie removal URL required by chrome.cookies.remove.
 */
function buildCookieRemovalUrl(cookie) {
  const host = normalizeHost(cookie.domain);
  const scheme = cookie.secure ? 'https://' : 'http://';
  const path = cookie.path && cookie.path.startsWith('/') ? cookie.path : '/';
  return `${scheme}${host}${path}`;
}

/**
 * Remove cookies for inactive domains (not open in any tab and not allowlisted).
 * If targetDomain is specified (e.g. from tabs.onRemoved), only inspect that site's cookies.
 */
async function cleanupInactiveCookies(targetDomain = null) {
  const state = await readState();
  const { hosts: openHosts, sites: openSites } = await getOpenTabDomains();
  const allCookies = await chrome.cookies.getAll({});
  const targetSite = targetDomain ? getRegistrableDomain(targetDomain) : null;

  let removedCount = 0;
  let skippedOpen = 0;
  let skippedAllowlist = 0;
  const nextFlagged = { ...state.flaggedCookies };

  for (const cookie of allCookies) {
    const cookieHost = normalizeHost(cookie.domain);
    const cookieSite = getRegistrableDomain(cookieHost);
    if (!cookieHost || !cookieSite) continue;

    if (targetSite && cookieSite !== targetSite) continue;

    const isOpen =
      openSites.has(cookieSite) ||
      Array.from(openHosts).some((openHost) => isDomainMatch(openHost, cookieHost));
    if (isOpen) {
      skippedOpen += 1;
      continue;
    }

    const isAllowlisted = state.allowlist.some((allowed) => isDomainMatch(cookieHost, allowed));
    if (isAllowlisted) {
      skippedAllowlist += 1;
      continue;
    }

    try {
      const result = await chrome.cookies.remove({
        url: buildCookieRemovalUrl(cookie),
        name: cookie.name,
        storeId: cookie.storeId,
      });
      if (result) {
        removedCount += 1;
        const key = `${cookieHost}|${cookie.name}|${cookie.path || '/'}`;
        delete nextFlagged[key];
      }
    } catch {
      // Ignore transient cookie store errors for restricted schemes.
    }
  }

  const stats = {
    lastRunAt: Date.now(),
    lastRemoved: removedCount,
    totalRemoved: (state.cleanupStats?.totalRemoved || 0) + removedCount,
  };

  await chrome.storage.local.set({
    [STORAGE_KEYS.FLAGGED_COOKIES]: nextFlagged,
    [STORAGE_KEYS.CLEANUP_STATS]: stats,
  });

  return { ok: true, removedCount, skippedOpen, skippedAllowlist, cleanupStats: stats };
}

/**
 * Show a rate-limited desktop notification for a newly flagged exfiltration pattern.
 */
function notifySuspiciousRequest(entry) {
  const now = Date.now();
  if (now - lastNotificationTime < 15000) return;
  lastNotificationTime = now;

  chrome.notifications.create({
    type: 'basic',
    iconUrl: 'icons/icon128.png',
    title: 'Cookie Guard: Flagged cross-site request',
    message: `${entry.sourceSite} -> ${entry.destHost} (${entry.matchedParams.map((p) => p.param).join(', ')})`,
    priority: 1,
  });
}

// ---------------------------------------------------------------------------
// Extension Lifecycle & Event Listeners
// ---------------------------------------------------------------------------

chrome.runtime.onInstalled.addListener(async () => {
  const state = await readState();
  await chrome.storage.local.set(state);
  await syncDynamicRules(state.blocklist);
});

chrome.runtime.onStartup.addListener(async () => {
  const state = await readState();
  await syncDynamicRules(state.blocklist);
});

// Audit every cookie as it is set or updated.
chrome.cookies.onChanged.addListener(async ({ cookie, removed }) => {
  if (!cookie) return;
  const host = normalizeHost(cookie.domain);
  const key = `${host}|${cookie.name}|${cookie.path || '/'}`;

  const state = await readState();
  const nextFlagged = { ...state.flaggedCookies };

  if (removed) {
    if (key in nextFlagged) {
      delete nextFlagged[key];
      await chrome.storage.local.set({ [STORAGE_KEYS.FLAGGED_COOKIES]: nextFlagged });
    }
    return;
  }

  const audit = auditCookie(cookie);
  if (audit.severity === 'pass') {
    if (key in nextFlagged) {
      delete nextFlagged[key];
      await chrome.storage.local.set({ [STORAGE_KEYS.FLAGGED_COOKIES]: nextFlagged });
    }
    return;
  }

  nextFlagged[key] = audit;

  // Keep storage bounded in case user visits thousands of sites.
  const keys = Object.keys(nextFlagged);
  if (keys.length > MAX_FLAGGED_COOKIES) {
    const sorted = keys.sort((a, b) => nextFlagged[a].auditedAt - nextFlagged[b].auditedAt);
    for (let i = 0; i < keys.length - MAX_FLAGGED_COOKIES; i += 1) {
      delete nextFlagged[sorted[i]];
    }
  }

  await chrome.storage.local.set({ [STORAGE_KEYS.FLAGGED_COOKIES]: nextFlagged });
});

// Observe outgoing cross-site requests for heuristic URL token exfiltration.
// NOTE: Observation-only — MV3 does not allow blocking webRequest for remote hosts.
chrome.webRequest.onBeforeRequest.addListener(
  async (details) => {
    if (!details.url || !details.initiator) return;
    if (details.tabId < 0) return;

    const hit = detectExfiltrationPattern(details.url, details.initiator, details.type);
    if (!hit) return;

    const state = await readState();
    const isBlocked = state.blocklist.some((item) => isDomainMatch(hit.destHost, item.domain));
    const entry = { ...hit, blocked: isBlocked };

    // Deduplicate identical URL hits within 3 seconds.
    const isDuplicate = state.activityLog.some(
      (item) => item.requestUrl === entry.requestUrl && entry.timestamp - item.timestamp < 3000
    );
    if (isDuplicate) return;

    const nextLog = [entry, ...state.activityLog].slice(0, MAX_LOG_ENTRIES);
    await chrome.storage.local.set({ [STORAGE_KEYS.ACTIVITY_LOG]: nextLog });

    if (!isBlocked && state.notificationsEnabled) {
      notifySuspiciousRequest(entry);
    }
  },
  { urls: ['<all_urls>'], types: WATCHED_RESOURCE_TYPES }
);

// Auto-clean cookies when a tab closes, only if no other open tab needs that domain
// and the domain is not on the user-managed allowlist.
chrome.tabs.onRemoved.addListener(async () => {
  await cleanupInactiveCookies(null);
});

// Handle popup commands.
chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  (async () => {
    switch (message?.type) {
      case 'GET_DASHBOARD_STATE': {
        const state = await readState();
        const [activeTab] = await chrome.tabs.query({ active: true, currentWindow: true });
        const activeHost = getHostFromUrl(activeTab?.url || '');
        const activeSite = getRegistrableDomain(activeHost);
        const siteCookiesRaw = activeHost
          ? await chrome.cookies.getAll({ domain: activeSite || activeHost })
          : [];
        const siteCookies = siteCookiesRaw
          .map(auditCookie)
          .sort((a, b) => {
            const rank = { high: 0, medium: 1, pass: 2 };
            return rank[a.severity] - rank[b.severity];
          });

        sendResponse({
          ok: true,
          activeHost,
          activeSite,
          isAllowlisted: activeSite ? state.allowlist.includes(activeSite) : false,
          siteCookies,
          allowlist: state.allowlist,
          blocklist: state.blocklist,
          activityLog: state.activityLog,
          cleanupStats: state.cleanupStats,
          notificationsEnabled: state.notificationsEnabled,
          flaggedCookieTotal: Object.keys(state.flaggedCookies).length,
        });
        break;
      }
      case 'TOGGLE_ALLOWLIST':
        sendResponse(await toggleAllowlist(message.domain));
        break;
      case 'BLOCK_DOMAIN':
        sendResponse(await blockDomain(message.domain, message.reason));
        break;
      case 'UNBLOCK_DOMAIN':
        sendResponse(await unblockDomain(message.domain));
        break;
      case 'CLEAN_NOW':
        sendResponse(await cleanupInactiveCookies(null));
        break;
      case 'CLEAR_LOG':
        await chrome.storage.local.set({ [STORAGE_KEYS.ACTIVITY_LOG]: [] });
        sendResponse({ ok: true });
        break;
      case 'TOGGLE_NOTIFICATIONS': {
        const state = await readState();
        const nextVal = !state.notificationsEnabled;
        await chrome.storage.local.set({ [STORAGE_KEYS.NOTIFICATIONS_ENABLED]: nextVal });
        sendResponse({ ok: true, notificationsEnabled: nextVal });
        break;
      }
      default:
        sendResponse({ ok: false, error: 'Unknown message type.' });
    }
  })().catch((err) => {
    sendResponse({ ok: false, error: String(err?.message || err) });
  });

  // Keep message channel open for async response.
  return true;
});
