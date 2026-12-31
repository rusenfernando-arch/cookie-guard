import {
  AlertTriangle,
  CheckCircle2,
  RotateCcw,
  ShieldBan,
  Trash2,
  X,
} from 'lucide-react';
import {
  auditCookie,
  buildDynamicBlockRule,
  isDomainMatch,
  type BlocklistEntry,
  type CookieRecord,
  type FlaggedRequestEntry,
  type SimulatedTab,
} from '../lib/cookieGuardCore';

interface PopupSimulatorViewProps {
  openTabs: SimulatedTab[];
  activeTabId: number | null;
  cookies: CookieRecord[];
  allowlist: string[];
  blocklist: BlocklistEntry[];
  activityLog: FlaggedRequestEntry[];
  feedback: string;
  onSelectTab: (tabId: number) => void;
  onCloseTab: (tabId: number) => void;
  onToggleAllowlist: (domain: string) => void;
  onCleanNow: () => void;
  onBlockDomain: (domain: string, reason: string) => void;
  onUnblockDomain: (domain: string) => void;
  onClearLog: () => void;
  onSimulateInsecureCookie: () => void;
  onSimulateBeaconLeak: () => void;
  onSimulateFetchLeak: () => void;
  onSimulateBenignAsset: () => void;
  onResetDemo: () => void;
  onGoToInstall: () => void;
}

function formatTimeAgo(timestamp: number): string {
  const diffSec = Math.max(0, Math.floor((Date.now() - timestamp) / 1000));
  if (diffSec < 60) return `${diffSec}s ago`;
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  return `${Math.floor(diffMin / 60)}h ago`;
}

export function PopupSimulatorView({
  openTabs,
  activeTabId,
  cookies,
  allowlist,
  blocklist,
  activityLog,
  feedback,
  onSelectTab,
  onCloseTab,
  onToggleAllowlist,
  onCleanNow,
  onBlockDomain,
  onUnblockDomain,
  onClearLog,
  onSimulateInsecureCookie,
  onSimulateBeaconLeak,
  onSimulateFetchLeak,
  onSimulateBenignAsset,
  onResetDemo,
  onGoToInstall,
}: PopupSimulatorViewProps) {
  const activeTab = openTabs.find((tab) => tab.id === activeTabId) ?? openTabs[0] ?? null;
  const activeSite = activeTab?.site ?? '';
  const isAllowlisted = activeSite ? allowlist.includes(activeSite) : false;

  const allAudited = cookies.map(auditCookie);
  const flaggedTotal = allAudited.filter((c) => c.severity !== 'pass').length;

  const siteCookies = activeSite
    ? allAudited
        .filter((c) => isDomainMatch(c.normalizedDomain, activeSite))
        .sort((a, b) => {
          const rank = { high: 0, medium: 1, pass: 2 };
          return rank[a.severity] - rank[b.severity];
        })
    : [];

  const siteFlaggedCount = siteCookies.filter((c) => c.severity !== 'pass').length;
  const blockedDomainSet = new Set(blocklist.map((b) => b.domain));

  return (
    <div className="space-y-8">
      {/* Intro & overview strip */}
      <div className="flex flex-col gap-4 border-b border-slate-200 pb-6 lg:flex-row lg:items-end lg:justify-between">
        <div className="max-w-2xl">
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 sm:text-3xl">
            Interactive extension popup &amp; rule inspector
          </h1>
          <p className="mt-2 text-sm leading-relaxed text-slate-600 sm:text-base">
            Test Cookie Guard&apos;s Manifest V3 workflows before loading it unpacked in Chrome or Edge.
            Every action below runs the same audit, heuristic detection, and tab-aware cleanup logic shipped in{' '}
            <code className="font-mono text-xs text-slate-800">background.js</code>.
          </p>
        </div>

        <div className="flex items-center gap-3 shrink-0">
          <button
            type="button"
            onClick={onResetDemo}
            className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-md border border-slate-300 bg-white px-3.5 py-2 text-sm font-medium text-slate-700 transition-colors hover:bg-slate-50"
          >
            <RotateCcw className="h-4 w-4" aria-hidden="true" />
            <span>Reset demo state</span>
          </button>
        </div>
      </div>

      {/* Real session counts strip — zero hallucinated scores */}
      <div className="grid grid-cols-2 gap-px overflow-hidden rounded-lg border border-slate-200 bg-slate-200 sm:grid-cols-4">
        <div className="bg-white px-5 py-4">
          <div className="text-xs font-medium text-slate-500">Cookies stored</div>
          <div className="mt-1 font-mono text-2xl font-semibold tabular-nums text-slate-900">
            {cookies.length}
          </div>
          <div className="mt-0.5 text-xs text-slate-500 tabular-nums">
            {flaggedTotal} missing flags
          </div>
        </div>
        <div className="bg-white px-5 py-4">
          <div className="text-xs font-medium text-slate-500">Flagged requests</div>
          <div className="mt-1 font-mono text-2xl font-semibold tabular-nums text-slate-900">
            {activityLog.length}
          </div>
          <div className="mt-0.5 text-xs text-slate-500">Heuristic URL matches</div>
        </div>
        <div className="bg-white px-5 py-4">
          <div className="text-xs font-medium text-slate-500">Blocked domains</div>
          <div className="mt-1 font-mono text-2xl font-semibold tabular-nums text-slate-900">
            {blocklist.length}
          </div>
          <div className="mt-0.5 text-xs text-slate-500">Active DNR rules</div>
        </div>
        <div className="bg-white px-5 py-4">
          <div className="text-xs font-medium text-slate-500">Allowlisted sites</div>
          <div className="mt-1 font-mono text-2xl font-semibold tabular-nums text-slate-900">
            {allowlist.length}
          </div>
          <div className="mt-0.5 text-xs text-slate-500">Protected on cleanup</div>
        </div>
      </div>

      {/* Main split workspace: left = authentic 390px MV3 popup, right = simulator & DNR rules */}
      <div className="grid items-start gap-8 lg:grid-cols-[400px_1fr]">
        {/* LEFT COLUMN: Realistic Chrome/Edge MV3 Popup Frame */}
        <section
          aria-label="Simulated Chrome extension popup"
          className="overflow-hidden rounded-lg border border-slate-300 bg-white shadow-sm"
        >
          {/* Popup Header */}
          <div className="flex items-center justify-between border-b border-slate-200 bg-white px-4 py-3">
            <div className="flex items-center gap-2.5">
              <img
                src="/extension/icons/icon48.png"
                alt="Cookie Guard icon"
                className="h-5 w-5 rounded"
                referrerPolicy="no-referrer"
              />
              <span className="font-display text-sm font-bold text-slate-900">Cookie Guard</span>
            </div>
            <button
              type="button"
              onClick={onCleanNow}
              className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-md bg-teal-700 px-3 py-1.5 text-xs font-semibold text-white transition-colors hover:bg-teal-800"
            >
              <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Clean now</span>
            </button>
          </div>

          {/* Current Tab Site & Allowlist Toggle */}
          <div className="flex items-center justify-between gap-3 border-b border-slate-200 bg-slate-50 px-4 py-3">
            <div className="min-w-0">
              <div className="text-[11px] font-medium text-slate-500">Current tab site</div>
              <div className="truncate font-mono text-xs font-semibold text-slate-900">
                {activeSite || 'No active web tab'}
              </div>
            </div>
            <button
              type="button"
              disabled={!activeSite}
              onClick={() => activeSite && onToggleAllowlist(activeSite)}
              className={`shrink-0 whitespace-nowrap rounded-md border px-3 py-1.5 text-xs font-semibold transition-colors disabled:opacity-50 ${
                isAllowlisted
                  ? 'border-emerald-300 bg-emerald-50 text-emerald-800 hover:bg-emerald-100'
                  : 'border-slate-300 bg-white text-slate-700 hover:bg-slate-100'
              }`}
            >
              {isAllowlisted ? 'Allowlisted' : 'Add to allowlist'}
            </button>
          </div>

          {/* Inline Action Feedback */}
          {feedback && (
            <div
              role="status"
              aria-live="polite"
              className="border-b border-slate-200 bg-slate-50 px-4 py-2 text-xs text-slate-700"
            >
              {feedback}
            </div>
          )}

          {/* Current Site Cookies */}
          <div className="border-b border-slate-200 px-4 py-3.5">
            <div className="mb-2.5 flex items-baseline justify-between gap-2">
              <h2 className="text-xs font-bold text-slate-900">Site cookies &amp; flag audit</h2>
              <span className="font-mono text-[11px] text-slate-500 tabular-nums">
                {siteCookies.length} total · {siteFlaggedCount} flagged
              </span>
            </div>

            {siteCookies.length === 0 ? (
              <div className="py-5 text-center text-xs text-slate-500">
                {activeSite
                  ? `No cookies currently stored for ${activeSite}.`
                  : 'Open a simulated tab to inspect its cookies.'}
              </div>
            ) : (
              <ul className="divide-y divide-slate-100">
                {siteCookies.map((cookie) => (
                  <li key={cookie.id} className="py-2.5 first:pt-0 last:pb-0">
                    <div className="flex items-center justify-between gap-2">
                      <span className="truncate font-mono text-xs font-medium text-slate-900">
                        {cookie.name}
                      </span>
                      {cookie.severity === 'high' ? (
                        <span className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap text-[11px] font-semibold text-red-700">
                          <AlertTriangle className="h-3 w-3" aria-hidden="true" />
                          <span>High risk</span>
                        </span>
                      ) : cookie.severity === 'medium' ? (
                        <span className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap text-[11px] font-semibold text-amber-700">
                          <AlertTriangle className="h-3 w-3" aria-hidden="true" />
                          <span>Missing flag</span>
                        </span>
                      ) : (
                        <span className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap text-[11px] font-semibold text-emerald-700">
                          <CheckCircle2 className="h-3 w-3" aria-hidden="true" />
                          <span>Protected</span>
                        </span>
                      )}
                    </div>
                    <div className="mt-0.5 text-[11px] text-slate-600">
                      {cookie.missing.length > 0
                        ? `Missing: ${cookie.missing.join(', ')}`
                        : 'Secure · HttpOnly · SameSite set'}
                      {cookie.warnings.length > 0 ? ` · ${cookie.warnings.join('; ')}` : ''}
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </div>

          {/* Flagged Cross-Site Requests Log */}
          <div className="px-4 py-3.5">
            <div className="mb-2.5 flex items-center justify-between gap-2">
              <h2 className="text-xs font-bold text-slate-900">Flagged cross-site requests</h2>
              {activityLog.length > 0 && (
                <button
                  type="button"
                  onClick={onClearLog}
                  className="text-xs font-medium text-slate-600 hover:text-slate-900"
                >
                  Clear log
                </button>
              )}
            </div>

            {activityLog.length === 0 ? (
              <div className="py-5 text-center text-xs text-slate-500">
                No suspicious cross-site URL tokens logged yet.
              </div>
            ) : (
              <ul className="max-h-64 divide-y divide-slate-100 overflow-y-auto pr-1">
                {activityLog.map((entry) => {
                  const isBlocked =
                    blockedDomainSet.has(entry.destSite) || blockedDomainSet.has(entry.destHost);
                  return (
                    <li key={entry.id} className="py-2.5 first:pt-0 last:pb-0">
                      <div className="flex items-center justify-between gap-2">
                        <span
                          className="truncate font-mono text-xs font-medium text-slate-900"
                          title={entry.requestUrl}
                        >
                          {entry.destHost}
                        </span>
                        {isBlocked ? (
                          <span className="shrink-0 whitespace-nowrap text-[11px] font-semibold text-slate-500">
                            Blocked
                          </span>
                        ) : (
                          <button
                            type="button"
                            onClick={() =>
                              onBlockDomain(
                                entry.destSite,
                                `Flagged ${entry.resourceType} token from ${entry.sourceSite}`
                              )
                            }
                            className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded border border-red-200 bg-red-50 px-2 py-1 text-[11px] font-semibold text-red-700 transition-colors hover:bg-red-100"
                          >
                            <ShieldBan className="h-3 w-3" aria-hidden="true" />
                            <span>Block domain</span>
                          </button>
                        )}
                      </div>
                      <div className="mt-1 text-[11px] leading-snug text-slate-600">
                        {entry.sourceSite} &rarr; {entry.resourceType}
                        {' · '}
                        {entry.matchedParams
                          .map((p) => `${p.param} (${p.kind}, ${p.length} chars)`)
                          .join(', ')}
                        {' · '}
                        <span className="tabular-nums">{formatTimeAgo(entry.timestamp)}</span>
                      </div>
                    </li>
                  );
                })}
              </ul>
            )}
          </div>

          <div className="border-t border-slate-200 bg-slate-50 px-4 py-2.5 text-[11px] leading-snug text-slate-500">
            Local-only state. Flags are reported only (cannot be patched retroactively).
          </div>
        </section>

        {/* RIGHT COLUMN: Browser Tab Controls, Event Triggers, DNR Rule Table */}
        <div className="min-w-0 space-y-6">
          {/* Open Browser Tabs Strip */}
          <div className="rounded-lg border border-slate-200 bg-white p-5">
            <div className="flex flex-col gap-1 sm:flex-row sm:items-baseline sm:justify-between">
              <h2 className="text-sm font-bold text-slate-900">Open browser tabs</h2>
              <span className="text-xs text-slate-500">
                Closing a tab triggers <code className="font-mono">tabs.onRemoved</code> cleanup
              </span>
            </div>

            {openTabs.length === 0 ? (
              <div className="mt-4 rounded-md bg-slate-50 px-4 py-5 text-center text-sm text-slate-600">
                All tabs are closed. Click Reset demo state to reopen sample tabs.
              </div>
            ) : (
              <div className="mt-3 flex flex-wrap gap-2">
                {openTabs.map((tab) => {
                  const isActive = activeTab?.id === tab.id;
                  return (
                    <div
                      key={tab.id}
                      className={`inline-flex items-center rounded-md border text-xs transition-colors ${
                        isActive
                          ? 'border-teal-700 bg-teal-50 text-teal-900'
                          : 'border-slate-200 bg-slate-50 text-slate-700'
                      }`}
                    >
                      <button
                        type="button"
                        onClick={() => onSelectTab(tab.id)}
                        className="whitespace-nowrap px-3 py-2 font-mono font-medium"
                      >
                        {tab.site}
                      </button>
                      <button
                        type="button"
                        aria-label={`Close tab ${tab.site}`}
                        onClick={() => onCloseTab(tab.id)}
                        className="border-l border-slate-200 px-2 py-2 text-slate-500 transition-colors hover:text-red-700"
                      >
                        <X className="h-3.5 w-3.5" aria-hidden="true" />
                      </button>
                    </div>
                  );
                })}
              </div>
            )}

            <div className="mt-5 border-t border-slate-100 pt-4">
              <div className="mb-2.5 text-xs font-semibold text-slate-700">
                Simulate browser events
              </div>
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  disabled={!activeTab}
                  onClick={onSimulateInsecureCookie}
                  className="whitespace-nowrap rounded-md border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-800 transition-colors hover:bg-slate-50 disabled:opacity-50"
                >
                  Set insecure cookie
                </button>
                <button
                  type="button"
                  disabled={!activeTab}
                  onClick={onSimulateBeaconLeak}
                  className="whitespace-nowrap rounded-md border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-800 transition-colors hover:bg-slate-50 disabled:opacity-50"
                >
                  Trigger hex image beacon
                </button>
                <button
                  type="button"
                  disabled={!activeTab}
                  onClick={onSimulateFetchLeak}
                  className="whitespace-nowrap rounded-md border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-800 transition-colors hover:bg-slate-50 disabled:opacity-50"
                >
                  Trigger base64 fetch leak
                </button>
                <button
                  type="button"
                  disabled={!activeTab}
                  onClick={onSimulateBenignAsset}
                  className="whitespace-nowrap rounded-md border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-800 transition-colors hover:bg-slate-50 disabled:opacity-50"
                >
                  Request benign CDN asset
                </button>
              </div>
            </div>
          </div>

          {/* Active declarativeNetRequest Dynamic Rules Table */}
          <div className="rounded-lg border border-slate-200 bg-white">
            <div className="flex items-baseline justify-between gap-4 border-b border-slate-200 px-5 py-4">
              <div>
                <h2 className="text-sm font-bold text-slate-900">
                  Active declarativeNetRequest dynamic rules
                </h2>
                <p className="mt-0.5 text-xs text-slate-500">
                  Confirmed blocks enforced via <code className="font-mono">updateDynamicRules</code>
                </p>
              </div>
              <span className="shrink-0 font-mono text-xs text-slate-500 tabular-nums">
                {blocklist.length} {blocklist.length === 1 ? 'rule' : 'rules'}
              </span>
            </div>

            {blocklist.length === 0 ? (
              <div className="px-5 py-8 text-center text-sm text-slate-500">
                No domains are currently blocked. Click Block domain on any flagged request in the popup.
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-slate-200 bg-slate-50 text-slate-600">
                      <th className="px-5 py-2.5 font-semibold">Rule ID</th>
                      <th className="px-4 py-2.5 font-semibold">URL filter</th>
                      <th className="px-4 py-2.5 font-semibold">Reason</th>
                      <th className="px-5 py-2.5 text-right font-semibold">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {blocklist.map((entry) => {
                      const rule = buildDynamicBlockRule(entry.domain, entry.ruleId);
                      return (
                        <tr key={entry.domain} className="hover:bg-slate-50/70">
                          <td className="px-5 py-3 font-mono tabular-nums text-slate-700">
                            {rule.id}
                          </td>
                          <td className="px-4 py-3 font-mono font-medium text-slate-900">
                            {rule.condition.urlFilter}
                          </td>
                          <td className="px-4 py-3 text-slate-600">{entry.reason}</td>
                          <td className="px-5 py-3 text-right">
                            <button
                              type="button"
                              onClick={() => onUnblockDomain(entry.domain)}
                              className="whitespace-nowrap font-medium text-slate-700 underline decoration-slate-300 underline-offset-2 hover:text-slate-900"
                            >
                              Remove rule
                            </button>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          {/* Honest Limits Summary (clean flat hairline box, no thick left border) */}
          <div className="rounded-lg border border-slate-200 bg-white p-5">
            <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
              <div className="space-y-2 text-sm text-slate-700">
                <h2 className="text-sm font-bold text-slate-900">What Cookie Guard cannot do</h2>
                <p className="text-xs leading-relaxed text-slate-600">
                  Cookie Guard cannot retroactively add <code className="font-mono">Secure</code> or{' '}
                  <code className="font-mono">HttpOnly</code> to cookies — those attributes are set server-side via{' '}
                  <code className="font-mono">Set-Cookie</code>. Its exfiltration detector inspects URL query strings only,
                  so it misses POST-body and WebSocket leaks and can false-positive on long CDN or analytics tokens.
                </p>
              </div>
              <button
                type="button"
                onClick={onGoToInstall}
                className="shrink-0 whitespace-nowrap text-xs font-semibold text-teal-700 hover:text-teal-900"
              >
                Read full limits &rarr;
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
