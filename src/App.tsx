import { useEffect, useState } from 'react';
import { TopBar, type ViewId } from './components/TopBar';
import { PopupSimulatorView } from './components/PopupSimulatorView';
import { DetectionLabView } from './components/DetectionLabView';
import { SourceFilesView } from './components/SourceFilesView';
import { InstallLimitsView } from './components/InstallLimitsView';
import {
  allocateRuleId,
  analyzeRequestForExfiltration,
  getRegistrableDomain,
  planInactiveCookieCleanup,
  type BlocklistEntry,
  type CookieRecord,
  type FlaggedRequestEntry,
  type SimulatedTab,
} from './lib/cookieGuardCore';
import {
  DEMO_TABS,
  INITIAL_ACTIVITY_LOG,
  INITIAL_ALLOWLIST,
  INITIAL_BLOCKLIST,
  INITIAL_COOKIES,
} from './lib/demoState';
import { buildExtensionZipBlob, triggerDownload } from './lib/extensionBundle';

const STORAGE_KEY = 'cookie-guard-workbench-v1';

interface PersistedState {
  openTabs: SimulatedTab[];
  activeTabId: number | null;
  cookies: CookieRecord[];
  allowlist: string[];
  blocklist: BlocklistEntry[];
  activityLog: FlaggedRequestEntry[];
}

function loadInitialState(): PersistedState {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (raw) {
      const parsed = JSON.parse(raw) as Partial<PersistedState>;
      if (
        Array.isArray(parsed.openTabs) &&
        Array.isArray(parsed.cookies) &&
        Array.isArray(parsed.allowlist) &&
        Array.isArray(parsed.blocklist) &&
        Array.isArray(parsed.activityLog)
      ) {
        return {
          openTabs: parsed.openTabs,
          activeTabId: typeof parsed.activeTabId === 'number' ? parsed.activeTabId : null,
          cookies: parsed.cookies,
          allowlist: parsed.allowlist,
          blocklist: parsed.blocklist,
          activityLog: parsed.activityLog,
        };
      }
    }
  } catch {
    // Ignore storage read errors and fall back to demo seed state.
  }

  return {
    openTabs: DEMO_TABS,
    activeTabId: DEMO_TABS[0].id,
    cookies: INITIAL_COOKIES,
    allowlist: INITIAL_ALLOWLIST,
    blocklist: INITIAL_BLOCKLIST,
    activityLog: INITIAL_ACTIVITY_LOG,
  };
}

export default function App() {
  const [activeView, setActiveView] = useState<ViewId>('simulator');
  const [state, setState] = useState<PersistedState>(loadInitialState);
  const [feedback, setFeedback] = useState('');
  const [isZipping, setIsZipping] = useState(false);

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(state));
    } catch {
      // Ignore quota errors in restricted browser contexts.
    }
  }, [state]);

  const activeTab = state.openTabs.find((t) => t.id === state.activeTabId) ?? state.openTabs[0] ?? null;

  const handleDownloadZip = async () => {
    setIsZipping(true);
    try {
      const blob = await buildExtensionZipBlob();
      triggerDownload(blob, 'cookie-guard-mv3.zip');
      setFeedback('Exported cookie-guard-mv3.zip with all 8 extension deliverables.');
    } catch (err) {
      setFeedback(`Could not export ZIP: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setIsZipping(false);
    }
  };

  const handleToggleAllowlist = (rawDomain: string) => {
    const domain = getRegistrableDomain(rawDomain);
    if (!domain) return;
    setState((prev) => {
      const exists = prev.allowlist.includes(domain);
      const nextAllowlist = exists
        ? prev.allowlist.filter((d) => d !== domain)
        : [...prev.allowlist, domain].sort();
      setFeedback(
        exists
          ? `${domain} removed from allowlist.`
          : `${domain} added to allowlist (preserved on cleanup).`
      );
      return { ...prev, allowlist: nextAllowlist };
    });
  };

  const handleCleanNow = () => {
    setState((prev) => {
      const plan = planInactiveCookieCleanup(prev.cookies, prev.openTabs, prev.allowlist);
      const remaining = [...plan.keptOpenTab, ...plan.keptAllowlist];
      setFeedback(
        `Removed ${plan.toRemove.length} inactive cookie(s). Kept ${plan.keptOpenTab.length} open-tab and ${plan.keptAllowlist.length} allowlisted.`
      );
      return { ...prev, cookies: remaining };
    });
  };

  const handleCloseTab = (tabId: number) => {
    setState((prev) => {
      const target = prev.openTabs.find((t) => t.id === tabId);
      const nextTabs = prev.openTabs.filter((t) => t.id !== tabId);
      const nextActive =
        prev.activeTabId === tabId ? (nextTabs[0]?.id ?? null) : prev.activeTabId;
      const plan = planInactiveCookieCleanup(prev.cookies, nextTabs, prev.allowlist);
      const remaining = [...plan.keptOpenTab, ...plan.keptAllowlist];
      setFeedback(
        `Closed ${target?.site ?? 'tab'}: auto-cleaned ${plan.toRemove.length} inactive cookie(s), kept ${plan.keptAllowlist.length} allowlisted.`
      );
      return {
        ...prev,
        openTabs: nextTabs,
        activeTabId: nextActive,
        cookies: remaining,
      };
    });
  };

  const handleBlockDomain = (rawDomain: string, reason: string) => {
    const domain = getRegistrableDomain(rawDomain);
    if (!domain) return;
    setState((prev) => {
      if (prev.blocklist.some((b) => b.domain === domain)) {
        setFeedback(`${domain} is already blocked.`);
        return prev;
      }
      const ruleId = allocateRuleId(prev.blocklist);
      const entry: BlocklistEntry = {
        domain,
        ruleId,
        blockedAt: Date.now(),
        reason,
      };
      setFeedback(`Added declarativeNetRequest rule #${ruleId} blocking ||${domain}^.`);
      return {
        ...prev,
        blocklist: [entry, ...prev.blocklist],
      };
    });
  };

  const handleUnblockDomain = (domain: string) => {
    setState((prev) => {
      const nextBlocklist = prev.blocklist.filter((b) => b.domain !== domain);
      setFeedback(`Removed declarativeNetRequest block rule for ${domain}.`);
      return { ...prev, blocklist: nextBlocklist };
    });
  };

  const handleClearLog = () => {
    setState((prev) => ({ ...prev, activityLog: [] }));
    setFeedback('Cleared flagged request log.');
  };

  const handleSimulateInsecureCookie = () => {
    if (!activeTab) return;
    const cookie: CookieRecord = {
      id: `sim-${Date.now()}`,
      name: `trk_${Math.floor(100 + Math.random() * 899)}`,
      domain: `.${activeTab.site}`,
      path: '/',
      secure: false,
      httpOnly: false,
      sameSite: 'unspecified',
      session: true,
    };
    setState((prev) => ({ ...prev, cookies: [cookie, ...prev.cookies] }));
    setFeedback(
      `onChanged audited ${cookie.name} on ${activeTab.site}: missing Secure, HttpOnly, SameSite.`
    );
  };

  const runSimulatedRequest = (requestUrl: string, resourceType: string, label: string) => {
    if (!activeTab) return;
    const result = analyzeRequestForExfiltration(requestUrl, activeTab.url, resourceType);
    if (!result.flagged) {
      setFeedback(`${label}: not flagged (${result.reason})`);
      return;
    }

    const entry: FlaggedRequestEntry = {
      id: `req-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      timestamp: Date.now(),
      requestUrl,
      destHost: result.destHost,
      destSite: result.destSite,
      sourceHost: result.sourceHost,
      sourceSite: result.sourceSite,
      resourceType,
      matchedParams: result.matchedParams,
      note: 'Heuristic match — verify before blocking; may be a legitimate analytics or CDN token.',
    };
    setState((prev) => ({
      ...prev,
      activityLog: [entry, ...prev.activityLog].slice(0, 60),
    }));
    setFeedback(
      `Flagged ${resourceType} to ${result.destHost} (${result.matchedParams.map((p) => p.param).join(', ')}).`
    );
  };

  const handleSimulateBeaconLeak = () => {
    const token = Array.from({ length: 32 }, (_, i) =>
      ((i * 7 + Date.now()) % 16).toString(16)
    ).join('');
    runSimulatedRequest(
      `https://beacon.sketchy-metrics.example/p.gif?cid=${token}`,
      'image',
      'Hex image beacon'
    );
  };

  const handleSimulateFetchLeak = () => {
    runSimulatedRequest(
      'https://ingest.third-party-sync.example/v1/ev?tok=c2Vzc2lvbl90b2tlbl9sZWFrX2RlbW9fOTg3NjU0MzIx',
      'xmlhttprequest',
      'Base64 fetch leak'
    );
  };

  const handleSimulateBenignAsset = () => {
    runSimulatedRequest(
      'https://cdn.static-assets.example/theme.css?v=24',
      'stylesheet',
      'Benign CDN asset'
    );
  };

  const handleResetDemo = () => {
    const reset: PersistedState = {
      openTabs: DEMO_TABS,
      activeTabId: DEMO_TABS[0].id,
      cookies: INITIAL_COOKIES,
      allowlist: INITIAL_ALLOWLIST,
      blocklist: INITIAL_BLOCKLIST,
      activityLog: INITIAL_ACTIVITY_LOG,
    };
    setState(reset);
    setFeedback('Reset simulator to default demo tabs, cookies, and rules.');
  };

  return (
    <div className="flex min-h-screen flex-col bg-slate-50 text-slate-900">
      <TopBar
        activeView={activeView}
        onSelectView={setActiveView}
        onDownloadZip={handleDownloadZip}
        isZipping={isZipping}
      />

      <main className="mx-auto w-full max-w-7xl flex-1 px-4 py-8 sm:px-6 lg:px-8">
        {activeView === 'simulator' && (
          <PopupSimulatorView
            openTabs={state.openTabs}
            activeTabId={state.activeTabId}
            cookies={state.cookies}
            allowlist={state.allowlist}
            blocklist={state.blocklist}
            activityLog={state.activityLog}
            feedback={feedback}
            onSelectTab={(id) => setState((prev) => ({ ...prev, activeTabId: id }))}
            onCloseTab={handleCloseTab}
            onToggleAllowlist={handleToggleAllowlist}
            onCleanNow={handleCleanNow}
            onBlockDomain={handleBlockDomain}
            onUnblockDomain={handleUnblockDomain}
            onClearLog={handleClearLog}
            onSimulateInsecureCookie={handleSimulateInsecureCookie}
            onSimulateBeaconLeak={handleSimulateBeaconLeak}
            onSimulateFetchLeak={handleSimulateFetchLeak}
            onSimulateBenignAsset={handleSimulateBenignAsset}
            onResetDemo={handleResetDemo}
            onGoToInstall={() => setActiveView('install')}
          />
        )}

        {activeView === 'lab' && <DetectionLabView />}
        {activeView === 'files' && <SourceFilesView />}
        {activeView === 'install' && <InstallLimitsView />}
      </main>

      <footer className="border-t border-slate-200 bg-white">
        <div className="mx-auto flex max-w-7xl flex-col gap-2 px-4 py-5 text-xs text-slate-500 sm:flex-row sm:items-center sm:justify-between sm:px-6 lg:px-8">
          <span>Cookie Guard · Manifest V3 Chrome &amp; Edge Extension Workbench</span>
          <span>Local-only simulation mirroring chrome.storage.local</span>
        </div>
      </footer>
    </div>
  );
}
