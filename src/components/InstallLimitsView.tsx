const PERMISSIONS = [
  {
    name: 'cookies',
    reason: 'Audit attributes on chrome.cookies.onChanged and remove inactive non-allowlisted cookies.',
  },
  {
    name: 'storage',
    reason: 'Store allowlist, blocklist, flagged cookies, and activity log strictly in chrome.storage.local.',
  },
  {
    name: 'tabs',
    reason: 'Identify the active tab site and verify no other open tab needs a domain before cleanup.',
  },
  {
    name: 'webRequest',
    reason: 'Observe outgoing cross-site requests (observation-only in MV3) for URL token heuristics.',
  },
  {
    name: 'declarativeNetRequest',
    reason: 'Enforce user-confirmed domain blocks using persistent dynamic rules.',
  },
  {
    name: 'notifications',
    reason: 'Show a rate-limited desktop alert when a suspicious cross-site URL token is logged.',
  },
  {
    name: '<all_urls>',
    reason: 'Host permission required to audit cookies and inspect cross-site requests on visited sites.',
  },
];

const LIMITATIONS = [
  {
    title: '01. Cookie flags cannot be patched retroactively',
    body: 'Secure, HttpOnly, and SameSite attributes are controlled server-side via the Set-Cookie HTTP response header. Cookie Guard cannot safely inject HttpOnly or Secure onto an existing cookie — it can only detect and report their absence.',
  },
  {
    title: '02. Heuristic URL pattern matching has blind spots and false positives',
    body: 'The detector inspects outgoing URL query parameters only. It will miss POST-body payloads, custom HTTP header leaks, and WebSocket exfiltration. It can also false-positive on legitimate long analytics IDs, CDN cache hashes, signed asset URLs, or OAuth state/code tokens.',
  },
  {
    title: '03. Reactive blocking under Manifest V3',
    body: 'MV3 forbids blocking webRequest listeners for remote hosts, so onBeforeRequest runs in observation-only mode. The initial flagged request is already sent before you see it; clicking Block domain adds a declarativeNetRequest dynamic rule that blocks future requests to that domain.',
  },
  {
    title: '04. Simplified public suffix matching',
    body: 'To stay dependency-free with no external database, registrable domain extraction uses a lightweight subset of two-label suffixes (such as .co.uk and .com.au) rather than the full Mozilla Public Suffix List.',
  },
];

export function InstallLimitsView() {
  return (
    <div className="space-y-8">
      <div className="border-b border-slate-200 pb-6">
        <h1 className="text-2xl font-bold tracking-tight text-slate-900 sm:text-3xl">
          Install &amp; honest limitations
        </h1>
        <p className="mt-2 max-w-2xl text-sm leading-relaxed text-slate-600 sm:text-base">
          Load Cookie Guard unpacked in Chrome or Microsoft Edge in under a minute, and review what
          Manifest V3 can and cannot guarantee defensively.
        </p>
      </div>

      {/* Install Steps */}
      <section className="rounded-lg border border-slate-200 bg-white p-6">
        <h2 className="text-base font-bold text-slate-900">Load unpacked in Chrome or Edge</h2>
        <ol className="mt-4 divide-y divide-slate-100 text-sm text-slate-700">
          <li className="flex gap-4 py-3 first:pt-0">
            <span className="font-mono text-xs font-semibold text-teal-700 tabular-nums">1.</span>
            <span>
              Click <strong>Download ZIP</strong> and extract <code className="font-mono text-xs">cookie-guard-mv3.zip</code> to a local folder so{' '}
              <code className="font-mono text-xs">manifest.json</code> sits directly inside that folder.
            </span>
          </li>
          <li className="flex gap-4 py-3">
            <span className="font-mono text-xs font-semibold text-teal-700 tabular-nums">2.</span>
            <span>
              Open <code className="font-mono text-xs">chrome://extensions</code> in Chrome or{' '}
              <code className="font-mono text-xs">edge://extensions</code> in Microsoft Edge.
            </span>
          </li>
          <li className="flex gap-4 py-3">
            <span className="font-mono text-xs font-semibold text-teal-700 tabular-nums">3.</span>
            <span>
              Enable <strong>Developer mode</strong> (top-right toggle in Chrome; left sidebar in Edge).
            </span>
          </li>
          <li className="flex gap-4 py-3 last:pb-0">
            <span className="font-mono text-xs font-semibold text-teal-700 tabular-nums">4.</span>
            <span>
              Click <strong>Load unpacked</strong>, select the extracted folder, and pin{' '}
              <strong>Cookie Guard</strong> to your toolbar.
            </span>
          </li>
        </ol>
      </section>

      {/* Honest Limitations */}
      <section className="space-y-4">
        <h2 className="text-base font-bold text-slate-900">Explicit technical limitations</h2>
        <div className="grid gap-4 md:grid-cols-2">
          {LIMITATIONS.map((item) => (
            <div key={item.title} className="rounded-lg border border-slate-200 bg-white p-5">
              <h3 className="text-sm font-bold text-slate-900">{item.title}</h3>
              <p className="mt-2 text-xs leading-relaxed text-slate-600">{item.body}</p>
            </div>
          ))}
        </div>
      </section>

      {/* Permissions Rationale Table */}
      <section className="overflow-hidden rounded-lg border border-slate-200 bg-white">
        <div className="border-b border-slate-200 px-6 py-4">
          <h2 className="text-base font-bold text-slate-900">Permissions rationale</h2>
          <p className="mt-0.5 text-xs text-slate-500">
            All state stays inside <code className="font-mono">chrome.storage.local</code>; nothing is sent off-device.
          </p>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50 text-slate-600">
                <th className="px-6 py-3 font-semibold">Permission</th>
                <th className="px-6 py-3 font-semibold">Why Cookie Guard requests it</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {PERMISSIONS.map((perm) => (
                <tr key={perm.name}>
                  <td className="whitespace-nowrap px-6 py-3 font-mono font-medium text-slate-900">
                    {perm.name}
                  </td>
                  <td className="px-6 py-3 text-slate-600">{perm.reason}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
