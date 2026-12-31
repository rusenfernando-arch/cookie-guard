import { useState } from 'react';
import { AlertTriangle, CheckCircle2 } from 'lucide-react';
import {
  analyzeRequestForExfiltration,
  auditCookie,
  type CookieSameSite,
} from '../lib/cookieGuardCore';
import { LAB_PRESETS } from '../lib/demoState';

export function DetectionLabView() {
  const [initiatorUrl, setInitiatorUrl] = useState(LAB_PRESETS[0].initiator);
  const [requestUrl, setRequestUrl] = useState(LAB_PRESETS[0].requestUrl);
  const [resourceType, setResourceType] = useState(LAB_PRESETS[0].resourceType);

  const [cookieName, setCookieName] = useState('session_id');
  const [cookieDomain, setCookieDomain] = useState('.shop-demo.example');
  const [cookieSecure, setCookieSecure] = useState(false);
  const [cookieHttpOnly, setCookieHttpOnly] = useState(false);
  const [cookieSameSite, setCookieSameSite] = useState<CookieSameSite>('no_restriction');

  const analysis = analyzeRequestForExfiltration(requestUrl, initiatorUrl, resourceType);
  const cookieAudit = auditCookie({
    id: 'lab-cookie',
    name: cookieName || 'unnamed',
    domain: cookieDomain || 'example.com',
    path: '/',
    secure: cookieSecure,
    httpOnly: cookieHttpOnly,
    sameSite: cookieSameSite,
    session: true,
  });

  return (
    <div className="space-y-8">
      <div className="border-b border-slate-200 pb-6">
        <h1 className="text-2xl font-bold tracking-tight text-slate-900 sm:text-3xl">
          Detection Lab
        </h1>
        <p className="mt-2 max-w-2xl text-sm leading-relaxed text-slate-600 sm:text-base">
          Inspect how Cookie Guard&apos;s URL exfiltration heuristic and cookie attribute auditor evaluate
          arbitrary inputs, including known false positives and blind spots.
        </p>
      </div>

      {/* Part 1: URL Exfiltration Heuristic Tester */}
      <section className="rounded-lg border border-slate-200 bg-white p-6">
        <div className="space-y-3 border-b border-slate-100 pb-4">
          <div>
            <h2 className="text-base font-bold text-slate-900">
              1. Outgoing cross-site URL token heuristic
            </h2>
            <p className="mt-0.5 text-xs text-slate-500">
              Flags cross-site query parameters matching hex (24+ chars, entropy &ge; 2.7) or base64-like (28+ chars, entropy &ge; 3.4).
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            {LAB_PRESETS.map((preset) => (
              <button
                key={preset.id}
                type="button"
                onClick={() => {
                  setInitiatorUrl(preset.initiator);
                  setRequestUrl(preset.requestUrl);
                  setResourceType(preset.resourceType);
                }}
                className={`whitespace-nowrap rounded-md border px-3 py-1.5 text-xs font-medium transition-colors ${
                  requestUrl === preset.requestUrl && initiatorUrl === preset.initiator
                    ? 'border-teal-700 bg-teal-50 text-teal-900'
                    : 'border-slate-200 bg-slate-50 text-slate-700 hover:bg-slate-100'
                }`}
              >
                {preset.label}
              </button>
            ))}
          </div>
        </div>

        <div className="mt-5 grid gap-6 lg:grid-cols-[1.25fr_1fr]">
          <div className="space-y-4">
            <div>
              <label htmlFor="lab-initiator" className="block text-xs font-semibold text-slate-700">
                Initiator page URL
              </label>
              <input
                id="lab-initiator"
                type="url"
                value={initiatorUrl}
                onChange={(e) => setInitiatorUrl(e.target.value)}
                className="mt-1.5 w-full rounded-md border border-slate-300 px-3 py-2 font-mono text-xs text-slate-900 focus:border-teal-700 focus:outline-none"
              />
            </div>

            <div>
              <label htmlFor="lab-request-url" className="block text-xs font-semibold text-slate-700">
                Outgoing request URL
              </label>
              <textarea
                id="lab-request-url"
                rows={3}
                value={requestUrl}
                onChange={(e) => setRequestUrl(e.target.value)}
                className="mt-1.5 w-full rounded-md border border-slate-300 px-3 py-2 font-mono text-xs text-slate-900 focus:border-teal-700 focus:outline-none"
              />
            </div>

            <div>
              <label htmlFor="lab-resource-type" className="block text-xs font-semibold text-slate-700">
                Resource type
              </label>
              <select
                id="lab-resource-type"
                value={resourceType}
                onChange={(e) => setResourceType(e.target.value)}
                className="mt-1.5 rounded-md border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 focus:border-teal-700 focus:outline-none"
              >
                <option value="image">image</option>
                <option value="xmlhttprequest">xmlhttprequest</option>
                <option value="ping">ping</option>
                <option value="beacon">beacon</option>
                <option value="script">script</option>
                <option value="sub_frame">sub_frame</option>
              </select>
            </div>
          </div>

          {/* Live Analysis Result */}
          <div className="rounded-md bg-slate-50 p-5">
            <div className="flex items-center gap-2">
              {analysis.flagged ? (
                <>
                  <AlertTriangle className="h-4 w-4 text-red-700" aria-hidden="true" />
                  <span className="text-sm font-bold text-red-800">Flagged as potential leak</span>
                </>
              ) : (
                <>
                  <CheckCircle2 className="h-4 w-4 text-emerald-700" aria-hidden="true" />
                  <span className="text-sm font-bold text-emerald-800">Not flagged</span>
                </>
              )}
            </div>

            <p className="mt-2 text-xs leading-relaxed text-slate-700">{analysis.reason}</p>

            <dl className="mt-4 divide-y divide-slate-200 border-t border-slate-200 text-xs">
              <div className="flex justify-between gap-4 py-2">
                <dt className="text-slate-500">Initiator site</dt>
                <dd className="font-mono font-medium text-slate-900">
                  {analysis.sourceSite || 'Invalid'}
                </dd>
              </div>
              <div className="flex justify-between gap-4 py-2">
                <dt className="text-slate-500">Destination site</dt>
                <dd className="font-mono font-medium text-slate-900">
                  {analysis.destSite || 'Invalid'}
                </dd>
              </div>
              <div className="flex justify-between gap-4 py-2">
                <dt className="text-slate-500">Cross-site</dt>
                <dd className="font-medium text-slate-900">{analysis.crossSite ? 'Yes' : 'No'}</dd>
              </div>
              <div className="flex justify-between gap-4 py-2">
                <dt className="text-slate-500">Query params inspected</dt>
                <dd className="font-mono tabular-nums text-slate-900">{analysis.allParams.length}</dd>
              </div>
            </dl>

            {analysis.matchedParams.length > 0 && (
              <div className="mt-4 border-t border-slate-200 pt-3">
                <div className="mb-1.5 text-xs font-semibold text-slate-700">Matched tokens</div>
                <ul className="space-y-1.5">
                  {analysis.matchedParams.map((token) => (
                    <li key={`${token.param}-${token.length}`} className="text-xs text-slate-700">
                      <span className="font-mono font-semibold text-slate-900">{token.param}</span>
                      {' · '}
                      <span>{token.kind}</span>
                      {' · '}
                      <span className="font-mono tabular-nums">{token.length} chars</span>
                      {' · '}
                      <span className="font-mono tabular-nums">entropy {token.entropy}</span>
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        </div>
      </section>

      {/* Part 2: Cookie Flag Auditor */}
      <section className="rounded-lg border border-slate-200 bg-white p-6">
        <div className="border-b border-slate-100 pb-4">
          <h2 className="text-base font-bold text-slate-900">2. Cookie attribute auditor</h2>
          <p className="mt-0.5 text-xs text-slate-500">
            Toggle cookie attributes to see how <code className="font-mono">chrome.cookies.onChanged</code> classifies risk.
          </p>
        </div>

        <div className="mt-5 grid gap-6 lg:grid-cols-[1.25fr_1fr]">
          <div className="space-y-4">
            <div className="grid gap-4 sm:grid-cols-2">
              <div>
                <label htmlFor="lab-cookie-name" className="block text-xs font-semibold text-slate-700">
                  Cookie name
                </label>
                <input
                  id="lab-cookie-name"
                  type="text"
                  value={cookieName}
                  onChange={(e) => setCookieName(e.target.value)}
                  className="mt-1.5 w-full rounded-md border border-slate-300 px-3 py-2 font-mono text-xs text-slate-900 focus:border-teal-700 focus:outline-none"
                />
              </div>
              <div>
                <label htmlFor="lab-cookie-domain" className="block text-xs font-semibold text-slate-700">
                  Cookie domain
                </label>
                <input
                  id="lab-cookie-domain"
                  type="text"
                  value={cookieDomain}
                  onChange={(e) => setCookieDomain(e.target.value)}
                  className="mt-1.5 w-full rounded-md border border-slate-300 px-3 py-2 font-mono text-xs text-slate-900 focus:border-teal-700 focus:outline-none"
                />
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-6 pt-1">
              <label className="inline-flex cursor-pointer items-center gap-2 text-xs font-medium text-slate-800">
                <input
                  type="checkbox"
                  checked={cookieSecure}
                  onChange={(e) => setCookieSecure(e.target.checked)}
                  className="h-4 w-4 rounded border-slate-300 text-teal-700 focus:ring-teal-700"
                />
                <span>Secure</span>
              </label>

              <label className="inline-flex cursor-pointer items-center gap-2 text-xs font-medium text-slate-800">
                <input
                  type="checkbox"
                  checked={cookieHttpOnly}
                  onChange={(e) => setCookieHttpOnly(e.target.checked)}
                  className="h-4 w-4 rounded border-slate-300 text-teal-700 focus:ring-teal-700"
                />
                <span>HttpOnly</span>
              </label>

              <div className="flex items-center gap-2">
                <label htmlFor="lab-samesite" className="text-xs font-medium text-slate-700">
                  SameSite
                </label>
                <select
                  id="lab-samesite"
                  value={cookieSameSite}
                  onChange={(e) => setCookieSameSite(e.target.value as CookieSameSite)}
                  className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus:border-teal-700 focus:outline-none"
                >
                  <option value="strict">Strict</option>
                  <option value="lax">Lax</option>
                  <option value="no_restriction">None (no_restriction)</option>
                  <option value="unspecified">Unspecified (missing)</option>
                </select>
              </div>
            </div>
          </div>

          <div className="rounded-md bg-slate-50 p-5">
            <div className="flex items-center gap-2">
              {cookieAudit.severity === 'high' ? (
                <>
                  <AlertTriangle className="h-4 w-4 text-red-700" aria-hidden="true" />
                  <span className="text-sm font-bold text-red-800">High risk</span>
                </>
              ) : cookieAudit.severity === 'medium' ? (
                <>
                  <AlertTriangle className="h-4 w-4 text-amber-700" aria-hidden="true" />
                  <span className="text-sm font-bold text-amber-800">Missing attribute</span>
                </>
              ) : (
                <>
                  <CheckCircle2 className="h-4 w-4 text-emerald-700" aria-hidden="true" />
                  <span className="text-sm font-bold text-emerald-800">Protected</span>
                </>
              )}
            </div>

            <div className="mt-2 text-xs leading-relaxed text-slate-700">
              {cookieAudit.missing.length > 0
                ? `Missing attributes: ${cookieAudit.missing.join(', ')}.`
                : 'All three recommended cookie flags (Secure, HttpOnly, SameSite) are present.'}
              {cookieAudit.warnings.length > 0 && ` ${cookieAudit.warnings.join('. ')}.`}
            </div>

            <div className="mt-3 border-t border-slate-200 pt-3 text-[11px] leading-relaxed text-slate-500">
              Server-side requirement: Cookie Guard cannot patch these attributes retroactively. Site operators must emit{' '}
              <code className="font-mono text-slate-700">Set-Cookie: ...; Secure; HttpOnly; SameSite=Lax</code>.
            </div>
          </div>
        </div>
      </section>
    </div>
  );
}
