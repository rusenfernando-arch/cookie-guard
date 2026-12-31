# Cookie Guard (Manifest V3 Extension)

Cookie Guard is a local-only Manifest V3 browser extension for Chrome and Microsoft Edge that defensively audits cookies, flags suspicious cross-site outgoing requests, lets you block confirmed-bad domains via `declarativeNetRequest`, and cleans cookies for inactive sites.

All state (allowlist, blocklist, flagged cookies, and activity log) is stored strictly in `chrome.storage.local`. Nothing leaves the browser.

## Files Included

- `manifest.json` — Manifest V3 declaration and permissions
- `background.js` — Service worker (cookie auditor, URL exfiltration heuristic, DNR rule manager, tab-aware cleanup)
- `popup.html` — Extension popup markup and styling
- `popup.js` — Safe DOM controller (`createElement` / `textContent`, zero `innerHTML`)
- `icons/icon16.png`, `icons/icon48.png`, `icons/icon128.png` — Toolbar and store icons
- `README.md` — Install instructions and honest security limitations

## Install (Load Unpacked)

1. Unzip or extract this folder so `manifest.json` sits at the root of the directory.
2. Open Chrome (`chrome://extensions`) or Edge (`edge://extensions`).
3. Toggle **Developer mode** on (top-right corner in Chrome; left sidebar in Edge).
4. Click **Load unpacked** and select the extracted folder containing `manifest.json`.
5. Pin **Cookie Guard** to your browser toolbar so you can inspect the active site's cookies, toggle the allowlist, trigger cleanup, and review flagged requests.

## How It Works

- **Cookie Flag Auditing (`chrome.cookies.onChanged`)**: Whenever any cookie is created or updated, Cookie Guard checks for missing `Secure`, `HttpOnly`, and `SameSite` attributes and highlights `SameSite=None` without `Secure`.
- **Heuristic Exfiltration Detection (`chrome.webRequest.onBeforeRequest`)**: Observes outgoing cross-site requests (`image`, `xmlhttprequest`, `ping`, `beacon`, `script`, `sub_frame`, `other`) whose query parameters contain high-entropy hex (24+ chars) or base64-like (28+ chars) tokens sent to a different registrable domain than the initiating page.
- **One-Click Domain Blocking (`chrome.declarativeNetRequest.updateDynamicRules`)**: Clicking **Block domain** on any logged request adds a persistent dynamic block rule (`||domain^`) so subsequent requests to that domain are blocked natively by the browser.
- **Tab-Aware Cleanup (`chrome.tabs.onRemoved` + `chrome.cookies.getAll/remove`)**: When a tab closes (or when you click **Clean now**), Cookie Guard checks every open tab before removing any cookie so active sessions and allowlisted domains are preserved.

## Honest Limitations

Please understand what a Manifest V3 browser extension can and cannot guarantee:

1. **Cannot retroactively add `Secure`, `HttpOnly`, or `SameSite` flags.** Those attributes are controlled server-side by the site's `Set-Cookie` HTTP response header. Cookie Guard can only detect and report their absence — it cannot safely patch cookies after the server sets them.
2. **Heuristic URL matching has both blind spots and false positives.** The detector inspects URL query parameters only. It **will miss** POST-body exfiltration, custom HTTP request header leaks, and WebSocket-based exfiltration. It **can false-positive** on legitimate long analytics IDs, CDN cache hashes, signed asset URLs, or OAuth state/code tokens. Always verify a domain before blocking it.
3. **Reactive blocking in MV3.** Because Manifest V3 prohibits blocking `webRequest` listeners for remote hosts, `onBeforeRequest` runs in observation-only mode. The initial flagged request is already sent when you see it; blocking via `declarativeNetRequest.updateDynamicRules` prevents *future* requests to that domain.
4. **Simplified registrable domain matching.** To remain dependency-free, domain matching uses a lightweight subset of two-label public suffixes (e.g., `.co.uk`, `.com.au`) rather than the full Mozilla Public Suffix List. Rare multi-label TLDs may compare inaccurately.
5. **Service worker sleep cycle.** Chrome suspends idle MV3 service workers, so all state is persisted in `chrome.storage.local` and re-read on every event. Notifications are rate-limited to avoid alert spam.

## Permissions Rationale

| Permission | Why it is needed |
| --- | --- |
| `cookies` | Read cookie attributes on change and delete inactive non-allowlisted cookies |
| `storage` | Persist allowlist, blocklist, flagged cookies, and activity log in `chrome.storage.local` |
| `tabs` | Identify the active site and verify no open tab needs a domain's cookies before cleanup |
| `webRequest` | Observe outgoing cross-site requests to spot heuristic token patterns |
| `declarativeNetRequest` | Add and remove user-confirmed dynamic domain block rules |
| `notifications` | Notify the user when a suspicious cross-site URL token is logged |
| `<all_urls>` | Audit cookies and inspect cross-site requests across all visited sites |
