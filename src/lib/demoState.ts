import {
  type BlocklistEntry,
  type CookieRecord,
  type FlaggedRequestEntry,
  type SimulatedTab,
} from './cookieGuardCore';

export const DEMO_TABS: SimulatedTab[] = [
  {
    id: 101,
    title: 'Everyday News Reader',
    url: 'https://news-reader.example/world/morning-brief',
    host: 'news-reader.example',
    site: 'news-reader.example',
  },
  {
    id: 102,
    title: 'Northwind Shop Checkout',
    url: 'https://shop-demo.example/checkout',
    host: 'shop-demo.example',
    site: 'shop-demo.example',
  },
  {
    id: 103,
    title: 'Harbor Bank Portal',
    url: 'https://bank-portal.example/accounts',
    host: 'bank-portal.example',
    site: 'bank-portal.example',
  },
];

export const INITIAL_COOKIES: CookieRecord[] = [
  // Open tab: news-reader.example
  {
    id: 'n1',
    name: 'reader_sid',
    domain: '.news-reader.example',
    path: '/',
    secure: false,
    httpOnly: false,
    sameSite: 'unspecified',
    session: true,
  },
  {
    id: 'n2',
    name: 'ab_bucket',
    domain: 'news-reader.example',
    path: '/',
    secure: true,
    httpOnly: false,
    sameSite: 'lax',
    session: false,
  },
  {
    id: 'n3',
    name: '__Host-csrf',
    domain: 'news-reader.example',
    path: '/',
    secure: true,
    httpOnly: true,
    sameSite: 'strict',
    session: true,
  },
  // Open tab: shop-demo.example
  {
    id: 's1',
    name: 'cart_token',
    domain: '.shop-demo.example',
    path: '/',
    secure: false,
    httpOnly: false,
    sameSite: 'no_restriction',
    session: false,
  },
  {
    id: 's2',
    name: 'checkout_session',
    domain: 'shop-demo.example',
    path: '/',
    secure: true,
    httpOnly: true,
    sameSite: 'lax',
    session: true,
  },
  // Open tab: bank-portal.example (well-configured)
  {
    id: 'b1',
    name: '__Host-auth',
    domain: 'bank-portal.example',
    path: '/',
    secure: true,
    httpOnly: true,
    sameSite: 'strict',
    session: true,
  },
  {
    id: 'b2',
    name: 'device_trust',
    domain: 'bank-portal.example',
    path: '/',
    secure: true,
    httpOnly: true,
    sameSite: 'strict',
    session: false,
  },
  // Closed tab cookies (inactive; eligible for cleanup unless allowlisted)
  {
    id: 'c1',
    name: 'vid_hist',
    domain: '.video-hub.example',
    path: '/',
    secure: false,
    httpOnly: false,
    sameSite: 'unspecified',
    session: false,
  },
  {
    id: 'c2',
    name: 'promo_uid',
    domain: '.flash-deals.example',
    path: '/',
    secure: false,
    httpOnly: false,
    sameSite: 'no_restriction',
    session: false,
  },
  {
    id: 'c3',
    name: 'docs_session',
    domain: '.docs-cloud.example',
    path: '/',
    secure: true,
    httpOnly: true,
    sameSite: 'lax',
    session: false,
  },
];

export const INITIAL_ALLOWLIST: string[] = ['bank-portal.example', 'docs-cloud.example'];

export const INITIAL_BLOCKLIST: BlocklistEntry[] = [
  {
    domain: 'pixel-drop.example',
    ruleId: 1,
    blockedAt: Date.now() - 1000 * 60 * 42,
    reason: 'Hex token observed in image beacon from news-reader.example',
  },
];

export const INITIAL_ACTIVITY_LOG: FlaggedRequestEntry[] = [
  {
    id: 'req-1',
    timestamp: Date.now() - 1000 * 60 * 2,
    requestUrl: 'https://trk.ad-relay.example/p.gif?uid=4f9a8e2c7b1d6a03e5f8c2a9d4b7e102',
    destHost: 'trk.ad-relay.example',
    destSite: 'ad-relay.example',
    sourceHost: 'news-reader.example',
    sourceSite: 'news-reader.example',
    resourceType: 'image',
    matchedParams: [
      {
        param: 'uid',
        kind: 'hex',
        length: 32,
        entropy: 3.75,
        preview: '4f9a8e2c7b...b7e102',
      },
    ],
    note: 'Heuristic match — verify before blocking; may be a legitimate analytics or CDN token.',
  },
  {
    id: 'req-2',
    timestamp: Date.now() - 1000 * 60 * 7,
    requestUrl:
      'https://sync.metrics-cdn.example/v2/hit?ctx=c2Vzc2lvbl9leGFtcGxlX2Jhc2U2NF90b2tlbl84NDIx',
    destHost: 'sync.metrics-cdn.example',
    destSite: 'metrics-cdn.example',
    sourceHost: 'shop-demo.example',
    sourceSite: 'shop-demo.example',
    resourceType: 'xmlhttprequest',
    matchedParams: [
      {
        param: 'ctx',
        kind: 'base64-like',
        length: 44,
        entropy: 4.52,
        preview: 'c2Vzc2lvbl...8NDIx',
      },
    ],
    note: 'Heuristic match — verify before blocking; may be a legitimate analytics or CDN token.',
  },
  {
    id: 'req-3',
    timestamp: Date.now() - 1000 * 60 * 42,
    requestUrl: 'https://img.pixel-drop.example/c.png?sid=9a3b7c1d5e8f2a4b6c0d9e8f7a6b5c4d',
    destHost: 'img.pixel-drop.example',
    destSite: 'pixel-drop.example',
    sourceHost: 'news-reader.example',
    sourceSite: 'news-reader.example',
    resourceType: 'image',
    matchedParams: [
      {
        param: 'sid',
        kind: 'hex',
        length: 32,
        entropy: 3.68,
        preview: '9a3b7c1d5e...6b5c4d',
      },
    ],
    note: 'Heuristic match — verify before blocking; may be a legitimate analytics or CDN token.',
  },
];

export const LAB_PRESETS = [
  {
    id: 'hex-beacon',
    label: 'Cross-site hex beacon',
    initiator: 'https://news-reader.example/article',
    requestUrl: 'https://trk.ad-relay.example/pixel.gif?uid=4f9a8e2c7b1d6a03e5f8c2a9d4b7e102',
    resourceType: 'image',
    summary: '32-char high-entropy hex identifier sent inside an <img> pixel request.',
  },
  {
    id: 'b64-fetch',
    label: 'Base64 fetch exfiltration',
    initiator: 'https://shop-demo.example/checkout',
    requestUrl:
      'https://sync.data-broker.example/collect?d=dXNlcj1hbGljZSZzaWQ9OWY4YTdiNmM1ZDRlM2YyYQ==',
    resourceType: 'xmlhttprequest',
    summary: 'Encoded key/value session string sent cross-site via fetch/XHR query param.',
  },
  {
    id: 'cdn-fp',
    label: 'CDN hash (false positive risk)',
    initiator: 'https://news-reader.example/home',
    requestUrl:
      'https://static.cdn-assets.example/bundle.js?integrity=8f4c1a9d2e7b5c3f0a6d8e1b4c7a9f2d5e8b',
    resourceType: 'script',
    summary: 'Legitimate asset cache-busting hash triggers the URL heuristic; verify before blocking.',
  },
  {
    id: 'same-site',
    label: 'Same-site API request',
    initiator: 'https://www.shop-demo.example/account',
    requestUrl:
      'https://api.shop-demo.example/profile?token=9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c',
    resourceType: 'xmlhttprequest',
    summary: 'Same registrable domain (shop-demo.example), so detector ignores it.',
  },
  {
    id: 'post-blindspot',
    label: 'POST-body blind spot',
    initiator: 'https://news-reader.example/login',
    requestUrl: 'https://collect.sketchy-host.example/ingest',
    resourceType: 'xmlhttprequest',
    summary: 'Empty query string — URL pattern matching cannot inspect POST bodies or WebSockets.',
  },
];
