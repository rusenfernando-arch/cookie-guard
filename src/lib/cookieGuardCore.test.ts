import test from 'node:test';
import assert from 'node:assert/strict';
import {
  analyzeRequestForExfiltration,
  allocateRuleId,
  auditCookie,
  buildDynamicBlockRule,
  getRegistrableDomain,
  planInactiveCookieCleanup,
} from './cookieGuardCore';

test('getRegistrableDomain handles subdomains and common two-level public suffixes', () => {
  assert.equal(getRegistrableDomain('.sub.example.com'), 'example.com');
  assert.equal(getRegistrableDomain('api.shop.co.uk'), 'shop.co.uk');
  assert.equal(getRegistrableDomain('localhost'), 'localhost');
  assert.equal(getRegistrableDomain('127.0.0.1'), '127.0.0.1');
});

test('auditCookie flags missing Secure, HttpOnly, and SameSite attributes', () => {
  const high = auditCookie({
    id: '1',
    name: 'sid',
    domain: '.tracker.example',
    path: '/',
    secure: false,
    httpOnly: false,
    sameSite: 'unspecified',
    session: true,
  });
  assert.equal(high.severity, 'high');
  assert.deepEqual(high.missing, ['Secure', 'HttpOnly', 'SameSite']);

  const medium = auditCookie({
    id: '2',
    name: 'prefs',
    domain: 'shop.example',
    path: '/',
    secure: false,
    httpOnly: true,
    sameSite: 'no_restriction',
    session: false,
  });
  assert.equal(medium.severity, 'medium');
  assert.deepEqual(medium.missing, ['Secure']);
  assert.ok(medium.warnings.some((w) => w.includes('SameSite=None requires Secure')));

  const clean = auditCookie({
    id: '3',
    name: '__Host-session',
    domain: 'bank.example',
    path: '/',
    secure: true,
    httpOnly: true,
    sameSite: 'strict',
    session: true,
  });
  assert.equal(clean.severity, 'pass');
  assert.deepEqual(clean.missing, []);
});

test('analyzeRequestForExfiltration flags cross-site hex and base64-like tokens', () => {
  const hexHit = analyzeRequestForExfiltration(
    'https://pixel.collector.example/t.gif?sid=9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c',
    'https://shop.example/checkout',
    'image'
  );
  assert.equal(hexHit.flagged, true);
  assert.equal(hexHit.matchedParams[0].kind, 'hex');

  const b64Hit = analyzeRequestForExfiltration(
    'https://sync.adnet.example/collect?payload=c2Vzc2lvbl90b2tlbl9kZW1vXzEyMzQ1Njc4OTBhYmNkZWY=',
    'https://news.example/article',
    'xmlhttprequest'
  );
  assert.equal(b64Hit.flagged, true);
  assert.equal(b64Hit.matchedParams[0].kind, 'base64-like');
});

test('analyzeRequestForExfiltration ignores same-site requests and short query params', () => {
  const sameSite = analyzeRequestForExfiltration(
    'https://api.shop.example/v1/session?token=9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c',
    'https://www.shop.example/cart',
    'xmlhttprequest'
  );
  assert.equal(sameSite.flagged, false);
  assert.equal(sameSite.crossSite, false);

  const shortParam = analyzeRequestForExfiltration(
    'https://cdn.other.example/img.png?v=12345',
    'https://www.shop.example/home',
    'image'
  );
  assert.equal(shortParam.flagged, false);
  assert.equal(shortParam.crossSite, true);
});

test('planInactiveCookieCleanup keeps open-tab and allowlisted cookies, removes inactive ones', () => {
  const cookies = [
    {
      id: 'c1',
      name: 'active_sid',
      domain: '.open-site.example',
      path: '/',
      secure: true,
      httpOnly: true,
      sameSite: 'lax' as const,
      session: true,
    },
    {
      id: 'c2',
      name: 'saved_login',
      domain: '.trusted.example',
      path: '/',
      secure: true,
      httpOnly: true,
      sameSite: 'strict' as const,
      session: false,
    },
    {
      id: 'c3',
      name: 'stale_track',
      domain: '.old-visit.example',
      path: '/',
      secure: false,
      httpOnly: false,
      sameSite: 'unspecified' as const,
      session: false,
    },
  ];
  const openTabs = [
    {
      id: 1,
      title: 'Open Site',
      url: 'https://app.open-site.example/dashboard',
      host: 'app.open-site.example',
      site: 'open-site.example',
    },
  ];
  const plan = planInactiveCookieCleanup(cookies, openTabs, ['trusted.example']);

  assert.deepEqual(
    plan.toRemove.map((c) => c.id),
    ['c3']
  );
  assert.deepEqual(
    plan.keptOpenTab.map((c) => c.id),
    ['c1']
  );
  assert.deepEqual(
    plan.keptAllowlist.map((c) => c.id),
    ['c2']
  );
});

test('allocateRuleId and buildDynamicBlockRule produce valid MV3 DNR rules', () => {
  const existing = [
    { domain: 'a.example', ruleId: 1, blockedAt: 100, reason: 'test' },
    { domain: 'b.example', ruleId: 3, blockedAt: 200, reason: 'test' },
  ];
  const nextId = allocateRuleId(existing);
  assert.equal(nextId, 2);

  const rule = buildDynamicBlockRule('tracker.example', nextId);
  assert.equal(rule.id, 2);
  assert.equal(rule.action.type, 'block');
  assert.equal(rule.condition.urlFilter, '||tracker.example^');
});
