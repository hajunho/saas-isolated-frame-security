'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const {
  INVALID_CLIENT_KEY,
  normalizeSecurityPath,
  pathHasTraversal,
  isStrictlyGlobalIp,
  canonicalClientKey,
  canonicalSubnetKey,
  detectBrowserClientHintsIncoherence,
  buildSecurityHeaders,
  buildHostCookieHeader,
  readHostCookie,
  safeInternalRedirect,
  JsonDepthTracker,
  createSecurityGateway,
} = require('./securityGateway');

test('pathHasTraversal catches multi-round, delimiter, servlet, and NUL evasions', () => {
  assert.equal(pathHasTraversal('/api/items/123'), false);
  assert.equal(pathHasTraversal('/docs/v2..3/notes'), false);
  assert.equal(pathHasTraversal('/static/..%2f.env'), true);
  assert.equal(pathHasTraversal('/static/.%2e/secret'), true);
  assert.equal(pathHasTraversal('/static/%252e%252e/etc/passwd'), true);
  assert.equal(pathHasTraversal('/app/..;/admin'), true);
  assert.equal(pathHasTraversal('/app/..%3Ffoo=1'), true);
  assert.equal(pathHasTraversal('/app/file%2500.png'), true);
  assert.equal(pathHasTraversal('/app/%252525252e%252525252e/x'), true); // >3 decode rounds
});

test('isStrictlyGlobalIp blocks IPv4 private/IMDS/CGNAT and IPv6 transition/NAT64/6to4/Teredo/IMDS/zone', () => {
  // Public global IPs pass
  assert.equal(isStrictlyGlobalIp('1.1.1.1'), true);
  assert.equal(isStrictlyGlobalIp('93.184.216.34'), true);
  assert.equal(isStrictlyGlobalIp('2606:4700:4700::1111'), true);

  // IPv4 private / loopback / IMDS / CGNAT / benchmarking / doc
  for (const badV4 of [
    '127.0.0.1',
    '10.0.0.1',
    '172.16.5.1',
    '192.168.1.1',
    '169.254.169.254',
    '100.64.0.1',
    '198.18.0.1',
    '192.0.2.1',
    '0.0.0.0',
    '224.0.0.1',
    '240.0.0.1',
  ]) {
    assert.equal(isStrictlyGlobalIp(badV4), false, `expected blocked IPv4: ${badV4}`);
  }

  // IPv6 transition / IMDS / mapped / zone-ID
  for (const badV6 of [
    '::1',
    '::',
    '::ffff:127.0.0.1',
    '::ffff:169.254.169.254',
    '64:ff9b::169.254.169.254',
    '64:ff9b:1::10.0.0.1',
    '2002:a9fe:a9fe::1',
    '2001:0000:4136:e378:8000:63bf:3fff:fdd2',
    'fd00:ec2::254',
    'fe80::1',
    'fe80::1%eth0',
    '2606:4700::1%eth0',
    '2001:db8::1',
    'ff02::1',
  ]) {
    assert.equal(isStrictlyGlobalIp(badV6), false, `expected blocked IPv6: ${badV6}`);
  }
});

test('canonicalClientKey and canonicalSubnetKey unify IPv4, dual-stack IPv4-mapped, NAT64, and port suffixes', () => {
  assert.equal(canonicalClientKey('203.0.113.7'), '203.0.113.7');
  assert.equal(canonicalClientKey('203.0.113.7:54321'), '203.0.113.7');
  assert.equal(canonicalClientKey('::ffff:203.0.113.7'), '203.0.113.7');
  assert.equal(canonicalClientKey('64:ff9b::203.0.113.7'), '203.0.113.7');
  assert.equal(canonicalSubnetKey('::ffff:203.0.113.7'), '203.0.113.0/24');
  assert.equal(canonicalSubnetKey('64:ff9b::203.0.113.99'), '203.0.113.0/24');
  assert.equal(canonicalClientKey('not-an-ip/24'), INVALID_CLIENT_KEY);
});

test('SecurityGateway blocks smuggling, bad Host/XFH/RFC7239 Forwarded, overrides, HPP, CSRF, and client-hints spoofing', () => {
  let now = 1000;
  const gw = createSecurityGateway({
    allowedHosts: ['app.example.com'],
    allowedOrigins: ['https://app.example.com'],
    nowFn: () => now,
  });

  // Legitimate GET passes
  assert.deepEqual(
    gw.evaluate({
      method: 'GET',
      path: '/dashboard',
      headers: { host: 'app.example.com', 'user-agent': 'Mozilla/5.0 (Windows NT 10.0) Chrome/131.0.0.0' },
      clientIp: '198.51.100.10',
    }),
    { allowed: true, statusCode: 200, reason: 'ok' }
  );

  // TRACE -> 405
  assert.equal(
    gw.evaluate({ method: 'TRACE', path: '/', headers: { host: 'app.example.com' }, clientIp: '198.51.100.10' }).statusCode,
    405
  );

  // Duplicate Host -> 400
  assert.equal(
    gw.evaluate({
      method: 'GET',
      path: '/',
      rawHeaders: ['Host', 'app.example.com', 'Host', 'evil.example'],
      clientIp: '198.51.100.10',
    }).reason,
    'duplicate_host_header'
  );

  // CL.TE smuggling -> 400
  assert.equal(
    gw.evaluate({
      method: 'POST',
      path: '/api/items',
      rawHeaders: ['Host', 'app.example.com', 'Content-Length', '12', 'Transfer-Encoding', 'chunked'],
      clientIp: '198.51.100.10',
    }).reason,
    'http_request_smuggling_cl_te'
  );

  // Routing override headers including X-Forwarded-Prefix -> 400
  for (const hdr of ['X-Original-URL', 'X-Rewrite-URL', 'X-Override-URL', 'X-Forwarded-Prefix']) {
    const res = gw.evaluate({
      method: 'GET',
      path: '/public',
      headers: { host: 'app.example.com', [hdr]: '/admin' },
      clientIp: '198.51.100.10',
    });
    assert.equal(res.statusCode, 400, `expected 400 for ${hdr}`);
    assert.equal(res.reason, 'forbidden_routing_override_header');
  }

  // Method override -> 400
  assert.equal(
    gw.evaluate({
      method: 'POST',
      path: '/api/items',
      headers: { host: 'app.example.com', 'x-http-method-override': 'DELETE' },
      clientIp: '198.51.100.10',
    }).reason,
    'forbidden_method_override_header'
  );

  // Untrusted Host / comma-appended X-Forwarded-Host / RFC 7239 Forwarded host= -> 421
  assert.equal(
    gw.evaluate({ method: 'GET', path: '/', headers: { host: 'evil.example' }, clientIp: '198.51.100.10' }).statusCode,
    421
  );
  assert.equal(
    gw.evaluate({
      method: 'GET',
      path: '/',
      headers: { host: 'app.example.com', 'x-forwarded-host': 'app.example.com, evil.example' },
      clientIp: '198.51.100.10',
    }).statusCode,
    421
  );
  assert.equal(
    gw.evaluate({
      method: 'GET',
      path: '/',
      headers: { host: 'app.example.com', forwarded: 'for=198.51.100.10;host="evil.example";proto=https' },
      clientIp: '198.51.100.10',
    }).statusCode,
    421
  );
  // Valid RFC 7239 Forwarded passes
  assert.equal(
    gw.evaluate({
      method: 'GET',
      path: '/',
      headers: { host: 'app.example.com', forwarded: 'for=198.51.100.10;host=app.example.com;proto=https' },
      clientIp: '198.51.100.10',
    }).allowed,
    true
  );

  // Collapsed-slash cross-site API CSRF blocked even on //api/admin
  assert.equal(
    gw.evaluate({
      method: 'POST',
      path: '//api/admin/users',
      headers: { host: 'app.example.com', 'sec-fetch-site': 'cross-site' },
      clientIp: '198.51.100.10',
    }).reason,
    'cross_site_csrf_blocked'
  );

  // Header count bomb -> 431
  const manyHdrs = [];
  for (let i = 0; i < 105; i += 1) manyHdrs.push(`X-H-${i}`, '1');
  assert.equal(
    gw.evaluate({ method: 'GET', path: '/', rawHeaders: manyHdrs, clientIp: '198.51.100.10' }).statusCode,
    431
  );

  // Query param HPP bomb -> 400
  const bigQuery = Array.from({ length: 45 }, (_, i) => `k${i}=1`).join('&');
  assert.equal(
    gw.evaluate({
      method: 'GET',
      path: '/search',
      queryString: bigQuery,
      headers: { host: 'app.example.com' },
      clientIp: '198.51.100.10',
    }).statusCode,
    400
  );

  // Sec-CH-UA HeadlessChrome / platform mismatch -> 403, Firefox without Sec-CH-UA -> 200
  assert.equal(
    detectBrowserClientHintsIncoherence('Mozilla/5.0 (Windows NT 10.0) Chrome/131.0.0.0', {
      'Sec-CH-UA': '"HeadlessChrome";v="131"',
    }),
    'headless_client_hints_brand'
  );
  assert.equal(
    detectBrowserClientHintsIncoherence('Mozilla/5.0 (Windows NT 10.0) Chrome/131.0.0.0', {
      'Sec-CH-UA-Platform': '"Linux"',
    }),
    'client_hints_platform_mismatch'
  );
  assert.equal(detectBrowserClientHintsIncoherence('Mozilla/5.0 Firefox/133.0', {}), null);

  // Exploit scanner auto-ban after scanIpLimit hits (including 2026 MCP recon path)
  for (let i = 0; i < 6; i += 1) {
    const r = gw.evaluate({
      method: 'GET',
      path: '/.mcp.json',
      headers: { host: 'app.example.com' },
      clientIp: '198.51.100.77',
    });
    assert.equal(r.statusCode, 403);
  }
  const banned = gw.evaluate({
    method: 'GET',
    path: '/dashboard',
    headers: { host: 'app.example.com' },
    clientIp: '::ffff:198.51.100.77', // dual-stack mapped form hits the SAME ban!
  });
  assert.equal(banned.reason, 'scanner_auto_banned');

  now += 2000;
  assert.equal(
    gw.evaluate({
      method: 'GET',
      path: '/dashboard',
      headers: { host: 'app.example.com' },
      clientIp: '198.51.100.77',
    }).allowed,
    true
  );
});

test('buildSecurityHeaders normalizes repeated slashes and attaches CSP3 + Reporting-Endpoints', () => {
  assert.equal(normalizeSecurityPath('///admin//panel'), '/admin/panel');
  const adminHdrs = buildSecurityHeaders('//admin/settings', {
    reportingEndpoint: 'https://app.example.com/api/security/csp-report',
  });
  assert.equal(adminHdrs['X-Frame-Options'], 'DENY');
  assert.equal(adminHdrs['Cross-Origin-Resource-Policy'], 'same-origin');
  assert.match(adminHdrs['Content-Security-Policy'], /frame-ancestors 'none'/);
  assert.match(adminHdrs['Content-Security-Policy'], /report-to csp-endpoint/);
  assert.equal(adminHdrs['Reporting-Endpoints'], 'csp-endpoint="https://app.example.com/api/security/csp-report"');
  assert.equal(adminHdrs['X-Robots-Tag'], 'noindex, nofollow, noarchive');

  const apiHdrs = buildSecurityHeaders('//api/profile');
  assert.equal(apiHdrs['Cache-Control'], 'no-store');
});

test('__Host- cookies, safeInternalRedirect, JsonDepthTracker, and middleware adapter', () => {
  const cookieHdr = buildHostCookieHeader('session', 'abc123', { maxAge: 3600, isHttps: true, sameSite: 'Strict' });
  assert.equal(cookieHdr, '__Host-session=abc123; Max-Age=3600; Path=/; HttpOnly; SameSite=Strict; Secure');
  assert.equal(readHostCookie({ session: 'tossed', '__Host-session': 'real' }, 'session'), 'real');

  assert.equal(safeInternalRedirect('/settings?tab=security'), '/settings?tab=security');
  assert.equal(safeInternalRedirect('//evil.example/phish'), '/');
  assert.equal(safeInternalRedirect('https://evil.example'), '/');
  assert.equal(safeInternalRedirect('/\\evil.example'), '/');

  const tracker = new JsonDepthTracker(4);
  assert.equal(tracker.feed('{"text":"{{{{{{{{{{'), false); // inside string
  assert.equal(tracker.feed('"}}'), false);
  const deep = new JsonDepthTracker(3);
  assert.equal(deep.feed('[[[['), true);

  // Express/Node middleware adapter
  const gw = createSecurityGateway({ allowedHosts: ['app.example.com'], allowedOrigins: ['https://app.example.com'] });
  const mw = gw.middleware();
  const headersSet = {};
  let endedBody = '';
  let nextCalled = false;
  const fakeRes = {
    statusCode: 200,
    setHeader: (k, v) => {
      headersSet[k] = v;
    },
    end: (b) => {
      endedBody = b;
    },
  };
  mw(
    { method: 'GET', url: '/public?a=1', headers: { host: 'app.example.com' }, socket: { remoteAddress: '198.51.100.5' } },
    fakeRes,
    () => {
      nextCalled = true;
    }
  );
  assert.equal(nextCalled, true);
  assert.equal(headersSet['X-Content-Type-Options'], 'nosniff');

  nextCalled = false;
  mw(
    {
      method: 'GET',
      url: '/public',
      headers: { host: 'app.example.com', 'x-forwarded-prefix': '/admin' },
      socket: { remoteAddress: '198.51.100.5' },
    },
    fakeRes,
    () => {
      nextCalled = true;
    }
  );
  assert.equal(nextCalled, false);
  assert.equal(fakeRes.statusCode, 400);
  assert.match(endedBody, /forbidden_routing_override_header/);
});
