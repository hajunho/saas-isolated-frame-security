'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const http2 = require('node:http2');
const os = require('node:os');
const path = require('node:path');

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
  const gw = createSecurityGateway({
    allowedHosts: ['app.example.com'],
    allowedOrigins: ['https://app.example.com'],
    trustedProxies: [],
  });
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

// ── Regressions ──────────────────────────────────────────────────────────────
const BASE = { allowedHosts: ['app.example.com', '[2001:db8::1]'], allowedOrigins: ['https://app.example.com'] };
const get = (gw, path, headers = {}, clientIp = '203.0.113.10', method = 'GET') =>
  gw.evaluate({ method, path, headers: { host: 'app.example.com', ...headers }, clientIp });

/** Run the middleware on a fake request and return { reason, headers }; reason is null when it called next(). */
function run(mw, req) {
  const headers = {};
  let reason = 'no response';
  const res = { setHeader: (k, v) => { headers[k] = v; }, end: (body) => { reason = JSON.parse(body).detail; } };
  mw({ method: 'GET', url: '/', socket: { remoteAddress: '203.0.113.10' }, ...req, headers: { host: 'app.example.com', ...req.headers } }, res, () => {
    reason = null;
  });
  return { reason, headers };
}

test('only `host` or `host:port` passes, in Host, X-Forwarded-Host and Forwarded', () => {
  const gw = createSecurityGateway(BASE);
  for (const host of ['app.example.com', 'app.example.com:443', 'APP.example.com:8443', '[2001:db8::1]', '[2001:db8::1]:8443']) {
    assert.equal(get(gw, '/', { host }).allowed, true, host);
    assert.equal(get(gw, '/', { 'x-forwarded-host': host }).allowed, true, host);
    assert.equal(get(gw, '/', { forwarded: `for=192.0.2.1;host="${host}"` }).allowed, true, host);
  }
  for (const host of [
    'app.example.com:@evil.example', 'app.example.com:443@evil.example', 'app.example.com:80:evil', 'app.example.com:',
    'app.example.com:443/x', ':443', '[2001:db8::1]evil.example', '[2001:db8::1', 'app.example.com.', 'app.example.com/evil',
  ]) {
    assert.deepEqual(get(gw, '/', { host }), { allowed: false, statusCode: 421, reason: 'untrusted_host' }, host);
    assert.equal(get(gw, '/', { 'x-forwarded-host': host }).reason, 'untrusted_forwarded_host', host);
    assert.equal(get(gw, '/', { forwarded: `for=192.0.2.1;host="${host}"` }).reason, 'untrusted_forwarded_host', host);
  }
  // The part after a space or a closing quote used to be dropped before the check
  for (const forwarded of [
    'host=;proto=https', 'host=app.example.com @evil.example', 'for=1;host="app.example.com"@evil.example;proto=https',
    'for=1;host=app.example.com\t:@evil.example', 'host=app.example.com, for=2;host=evil.example',
  ]) {
    assert.equal(get(gw, '/', { forwarded }).statusCode, 421, forwarded);
  }
  for (const forwarded of ['for=1; host="app.example.com" ;proto=https', 'for=1;HOST = app.example.com , for=2;host=app.example.com:443']) {
    assert.equal(get(gw, '/', { forwarded }).allowed, true, forwarded);
  }
  assert.equal(get(gw, '/', { host: '' }).reason, 'missing_host_header');
  assert.equal(gw.evaluate({ method: 'GET', path: '/', headers: {}, clientIp: '203.0.113.10' }).reason, 'missing_host_header');
  assert.throws(() => createSecurityGateway({ allowedOrigins: ['https://app.example.com'] }), /allowedHosts is required/);
});

test('path rules: request target form, segment boundaries, ordinary pages and real probes', () => {
  const gw = createSecurityGateway({ ...BASE, scanIpLimit: 1 });
  for (const path of ['http://app.example.com/admin', 'admin']) {
    assert.equal(get(gw, path).reason, 'unsupported_request_target', path);
  }
  assert.equal(get(gw, '*', {}, '203.0.113.10', 'OPTIONS').allowed, true);

  const cross = { origin: 'https://attacker.example.net', 'sec-fetch-site': 'cross-site' };
  for (const path of ['/api/v10/transfer', '/api/v1-internal/users', '/api/v1beta/x']) {
    assert.equal(get(gw, path, cross, '203.0.113.10', 'POST').reason, 'cross_site_csrf_blocked', path);
  }
  assert.equal(get(gw, '//api/v1/items', cross, '203.0.113.10', 'POST').allowed, true);
  for (const corsOpenPrefixes of [[''], ['api/v1']]) {
    assert.throws(() => createSecurityGateway({ ...BASE, corsOpenPrefixes }), /corsOpenPrefixes/);
  }

  for (const path of [
    '/blog/graphql-vs-rest', '/blog/graphql', '/docs/metrics', '/docs/metrics-dashboard', '/mcpherson', '/solr-energy',
    '/.gitbook/assets/logo.png', '/docs/swagger.html', '/wp-admin-tips', '/products/actuator', '/api/v1/models',
    '/.well-known/oauth-protected-resource/mcp', '/docs/./metrics', '/docs;v=2/metrics', '/;/docs/metrics',
  ]) {
    assert.equal(get(gw, path).allowed, true, path);
  }
  [
    '/.env', '/.env.production', '/.envrc', '/app/.env', '/.git/config', '/.gitignore', '/.git-credentials', '/.github/workflows/x.yml',
    '/.htpasswd', '/.aws/credentials', '/id_rsa', '/id_rsa.pub', '/wp-admin/', '/blog/wp-login.php', '/wp-config.php~',
    '/phpMyAdmin-5.2.1/index.html', '/adminer-4.8.1.php', '/swagger-ui.html', '/swagger.json', '/api/swagger/', '/graphql', '/api/graphql',
    '//metrics', '/%6detrics', '/mcp', '/api/mcp', '/actuator/env', '/actuator;x/env', '/v1/models', '/backup.zip', '/index.php.bak',
    '/./graphql', '/%2e/actuator/env', '/;/actuator/env', '/.;x=1//./metrics',
  ].forEach((path, i) => {
    assert.equal(get(createSecurityGateway(BASE), path, {}, `198.51.100.${i + 1}`).reason, 'exploit_scanner_path', path);
  });
});

test('a third-party page cannot get its visitors banned', () => {
  const gw = createSecurityGateway(BASE);
  for (let i = 0; i < 20; i += 1) {
    assert.equal(get(gw, '/.env', { 'sec-fetch-site': 'cross-site' }).reason, 'exploit_scanner_path');
  }
  assert.equal(get(gw, '/').allowed, true);
});

test('middleware takes X-Real-IP only from trusted proxies and never bans a proxy', () => {
  assert.throws(() => createSecurityGateway(BASE).middleware(), /trustedProxies/);
  for (const bad of ['0.0.0.0/0', '::/0', '10.0.0.0/33', '10.0.0.0/x', 'proxy.internal', '']) {
    assert.throws(() => createSecurityGateway({ ...BASE, trustedProxies: [bad] }), /Not an IP address or CIDR/, bad);
  }
  const proxied = { ...BASE, trustedProxies: ['172.20.0.5', '10.0.0.0/8', '2001:db8:aaaa::/48'] };
  const scan = (mw, req) => { for (let i = 0; i < 6; i += 1) run(mw, { ...req, url: '/.env' }); };
  const from = (remoteAddress, realIp) => ({ socket: { remoteAddress }, headers: realIp ? { 'x-real-ip': realIp } : {} });

  // Regression: any client could send X-Real-IP, to get somebody else banned or to dodge its own ban.
  let mw = createSecurityGateway(proxied).middleware();
  scan(mw, from('198.51.100.66', '203.0.113.7'));
  assert.equal(run(mw, from('10.1.2.3', '203.0.113.7')).reason, null);
  assert.equal(run(mw, from('198.51.100.66', '192.0.2.99')).reason, 'scanner_auto_banned');

  // Behind a trusted proxy each reported client is banned on its own, in every spelling of the peer
  for (const peer of ['10.1.2.3', '::ffff:10.1.2.3', '172.20.0.5', '2001:db8:aaaa::9']) {
    mw = createSecurityGateway(proxied).middleware();
    scan(mw, from(peer, '203.0.113.7'));
    assert.equal(run(mw, from(peer, '203.0.113.7')).reason, 'scanner_auto_banned', peer);
    assert.equal(run(mw, from(peer, '198.51.100.8')).reason, null, peer);
  }

  // A proxy that sends no usable X-Real-IP must not end up banned itself: that locks out everybody
  for (const realIp of [undefined, 'garbage', '203.0.113.7, 198.51.100.8']) {
    mw = createSecurityGateway(proxied).middleware();
    scan(mw, from('10.1.2.3', realIp));
    assert.equal(run(mw, from('10.1.2.3', realIp)).reason, null, String(realIp));
  }
});

test('a proxy on a Unix socket names the client once listed; if not listed, nobody is banned', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gw-'));
  const visit = (socketPath, url, realIp) => new Promise((resolve, reject) => {
    const headers = { host: 'app.example.com', 'x-real-ip': realIp };
    http.get({ socketPath, path: url, headers, agent: false }, (res) => resolve(res.resume().statusCode)).on('error', reject);
  });
  const cases = [[['unix:'], 403], [['127.0.0.1', '::1'], 200], [[], 200]];
  for (const [i, [trustedProxies, scannerGets]] of cases.entries()) {
    const socketPath = process.platform === 'win32' ? `\\\\.\\pipe\\gw-${process.pid}-${i}` : path.join(dir, String(i));
    const mw = createSecurityGateway({ ...BASE, trustedProxies }).middleware();
    const server = http.createServer((req, res) => mw(req, res, () => res.end('ok')));
    await new Promise((resolve) => server.listen(socketPath, resolve));
    for (let n = 0; n < 6; n += 1) assert.equal(await visit(socketPath, '/.env', '198.51.100.66'), 403);
    assert.equal(await visit(socketPath, '/', '198.51.100.66'), scannerGets, String(trustedProxies));
    assert.equal(await visit(socketPath, '/', '203.0.113.7'), 200, String(trustedProxies));
    await new Promise((resolve) => server.close(resolve));
  }
  fs.rmSync(dir, { recursive: true });

  // 'unix:' does not cover TCP clients, not even one that hung up and left no remoteAddress behind
  const mw = createSecurityGateway({ ...BASE, trustedProxies: ['unix:'] }).middleware();
  for (const socket of [{ remoteAddress: '198.51.100.66', localAddress: '192.0.2.1' }, { localAddress: '192.0.2.1' }, { destroyed: true }]) {
    for (let n = 0; n < 6; n += 1) run(mw, { url: '/.env', socket, headers: { 'x-real-ip': '203.0.113.7' } });
    assert.equal(run(mw, { socket: {}, headers: { 'x-real-ip': '203.0.113.7' } }).reason, null, JSON.stringify(socket));
  }
});

test('HTTP/2: `:authority` is checked like Host, and a Host header next to it must agree', async () => {
  const mw = createSecurityGateway({ ...BASE, trustedProxies: [] }).middleware();
  const server = http2.createServer((req, res) => mw(req, res, () => res.end('ok')));
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const client = http2.connect(`http://127.0.0.1:${server.address().port}`);
  const status = (headers) => new Promise((resolve, reject) => {
    client.request({ ':path': '/', ...headers }).on('response', (h) => resolve(h[':status'])).on('error', reject).resume().end();
  });
  try {
    assert.equal(await status({ ':authority': 'app.example.com' }), 200);
    assert.equal(await status({ ':authority': 'app.example.com', host: 'app.example.com' }), 200);
    assert.equal(await status({ ':authority': 'evil.example' }), 421);
    assert.equal(await status({ ':authority': 'app.example.com', host: 'evil.example' }), 400);
  } finally {
    client.close();
    server.close();
  }
});

test('options: 0 is a setting, and a value of the wrong type is an error, not the default', () => {
  const strict = createSecurityGateway({ ...BASE, scanIpLimit: 0 });
  get(strict, '/.env');
  assert.equal(get(strict, '/').reason, 'scanner_auto_banned');
  for (const bad of ['abc', '', NaN]) {
    assert.throws(() => createSecurityGateway({ ...BASE, scanIpLimit: bad }), /scanIpLimit must be a number/, String(bad));
  }
  assert.throws(() => createSecurityGateway({ ...BASE, ipv4SubnetPrefix: 0 }), /ipv4SubnetPrefix/);
  assert.throws(() => createSecurityGateway({ ...BASE, corsOpenPrefixes: '/api/v2' }), /corsOpenPrefixes/);
});

test('a long hostile header takes no noticeable time', () => {
  // Regression: one 15 KB Origin or Sec-CH-UA-Platform header blocked the event loop for 0.2 s,
  // growing with the square of its length.
  const gw = createSecurityGateway({ ...BASE, maxHeaderBytes: 200000 });
  const started = performance.now();
  get(gw, '/', { 'sec-ch-ua': '"Chromium";v="131"', 'sec-ch-ua-platform': `a${'"'.repeat(100000)}x` });
  assert.equal(get(gw, '/x', { origin: `${'/'.repeat(100000)}x` }, '203.0.113.10', 'POST').reason, 'cross_site_csrf_blocked');
  assert.ok(performance.now() - started < 1000);
});

test('admin headers survive an Express mount path, encoded or upper-case spellings and a custom CSP', () => {
  const mw = createSecurityGateway({ ...BASE, trustedProxies: [] }).middleware();
  const mounted = run(mw, { url: '/users', originalUrl: '/admin/users' }); // app.use('/admin', mw)
  assert.equal(mounted.headers['X-Frame-Options'], 'DENY');
  assert.equal(run(mw, { url: '/', originalUrl: '/admin/../x' }).reason, 'path_traversal_or_uri_limit');
  for (const path of ['/admin', '/%61dmin/users', '/Admin/users', '/api/%61dmin/x']) {
    assert.equal(buildSecurityHeaders(path)['X-Frame-Options'], 'DENY', path);
    assert.match(buildSecurityHeaders(path)['Cache-Control'], /no-store/, path);
  }
  for (const csp of ["default-src 'self'; frame-ancestors https://partner.example; object-src 'none'", "default-src 'self'", 'frame-ancestors *']) {
    const served = buildSecurityHeaders('/admin', { csp })['Content-Security-Policy'];
    assert.equal(served.split('frame-ancestors').length, 2, served);
    assert.ok(served.endsWith("frame-ancestors 'none'"), served);
  }
  assert.equal(buildSecurityHeaders('/api/v10/x')['Cross-Origin-Resource-Policy'], 'same-site');
  assert.equal(buildSecurityHeaders('/api/v1/x')['Cross-Origin-Resource-Policy'], 'cross-origin');
  assert.doesNotMatch(buildSecurityHeaders('/')['Permissions-Policy'], /browsing-topics/);
  assert.equal(buildSecurityHeaders('/')['Strict-Transport-Security'], 'max-age=31536000; includeSubDomains');
});

test('deprecated and documentation address ranges are not global', () => {
  for (const ip of ['fec0::1', '192.88.99.1', '3fff::1', '5f00::1', '2001:10::1', '4000::1', '::ffff:192.88.99.1']) {
    assert.equal(isStrictlyGlobalIp(ip), false, ip);
  }
  for (const ip of ['2001:4860:4860::8888', '2a00:1450:4001::1', '192.88.98.1']) {
    assert.equal(isStrictlyGlobalIp(ip), true, ip);
  }
});

test('unprefixed cookies, control characters in redirects, and depth of byte arrays', () => {
  assert.equal(readHostCookie({ session: 'tossed' }, 'session'), '');
  assert.equal(readHostCookie({ session: 'dev' }, 'session', { allowUnprefixed: true }), 'dev');
  for (const bad of ['/\t/evil.example', '/\x01/evil.example', '/ok\x7f']) {
    assert.equal(safeInternalRedirect(bad), '/', JSON.stringify(bad));
  }
  const nested = new TextEncoder().encode('[[[[');
  assert.equal(new JsonDepthTracker(3).feed(nested), true);
  assert.equal(new JsonDepthTracker(3).feed(new Uint8Array(nested.buffer, 0, 3)), false);
  assert.throws(() => new JsonDepthTracker(3).feed({ parsed: [] }), TypeError);
});
