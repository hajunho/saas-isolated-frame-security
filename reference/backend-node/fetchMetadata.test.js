'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const {
  VARY_FETCH_METADATA,
  readFetchMetadata,
  resourceIsolationPolicy,
  framedDocumentPolicy,
  sameOriginApiPolicy,
  corsApiPolicy,
  enforceFetchMetadata,
  fetchMetadataMiddleware,
} = require('./fetchMetadata');

const SANDBOX_ORIGIN = 'https://sandbox.example-secure.net';
const ATTACKER = 'https://attacker.example.net';

function ctx(method, site, mode, dest, extra = {}) {
  const headers = { ...extra };
  if (site) headers['sec-fetch-site'] = site;
  if (mode) headers['sec-fetch-mode'] = mode;
  if (dest) headers['sec-fetch-dest'] = dest;
  return { method, headers };
}

// The header sets a browser sends for each way a request can be triggered.
const REQ = {
  legacyBrowser: ctx('GET'),
  typedUrl: ctx('GET', 'none', 'navigate', 'document', { 'sec-fetch-user': '?1' }),
  crossSiteLink: ctx('GET', 'cross-site', 'navigate', 'document'),
  crossSiteFormPost: ctx('POST', 'cross-site', 'navigate', 'document', { origin: ATTACKER }),
  crossSiteImg: ctx('GET', 'cross-site', 'no-cors', 'image'),
  crossSiteScript: ctx('GET', 'cross-site', 'no-cors', 'script'),
  crossSiteFetch: ctx('POST', 'cross-site', 'cors', 'empty', { origin: ATTACKER }),
  crossSiteNoCorsPost: ctx('POST', 'cross-site', 'no-cors', 'empty', { origin: ATTACKER }),
  crossSiteIframe: ctx('GET', 'cross-site', 'navigate', 'iframe'),
  crossSiteObject: ctx('GET', 'cross-site', 'navigate', 'object'),
  crossSiteWebSocket: ctx('GET', 'cross-site', 'websocket', 'websocket', { origin: ATTACKER }),
  sameSiteFetch: ctx('POST', 'same-site', 'cors', 'empty', { origin: 'https://blog.example.com' }),
  sameSiteIframe: ctx('GET', 'same-site', 'navigate', 'iframe'),
  sameOriginFetch: ctx('POST', 'same-origin', 'cors', 'empty', { origin: SANDBOX_ORIGIN }),
  sameOriginFormPost: ctx('POST', 'same-origin', 'navigate', 'document', { origin: SANDBOX_ORIGIN }),
  sameOriginIframeReload: ctx('GET', 'same-origin', 'navigate', 'iframe'),
  // sandboxed iframe without allow-same-origin: opaque origin
  opaqueSandboxFetch: ctx('POST', 'cross-site', 'cors', 'empty', { origin: 'null' }),
};

function expectMatrix(policy, expected) {
  for (const [name, want] of Object.entries(expected)) {
    const got = policy(REQ[name]);
    assert.equal(got.allowed, want, `${name}: expected ${want ? 'allow' : 'deny'}, got ${JSON.stringify(got)}`);
  }
}

test('reads Fetch Metadata from Node header objects and WHATWG Headers', () => {
  assert.deepEqual(readFetchMetadata({ 'sec-fetch-site': 'Cross-Site', 'sec-fetch-mode': 'cors' }), {
    site: 'cross-site',
    mode: 'cors',
    dest: '',
  });
  const h = new Headers({ 'Sec-Fetch-Site': 'same-origin', 'Sec-Fetch-Dest': 'empty' });
  assert.deepEqual(readFetchMetadata(h), { site: 'same-origin', mode: '', dest: 'empty' });
  assert.deepEqual(readFetchMetadata(undefined), { site: '', mode: '', dest: '' });
});

test('resource isolation policy: parent app pages and APIs', () => {
  expectMatrix(resourceIsolationPolicy(), {
    legacyBrowser: true,
    typedUrl: true,
    crossSiteLink: true,
    sameSiteFetch: true,
    sameOriginFetch: true,
    sameOriginFormPost: true,
    crossSiteFormPost: false, // CSRF
    crossSiteImg: false, // XS-Leak probe
    crossSiteScript: false, // XSSI
    crossSiteFetch: false,
    crossSiteNoCorsPost: false,
    crossSiteIframe: false, // framing (CSP frame-ancestors is the primary control)
    crossSiteObject: false,
    crossSiteWebSocket: false, // cross-site WebSocket hijacking
  });
  expectMatrix(resourceIsolationPolicy({ allowSameSite: false }), { sameSiteFetch: false, sameOriginFetch: true });
  expectMatrix(resourceIsolationPolicy({ allowCrossSiteNavigation: false }), { crossSiteLink: false, typedUrl: true });
});

test('framed-document policy: the isolated form renders only inside a frame', () => {
  expectMatrix(framedDocumentPolicy(), {
    crossSiteIframe: true,
    sameSiteIframe: true,
    sameOriginIframeReload: true,
    legacyBrowser: true,
    typedUrl: false, // opened top-level
    crossSiteLink: false,
    crossSiteObject: false,
    crossSiteFormPost: false,
    crossSiteImg: false,
    crossSiteFetch: false,
    sameOriginFetch: false,
  });
  expectMatrix(framedDocumentPolicy({ allowMissing: false }), { legacyBrowser: false, crossSiteIframe: true });
});

test('same-origin API policy: only the frame\'s own fetch() reaches the submit endpoint', () => {
  expectMatrix(sameOriginApiPolicy(), {
    sameOriginFetch: true,
    legacyBrowser: true,
    sameSiteFetch: false, // a sibling subdomain is not the sandbox
    crossSiteFetch: false,
    crossSiteFormPost: false,
    crossSiteNoCorsPost: false,
    sameOriginFormPost: false, // navigation, not fetch()
    opaqueSandboxFetch: false, // iframe sandbox without allow-same-origin
    typedUrl: false,
  });
  expectMatrix(sameOriginApiPolicy({ allowMissing: false }), { legacyBrowser: false });
});

test('CORS API policy: separate API origin called by the sandbox frame', () => {
  const policy = corsApiPolicy({ allowedOrigins: [`${SANDBOX_ORIGIN}/`] });
  const fromSandbox = ctx('POST', 'cross-site', 'cors', 'empty', { origin: SANDBOX_ORIGIN });
  assert.equal(policy(fromSandbox).allowed, true);
  assert.equal(policy(REQ.crossSiteFetch).allowed, false); // wrong origin
  assert.equal(policy(REQ.opaqueSandboxFetch).allowed, false); // Origin: null
  assert.equal(policy(ctx('POST', 'cross-site', 'no-cors', 'empty', { origin: SANDBOX_ORIGIN })).allowed, false);
  assert.equal(policy(ctx('POST', 'cross-site', 'navigate', 'document', { origin: SANDBOX_ORIGIN })).allowed, false);
  assert.equal(policy(ctx('POST')).allowed, true); // legacy / server-to-server without Origin
  assert.equal(policy(ctx('POST', '', '', '', { origin: ATTACKER })).allowed, false);
  assert.throws(() => corsApiPolicy({ allowedOrigins: [] }), /at least one/);
});

function fakeRes(initialHeaders = {}) {
  const headers = Object.fromEntries(Object.entries(initialHeaders).map(([k, v]) => [k.toLowerCase(), v]));
  return {
    statusCode: 200,
    body: undefined,
    headers,
    setHeader(k, v) {
      headers[k.toLowerCase()] = v;
    },
    getHeader(k) {
      return headers[k.toLowerCase()];
    },
    end(b) {
      this.body = b;
    },
  };
}

test('enforce: 403 with a generic body; Vary on both outcomes', () => {
  const denied = fakeRes();
  assert.equal(enforceFetchMetadata(sameOriginApiPolicy(), REQ.crossSiteFormPost, denied), false);
  assert.equal(denied.statusCode, 403);
  assert.deepEqual(JSON.parse(denied.body), { error: 'fetch_metadata_rejected' });
  assert.equal(denied.headers['cache-control'], 'no-store');
  assert.equal(denied.headers.vary, VARY_FETCH_METADATA);

  const allowed = fakeRes({ Vary: 'Accept-Encoding' });
  assert.equal(enforceFetchMetadata(resourceIsolationPolicy(), REQ.typedUrl, allowed), true);
  assert.equal(allowed.body, undefined);
  assert.equal(allowed.headers.vary, `Accept-Encoding, ${VARY_FETCH_METADATA}`);

  const seen = [];
  enforceFetchMetadata(framedDocumentPolicy(), REQ.typedUrl, fakeRes(), { onDeny: (d) => seen.push(d.reason) });
  assert.deepEqual(seen, ['dest:document']);
});

test('report-only mode logs the violation but lets the request through', () => {
  const seen = [];
  const res = fakeRes();
  const passed = enforceFetchMetadata(resourceIsolationPolicy(), REQ.crossSiteFormPost, res, {
    reportOnly: true,
    onDeny: (d) => seen.push(d.reason),
  });
  assert.equal(passed, true);
  assert.equal(res.statusCode, 200);
  assert.equal(res.body, undefined);
  assert.deepEqual(seen, ['cross-site navigate->document POST']);
});

test('express-style middleware calls next() only when allowed', () => {
  const mw = fetchMetadataMiddleware(framedDocumentPolicy());
  let nextCalls = 0;
  mw(REQ.crossSiteIframe, fakeRes(), () => (nextCalls += 1));
  const res = fakeRes();
  mw(REQ.typedUrl, res, () => (nextCalls += 1));
  assert.equal(nextCalls, 1);
  assert.equal(res.statusCode, 403);
});

test('a long hostile Origin header takes no noticeable time', () => {
  const policy = corsApiPolicy({ allowedOrigins: ['https://app.example.com/'] });
  const started = performance.now();
  assert.equal(policy({ headers: { origin: `${'/'.repeat(100000)}x` } }).allowed, false);
  assert.ok(performance.now() - started < 1000);
  assert.equal(policy({ headers: { origin: 'https://app.example.com//' } }).allowed, true);
});
