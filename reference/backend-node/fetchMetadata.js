'use strict';

/**
 * Fetch Metadata request policies for the cross-origin isolated frame pattern
 * (zero dependencies).
 *
 * Browsers attach `Sec-Fetch-Site`, `Sec-Fetch-Mode` and `Sec-Fetch-Dest` to requests sent to
 * potentially trustworthy URLs (https, localhost). Page scripts cannot set or change them
 * (they are forbidden request headers), so the server learns HOW a request was triggered:
 * a cross-site <form> post, an <img>/<script> probe, a top-level visit, a frame load, or a
 * fetch() from the page itself — before any session or token logic runs.
 *
 * What these policies are NOT: authentication. Non-browser clients can send any headers and
 * old browsers send none, so a request without the headers is allowed by default and must
 * still pass the Origin check and the single-use frame token.
 */

const VARY_FETCH_METADATA = 'Sec-Fetch-Site, Sec-Fetch-Mode, Sec-Fetch-Dest';

function headerValue(headers, name) {
  if (!headers) return '';
  const raw = typeof headers.get === 'function' ? headers.get(name) : headers[name];
  const value = Array.isArray(raw) ? raw[0] : raw;
  return typeof value === 'string' ? value.trim().toLowerCase() : '';
}

/** Read the three Fetch Metadata headers (lower-cased; '' when absent). */
function readFetchMetadata(headers) {
  return {
    site: headerValue(headers, 'sec-fetch-site'),
    mode: headerValue(headers, 'sec-fetch-mode'),
    dest: headerValue(headers, 'sec-fetch-dest'),
  };
}

const allow = (reason) => ({ allowed: true, reason });
const deny = (reason) => ({ allowed: false, reason });
const methodOf = (req) => String((req && req.method) || 'GET').toUpperCase();

/**
 * Resource Isolation Policy — for the parent app's pages and APIs.
 *
 * Allows: requests without Fetch Metadata, same-origin, user-initiated (`none`),
 * same-site (configurable), and cross-site top-level GET/HEAD navigations (links into the app).
 * Rejects every other cross-site request: <form> POST (CSRF), <img>/<script>/no-cors probes
 * (XS-Leaks, XSSI), cross-site fetch(), cross-site <iframe>/<object>/<embed>, and cross-site
 * WebSocket handshakes (CSWSH).
 */
function resourceIsolationPolicy({ allowSameSite = true, allowCrossSiteNavigation = true } = {}) {
  return (req) => {
    const { site, mode, dest } = readFetchMetadata(req && req.headers);
    if (!site) return allow('no-fetch-metadata');
    if (site === 'same-origin' || site === 'none') return allow(`site:${site}`);
    if (site === 'same-site' && allowSameSite) return allow('site:same-site');
    const method = methodOf(req);
    if (
      allowCrossSiteNavigation &&
      mode === 'navigate' &&
      (method === 'GET' || method === 'HEAD') &&
      (dest === 'document' || dest === '') // '' = Chromium 76-79 sent no Sec-Fetch-Dest
    ) {
      return allow('cross-site-top-level-navigation');
    }
    return deny(`${site} ${mode || '?'}->${dest || '?'} ${method}`);
  };
}

/**
 * Framed-Document Policy — for the isolated form page itself (e.g. `GET /form`).
 *
 * The form only makes sense inside the parent's <iframe>, so the server refuses to render it
 * as a top-level page (typed URL, link, window.open), inside <object>/<embed>/fenced frames,
 * or to fetch()/no-cors reads. WHICH parent may frame it is still decided by CSP
 * `frame-ancestors`: Fetch Metadata does not carry the parent's origin.
 */
function framedDocumentPolicy({ allowMissing = true } = {}) {
  return (req) => {
    const { site, mode, dest } = readFetchMetadata(req && req.headers);
    if (!site) return allowMissing ? allow('no-fetch-metadata') : deny('fetch-metadata-required');
    const method = methodOf(req);
    if (method !== 'GET' && method !== 'HEAD') return deny(`method:${method}`);
    if (mode !== 'navigate') return deny(`mode:${mode || '?'}`);
    if (dest !== 'iframe' && dest !== 'frame') return deny(`dest:${dest || '?'}`);
    return allow(`framed:${site}`);
  };
}

/**
 * Same-Origin API Policy — for state-changing endpoints that only the isolated frame's own
 * scripts call with fetch() on their own origin (e.g. `POST /api/submit` on the sandbox origin).
 *
 * Requires `Sec-Fetch-Site: same-origin`, a fetch-style mode and an empty destination.
 * Rejects cross-site AND same-site callers (a sibling subdomain is not the sandbox), <form>
 * navigations and no-cors requests. A sandboxed iframe WITHOUT `allow-same-origin` has an
 * opaque origin, so its own calls arrive as cross-site with `Origin: null` and are rejected.
 */
function sameOriginApiPolicy({ allowMissing = true } = {}) {
  return (req) => {
    const { site, mode, dest } = readFetchMetadata(req && req.headers);
    if (!site) return allowMissing ? allow('no-fetch-metadata') : deny('fetch-metadata-required');
    if (site !== 'same-origin') return deny(`site:${site}`);
    if (mode !== 'cors' && mode !== 'same-origin') return deny(`mode:${mode || '?'}`);
    if (dest && dest !== 'empty') return deny(`dest:${dest}`);
    return allow('same-origin-fetch');
  };
}

function normalizeOrigin(value) {
  // Without the lookbehind the pattern retries from every '/', and the client chooses how many
  return String(value || '').trim().toLowerCase().replace(/(?<!\/)\/+$/, '');
}

/**
 * CORS API Policy — for an API on its own origin (e.g. https://api.example.com) that the
 * isolated frame calls with fetch(). Requires a CORS-mode fetch with an empty destination
 * from one of `allowedOrigins`; rejects <form> posts and no-cors "simple" requests, which a
 * browser sends without a preflight.
 */
function corsApiPolicy({ allowedOrigins, allowMissing = true } = {}) {
  const allowed = new Set((allowedOrigins || []).map(normalizeOrigin).filter(Boolean));
  if (allowed.size === 0) throw new Error('corsApiPolicy requires at least one allowed origin.');
  return (req) => {
    const headers = req && req.headers;
    const { site, mode, dest } = readFetchMetadata(headers);
    const origin = normalizeOrigin(headerValue(headers, 'origin'));
    if (!site) {
      if (!allowMissing) return deny('fetch-metadata-required');
      return origin && !allowed.has(origin) ? deny('origin') : allow('no-fetch-metadata');
    }
    if (mode !== 'cors') return deny(`mode:${mode || '?'}`);
    if (dest && dest !== 'empty') return deny(`dest:${dest}`);
    if (!allowed.has(origin)) return deny('origin');
    return allow(`cors:${site}`);
  };
}

function appendVary(res, value) {
  const current = res.getHeader && res.getHeader('Vary');
  const existing = String(current || '')
    .split(',')
    .map((v) => v.trim())
    .filter(Boolean);
  const lower = new Set(existing.map((v) => v.toLowerCase()));
  for (const name of value.split(',').map((v) => v.trim())) {
    if (!lower.has(name.toLowerCase())) existing.push(name);
  }
  res.setHeader('Vary', existing.join(', '));
}

/**
 * Apply `policy` to a Node http (or Express) request. Returns true when the request may
 * continue; otherwise sends a 403 and returns false.
 *
 * Adds `Vary: Sec-Fetch-Site, Sec-Fetch-Mode, Sec-Fetch-Dest` to BOTH outcomes: if a cache
 * stored an allowed response without it, a later cross-site probe would be answered from
 * the cache and never reach this check.
 *
 * `reportOnly: true` calls `onDeny` but lets the request through — roll out that way first to
 * find legitimate cross-site entry points (payment-gateway return URLs, OAuth `form_post`
 * callbacks, SAML ACS) and give them their own policy before enforcing.
 */
function enforceFetchMetadata(policy, req, res, { onDeny, reportOnly = false } = {}) {
  appendVary(res, VARY_FETCH_METADATA);
  const decision = policy(req);
  if (decision.allowed) return true;
  if (onDeny) onDeny(decision, req);
  if (reportOnly) return true;
  res.statusCode = 403;
  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Cache-Control', 'no-store');
  res.end(JSON.stringify({ error: 'fetch_metadata_rejected' }));
  return false;
}

/** Express/Connect-style middleware wrapper. */
function fetchMetadataMiddleware(policy, options) {
  return (req, res, next) => {
    if (enforceFetchMetadata(policy, req, res, options)) next();
  };
}

module.exports = {
  VARY_FETCH_METADATA,
  readFetchMetadata,
  resourceIsolationPolicy,
  framedDocumentPolicy,
  sameOriginApiPolicy,
  corsApiPolicy,
  enforceFetchMetadata,
  fetchMetadataMiddleware,
};
