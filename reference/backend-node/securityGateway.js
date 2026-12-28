'use strict';

const net = require('net');

/**
 * Vendor-Neutral 7-Layer SaaS Defense-in-Depth Gateway & Primitives (Node.js Stdlib Only).
 *
 * Cross-language parity companion to `reference/backend-python-fastapi/security_gateway.py`:
 * 1. Multi-round percent-decoded Path Traversal & Null-byte Guard (400)
 * 2. Strict Global IPv4/IPv6 SSRF Guard (NAT64, 6to4, Teredo, ULA/IMDS fd00:ec2::254, Zone ID, CGNAT)
 * 3. Browser Client-Hints (Sec-CH-UA*) Coherence Guard (zero FP on non-Chromium browsers)
 * 4. Security Gateway Evaluator + HTTP/Express Middleware:
 *    - Unsafe HTTP method guard (TRACE/TRACK -> 405)
 *    - Header count/size bomb guard (431)
 *    - Raw header smuggling / duplicate-Host / CL.TE / CRLF / NUL / routing & method override guard (400)
 *    - Trusted Host, multi-value X-Forwarded-Host & RFC 7239 Forwarded host= guard (421)
 *    - Collapsed-slash path normalization (`//admin` -> `/admin`)
 *    - Cross-site Origin / Sec-Fetch-Site CSRF guard (403)
 *    - Canonical IP/NAT64/IPv4-mapped-IPv6 bounded sliding-window scanner auto-ban (403)
 * 5. 2026 Route-Tiered HTTP Security Headers (CSP3, Reporting-Endpoints, /admin DENY)
 * 6. RFC 6265bis __Host- Cookie Helpers, CWE-601 Safe Internal Redirect, and O(n) JsonDepthTracker
 */

const FORBIDDEN_OVERRIDE_HEADERS = new Set([
  'x-original-url',
  'x-rewrite-url',
  'x-override-url',
  'x-forwarded-prefix',
]);

const FORBIDDEN_METHOD_OVERRIDE_HEADERS = new Set([
  'x-http-method-override',
  'x-method-override',
  'x-http-method',
]);

const ALLOWED_HTTP_METHODS = new Set(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']);

const PATH_TRAVERSAL_RX = /(?:\.\.[/\\]|%2e%2e|%252e|\\|\x00)/i;
const PATH_SEGMENT_SPLIT_RX = /[/\\]/;
const SEGMENT_NAME_END_RX = /[;?#]/;
const MULTI_SLASH_RX = /\/{2,}/g;
// `//`, `/./` and `/;x/`: some servers drop these, so `/./actuator/env` is `/actuator/env` there
const EMPTY_SEGMENTS_RX = /\/(?:\.?(?:;[^/]*)?\/)+/g;
// The value ends at the next ';' or ',': stopping at a space let `app.example.com @evil.example` pass
const FORWARDED_HOST_RX = /(?:^|[;,\s])host\s*=\s*(?:"([^"]*)"(?=\s*(?:[;,]|$))|([^;,]*))/gi;
const HOST_PORT_RX = /^(\[[0-9a-f:.]+\]|[^[\]:]+)(?::[0-9]{1,5})?$/;

// A match is answered 403 and counts towards a ban, so the rules are kept narrow: product names
// end at a segment boundary (not `/blog/graphql-vs-rest`), and names that are also everyday words
// count only where the product itself listens (`/metrics`, not `/docs/metrics`).
// Remove what you serve yourself, or its visitors get banned: `/graphql`, `/mcp`, `/v1/models`,
// anything under `/metrics/`, or any path that ends in `.php` or `.map`.
const EXPLOIT_PATH_RX = new RegExp(
  // Files and directories that are never a page, anywhere in the path
  '(?:^|/)(?:\\.env|\\.git(?!book(?:/|$))|\\.svn|\\.hg|\\.aws|\\.ssh|\\.kube|\\.npmrc|\\.ht(?:access|passwd)|\\.mcp\\.json|' +
    'phpinfo\\.php|wp-config\\.php|xmlrpc\\.php|backup\\.zip|dump\\.sql|db\\.sql)' +
    // Other products' consoles, anywhere in the path
    '|(?:^|/)(?:id_rsa|wp-admin|wp-login|wp-json|phpmyadmin[\\d._-]*|adminer[\\d._-]*|jolokia|debug/pprof|manager/html|' +
    'openapi\\.json)(?=[/;.]|$)' +
    // Everyday words, only at the root
    '|^/(?:(?:api/)?(?:mcp|graphql|swagger(?:-ui|-resources)?|actuator)|metrics|solr|v1/chat/completions|v1/models)(?=[/;.]|$)' +
    '|\\.(?:src\\.js|map|php|asp|aspx|jsp|cgi|bak|sql|swp|old)$',
  'i'
);

const UA_CHROME_VER_RX = /(?:chrome|crios|edg)\/(\d{2,3})\./i;
const CH_CHROME_VER_RX = /"(?:google chrome|chromium|microsoft edge)"\s*;\s*v="(\d{2,3})"/gi;
const CH_HEADLESS_RX = /headlesschrome|phantomjs|electron/i;
const COOKIE_TOKEN_RX = /^[A-Za-z0-9_.-]{1,64}$/;

const INVALID_CLIENT_KEY = 'invalid-client-ip';

// ---------------------------------------------------------------------------
// 1. Safe Percent-Decode & Multi-Round Path Traversal Guard
// ---------------------------------------------------------------------------
function safePercentDecode(str) {
  return String(str).replace(/%([0-9A-Fa-f]{2})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)));
}

function normalizeSecurityPath(rawPath) {
  const s = String(rawPath || '/');
  return s.replace(MULTI_SLASH_RX, '/');
}

/** True if `path` is one of `prefixes` or below it: `/api/v1` covers `/api/v1/x`, not `/api/v10`. */
function pathUnder(path, prefixes) {
  return prefixes.some((prefix) => {
    const base = prefix.replace(/\/+$/, '');
    return path === base || path.startsWith(`${base}/`);
  });
}

function pathHasTraversal(rawPath, options = {}) {
  const maxDecodeRounds = Number.isInteger(options.maxDecodeRounds) ? options.maxDecodeRounds : 3;
  const decodeDelimiters = options.decodeDelimiters !== undefined ? Boolean(options.decodeDelimiters) : true;
  const pathStr = String(rawPath || '');
  const units = decodeDelimiters
    ? [pathStr]
    : pathStr.split(PATH_SEGMENT_SPLIT_RX).map((seg) => seg.split(';')[0]);

  for (const unit of units) {
    let candidate = unit;
    let settled = false;
    for (let round = 0; round <= maxDecodeRounds; round += 1) {
      if (candidate.includes('\x00')) return true;
      if (decodeDelimiters) {
        for (const seg of candidate.split(PATH_SEGMENT_SPLIT_RX)) {
          const head = seg.split(SEGMENT_NAME_END_RX, 1)[0];
          if (head === '..') return true;
        }
      } else if (candidate === '..') {
        return true;
      }
      const decoded = safePercentDecode(candidate);
      if (decoded === candidate) {
        settled = true;
        break;
      }
      candidate = decoded;
    }
    if (!settled) {
      // Still changing after maxDecodeRounds: layered-encoding evasion
      return true;
    }
  }
  return false;
}

// ---------------------------------------------------------------------------
// 2. IPv4 / IPv6 Parsing, Canonicalization & Strict Global IP Guard (SSRF)
// ---------------------------------------------------------------------------
function parseIPv4ToUint32(ip) {
  if (net.isIPv4(ip) !== true) return null;
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return null;
  }
  return (((parts[0] << 24) >>> 0) + ((parts[1] << 16) >>> 0) + ((parts[2] << 8) >>> 0) + parts[3]) >>> 0;
}

function uint32ToIPv4(u) {
  return `${(u >>> 24) & 255}.${(u >>> 16) & 255}.${(u >>> 8) & 255}.${u & 255}`;
}

function parseIPv6ToBigInt(rawIp) {
  let ip = String(rawIp || '').trim();
  if (!ip || ip.includes('%') || net.isIPv6(ip) !== true) return null;

  // Handle embedded dotted-quad IPv4 suffix (e.g., ::ffff:127.0.0.1 or 64:ff9b::169.254.169.254)
  const lastColon = ip.lastIndexOf(':');
  if (lastColon !== -1 && ip.slice(lastColon + 1).includes('.')) {
    const v4 = parseIPv4ToUint32(ip.slice(lastColon + 1));
    if (v4 === null) return null;
    const hi = ((v4 >>> 16) & 0xffff).toString(16);
    const lo = (v4 & 0xffff).toString(16);
    ip = `${ip.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const dblParts = ip.split('::');
  if (dblParts.length > 2) return null;

  let groups;
  if (dblParts.length === 2) {
    const left = dblParts[0] ? dblParts[0].split(':') : [];
    const right = dblParts[1] ? dblParts[1].split(':') : [];
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    groups = [...left, ...Array(missing).fill('0'), ...right];
  } else {
    groups = ip.split(':');
    if (groups.length !== 8) return null;
  }

  let acc = 0n;
  for (const g of groups) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(g)) return null;
    acc = (acc << 16n) | BigInt(parseInt(g, 16));
  }
  return acc;
}

function formatIPv6Canonical(big) {
  const groups = [];
  for (let i = 7; i >= 0; i -= 1) {
    groups.push(Number((big >> BigInt(i * 16)) & 0xffffn).toString(16));
  }
  return groups.join(':');
}

function isIPv4InCidr(u32, baseIp, prefixLen) {
  const base = parseIPv4ToUint32(baseIp);
  const mask = prefixLen === 0 ? 0 : (0xffffffff << (32 - prefixLen)) >>> 0;
  return (u32 & mask) === (base & mask);
}

function isIPv6InCidr(big, baseIp, prefixLen) {
  const base = parseIPv6ToBigInt(baseIp);
  const shift = BigInt(128 - prefixLen);
  return (big >> shift) === (base >> shift);
}

const BLOCKED_V4_CIDRS = [
  ['0.0.0.0', 8],
  ['10.0.0.0', 8],
  ['100.64.0.0', 10], // CGNAT RFC 6598
  ['127.0.0.0', 8], // Loopback
  ['169.254.0.0', 16], // Link-local & Cloud IMDSv1/v2
  ['172.16.0.0', 12], // RFC 1918
  ['192.0.0.0', 24], // IETF protocol assignments
  ['192.0.2.0', 24], // TEST-NET-1
  ['192.88.99.0', 24], // Deprecated 6to4 relay anycast (RFC 7526)
  ['192.168.0.0', 16], // RFC 1918
  ['198.18.0.0', 15], // Benchmarking
  ['198.51.100.0', 24], // TEST-NET-2
  ['203.0.113.0', 24], // TEST-NET-3
  ['224.0.0.0', 4], // Multicast
  ['240.0.0.0', 4], // Reserved & broadcast
];

const BLOCKED_V6_CIDRS = [
  ['::', 96], // Deprecated IPv4-compatible, ::, ::1
  ['64:ff9b::', 96], // NAT64 well-known (RFC 6052)
  ['64:ff9b:1::', 48], // NAT64 local-use (RFC 8215)
  ['100::', 64], // Discard-only (RFC 6666)
  ['2001::', 23], // IETF protocol assignments: Teredo, benchmarking, ORCHID
  ['2001:db8::', 32], // Documentation
  ['2002::', 16], // 6to4 (RFC 3056)
  ['3fff::', 20], // Documentation (RFC 9637)
  ['fc00::', 7], // ULA incl. AWS IPv6 IMDS fd00:ec2::254
  ['fe80::', 10], // Link-local
  ['fec0::', 10], // Deprecated site-local
  ['ff00::', 8], // Multicast
];

function isStrictlyGlobalIp(ipStr) {
  const raw = String(ipStr || '').trim();
  if (!raw || raw.includes('%')) return false;

  const v4 = parseIPv4ToUint32(raw);
  if (v4 !== null) {
    return !BLOCKED_V4_CIDRS.some(([base, pfx]) => isIPv4InCidr(v4, base, pfx));
  }

  const v6 = parseIPv6ToBigInt(raw);
  if (v6 === null) return false;

  // Unwrap IPv4-mapped IPv6 (::ffff:0:0/96) and evaluate the underlying IPv4 strictly
  if ((v6 >> 32n) === 0xffffn) {
    const mappedV4 = Number(v6 & 0xffffffffn) >>> 0;
    return !BLOCKED_V4_CIDRS.some(([base, pfx]) => isIPv4InCidr(mappedV4, base, pfx));
  }

  if (BLOCKED_V6_CIDRS.some(([base, pfx]) => isIPv6InCidr(v6, base, pfx))) {
    return false;
  }
  // Global Unicast IPv6 lives inside 2000::/3
  return isIPv6InCidr(v6, '2000::', 3);
}

function parseClientIp(rawIp) {
  let text = String(rawIp || '').trim();
  if (!text) return null;
  if (text.startsWith('[')) {
    const end = text.indexOf(']');
    if (end === -1) return null;
    text = text.slice(1, end);
  } else {
    const firstColon = text.indexOf(':');
    if (firstColon !== -1 && text.indexOf(':', firstColon + 1) === -1) {
      // IPv4 with port, e.g. "203.0.113.7:51234"
      text = text.slice(0, firstColon);
    }
  }
  // Strip IPv6 zone ID (e.g. fe80::1%eth0) for client bucketing
  const zoneIdx = text.indexOf('%');
  if (zoneIdx !== -1) text = text.slice(0, zoneIdx);

  const v4 = parseIPv4ToUint32(text);
  if (v4 !== null) return { version: 4, value: v4 };

  const v6 = parseIPv6ToBigInt(text);
  if (v6 === null) return null;

  // Unwrap IPv4-mapped IPv6 (::ffff:0:0/96) and NAT64 well-known (64:ff9b::/96)
  if ((v6 >> 32n) === 0xffffn || isIPv6InCidr(v6, '64:ff9b::', 96)) {
    return { version: 4, value: Number(v6 & 0xffffffffn) >>> 0 };
  }
  return { version: 6, value: v6 };
}

/** Parse `203.0.113.7` or `10.0.0.0/8` into an address range; throws on anything else. */
function parseCidr(entry) {
  const [base, length] = String(entry).trim().split('/');
  const addr = parseClientIp(base);
  const bits = addr && addr.version === 4 ? 32 : 128;
  const prefix = length === undefined ? bits : Number(length);
  // A /0 would let every client on the internet choose its own address
  if (!addr || !Number.isInteger(prefix) || prefix < 1 || prefix > bits) {
    throw new Error(`Not an IP address or CIDR range: ${entry}`);
  }
  const shift = BigInt(bits - prefix);
  return { version: addr.version, shift, network: BigInt(addr.value) >> shift };
}

function ipInRanges(rawIp, ranges) {
  const addr = parseClientIp(rawIp);
  return addr !== null && ranges.some((r) => r.version === addr.version && BigInt(addr.value) >> r.shift === r.network);
}

function canonicalClientKey(rawIp) {
  const parsed = parseClientIp(rawIp);
  if (!parsed) return INVALID_CLIENT_KEY;
  return parsed.version === 4 ? uint32ToIPv4(parsed.value) : formatIPv6Canonical(parsed.value);
}

function canonicalSubnetKey(rawIp, ipv4Prefix = 24, ipv6Prefix = 48) {
  const parsed = parseClientIp(rawIp);
  if (!parsed) return INVALID_CLIENT_KEY;
  if (parsed.version === 4) {
    const mask = ipv4Prefix === 0 ? 0 : (0xffffffff << (32 - ipv4Prefix)) >>> 0;
    return `${uint32ToIPv4((parsed.value & mask) >>> 0)}/${ipv4Prefix}`;
  }
  const shift = BigInt(128 - ipv6Prefix);
  const netBig = (parsed.value >> shift) << shift;
  return `${formatIPv6Canonical(netBig)}/${ipv6Prefix}`;
}

// ---------------------------------------------------------------------------
// 3. Browser Client-Hints (Sec-CH-UA*) Coherence Guard
// ---------------------------------------------------------------------------
function detectBrowserClientHintsIncoherence(userAgent, headers) {
  const low = Object.create(null);
  if (headers && typeof headers === 'object') {
    for (const [k, v] of Object.entries(headers)) {
      low[String(k).toLowerCase()] = String(v == null ? '' : v).trim();
    }
  }
  const chUa = low['sec-ch-ua'] || '';
  const chFull = low['sec-ch-ua-full-version-list'] || '';
  // Without the lookbehind `"+$` retries from every quote: one 15 KB header took 0.2 s
  const chPlat = (low['sec-ch-ua-platform'] || '').replace(/^"+|(?<!")"+$/g, '').toLowerCase();
  const chMob = low['sec-ch-ua-mobile'] || '';

  if (!(chUa || chFull || chPlat || chMob)) return null;
  if (CH_HEADLESS_RX.test(chUa) || CH_HEADLESS_RX.test(chFull)) {
    return 'headless_client_hints_brand';
  }
  const uaL = String(userAgent || '').toLowerCase();
  if (chPlat) {
    if (uaL.includes('windows nt') && !['windows', 'unknown', ''].includes(chPlat)) {
      return 'client_hints_platform_mismatch';
    }
    if (
      uaL.includes('macintosh') &&
      !uaL.includes('iphone') &&
      !uaL.includes('ipad') &&
      !['macos', 'unknown', ''].includes(chPlat)
    ) {
      return 'client_hints_platform_mismatch';
    }
    if (uaL.includes('android') && ['windows', 'macos', 'chrome os'].includes(chPlat)) {
      return 'client_hints_platform_mismatch';
    }
  }
  if (chMob === '?1' && (uaL.includes('windows nt') || (uaL.includes('macintosh') && !uaL.includes('mobile')))) {
    return 'client_hints_mobile_mismatch';
  }
  if (chUa) {
    const mUa = UA_CHROME_VER_RX.exec(String(userAgent || ''));
    if (mUa) {
      const uaV = parseInt(mUa[1], 10);
      const chVs = [];
      CH_CHROME_VER_RX.lastIndex = 0;
      let m;
      while ((m = CH_CHROME_VER_RX.exec(chUa)) !== null) {
        chVs.push(parseInt(m[1], 10));
      }
      if (chVs.length > 0 && chVs.every((cv) => Math.abs(uaV - cv) > 10)) {
        return 'client_hints_version_mismatch';
      }
    }
  }
  return null;
}

// ---------------------------------------------------------------------------
// 4. 2026 Route-Tiered HTTP Security Headers
// ---------------------------------------------------------------------------
const DEFAULT_CSP =
  "default-src 'self'; worker-src 'self'; manifest-src 'self'; media-src 'self'; " +
  "script-src-attr 'none'; object-src 'none'; base-uri 'self'; form-action 'self'; " +
  "frame-ancestors 'self'; upgrade-insecure-requests";

function buildSecurityHeaders(path, options = {}) {
  const normP = normalizeSecurityPath(path || '/');
  // Frameworks route the decoded path and some ignore case (Express does), so `/%61dmin` and
  // `/Admin` reach the admin pages: the stricter tiers go by the path as it may be routed.
  const routedP = normalizeSecurityPath(safePercentDecode(normP)).toLowerCase();
  const isAdminPath = routedP.startsWith('/admin') || routedP.startsWith('/api/admin');
  let corp = 'same-site';
  if (isAdminPath || routedP.startsWith('/api/auth')) {
    corp = 'same-origin';
  } else if (pathUnder(normP, ['/og', '/static', '/api/v1'])) {
    corp = 'cross-origin';
  }

  let effectiveCsp = options.csp || DEFAULT_CSP;
  let repHdr = null;
  if (options.reportingEndpoint) {
    const ep = String(options.reportingEndpoint).trim();
    if (/["\r\n\x00]/.test(ep)) {
      throw new Error('reportingEndpoint contains forbidden characters.');
    }
    let parsed;
    try {
      parsed = new URL(ep);
    } catch {
      throw new Error('reportingEndpoint must be a valid HTTPS URL.');
    }
    if (parsed.protocol !== 'https:' || !parsed.host) {
      throw new Error('reportingEndpoint must be a valid HTTPS URL.');
    }
    repHdr = `csp-endpoint="${ep}"`;
    if (!effectiveCsp.includes('report-to ')) {
      effectiveCsp = `${effectiveCsp}; report-to csp-endpoint`;
    }
  }

  if (isAdminPath) {
    // Browsers ignore X-Frame-Options when the CSP has frame-ancestors, whatever it says
    const kept = effectiveCsp
      .split(';')
      .map((directive) => directive.trim())
      .filter((directive) => directive && directive.split(/\s/, 1)[0].toLowerCase() !== 'frame-ancestors');
    effectiveCsp = [...kept, "frame-ancestors 'none'"].join('; ');
  }

  const out = {
    // `preload` is for you to add, on purpose: https://hstspreload.org/#opt-in
    'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
    'Content-Security-Policy': effectiveCsp,
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': isAdminPath ? 'DENY' : 'SAMEORIGIN',
    'Referrer-Policy': 'strict-origin-when-cross-origin',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=(), usb=(), display-capture=()',
    'Cross-Origin-Opener-Policy': 'same-origin-allow-popups',
    'Cross-Origin-Resource-Policy': corp,
    'X-Permitted-Cross-Domain-Policies': 'none',
  };
  if (repHdr) {
    out['Reporting-Endpoints'] = repHdr;
  }
  if (isAdminPath) {
    out['Cache-Control'] = 'no-store, no-cache, must-revalidate, private';
    out.Pragma = 'no-cache';
    out['X-Robots-Tag'] = 'noindex, nofollow, noarchive';
  } else if (routedP.startsWith('/api/')) {
    out['Cache-Control'] = 'no-store';
  }
  return out;
}

// ---------------------------------------------------------------------------
// 5. RFC 6265bis __Host- Cookie Helpers, Safe Internal Redirect, JsonDepthTracker
// ---------------------------------------------------------------------------
function buildHostCookieHeader(baseName, value, options = {}) {
  if (!COOKIE_TOKEN_RX.test(String(baseName || ''))) {
    throw new Error('Invalid cookie base name.');
  }
  const valStr = String(value == null ? '' : value);
  if (/[\r\n;\x00]/.test(valStr)) {
    throw new Error('Cookie value contains forbidden characters.');
  }
  const isHttps = options.isHttps !== undefined ? Boolean(options.isHttps) : true;
  const maxAge = Math.max(0, Math.trunc(Number(options.maxAge !== undefined ? options.maxAge : 86400)));
  const ss = ['Strict', 'Lax', 'None'].includes(options.sameSite) ? options.sameSite : 'Lax';
  const name = isHttps ? `__Host-${baseName}` : baseName;
  const parts = [`${name}=${valStr}`, `Max-Age=${maxAge}`, 'Path=/', 'HttpOnly', `SameSite=${ss}`];
  if (isHttps) parts.push('Secure');
  return parts.join('; ');
}

/**
 * Read `__Host-<name>`, the cookie a sibling subdomain can neither set nor shadow.
 *
 * `allowUnprefixed: true` also accepts plain `<name>` when the prefixed cookie is absent. Any
 * subdomain can plant that one in a browser that has no session yet, so use it only for local
 * HTTP development (`buildHostCookieHeader(..., { isHttps: false })`) or a short migration.
 */
function readHostCookie(cookies, baseName, { allowUnprefixed = false } = {}) {
  if (!cookies || typeof cookies !== 'object') return '';
  return cookies[`__Host-${baseName}`] || (allowUnprefixed && cookies[baseName]) || '';
}

function safeInternalRedirect(rawTarget, fallback = '/') {
  const target = String(rawTarget || '').trim();
  if (!target || target.length > 512) return fallback;
  if (/[\x00-\x1f\x7f\\]/.test(target)) return fallback; // browsers drop a tab: "/\t/evil.example" is "//evil.example"
  if (!target.startsWith('/') || target.startsWith('//')) return fallback;
  try {
    const parsed = new URL(target, 'https://example.invalid');
    if (parsed.origin !== 'https://example.invalid') return fallback;
  } catch {
    return fallback;
  }
  return target;
}

/** Counts UTF-8 bytes; accepts Buffer, any typed array (`fetch` streams yield Uint8Array) or string. */
class JsonDepthTracker {
  constructor(maxDepth = 32) {
    this.depth = 0;
    this.inStr = false;
    this.esc = false;
    this.maxDepth = Math.max(1, Math.trunc(Number(maxDepth)));
  }

  feed(chunk) {
    // String(uint8Array) is "123,91,..." and would never look nested
    let buf;
    if (ArrayBuffer.isView(chunk)) buf = Buffer.from(chunk.buffer, chunk.byteOffset, chunk.byteLength);
    else if (typeof chunk === 'string') buf = Buffer.from(chunk, 'utf8');
    else throw new TypeError('JsonDepthTracker.feed() needs bytes or a string.');
    let d = this.depth;
    let ins = this.inStr;
    let esc = this.esc;
    const md = this.maxDepth;
    for (let i = 0; i < buf.length; i += 1) {
      const b = buf[i];
      if (ins) {
        if (esc) {
          esc = false;
        } else if (b === 92) {
          esc = true;
        } else if (b === 34) {
          ins = false;
        }
      } else if (b === 34) {
        ins = true;
      } else if (b === 123 || b === 91) {
        d += 1;
        if (d > md) {
          this.depth = d;
          this.inStr = ins;
          this.esc = esc;
          return true;
        }
      } else if (b === 125 || b === 93) {
        if (d > 0) d -= 1;
      }
    }
    this.depth = d;
    this.inStr = ins;
    this.esc = esc;
    return false;
  }
}

// ---------------------------------------------------------------------------
// 6. Security Gateway Evaluator & HTTP/Express Middleware
// ---------------------------------------------------------------------------
function extractRawHeaderPairs(headersOrRaw) {
  const pairs = [];
  if (Array.isArray(headersOrRaw)) {
    if (headersOrRaw.length > 0 && Array.isArray(headersOrRaw[0])) {
      for (const [k, v] of headersOrRaw) {
        pairs.push([String(k), String(v)]);
      }
    } else {
      // Node.js req.rawHeaders flat array [k1, v1, k2, v2, ...]
      for (let i = 0; i + 1 < headersOrRaw.length; i += 2) {
        pairs.push([String(headersOrRaw[i]), String(headersOrRaw[i + 1])]);
      }
    }
    return pairs;
  }
  if (headersOrRaw && typeof headersOrRaw === 'object') {
    for (const [k, v] of Object.entries(headersOrRaw)) {
      if (Array.isArray(v)) {
        for (const item of v) pairs.push([String(k), String(item)]);
      } else if (v !== undefined) {
        pairs.push([String(k), String(v)]);
      }
    }
  }
  return pairs;
}

/**
 * @param {object} options
 * @param {string[]} options.allowedHosts Required. Host names this service answers to.
 * @param {string[]} options.allowedOrigins Origins allowed to send POST/PUT/PATCH/DELETE.
 * @param {string[]} [options.trustedProxies] Required by middleware(): addresses or CIDR ranges of
 *   your own reverse proxies, `'unix:'` for one that connects over a Unix socket, `[]` if clients
 *   connect directly. Only these may name the client in `X-Real-IP` (they must overwrite it, as
 *   templates/nginx and templates/caddy do), and they are never banned, because a ban on a proxy
 *   locks out everyone behind it.
 */
function createSecurityGateway(options = {}) {
  const allowedHosts = new Set((options.allowedHosts || []).map((h) => String(h).toLowerCase()));
  if (allowedHosts.size === 0) {
    throw new Error('allowedHosts is required; without it every Host header would be accepted.');
  }
  const trustsUnixSocket = (options.trustedProxies || []).includes('unix:');
  const trustedProxies = (options.trustedProxies || []).filter((entry) => entry !== 'unix:').map(parseCidr);
  const allowedOrigins = new Set((options.allowedOrigins || []).map((o) => String(o).toLowerCase().replace(/\/+$/, '')));
  const corsOpenPrefixes = Array.from(options.corsOpenPrefixes ?? ['/api/v1']);
  if (corsOpenPrefixes.some((prefix) => typeof prefix !== 'string' || !prefix.startsWith('/'))) {
    // '' (an unset environment variable) would exempt every path from the CSRF guard
    throw new Error("corsOpenPrefixes must be paths starting with '/'.");
  }
  // `??`, not `||`: 0 is a setting of its own (a limit of 0 bans on the first hit)
  const number = (name, fallback) => {
    const value = Number(options[name] ?? fallback);
    if (!Number.isFinite(value) || options[name] === '') throw new Error(`${name} must be a number.`);
    return value;
  };
  const scanIpLimit = number('scanIpLimit', 5);
  const scanSubnetLimit = number('scanSubnetLimit', 15);
  const scanWindowSec = number('scanWindowSec', 600);
  const banDurationSec = number('banDurationSec', 1800);
  const ipv4SubnetPrefix = number('ipv4SubnetPrefix', 24);
  const ipv6SubnetPrefix = number('ipv6SubnetPrefix', 48);
  if (!(ipv4SubnetPrefix > 0 && ipv4SubnetPrefix <= 32 && ipv6SubnetPrefix > 0 && ipv6SubnetPrefix <= 128)) {
    throw new Error('ipv4SubnetPrefix must be 1-32 and ipv6SubnetPrefix 1-128.');
  }
  const maxTrackedKeys = Math.max(16, number('maxTrackedKeys', 50000));
  const maxTrackedBans = Math.max(16, number('maxTrackedBans', maxTrackedKeys));
  const pathDecodeDelimiters = options.pathDecodeDelimiters !== undefined ? Boolean(options.pathDecodeDelimiters) : true;
  const rejectOverrideHeaders = options.rejectOverrideHeaders !== undefined ? Boolean(options.rejectOverrideHeaders) : true;
  const rejectMethodOverrideHeaders =
    options.rejectMethodOverrideHeaders !== undefined ? Boolean(options.rejectMethodOverrideHeaders) : true;
  const validateForwardedHost = options.validateForwardedHost !== undefined ? Boolean(options.validateForwardedHost) : true;
  const allowedMethods = options.allowedMethods
    ? new Set(Array.from(options.allowedMethods, (m) => String(m).toUpperCase()))
    : ALLOWED_HTTP_METHODS;
  const maxHeaderCount = Math.max(8, number('maxHeaderCount', 100));
  const maxHeaderBytes = Math.max(512, number('maxHeaderBytes', 16384));
  const maxQueryParams = Math.max(4, number('maxQueryParams', 40));
  const checkClientHintsCoherence =
    options.checkClientHintsCoherence !== undefined ? Boolean(options.checkClientHintsCoherence) : true;
  const nowFn = typeof options.nowFn === 'function' ? options.nowFn : () => Date.now() / 1000;

  const ipHits = new Map();
  const subHits = new Map();
  const bans = new Map();
  let banOverflows = 0;

  function pruneExpiredBans(now) {
    for (const [k, exp] of bans.entries()) {
      if (exp <= now) bans.delete(k);
      else break;
    }
  }

  function recordBan(key, now) {
    bans.delete(key);
    if (bans.size >= maxTrackedBans) {
      pruneExpiredBans(now);
      if (bans.size >= maxTrackedBans) {
        banOverflows += 1;
        return;
      }
    }
    bans.set(key, now + banDurationSec);
  }

  function hitWithinLimit(bucket, key, now, limit) {
    const prev = bucket.get(key) || [];
    bucket.delete(key);
    const fresh = prev.filter((t) => now - t < scanWindowSec);
    const within = fresh.length < limit;
    if (within) fresh.push(now);
    bucket.set(key, fresh);
    return within;
  }

  function enforceStateBounds(now) {
    pruneExpiredBans(now);
    for (const table of [ipHits, subHits]) {
      if (table.size <= maxTrackedKeys) continue;
      for (const [k, hits] of table.entries()) {
        if (!hits.length || now - hits[hits.length - 1] >= scanWindowSec) {
          table.delete(k);
        }
      }
      const excess = table.size - Math.floor((maxTrackedKeys * 9) / 10);
      if (excess > 0) {
        let removed = 0;
        for (const k of table.keys()) {
          table.delete(k);
          removed += 1;
          if (removed >= excess) break;
        }
      }
    }
  }

  // Accept only `host` or `host:port` with an allowlisted host. Cutting the value at its first ':'
  // let `app.example.com:@evil.example` through, which a URL built from it sends to evil.example.
  function isAllowedHost(value) {
    const match = HOST_PORT_RX.exec(value.trim().toLowerCase());
    return match !== null && allowedHosts.has(match[1]);
  }

  function evaluate(req) {
    const methodU = String(req.method || 'GET').toUpperCase();
    const rawPath = String(req.path || '/');
    const queryString = String(req.queryString || '');
    const clientIp = String(req.clientIp || '');
    const now = Number(nowFn());

    // 0) Unsafe HTTP Method Guard (TRACE/TRACK/CONNECT -> 405)
    if (!allowedMethods.has(methodU)) {
      return { allowed: false, statusCode: 405, reason: 'method_not_allowed' };
    }

    const rawPairs = extractRawHeaderPairs(req.rawHeaders || req.headers);
    if (rawPairs.length > maxHeaderCount) {
      return { allowed: false, statusCode: 431, reason: 'header_count_limit_exceeded' };
    }

    const hdrs = Object.create(null);
    const hostVals = [];
    const xfhVals = [];
    const fwdVals = [];
    const clVals = [];
    let authority;
    let hasTe = false;

    for (const [kRaw, vRaw] of rawPairs) {
      if (kRaw.length + vRaw.length > maxHeaderBytes) {
        return { allowed: false, statusCode: 431, reason: 'header_size_limit_exceeded' };
      }
      if (/[\r\n\x00]/.test(kRaw) || /[\r\n\x00]/.test(vRaw)) {
        return { allowed: false, statusCode: 400, reason: 'header_crlf_or_nul_injection' };
      }
      const kl = kRaw.toLowerCase();
      const vTrim = vRaw.trim();
      if (kl === 'host') {
        hostVals.push(vTrim.toLowerCase());
      } else if (kl === ':authority') {
        authority = vTrim.toLowerCase();
      } else if (kl === 'x-forwarded-host') {
        xfhVals.push(vTrim.toLowerCase());
      } else if (kl === 'forwarded') {
        fwdVals.push(vTrim);
      } else if (kl === 'content-length') {
        if (!/^\d+$/.test(vTrim)) {
          return { allowed: false, statusCode: 400, reason: 'malformed_content_length' };
        }
        clVals.push(vTrim);
      } else if (kl === 'transfer-encoding' && vTrim) {
        hasTe = true;
      }
      if (rejectOverrideHeaders && FORBIDDEN_OVERRIDE_HEADERS.has(kl) && vTrim) {
        return { allowed: false, statusCode: 400, reason: 'forbidden_routing_override_header' };
      }
      if (rejectMethodOverrideHeaders && FORBIDDEN_METHOD_OVERRIDE_HEADERS.has(kl) && vTrim) {
        return { allowed: false, statusCode: 400, reason: 'forbidden_method_override_header' };
      }
      hdrs[kl] = vRaw;
    }

    // HTTP/2 names the host in `:authority`. A Host header next to it has to say the same.
    if (authority !== undefined && hostVals[0] !== authority) hostVals.push(authority);
    if (hostVals.length > 1) {
      return { allowed: false, statusCode: 400, reason: 'duplicate_host_header' };
    }
    if ((hasTe && clVals.length > 0) || (clVals.length > 1 && new Set(clVals).size > 1)) {
      return { allowed: false, statusCode: 400, reason: 'http_request_smuggling_cl_te' };
    }

    // 1) Trusted Host, Multi-Value X-Forwarded-Host & RFC 7239 Forwarded host= Guard (421)
    if (!hostVals[0]) {
      return { allowed: false, statusCode: 400, reason: 'missing_host_header' };
    }
    if (!isAllowedHost(hostVals[0])) {
      return { allowed: false, statusCode: 421, reason: 'untrusted_host' };
    }
    if (validateForwardedHost) {
      const claimed = xfhVals.filter(Boolean).flatMap((rawXfh) => rawXfh.split(','));
      for (const rawFwd of fwdVals) {
        for (const fm of rawFwd.matchAll(FORWARDED_HOST_RX)) {
          claimed.push(fm[1] !== undefined ? fm[1] : fm[2]);
        }
      }
      if (!claimed.every(isAllowedHost)) {
        return { allowed: false, statusCode: 421, reason: 'untrusted_forwarded_host' };
      }
    }

    // `GET http://host/admin` (absolute-form) routes to /admin while the checks below see "http:/..."
    if (!rawPath.startsWith('/') && !(rawPath === '*' && methodU === 'OPTIONS')) {
      return { allowed: false, statusCode: 400, reason: 'unsupported_request_target' };
    }
    const normPath = normalizeSecurityPath(rawPath);

    // 2) URI/Query Length, HPP Param Bomb, NUL & Multi-Round Path Traversal Guard (400)
    const ampCount = queryString ? queryString.split('&').length - 1 : 0;
    if (
      rawPath.length > 1024 ||
      queryString.length > 4096 ||
      ampCount >= maxQueryParams ||
      rawPath.includes('\x00') ||
      queryString.includes('\x00') ||
      PATH_TRAVERSAL_RX.test(rawPath) ||
      pathHasTraversal(rawPath, { decodeDelimiters: pathDecodeDelimiters })
    ) {
      return { allowed: false, statusCode: 400, reason: 'path_traversal_or_uri_limit' };
    }

    // 3) Cross-Site CSRF / Origin Guard (403)
    const sfs = String(hdrs['sec-fetch-site'] || '').trim().toLowerCase();
    if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(methodU) && !pathUnder(normPath, corsOpenPrefixes)) {
      const origin = String(hdrs.origin || '').trim().toLowerCase().replace(/(?<!\/)\/+$/, '');
      if ((origin && !allowedOrigins.has(origin)) || (normPath.startsWith('/api/') && sfs === 'cross-site')) {
        return { allowed: false, statusCode: 403, reason: 'cross_site_csrf_blocked' };
      }
    }

    // 4) Active Auto-Ban Check (IP or canonical subnet)
    const ipKey = canonicalClientKey(clientIp);
    const subKey = canonicalSubnetKey(clientIp, ipv4SubnetPrefix, ipv6SubnetPrefix);
    for (const key of [ipKey, subKey]) {
      const until = bans.get(key);
      if (until === undefined) continue;
      if (now < until) {
        return { allowed: false, statusCode: 403, reason: 'scanner_auto_banned' };
      }
      bans.delete(key);
    }

    // 5) Exploit Scanner Path Detection + Auto-30min Ban (including percent-decoded /%2eenv)
    const decodedPath = safePercentDecode(normPath).replace(EMPTY_SEGMENTS_RX, '/');
    if (EXPLOIT_PATH_RX.test(normPath) || EXPLOIT_PATH_RX.test(decodedPath)) {
      // Any web page can make its visitors' browsers request `/.env` here. Refuse that too, but do
      // not count it: otherwise the page gets those visitors banned from your service. A scanner
      // may copy the header to escape the ban; it still gets nothing but 403.
      // Nor count a request without a client address (a Unix socket whose proxy names nobody):
      // all of these share one key, so a ban would lock out everybody.
      if (sfs !== 'cross-site' && clientIp && !ipInRanges(clientIp, trustedProxies)) {
        if (!hitWithinLimit(ipHits, ipKey, now, scanIpLimit)) {
          recordBan(ipKey, now);
        } else if (!hitWithinLimit(subHits, subKey, now, scanSubnetLimit)) {
          recordBan(subKey, now);
        }
        enforceStateBounds(now);
      }
      return { allowed: false, statusCode: 403, reason: 'exploit_scanner_path' };
    }

    // 6) Browser Client-Hints Coherence Guard
    if (checkClientHintsCoherence) {
      const anom = detectBrowserClientHintsIncoherence(hdrs['user-agent'] || '', hdrs);
      if (anom) {
        return { allowed: false, statusCode: 403, reason: anom };
      }
    }

    return { allowed: true, statusCode: 200, reason: 'ok' };
  }

  /** The connecting address, or the `X-Real-IP` it reports if it is one of our proxies. */
  function resolveClientIp(req) {
    const socket = req.socket || {};
    const peer = socket.remoteAddress || '';
    const reported = req.headers && req.headers['x-real-ip'];
    // A Unix socket has no address on either side. Checking only the peer's is not enough: that one
    // is also missing once a TCP client has hung up.
    const overUnixSocket = !peer && !socket.destroyed && socket.localAddress === undefined;
    const trusted = overUnixSocket ? trustsUnixSocket : ipInRanges(peer, trustedProxies);
    return trusted && parseClientIp(reported) ? reported : peer;
  }

  function middleware(headerOptions = {}) {
    if (options.trustedProxies === undefined) {
      // Neither default is safe: trusting X-Real-IP lets a client pick who gets banned, and ignoring
      // it behind a proxy gives all users one address, so one scanner bans everybody.
      throw new Error('Set trustedProxies: the addresses of your reverse proxies, or [] if clients connect directly.');
    }
    return function securityGatewayMiddleware(req, res, next) {
      // Express strips the mount path from `url`: under app.use('/admin', ...) it is just "/"
      const fullUrl = String(req.originalUrl || req.url || '/');
      const qIdx = fullUrl.indexOf('?');
      const rawPath = qIdx === -1 ? fullUrl : fullUrl.slice(0, qIdx);
      const queryString = qIdx === -1 ? '' : fullUrl.slice(qIdx + 1);
      const decision = evaluate({
        method: req.method,
        path: rawPath,
        queryString,
        rawHeaders: Array.isArray(req.rawHeaders) && req.rawHeaders.length ? req.rawHeaders : undefined,
        headers: req.headers,
        clientIp: resolveClientIp(req),
      });

      const secHeaders = buildSecurityHeaders(rawPath, headerOptions);
      if (res && typeof res.setHeader === 'function') {
        for (const [k, v] of Object.entries(secHeaders)) {
          res.setHeader(k, v);
        }
      }

      if (!decision.allowed) {
        res.statusCode = decision.statusCode;
        res.setHeader('Content-Type', 'application/json; charset=utf-8');
        res.end(JSON.stringify({ detail: decision.reason }));
        return;
      }
      if (typeof next === 'function') next();
    };
  }

  return {
    evaluate,
    middleware,
    getBanOverflows: () => banOverflows,
  };
}

module.exports = {
  INVALID_CLIENT_KEY,
  FORBIDDEN_OVERRIDE_HEADERS,
  FORBIDDEN_METHOD_OVERRIDE_HEADERS,
  ALLOWED_HTTP_METHODS,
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
};
