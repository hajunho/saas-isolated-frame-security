'use strict';

/**
 * Local Dual-Origin Reference Demo (Zero Dependencies)
 *
 * Starts TWO distinct origins on localhost to demonstrate Cross-Origin Isolated Sandbox Framing:
 *   1) Parent SaaS Origin : http://localhost:4100
 *   2) Sandbox Frame Origin: http://127.0.0.1:4200  (different host + port = cross-origin!)
 *
 * Run:
 *   node reference/backend-node/server.js
 * Then open http://localhost:4100 in your browser.
 * Set LOG_FETCH_METADATA=1 to print the Sec-Fetch-* headers of every request.
 */

const http = require('node:http');
const crypto = require('node:crypto');
const { ScopedFrameTokenService } = require('./frameToken');
const {
  readFetchMetadata,
  resourceIsolationPolicy,
  framedDocumentPolicy,
  sameOriginApiPolicy,
  enforceFetchMetadata,
} = require('./fetchMetadata');

const PARENT_PORT = Number(process.env.PARENT_PORT || 4100);
const SANDBOX_PORT = Number(process.env.SANDBOX_PORT || 4200);
const PARENT_ORIGIN = `http://localhost:${PARENT_PORT}`;
const SANDBOX_ORIGIN = `http://127.0.0.1:${SANDBOX_PORT}`;

const tokenService = new ScopedFrameTokenService({
  secret: process.env.FRAME_TOKEN_SECRET || crypto.randomBytes(32).toString('hex'),
  defaultTtlSec: 300,
});

// Fetch Metadata policy per route (see docs/FETCH_METADATA_ISOLATION.md).
// localhost and 127.0.0.1 are different sites, so the frame load arrives as cross-site.
const PARENT_POLICIES = {
  '/api/frame-token': sameOriginApiPolicy(), // only the app's own fetch() may mint a token
};
const PARENT_DEFAULT_POLICY = resourceIsolationPolicy();
const SANDBOX_POLICIES = {
  '/form': framedDocumentPolicy(), // the form renders only inside a frame
  '/api/submit': sameOriginApiPolicy(), // only the frame's own fetch() may submit
};
const SANDBOX_DEFAULT_POLICY = resourceIsolationPolicy({ allowSameSite: false });

function guard(label, policies, fallback, req, res, pathname) {
  if (process.env.LOG_FETCH_METADATA) {
    const m = readFetchMetadata(req.headers);
    console.log(`[${label}] ${req.method} ${pathname} site=${m.site || '-'} mode=${m.mode || '-'} dest=${m.dest || '-'}`);
  }
  const reportOnly = Boolean(process.env.FETCH_METADATA_REPORT_ONLY); // rollout step 1: log, do not block
  return enforceFetchMetadata(policies[pathname] || fallback, req, res, {
    reportOnly,
    onDeny: (decision) =>
      console.warn(`[${label}] Fetch Metadata ${reportOnly ? 'would reject' : 'rejected'} ${req.method} ${pathname}: ${decision.reason}`),
  });
}

// Not `new URL(req.url, base)`: it throws on a target such as `//`, and one uncaught exception in a
// request handler ends the process for everybody.
function requestPathname(req, res) {
  const pathname = req.url.split('?', 1)[0];
  if (pathname.startsWith('/')) return pathname;
  res.writeHead(400, { 'Content-Type': 'text/plain' });
  res.end('Bad request');
  return null;
}

function bodyError(status, message) {
  return Object.assign(new Error(message), { status });
}

function readJsonBody(req, limitBytes = 16_384, drainCapBytes = 1_048_576) {
  return new Promise((resolve, reject) => {
    let total = 0;
    let tooLarge = Number(req.headers['content-length']) > limitBytes;
    const chunks = [];
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > limitBytes) tooLarge = true;
      if (!tooLarge) {
        chunks.push(chunk);
        return;
      }
      // Lingering drain (as nginx does): read and discard the rest so the client can finish
      // sending and then read the 413. Closing with unread data makes the kernel send a TCP
      // RST, and the client may see ECONNRESET instead of the status. Never drain more than
      // drainCapBytes.
      chunks.length = 0;
      if (total > drainCapBytes) req.destroy();
    });
    req.on('end', () => {
      if (tooLarge) {
        reject(bodyError(413, 'Payload too large'));
        return;
      }
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}'));
      } catch {
        reject(bodyError(400, 'Invalid JSON'));
      }
    });
    // Destroyed past the drain cap, or the client went away (no-op once settled)
    req.on('close', () => reject(tooLarge ? bodyError(413, 'Payload too large') : bodyError(400, 'Request aborted')));
    req.on('error', reject);
  });
}

// ── 1) Parent SaaS Server (:4100) ────────────────────────────────────────────
const parentHtml = `<!doctype html>
<html lang="ko">
<head>
  <meta charset="utf-8" />
  <title>Parent SaaS App (localhost:${PARENT_PORT})</title>
  <style>
    body { font-family: system-ui, sans-serif; background: #0f172a; color: #f8fafc; max-width: 760px; margin: 36px auto; padding: 0 20px; }
    .card { background: #1e293b; border: 1px solid #334155; border-radius: 14px; padding: 20px; margin-bottom: 18px; }
    iframe { width: 100%; height: 340px; border: 2px solid #10b981; border-radius: 12px; background: #020617; }
    button { background: #10b981; color: #022c22; font-weight: 700; border: 0; border-radius: 8px; padding: 8px 14px; cursor: pointer; }
    pre { background: #020617; padding: 12px; border-radius: 8px; font-size: 12px; overflow: auto; }
  </style>
</head>
<body>
  <h1>Parent SaaS Origin (<code>${PARENT_ORIGIN}</code>)</h1>
  <div class="card">
    <p>아래 민감 폼은 <strong>별도 교차 출처(<code>${SANDBOX_ORIGIN}</code>)</strong>의 샌드박스 iframe 안에서만 렌더링됩니다.</p>
    <button id="probeBtn">부모 페이지에서 iframe DOM 읽기 시도 (SOP 차단 테스트)</button>
    <pre id="statusLog">초기화 중...</pre>
  </div>
  <div class="card">
    <iframe
      id="secureFrame"
      title="Isolated Sensitive Form"
      sandbox="allow-scripts allow-forms allow-same-origin"
      referrerpolicy="no-referrer"
    ></iframe>
  </div>
  <script>
    const SANDBOX_ORIGIN = ${JSON.stringify(SANDBOX_ORIGIN)};
    const logEl = document.getElementById('statusLog');
    const frame = document.getElementById('secureFrame');
    let pendingToken = null;
    const handshakeNonce = crypto.randomUUID();

    function log(msg) { logEl.textContent = new Date().toLocaleTimeString() + '  ' + msg + '\\n' + logEl.textContent; }

    async function bootFrame() {
      const resp = await fetch('/api/frame-token', { method: 'POST' });
      const data = await resp.json();
      pendingToken = data.token;
      frame.src = SANDBOX_ORIGIN + '/form?nonce=' + encodeURIComponent(handshakeNonce);
      log('1회용 5분 프레임 토큰 발급 완료 (expires: ' + data.expiresAt + ')');
    }

    window.addEventListener('message', (event) => {
      if (event.origin !== SANDBOX_ORIGIN || event.source !== frame.contentWindow) return;
      if (event.data?.type === 'SANDBOX_READY' && event.data?.nonce === handshakeNonce && pendingToken) {
        frame.contentWindow.postMessage({ type: 'INIT_FRAME_TOKEN', token: pendingToken, nonce: handshakeNonce }, SANDBOX_ORIGIN);
        pendingToken = null;
        log('샌드박스 프레임 핸드셰이크 완료 (민감 입력값은 부모와 공유되지 않음)');
      } else if (event.data?.type === 'SANDBOX_SUBMITTED' && event.data?.nonce === handshakeNonce) {
        log('✅ 제출 완료 이벤트 수신 (원문 미포함): ' + JSON.stringify(event.data.receipt));
      }
    });

    document.getElementById('probeBtn').addEventListener('click', () => {
      try {
        const doc = frame.contentDocument;
        log('⚠️ 예기치 않게 접근됨: ' + Boolean(doc));
      } catch (err) {
        log('🛡️ 브라우저 SOP에 의해 부모 페이지의 iframe DOM 접근이 차단됨: ' + err.message);
      }
    });

    bootFrame();
  </script>
</body>
</html>`;

const parentServer = http.createServer((req, res) => {
  res.setHeader('Content-Security-Policy', `default-src 'self' 'unsafe-inline'; frame-src ${SANDBOX_ORIGIN}; frame-ancestors 'none';`);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  const pathname = requestPathname(req, res);
  if (pathname === null) return;
  if (!guard('Parent SaaS', PARENT_POLICIES, PARENT_DEFAULT_POLICY, req, res, pathname)) return;

  if (req.method === 'GET' && pathname === '/') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(parentHtml);
    return;
  }
  if (req.method === 'POST' && pathname === '/api/frame-token') {
    const issued = tokenService.issue({
      userId: 'demo-user-001',
      purpose: 'sensitive_support_ticket',
      sandboxOrigin: SANDBOX_ORIGIN,
    });
    res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
    res.end(JSON.stringify(issued));
    return;
  }
  res.writeHead(404);
  res.end('Not found');
});

// ── 2) Cross-Origin Isolated Sandbox Frame Server (:4200) ────────────────────
// Script and styles are separate files so the CSP needs no 'unsafe-inline' (as in the nginx template).
const sandboxHtml = `<!doctype html>
<html lang="ko">
<head>
  <meta charset="utf-8" />
  <title>Isolated Sandbox Frame</title>
  <link rel="stylesheet" href="/form.css" />
</head>
<body>
  <span class="badge">Cross-Origin Isolated Frame (${SANDBOX_ORIGIN})</span>
  <form id="sensitiveForm">
    <label for="secretNote">민감 정보 / 지원 요청 / API 키 입력</label>
    <textarea id="secretNote" rows="3" required placeholder="이 입력값은 부모 페이지(${PARENT_ORIGIN})와 격리되어 있습니다."></textarea>
    <button type="submit">격리 프레임에서 직접 제출</button>
  </form>
  <p id="msg"></p>
  <script src="/form.js"></script>
</body>
</html>`;

const sandboxCss = `body { font-family: system-ui, sans-serif; background: #020617; color: #e2e8f0; margin: 0; padding: 18px; }
label { display: block; font-size: 13px; margin: 10px 0 4px; color: #94a3b8; }
input, textarea { width: 100%; box-sizing: border-box; background: #0f172a; color: #f8fafc; border: 1px solid #334155; border-radius: 8px; padding: 8px 10px; }
button { margin-top: 12px; background: #10b981; color: #022c22; font-weight: 700; border: 0; border-radius: 8px; padding: 9px 16px; cursor: pointer; }
.badge { display: inline-block; font-size: 11px; padding: 3px 8px; border-radius: 999px; background: rgba(16,185,129,.18); color: #6ee7b7; border: 1px solid rgba(16,185,129,.4); }
#msg { font-size: 12px; color: #7dd3fc; }
`;

const sandboxJs = `'use strict';
const PARENT_ORIGIN = ${JSON.stringify(PARENT_ORIGIN)};
const nonce = new URLSearchParams(window.location.search).get('nonce') || '';
let frameToken = null;

window.addEventListener('message', (event) => {
  if (event.origin !== PARENT_ORIGIN || event.source !== window.parent) return;
  if (event.data?.type === 'INIT_FRAME_TOKEN' && event.data?.nonce === nonce) {
    frameToken = event.data.token;
    document.getElementById('msg').textContent = '1회용 프레임 토큰 수신 완료. 안전하게 제출할 수 있습니다.';
  }
});

window.parent.postMessage({ type: 'SANDBOX_READY', nonce }, PARENT_ORIGIN);

document.getElementById('sensitiveForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  if (!frameToken) {
    document.getElementById('msg').textContent = '토큰이 아직 준비되지 않았습니다.';
    return;
  }
  const note = document.getElementById('secretNote').value;
  const resp = await fetch('/api/submit', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Frame-Token': frameToken,
    },
    body: JSON.stringify({ note }),
  });
  const result = await resp.json();
  if (!resp.ok) {
    document.getElementById('msg').textContent = '오류: ' + (result.error || resp.status);
    return;
  }
  frameToken = null; // single-use consumed
  document.getElementById('secretNote').value = '';
  document.getElementById('msg').textContent = '제출 완료! 영수증 ID: ' + result.receiptId;
  // NEVER send raw sensitive fields back to parent — send receipt ID only!
  window.parent.postMessage({ type: 'SANDBOX_SUBMITTED', nonce, receipt: { receiptId: result.receiptId } }, PARENT_ORIGIN);
});
`;

const sandboxServer = http.createServer(async (req, res) => {
  res.setHeader('Content-Security-Policy', `default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors ${PARENT_ORIGIN}; base-uri 'none';`);
  res.setHeader('Cross-Origin-Resource-Policy', 'cross-origin');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Robots-Tag', 'noindex, nofollow');
  const pathname = requestPathname(req, res);
  if (pathname === null) return;
  if (!guard('Sandbox Frame', SANDBOX_POLICIES, SANDBOX_DEFAULT_POLICY, req, res, pathname)) return;

  if (req.method === 'GET' && pathname === '/form') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(sandboxHtml);
    return;
  }
  if (req.method === 'GET' && pathname === '/form.css') {
    res.writeHead(200, { 'Content-Type': 'text/css; charset=utf-8' });
    res.end(sandboxCss);
    return;
  }
  if (req.method === 'GET' && pathname === '/form.js') {
    res.writeHead(200, { 'Content-Type': 'text/javascript; charset=utf-8' });
    res.end(sandboxJs);
    return;
  }
  if (req.method === 'POST' && pathname === '/api/submit') {
    const reqOrigin = req.headers.origin;
    if (reqOrigin !== SANDBOX_ORIGIN) {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Forbidden origin' }));
      return;
    }
    // Read and validate the body BEFORE consuming the single-use token: a malformed or
    // oversized body must not burn the user's token (the retry would then get 401).
    try {
      await readJsonBody(req);
    } catch (err) {
      const tooLarge = err.status === 413;
      res.writeHead(tooLarge ? 413 : 400, {
        'Content-Type': 'application/json',
        ...(tooLarge ? { Connection: 'close' } : {}), // body already drained; do not reuse the connection
      });
      res.end(JSON.stringify({ error: tooLarge ? 'body_too_large' : 'invalid_body' }));
      return;
    }
    let verified;
    try {
      const token = req.headers['x-frame-token'];
      verified = tokenService.verifyAndConsume({
        token: typeof token === 'string' ? token : '',
        expectedPurpose: 'sensitive_support_ticket',
        expectedSandboxOrigin: SANDBOX_ORIGIN,
        consume: true,
      });
    } catch (err) {
      // Keep the precise reason (expired / replayed / wrong purpose) in the server log only;
      // echoing it turns the endpoint into an oracle for whoever holds a stolen token.
      console.warn('[Sandbox Frame] frame token rejected:', err.message);
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'invalid_frame_token' }));
      return;
    }
    const receiptId = 'TKT-' + crypto.randomBytes(4).toString('hex').toUpperCase();
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true, receiptId, userId: verified.userId }));
    return;
  }
  res.writeHead(404);
  res.end('Not found');
});

parentServer.listen(PARENT_PORT, 'localhost', () => {
  console.log(`[Parent SaaS]   listening on ${PARENT_ORIGIN}`);
});
sandboxServer.listen(SANDBOX_PORT, '127.0.0.1', () => {
  console.log(`[Sandbox Frame] listening on ${SANDBOX_ORIGIN}`);
});
