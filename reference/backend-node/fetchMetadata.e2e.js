'use strict';
// Optional cross-browser end-to-end check for the Fetch Metadata guards (not part of CI).
//
//   npm i --no-save playwright                      # or playwright-core
//   npx playwright install chromium firefox webkit
//   node reference/backend-node/fetchMetadata.e2e.js chromium firefox webkit
//
// For each engine it starts the dual-origin demo (server.js) with LOG_FETCH_METADATA=1, runs the
// legitimate parent -> sandbox flow and a set of attacker-page probes, then prints the Sec-Fetch-*
// values the engine actually sent next to PASS/FAIL. Ports: 4100 (parent), 4200 (sandbox) and an
// attacker page on http://[::1]:4300 (a third site; loopback URLs still get Fetch Metadata).
const path = require('path');
const http = require('http');
const { spawn } = require('child_process');

function loadPlaywright() {
  for (const name of ['playwright', 'playwright-core']) {
    try {
      return require(name);
    } catch (e) {
      if (e.code !== 'MODULE_NOT_FOUND') throw e;
    }
  }
  console.error('Playwright not found. Run: npm i --no-save playwright && npx playwright install chromium firefox webkit');
  process.exit(2);
}

const REPO_ROOT = path.resolve(__dirname, '..', '..');
const PARENT = 'http://localhost:4100';
const SANDBOX = 'http://127.0.0.1:4200';
const ATTACKER = 'http://[::1]:4300';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function startDemo() {
  const lines = [];
  const child = spawn(process.execPath, ['reference/backend-node/server.js'], {
    cwd: REPO_ROOT,
    env: { ...process.env, LOG_FETCH_METADATA: '1' },
  });
  const onData = (buf) => lines.push(...String(buf).split(/\r?\n/).filter(Boolean));
  child.stdout.on('data', onData);
  child.stderr.on('data', onData);
  const closed = new Promise((r) => child.once('close', r));
  return { child, lines, closed };
}

const attackerHtml = `<!doctype html><meta charset="utf-8"><title>attacker</title>
<script>
  window.results = {};
  // cross-site no-cors POST trying to mint a frame token on the parent app
  fetch('${PARENT}/api/frame-token', { method: 'POST', mode: 'no-cors' })
    .then(() => (window.results.noCorsMint = 'sent'), () => (window.results.noCorsMint = 'network-error'));
  // cross-site <script> include of the sandbox bundle (XSSI probe)
  const s = document.createElement('script');
  s.src = '${SANDBOX}/form.js';
  s.onload = () => (window.results.scriptProbe = 'loaded');
  s.onerror = () => (window.results.scriptProbe = 'error');
  document.head.appendChild(s);
</script>
<iframe id="evilFrame" src="${SANDBOX}/form?nonce=x"></iframe>
<form id="csrf" method="POST" action="${SANDBOX}/api/submit" target="csrfTarget"><input name="note" value="x"></form>
<iframe name="csrfTarget"></iframe>`;

// Browser fact behind a documented limit: a sandboxed iframe WITHOUT allow-same-origin has an
// opaque origin, so even a fetch() to its own URL origin arrives as cross-site with Origin: null.
const opaqueOuterHtml = `<!doctype html>
<iframe sandbox="allow-scripts" src="/opaque-inner"></iframe>
<iframe sandbox="allow-scripts allow-same-origin" src="/opaque-inner?same=1"></iframe>`;
const opaqueInnerHtml = (tag) =>
  `<!doctype html><script>fetch('/opaque-echo?${tag}', { method: 'POST', body: 'x' }).catch(() => {});</script>`;

function startAttacker(echoes) {
  const srv = http.createServer((req, res) => {
    const url = new URL(req.url, ATTACKER);
    if (url.pathname === '/opaque-echo') {
      echoes[url.search.slice(1)] = {
        site: req.headers['sec-fetch-site'],
        mode: req.headers['sec-fetch-mode'],
        dest: req.headers['sec-fetch-dest'],
        origin: req.headers.origin,
      };
      res.writeHead(204);
      res.end();
      return;
    }
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    if (url.pathname === '/opaque-outer') res.end(opaqueOuterHtml);
    else if (url.pathname === '/opaque-inner') res.end(opaqueInnerHtml(url.searchParams.has('same') ? 'with-allow-same-origin' : 'without-allow-same-origin'));
    else res.end(attackerHtml);
  });
  return new Promise((resolve) => srv.listen(4300, '::1', () => resolve(srv)));
}

async function runEngine(pw, engine) {
  const results = [];
  const check = (name, ok, extra) => results.push([name, Boolean(ok), extra]);
  const echoes = {};
  const seen = {};
  const demo = startDemo();
  const attacker = await startAttacker(echoes);
  for (let i = 0; i < 50 && demo.lines.filter((l) => l.includes('listening')).length < 2; i++) await sleep(100);

  const browser = await pw[engine].launch({ headless: true });
  try {
    const context = await browser.newContext();

    // A) legitimate flow: parent page -> token -> handshake -> sandbox submit
    const page = await context.newPage();
    const top = await page.goto(PARENT + '/');
    check('parent page loads (typed URL)', top.status() === 200, top.status());
    await page.waitForFunction(() => document.getElementById('statusLog').textContent.includes('핸드셰이크 완료'), null, { timeout: 15000 });
    check('handshake completes through Fetch Metadata guards', true);
    const frame = page.frameLocator('#secureFrame');
    await frame.locator('#secretNote').fill('demo secret');
    await frame.locator('button[type=submit]').click();
    await page.waitForFunction(() => document.getElementById('statusLog').textContent.includes('제출 완료 이벤트 수신'), null, { timeout: 15000 });
    const msg = await frame.locator('#msg').textContent();
    check('sandbox submit succeeds (receipt only)', /TKT-[0-9A-F]{8}/.test(msg), msg);

    // B) the sandbox form opened as a top-level document (only the guard answers 403 here)
    const page2 = await context.newPage();
    const direct = await page2.goto(SANDBOX + '/form?nonce=x');
    check('sandbox form opened top-level -> 403', direct.status() === 403, direct.status());

    // C) attacker site probes. The attacker page only sees an opaque response or onerror, and
    //    engines differ in what automation sees once ORB has blocked a 403 JSON body, so the
    //    server's enforcement log is the engine-independent signal (checked after the run).
    const page3 = await context.newPage();
    await page3.goto(ATTACKER + '/');
    await page3.waitForFunction(() => window.results && window.results.scriptProbe && window.results.noCorsMint, null, { timeout: 10000 });
    seen.probe = await page3.evaluate(() => window.results);
    const csrfResp = page3.waitForResponse((resp) => resp.url() === SANDBOX + '/api/submit', { timeout: 10000 });
    await page3.evaluate(() => document.getElementById('csrf').submit());
    seen.csrfStatus = (await csrfResp).status();
    await sleep(1000);

    // D) opaque-origin sandbox (browser fact; the same-origin API policy then rejects it)
    const page4 = await context.newPage();
    await page4.goto(ATTACKER + '/opaque-outer');
    for (let i = 0; i < 40 && Object.keys(echoes).length < 2; i++) await sleep(100);
  } finally {
    await browser.close();
    attacker.close();
    demo.child.kill();
    await demo.closed; // every log line has been read once stdio is closed
  }

  // "rejected" is logged only when the guard enforced; report-only mode logs "would reject".
  const enforced = (label, method, pathname) =>
    demo.lines.some((l) => l.includes(`[${label}] Fetch Metadata rejected ${method} ${pathname}:`));
  check('cross-site no-cors POST to /api/frame-token rejected', enforced('Parent SaaS', 'POST', '/api/frame-token'));
  check(
    'cross-site <script src=/form.js> rejected (script onerror)',
    enforced('Sandbox Frame', 'GET', '/form.js') && seen.probe.scriptProbe === 'error',
    JSON.stringify(seen.probe),
  );
  // /api/submit also has its own Origin check that answers 403, so the log tells which layer fired.
  check(
    'cross-site <form> POST to /api/submit -> 403 by Fetch Metadata',
    seen.csrfStatus === 403 && enforced('Sandbox Frame', 'POST', '/api/submit'),
    seen.csrfStatus,
  );
  // "Not rendered" is judged from the server side: a rendered copy of the form would request
  // /form.css again (sandbox responses are no-store). Querying a frame that CSP blocked can hang
  // automation in some engines, so the blocked frame itself is never touched.
  const navs = [];
  demo.lines.forEach((l, i) => /\[Sandbox Frame\] GET \/form site=cross-site mode=navigate dest=iframe/.test(l) && navs.push(i));
  const cssAfterAttackerFrame = navs.length
    ? demo.lines.slice(navs[navs.length - 1] + 1).filter((l) => /\[Sandbox Frame\] GET \/form\.css /.test(l)).length
    : -1;
  check(
    'attacker <iframe> of the form is not rendered (CSP frame-ancestors)',
    navs.length >= 2 && cssAfterAttackerFrame === 0,
    `iframe loads=${navs.length}, form.css after the attacker frame=${cssAfterAttackerFrame}`,
  );
  const opaque = echoes['without-allow-same-origin'] || {};
  const normal = echoes['with-allow-same-origin'] || {};
  check(
    'sandboxed iframe without allow-same-origin: own fetch() is cross-site, Origin null',
    opaque.site === 'cross-site' && opaque.origin === 'null' && normal.site === 'same-origin',
    JSON.stringify(echoes),
  );

  console.log(`\n=== ${engine}: Sec-Fetch-* observed by the demo servers ===`);
  for (const l of demo.lines) if (/site=|reject/.test(l)) console.log('  ' + l);
  for (const [tag, h] of Object.entries(echoes)) {
    console.log(`  [opaque check] ${tag}: site=${h.site} mode=${h.mode} dest=${h.dest} origin=${h.origin}`);
  }
  console.log('');
  let failed = 0;
  for (const [name, ok, extra] of results) {
    if (!ok) failed += 1;
    console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${ok || extra === undefined ? '' : `  (${extra})`}`);
  }
  console.log(`${results.length - failed}/${results.length} passed (${engine})`);
  return failed;
}

async function main() {
  const pw = loadPlaywright();
  const engines = process.argv.slice(2).length ? process.argv.slice(2) : ['chromium'];
  let failed = 0;
  for (const engine of engines) {
    if (!pw[engine]) throw new Error(`Unknown engine: ${engine}`);
    failed += await runEngine(pw, engine);
  }
  process.exitCode = failed ? 1 : 0;
}

main().catch((e) => {
  console.error(e);
  process.exitCode = 2;
});
