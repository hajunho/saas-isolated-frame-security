'use strict';
// Optional behaviour check for IsolatedSecureFrame.jsx in jsdom (not part of CI).
//
//   npm i --no-save react@18 react-dom@18 jsdom @babel/core @babel/preset-react @babel/plugin-transform-modules-commonjs
//   node reference/frontend-react/IsolatedSecureFrame.check.js [path/to/IsolatedSecureFrame.jsx]
//
// Covers: no token minted on parent re-render, origin/source/nonce checks on the handshake,
// single handoff, latest-closure callbacks, a new token for a new framePath, the
// getRandomValues nonce fallback, and failing closed without Web Crypto.
const path = require('path');
const fs = require('fs');

const babel = require('@babel/core');
const { JSDOM } = require('jsdom');

const dom = new JSDOM('<!doctype html><html><body><div id="root"></div></body></html>', {
  url: 'https://app.example.com/',
});
global.window = dom.window;
global.document = dom.window.document;
Object.defineProperty(globalThis, 'navigator', { value: dom.window.navigator, configurable: true });
global.IS_REACT_ACT_ENVIRONMENT = true;

// React must be loaded after the DOM globals exist.
const React = require('react');
const ReactDOMClient = require('react-dom/client');
const act = React.act || require('react-dom/test-utils').act;

function loadComponent(file) {
  const src = fs.readFileSync(file, 'utf8');
  const { code } = babel.transformSync(src, {
    filename: file,
    babelrc: false,
    configFile: false,
    presets: [require.resolve('@babel/preset-react')],
    plugins: [require.resolve('@babel/plugin-transform-modules-commonjs')],
  });
  const mod = { exports: {} };
  // eslint-disable-next-line no-new-func
  new Function('require', 'module', 'exports', code)((m) => (m === 'react' ? React : require(m)), mod, mod.exports);
  return mod.exports.default;
}

const SANDBOX = 'https://sandbox.example-secure.net';
const results = [];
const check = (name, cond, extra) => results.push([name, Boolean(cond), extra]);

function fire(data, origin, source) {
  const evt = new window.MessageEvent('message', { data, origin });
  Object.defineProperty(evt, 'source', { value: source });
  window.dispatchEvent(evt);
}

async function mount(element) {
  const host = document.createElement('div');
  document.body.appendChild(host);
  const root = ReactDOMClient.createRoot(host);
  await act(async () => root.render(element));
  await act(async () => {});
  return host;
}

async function main(file) {
  const IsolatedSecureFrame = loadComponent(file);

  // 1) Parent re-renders with fresh inline callbacks
  let fetchCalls = 0;
  let setParent;
  const submitted = [];
  function Parent() {
    const [n, setN] = React.useState(0);
    setParent = setN;
    return React.createElement(IsolatedSecureFrame, {
      sandboxOrigin: SANDBOX + '/',
      fetchFrameToken: async () => {
        fetchCalls += 1;
        return { token: 'tok-' + fetchCalls };
      },
      onSubmitted: (r) => submitted.push([n, r]),
      onError: () => {},
    });
  }
  const host1 = await mount(React.createElement(Parent));
  const iframe = host1.querySelector('iframe');
  const src = iframe && iframe.getAttribute('src');
  check('iframe points at sandbox origin', src && src.startsWith(SANDBOX + '/form?nonce='), src);
  const nonce = new URL(src).searchParams.get('nonce');
  await act(async () => setParent(1));
  await act(async () => setParent(2));
  await act(async () => {});
  check('parent re-render does not mint a new token', fetchCalls === 1, `fetchCalls=${fetchCalls}`);

  // 2) Handshake guards
  const frameWin = iframe.contentWindow;
  const posted = [];
  frameWin.postMessage = (msg, target) => posted.push([msg, target]);
  await act(async () => fire({ type: 'SANDBOX_READY', nonce }, 'https://evil.example.net', frameWin));
  check('wrong origin ignored', posted.length === 0);
  await act(async () => fire({ type: 'SANDBOX_READY', nonce }, SANDBOX, window));
  check('wrong source window ignored', posted.length === 0);
  await act(async () => fire({ type: 'SANDBOX_READY', nonce: 'guess' }, SANDBOX, frameWin));
  check('wrong nonce ignored', posted.length === 0);
  await act(async () => fire({ type: 'SANDBOX_READY', nonce }, SANDBOX, frameWin));
  const [msg, target] = posted[0] || [];
  check(
    'token handed to exact origin',
    posted.length === 1 && msg.type === 'INIT_FRAME_TOKEN' && msg.token === 'tok-' + fetchCalls && target === SANDBOX,
    JSON.stringify(posted),
  );
  await act(async () => fire({ type: 'SANDBOX_READY', nonce }, SANDBOX, frameWin));
  check('token handed off only once', posted.length === 1, `posted=${posted.length}`);
  await act(async () => fire({ type: 'SANDBOX_SUBMITTED', nonce, receipt: { receiptId: 'TKT-1' } }, SANDBOX, frameWin));
  check(
    'onSubmitted receives receipt via latest closure',
    submitted.length === 1 && submitted[0][0] === 2 && submitted[0][1].receiptId === 'TKT-1',
    JSON.stringify(submitted),
  );

  // 3) A new framePath loads a new document, which needs its own token
  let pathCalls = 0;
  let setPath;
  function PathParent() {
    const [p, setP] = React.useState('/form/a');
    setPath = setP;
    return React.createElement(IsolatedSecureFrame, {
      sandboxOrigin: SANDBOX,
      framePath: p,
      fetchFrameToken: async () => {
        pathCalls += 1;
        return { token: 'tok' + p.replace(/\//g, '-') };
      },
    });
  }
  const host3 = await mount(React.createElement(PathParent));
  const handed = [];
  const sendReady = async () => {
    const el = host3.querySelector('iframe');
    const win = el.contentWindow;
    win.postMessage = (m) => handed.push(m.token);
    const n = new URL(el.getAttribute('src')).searchParams.get('nonce');
    await act(async () => fire({ type: 'SANDBOX_READY', nonce: n }, SANDBOX, win));
    return el.getAttribute('src');
  };
  await sendReady();
  await act(async () => setPath('/form/b'));
  await act(async () => {});
  const src3 = await sendReady();
  check(
    'new framePath gets a new token for the new document',
    pathCalls === 2 && handed.join() === 'tok-form-a,tok-form-b' && src3.includes('/form/b?nonce='),
    `calls=${pathCalls} handed=${JSON.stringify(handed)} src=${src3}`,
  );

  // 4) Nonce generation without randomUUID (plain http) must still use the CSPRNG
  const realCrypto = globalThis.crypto;
  Object.defineProperty(globalThis, 'crypto', {
    value: { getRandomValues: (a) => realCrypto.getRandomValues(a) },
    configurable: true,
    writable: true,
  });
  const host4 = await mount(React.createElement(IsolatedSecureFrame, { sandboxOrigin: SANDBOX, fetchFrameToken: async () => ({ token: 't' }) }));
  const src4 = host4.querySelector('iframe')?.getAttribute('src') || '';
  const nonce4 = src4 ? new URL(src4).searchParams.get('nonce') : '';
  check('getRandomValues fallback gives 128-bit hex nonce', /^[0-9a-f]{32}$/.test(nonce4), nonce4);

  // 5) No Web Crypto at all: fail closed (no token fetched, alert shown)
  Object.defineProperty(globalThis, 'crypto', { value: undefined, configurable: true, writable: true });
  let fetched = 0;
  const errors = [];
  const host5 = await mount(
    React.createElement(IsolatedSecureFrame, {
      sandboxOrigin: SANDBOX,
      fetchFrameToken: async () => {
        fetched += 1;
        return { token: 't' };
      },
      onError: (e) => errors.push(e.message),
    }),
  );
  check(
    'no Web Crypto: fails closed',
    fetched === 0 && host5.querySelector('[role="alert"]') && errors.length === 1,
    `fetched=${fetched} errors=${JSON.stringify(errors)}`,
  );
  Object.defineProperty(globalThis, 'crypto', { value: realCrypto, configurable: true, writable: true });

  let failed = 0;
  for (const [name, ok, extra] of results) {
    if (!ok) failed += 1;
    console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${ok || extra === undefined ? '' : `  (${extra})`}`);
  }
  console.log(`${results.length - failed}/${results.length} passed`);
  process.exitCode = failed ? 1 : 0;
}

main(path.resolve(process.argv[2] || path.join(__dirname, 'IsolatedSecureFrame.jsx'))).catch((e) => {
  console.error(e);
  process.exitCode = 2;
});
