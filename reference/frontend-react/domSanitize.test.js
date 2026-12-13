'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { hasOwn, safeAssign, safeHref, serializeScriptJson } = require('./domSanitize');

test('hasOwn rejects Object.prototype inherited keys like constructor and toString', () => {
  const tabHandlers = { overview: () => 'ok', security: () => 'sec' };
  assert.equal(hasOwn(tabHandlers, 'overview'), true);
  assert.equal(hasOwn(tabHandlers, 'security'), true);
  assert.equal(hasOwn(tabHandlers, 'constructor'), false);
  assert.equal(hasOwn(tabHandlers, 'toString'), false);
  assert.equal(hasOwn(tabHandlers, '__proto__'), false);
  assert.equal(hasOwn(null, 'overview'), false);
});

test('safeAssign blocks __proto__, constructor, and prototype pollution payloads', () => {
  const payload = JSON.parse('{"safe":"ok","__proto__":{"polluted":true},"constructor":{"prototype":{"pwned":1}},"prototype":{"x":1}}');
  const dst = {};
  safeAssign(dst, payload);
  assert.equal(dst.safe, 'ok');
  assert.equal(({}).polluted, undefined);
  assert.equal(({}).pwned, undefined);
  assert.equal(hasOwn(dst, 'constructor'), false);
  assert.equal(hasOwn(dst, 'prototype'), false);
});

test('safeHref blocks javascript:, data:, protocol-relative // and backslash /\\ bypasses', () => {
  assert.equal(safeHref('https://app.example.com/docs'), 'https://app.example.com/docs');
  assert.equal(safeHref('/settings/profile'), '/settings/profile');
  assert.equal(safeHref('javascript:alert(1)'), '#');
  assert.equal(safeHref('java\tscript:alert(1)'), '#');
  assert.equal(safeHref('data:text/html,<script>alert(1)</script>'), '#');
  assert.equal(safeHref('//evil.example.com/phish'), '#');
  assert.equal(safeHref('/\\evil.example.com/phish'), '#');
  assert.equal(safeHref('  /\t/evil.example.com'), '#');
});

test('serializeScriptJson escapes </script>, quotes, ampersands, and U+2028/U+2029', () => {
  const out = serializeScriptJson({ text: "</script><script>'&'\u2028\u2029" });
  assert.equal(out.includes('</script>'), false);
  assert.equal(out.includes('<'), false);
  assert.equal(out.includes('>'), false);
  assert.equal(out.includes('&'), false);
  assert.equal(out.includes("'"), false);
  assert.equal(out.includes('\u2028'), false);
  assert.equal(out.includes('\u2029'), false);
  assert.deepEqual(JSON.parse(out), { text: "</script><script>'&'\u2028\u2029" });
});
