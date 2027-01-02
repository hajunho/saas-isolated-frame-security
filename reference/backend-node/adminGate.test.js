'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const { createNetworkAllowList, newTotpSecret, createSecondFactor, totp } = require('./adminGate');

const rfcKey = Buffer.from('12345678901234567890');

function setup(options = {}) {
  const clock = { now: 1_800_000_000 };
  const alerts = [];
  const secret = crypto.randomBytes(20);
  const factor = createSecondFactor({ nowFn: () => clock.now, onAlert: (a) => alerts.push(a), ...options });
  const code = (offset = 0) => totp(secret, Math.floor(clock.now / 30) + offset);
  const wrong = () => String((Number(code()) + 500_000) % 1_000_000).padStart(6, '0');
  return { clock, alerts, secret, factor, code, wrong };
}

test('codes match the test values of RFC 6238 (last six digits)', () => {
  for (const [time, code] of [[59, '287082'], [1111111109, '081804'], [1111111111, '050471'], [1234567890, '005924'], [2000000000, '279037'], [20000000000, '353130']]) {
    assert.equal(totp(rfcKey, Math.floor(time / 30)), code);
  }
});

test('the allow list knows networks, single addresses and IPv4 written as IPv6', () => {
  const allowed = createNetworkAllowList(['203.0.113.0/24', '198.51.100.7', '2001:db8:1::/48']);
  for (const ip of ['203.0.113.1', '203.0.113.255', '198.51.100.7', '::ffff:203.0.113.5', '2001:db8:1:ffff::1']) assert.equal(allowed(ip), true, ip);
  for (const ip of ['203.0.114.1', '198.51.100.8', '2001:db8:2::1', '', null, undefined, 'unknown', '203.0.113.5, 1.2.3.4', {}]) assert.equal(allowed(ip), false, String(ip));
});

test('the allow list refuses entries that would open everything', () => {
  for (const bad of [[], undefined, ['0.0.0.0/0'], ['::/0'], ['203.0.113.0/33'], ['203.0.113.0/'], ['203.0.113.0/ 8'], ['office'], ['203.0.113.0/24/8'], ['::/1'], ['::ffff:0:0/96']]) {
    assert.throws(() => createNetworkAllowList(bad), undefined, JSON.stringify(bad));
  }
});

test('a code works once, also one step early or late, but not later', async () => {
  const { clock, secret, factor, code } = setup();
  const login = (c) => factor.verify({ account: 'admin', secret, code: c });
  assert.deepEqual(await login(code()), { ok: true, reason: 'ok' });
  assert.equal((await login(code())).reason, 'already_used');
  clock.now += 60;
  assert.equal((await login(code(-1))).ok, true);
  assert.equal((await login(` ${code(1).slice(0, 3)} ${code(1).slice(3)}`)).ok, true);
  clock.now += 300;
  assert.equal((await login(code(-2))).reason, 'wrong_code');
  assert.equal((await login(code(2))).reason, 'wrong_code');
});

test('guessing is stopped for a while, other accounts keep working', async () => {
  const { clock, alerts, secret, factor, code, wrong } = setup();
  for (let i = 0; i < 5; i += 1) assert.equal((await factor.verify({ account: 'admin', secret, code: wrong() })).reason, 'wrong_code');
  assert.deepEqual(alerts, [{ type: 'second_factor_locked', account: 'admin' }]);
  const locked = await factor.verify({ account: 'admin', secret, code: code() });
  assert.equal(locked.reason, 'locked');
  assert.ok(locked.retryAfterSec > 0);
  assert.equal((await factor.verify({ account: 'other', secret, code: code() })).ok, true);
  clock.now += 901;
  assert.equal((await factor.verify({ account: 'admin', secret, code: code() })).ok, true);
  const small = setup({ maxKeys: 1 });
  await small.factor.verify({ account: 'a', secret: small.secret, code: small.wrong() });
  assert.deepEqual(await small.factor.verify({ account: 'b', secret: small.secret, code: small.code() }), { ok: false, reason: 'table_full' });
});

test('parallel guesses and parallel use of one code do not get extra chances', async () => {
  const a = setup();
  const guesses = await Promise.all(Array.from({ length: 20 }, () => a.factor.verify({ account: 'admin', secret: a.secret, code: a.wrong() })));
  assert.equal(guesses.filter((r) => r.reason === 'wrong_code').length, 5);

  const silent = setup({ useOnce: () => undefined });
  assert.equal((await silent.factor.verify({ account: 'admin', secret: silent.secret, code: silent.code() })).ok, false);

  const taken = new Set();
  const slow = async (account, step) => { const k = `${account}/${step}`; const first = !taken.has(k); taken.add(k); await null; return first; };
  const b = setup({ useOnce: slow });
  const same = await Promise.all([1, 2, 3].map(() => b.factor.verify({ account: 'admin', secret: b.secret, code: b.code() })));
  assert.equal(same.filter((r) => r.ok).length, 1);
});

test('anything that is not six digits is wrong; a missing secret is a mistake in the code', async () => {
  const { secret, factor } = setup({ maxFailures: 50 });
  for (const code of ['', '12345', '1234567', 'abcdef', null, undefined, 123456, ['123456'], '１２３４５６']) assert.equal((await factor.verify({ account: 'a', secret, code })).ok, false, String(code));
  const { uri } = newTotpSecret({ issuer: 'x', account: 'a' });
  for (const bad of ['', undefined, Buffer.alloc(15), new URL(uri).searchParams.get('secret'), { length: 20 }]) await assert.rejects(factor.verify({ account: 'a', secret: bad, code: '123456' }), /16 bytes/);
  for (const account of [undefined, '', {}]) await assert.rejects(factor.verify({ account, secret, code: '123456' }), /account/);
  assert.throws(() => createSecondFactor({ maxFailures: NaN }), /maxFailures/);
  assert.throws(() => createSecondFactor({ nowFn: Date.now }), /seconds/);
});

test('the address for the QR code can be read back by a phone app', () => {
  const { secret, uri } = newTotpSecret({ issuer: '예시 상점', account: 'admin@example.com' });
  const url = new URL(uri);
  assert.equal(url.protocol, 'otpauth:');
  const text = url.searchParams.get('secret');
  assert.match(text, /^[A-Z2-7]{32}$/);
  const bits = [...text].map((c) => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c).toString(2).padStart(5, '0')).join('');
  assert.deepEqual(Buffer.from(bits.match(/.{8}/g).map((b) => parseInt(b, 2))), secret);
  assert.throws(() => newTotpSecret({ issuer: 'x' }), /required/);
});

test('another spelling of the account gives no new guesses and no second use of a code', async () => {
  const { secret, factor, code, wrong } = setup();
  assert.equal((await factor.verify({ account: 'admin', secret, code: code() })).ok, true);
  assert.equal((await factor.verify({ account: 'Admin ', secret, code: code() })).reason, 'already_used');
  for (const account of ['admin', 'Admin', 'ADMIN', ' admin']) await factor.verify({ account, secret, code: wrong() });
  assert.equal((await factor.verify({ account: 'aDmin', secret, code: code(1) })).reason, 'locked');
});

test('setting the clock back does not open a lock', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: 1_800_000_000_000 });
  const factor = createSecondFactor({ maxFailures: 1 });
  const login = () => factor.verify({ account: 'a', secret: rfcKey, code: 'wrong' });
  assert.equal((await login()).reason, 'wrong_code');
  t.mock.timers.setTime(1_799_999_000_000);
  assert.equal((await login()).reason, 'locked');
});
