'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const { createLoginGuard, createDeviceMarks, breachedPasswordCount, normalizeAccount } = require('./loginGuard');

function setup(options = {}) {
  const clock = { now: 1_800_000_000 };
  const alerts = [];
  const guard = createLoginGuard({ nowFn: () => clock.now, onAlert: (a) => alerts.push(a), ...options });
  return { clock, alerts, guard };
}

test('a right password on a new device is not enough; on a known device it is', () => {
  const { guard } = setup();
  const who = { account: 'kim@example.com', ip: '203.0.113.5' };
  assert.equal(guard.before(who).action, 'allow');
  assert.deepEqual(guard.after({ ...who, passwordOk: true }), { action: 'step_up', reason: 'new_device' });
  assert.deepEqual(guard.after({ ...who, passwordOk: true, knownDevice: true }), { action: 'allow', reason: 'ok' });
});

test('only knownDevice === true is a known device', () => {
  const { guard } = setup();
  for (const knownDevice of ['false', 'true', 1, {}, Promise.resolve(false)]) {
    assert.equal(guard.after({ account: 'kim', ip: '203.0.113.5', passwordOk: true, knownDevice }).action, 'step_up');
  }
});

test('one address that tries a list of accounts is challenged, then refused, and its hits need a step-up', () => {
  const { guard, alerts, clock } = setup();
  const ip = '198.51.100.7';
  for (let i = 0; i < 10; i += 1) guard.after({ account: `user${i}@example.com`, ip, passwordOk: false });
  assert.equal(alerts.length, 1);
  assert.equal(guard.before({ account: 'fresh@example.com', ip }).action, 'challenge');
  // The password is right and even the device is known: still a step-up, the address is on a raid
  assert.deepEqual(guard.after({ account: 'hit@example.com', ip, passwordOk: true, knownDevice: true }),
    { action: 'step_up', reason: 'source_tries_many_accounts' });
  for (let i = 10; i < 60; i += 1) guard.after({ account: `user${i}@example.com`, ip, passwordOk: false });
  assert.equal(alerts.length, 1);
  const refused = guard.before({ account: 'fresh@example.com', ip });
  assert.equal(refused.action, 'deny');
  assert.equal(refused.retryAfterSec, 900);
  // Colleagues or neighbours behind the same address can still log in on devices that we know
  assert.equal(guard.before({ account: 'kim@example.com', ip, knownDevice: true }).action, 'challenge');
  assert.equal(guard.before({ account: 'fresh@example.com', ip: '198.51.100.8' }).action, 'allow');
  clock.now += 901;
  assert.equal(guard.before({ account: 'fresh@example.com', ip }).action, 'allow');
});

test('a burst gets no further than a slow attack: passwords that are being checked count too', () => {
  const { guard } = setup();
  const burst = (n, who) => Array.from({ length: n }, (_, i) => guard.before(who(i)).action).filter((a) => a === 'allow').length;
  assert.equal(burst(500, (i) => ({ account: `user${i}`, ip: '198.51.100.7' })), 10);
  assert.equal(burst(500, (i) => ({ account: 'kim', ip: `10.0.${i >> 8}.${i % 256}` })), 5);
  // Finished checks give their place back
  const calm = setup().guard;
  for (let i = 0; i < 30; i += 1) {
    assert.equal(calm.before({ account: 'lee', ip: '203.0.113.5' }).action, 'allow');
    calm.after({ account: 'lee', ip: '203.0.113.5', passwordOk: true });
  }
});

test('an address that knows the right passwords of many accounts raises an alert', () => {
  const { guard, alerts } = setup();
  for (let i = 0; i < 30; i += 1) assert.equal(guard.after({ account: `user${i}`, ip: '198.51.100.9', passwordOk: true }).action, 'step_up');
  assert.deepEqual(alerts, [{ type: 'source_knows_many_passwords', source: '198.51.100.9/32', accounts: 10 }]);
});

test('guessing cannot lock the owner out', () => {
  const { guard } = setup();
  for (let i = 0; i < 40; i += 1) guard.after({ account: 'Kim@Example.com ', ip: `192.0.2.${i}`, passwordOk: false });
  const owner = { account: 'kim@example.com', ip: '203.0.113.5' };
  assert.equal(guard.before(owner).action, 'challenge');
  assert.equal(guard.before({ ...owner, knownDevice: true }).action, 'allow');
  assert.equal(guard.after({ ...owner, passwordOk: true, knownDevice: true }).action, 'allow');
  assert.equal(guard.before(owner).action, 'allow'); // the owner's own login clears the counter
});

test('an attack spread over many addresses switches every unknown device to a challenge', () => {
  const { guard, alerts, clock } = setup();
  const attack = () => {
    for (let i = 0; i < 300; i += 1) guard.after({ account: `user${i}@example.com`, ip: `10.${i % 250}.${i >> 8}.9`, passwordOk: false });
  };
  attack();
  guard.after({ account: 'one more', ip: '10.9.9.9', passwordOk: false });
  assert.deepEqual(alerts, [{ type: 'attack_mode', failed: 300, right: 0 }]);
  assert.equal(guard.before({ account: 'new@example.com', ip: '203.0.113.9' }).reason, 'attack_mode');
  assert.equal(guard.before({ account: 'new@example.com', ip: '203.0.113.9', knownDevice: true }).action, 'allow');
  clock.now += 901;
  assert.equal(guard.before({ account: 'new@example.com', ip: '203.0.113.9' }).action, 'allow');
  // Logging in to an own account again and again does not hide the failures
  for (let i = 0; i < 1000; i += 1) guard.after({ account: 'mallory', ip: '203.0.113.50', passwordOk: true });
  attack();
  assert.equal(guard.before({ account: 'new@example.com', ip: '203.0.113.9' }).reason, 'attack_mode');
});

test('a busy day with many good logins is not an attack', () => {
  const { guard } = setup();
  for (let i = 0; i < 600; i += 1) guard.after({ account: `good${i}`, ip: `10.1.${i >> 8}.${i % 256}`, passwordOk: true });
  for (let i = 0; i < 350; i += 1) guard.after({ account: `typo${i}`, ip: `10.2.${i >> 8}.${i % 256}`, passwordOk: false });
  assert.equal(guard.before({ account: 'new', ip: '203.0.113.9' }).action, 'allow');
});

test('IPv6 addresses of one connection count together, and junk addresses share one counter', () => {
  const { guard } = setup();
  for (let i = 0; i < 10; i += 1) guard.after({ account: `u${i}`, ip: `2001:db8:1:20${i}::1`, passwordOk: false });
  assert.equal(guard.before({ account: 'x', ip: '2001:db8:1:2ff:ffff::1' }).action, 'challenge');
  assert.equal(guard.before({ account: 'x', ip: '2001:db8:1:300::1' }).action, 'allow');
  for (let i = 0; i < 10; i += 1) guard.after({ account: `u${i}`, ip: `junk-${i}`, passwordOk: false });
  assert.equal(guard.before({ account: 'x', ip: 'other junk' }).action, 'challenge');
  assert.throws(() => guard.before({ account: 'x' }), /ip is required/);
  assert.throws(() => guard.after({ account: 'x', passwordOk: true }), /ip is required/);
});

test('a full table means a challenge, not a free pass, and it is reported', () => {
  const { guard, alerts } = setup({ maxKeys: 3 });
  for (let i = 0; i < 3; i += 1) guard.after({ account: `a${i}`, ip: `192.0.2.${i}`, passwordOk: false });
  // No room for the address, and no room for the account alone
  for (const late of [{ account: 'late', ip: '203.0.113.5' }, { account: 'late', ip: '192.0.2.1' }]) {
    assert.deepEqual(guard.before(late), { action: 'challenge', reason: 'table_full' });
    assert.deepEqual(guard.after({ ...late, passwordOk: true, knownDevice: true }), { action: 'step_up', reason: 'table_full' });
  }
  assert.ok(alerts.some((a) => a.type === 'table_full'));
});

test('one address cannot fill the table of accounts with invented names', () => {
  const { guard } = setup({ maxKeys: 40 });
  for (let i = 0; i < 500; i += 1) guard.before({ account: `junk${i}`, ip: '198.51.100.7' });
  for (let i = 0; i < 60; i += 1) guard.after({ account: `user${i % 20}`, ip: '198.51.100.7', passwordOk: false });
  const owner = { account: 'lee', ip: '203.0.113.5', knownDevice: true };
  assert.equal(guard.before(owner).action, 'allow');
  assert.equal(guard.after({ ...owner, passwordOk: true }).action, 'allow');
});

test('the lists of one address stay short', () => {
  const sizes = [];
  const add = Set.prototype.add;
  const { guard } = setup();
  Set.prototype.add = function spy(...args) { const r = add.apply(this, args); sizes.push(this.size); return r; };
  try {
    for (let i = 0; i < 300; i += 1) {
      guard.after({ account: `user${i}`, ip: '198.51.100.7', passwordOk: false });
      guard.after({ account: `user${i}`, ip: '198.51.100.7', passwordOk: true });
    }
  } finally {
    Set.prototype.add = add;
  }
  assert.ok(sizes.length > 0 && Math.max(...sizes) <= 50, String(Math.max(...sizes)));
});

test('a very long account name does not cost time', () => {
  const long = `a${'\u0301'.repeat(50_000)}${'\u0323'.repeat(50_000)}`;
  const started = process.hrtime.bigint();
  setup().guard.before({ account: long, ip: '192.0.2.1' });
  assert.ok(Number(process.hrtime.bigint() - started) / 1e6 < 500);
  assert.equal(normalizeAccount(' Ｋim@Example.com '), 'kim@example.com');
});

test('a failing alert does not stop the login', async (t) => {
  t.mock.method(console, 'error', () => {});
  const { guard } = setup({ onAlert: async () => { throw new Error('chat answered 429'); } });
  for (let i = 0; i < 12; i += 1) guard.after({ account: `u${i}`, ip: '192.0.2.1', passwordOk: false });
  await new Promise(setImmediate);
  assert.equal(guard.before({ account: 'kim', ip: '203.0.113.5' }).action, 'allow');
});

test('anything but passwordOk === true is a failed login, and broken limits are refused', () => {
  const { guard } = setup();
  assert.equal(guard.after({ account: 'a', ip: '192.0.2.1', passwordOk: 'false' }).action, 'reject');
  assert.equal(guard.after({ account: 'a', ip: '192.0.2.1' }).action, 'reject');
  assert.throws(() => createLoginGuard({ wrongPerAccount: NaN }), /wrongPerAccount/);
  assert.throws(() => createLoginGuard({ accountsPerSourceChallenge: 20, accountsPerSourceDeny: 10 }), /smaller/);
  assert.throws(() => createLoginGuard({ attackShare: 60 }), /share/);
  assert.throws(() => createLoginGuard({ nowFn: Date.now }), /seconds/);
});

test('a device mark belongs to one user and ends with the epoch or with time', () => {
  const clock = { now: 1_800_000_000 };
  const marks = createDeviceMarks({ secret: crypto.randomBytes(32), ttlSec: 100, nowFn: () => clock.now });
  const mark = marks.issue(17, 3);
  assert.equal(marks.check(mark, 17, 3), true);
  assert.equal(marks.check(mark, '17', 3), true);
  assert.equal(marks.check(mark, 18, 3), false);
  assert.equal(marks.check(mark, 17, 4), false);
  assert.equal(marks.check(`9${mark}`, 17, 3), false);
  assert.equal(marks.check(undefined, 17, 3), false);
  assert.equal(marks.check(marks.issue('Kim', 1), 'kim', 1), false); // these can be two accounts
  clock.now += 100;
  assert.equal(marks.check(mark, 17, 3), false);
  assert.throws(() => createDeviceMarks({ secret: 'short' }), /32 bytes/);
  assert.throws(() => createDeviceMarks({ secret: crypto.randomBytes(32), ttlSec: NaN }), /ttlSec/);
});

test('a device mark is never issued for "undefined", and an unknown account is simply not known', () => {
  const marks = createDeviceMarks({ secret: crypto.randomBytes(32) });
  for (const [userId, epoch] of [[undefined, 1], ['', 1], [{}, 1], ['kim', undefined], ['kim', '2026-01-01T00:00:00Z'], ['kim', NaN]]) assert.throws(() => marks.issue(userId, epoch), TypeError);
  const mark = marks.issue('kim', 1);
  for (const [userId, epoch] of [[undefined, 1], ['kim', undefined], ['kim', '1']]) assert.equal(marks.check(mark, userId, epoch), false);
});

test('the leak check sends five characters, reads the count, and does not trust an error page', async () => {
  const sha1 = crypto.createHash('sha1').update('password').digest('hex').toUpperCase();
  let asked = '';
  const answer = (suffix) => async (prefix) => {
    asked = prefix;
    return `0000000000000000000000000000000000A:3\r\n${suffix}:42\r\n`;
  };
  assert.equal(await breachedPasswordCount('password', answer(sha1.slice(5))), 42);
  assert.equal(asked, sha1.slice(0, 5));
  assert.equal(await breachedPasswordCount('password', answer(sha1.slice(5).toLowerCase())), 42);
  assert.equal(await breachedPasswordCount('correct horse battery staple', answer(sha1.slice(5))), 0);
  for (const bad of ['Service Unavailable', '', undefined, '<html>']) await assert.rejects(breachedPasswordCount('password', async () => bad), /no usable answer/);
});
