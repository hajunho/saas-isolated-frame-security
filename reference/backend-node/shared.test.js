'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { clock, positive, isId, idText, keyBytes, sourceKey, quiet, recorder, createWindows, createOncePerHour, secondsLeft } = require('./shared');

function setup(options = {}) {
  const time = { now: 1_800_000_000 };
  const full = [];
  const get = createWindows({ name: 'test', windowSec: 100, maxKeys: 3, nowFn: () => time.now, onFull: (e) => full.push(e), create: () => ({ n: 0 }), ...options });
  return { time, full, get };
}

test('a state lasts exactly one window', () => {
  const { time, get } = setup();
  get('a').n = 7;
  time.now += 99;
  assert.equal(get('a').n, 7);
  time.now += 1;
  assert.equal(get.peek('a'), undefined);
  assert.equal(get('a').n, 0);
});

test('the waiting time is a whole number of seconds and never zero', () => {
  assert.equal(secondsLeft({ resetAt: 1000 }, () => 985.5), 15);
  assert.equal(secondsLeft({ resetAt: 1000 }, () => 999.999), 1);
  assert.equal(secondsLeft({ resetAt: 1000 }, () => 1001), 1);
});

test('looking does not take a place', () => {
  const { get } = setup({ maxKeys: 1 });
  assert.equal(get.peek('a'), undefined);
  get('b').n = 1;
  assert.equal(get.peek('b').n, 1);
  assert.equal(get.peek('a'), undefined);
  assert.equal(get('a'), null);
});

test('a full table answers null, tells it once an hour, and empties itself later', () => {
  const { time, full, get } = setup();
  for (const key of ['a', 'b', 'c']) assert.ok(get(key));
  for (let i = 0; i < 50; i += 1) assert.equal(get(`x${i}`), null);
  assert.ok(get('a')); // who has a place keeps it
  assert.deepEqual(full, [{ type: 'table_full', table: 'test', keys: 3 }]);
  time.now += 101;
  assert.ok(get('x'));
  for (let i = 0; i < 5; i += 1) get(`y${i}`);
  assert.equal(full.length, 1);
  time.now += 3600;
  for (let i = 0; i < 5; i += 1) get(`z${i}`);
  assert.equal(full.length, 2);
});

test('a full table is swept once a second at most', () => {
  const swept = { times: 0 };
  // resetAt is read for every key on each sweep, so a counting property shows how often that happens
  const { time, get } = setup({ create: () => Object.defineProperty({}, 'resetAt', { set(v) { this.end = v; }, get() { swept.times += 1; return this.end; } }) });
  for (const key of ['a', 'b', 'c']) get(key);
  swept.times = 0;
  for (let i = 0; i < 100; i += 1) get(`x${i}`);
  const once = swept.times;
  assert.ok(once > 0 && once <= 6, String(once));
  time.now += 1;
  get('x');
  assert.ok(swept.times > once);
});

test('a clock that was wrong for a moment does not freeze the table', () => {
  const { time, get } = setup();
  time.now += 365 * 86400;
  for (const key of ['a', 'b', 'c']) get(key).n = 9;
  assert.equal(get('d'), null);
  time.now -= 365 * 86400;
  assert.equal(get.peek('a'), undefined);
  assert.ok(get('d'));
  assert.equal(get('a').n, 0);
  time.now -= 5; // a small correction is normal and must not reset a counter
  get('d').n = 4;
  time.now -= 5;
  assert.equal(get('d').n, 4);
});

test('refuses limits that would switch themselves off, and clocks that do not count seconds', () => {
  for (const bad of [0, -1, NaN, Infinity, '5', undefined]) {
    assert.throws(() => positive('limit', bad), /limit/);
    assert.throws(() => setup({ maxKeys: bad === undefined ? null : bad }), /maxKeys/);
    assert.throws(() => setup({ windowSec: bad }), /windowSec/);
  }
  for (const bad of [Date.now, () => new Date(), () => undefined, () => '5', () => NaN]) assert.throws(() => clock(bad), /seconds/);
  assert.ok(Math.abs(clock()() - Date.now() / 1000) < 1);
});

test('an id is a text or a whole number, nothing that turns into the same text for everybody', () => {
  for (const good of ['kim', 7, 0]) assert.equal(idText('id', good), String(good));
  for (const bad of ['', ' ', undefined, null, NaN, 1.5, {}, [], ['a'], Promise.resolve('a'), true]) {
    assert.equal(isId(bad), false);
    assert.throws(() => idText('id', bad), /id must be/);
  }
});

test('key material is long enough and really bytes or text', () => {
  assert.equal(keyBytes('key', 'x'.repeat(32)).length, 32);
  assert.equal(keyBytes('key', new Uint8Array(40)).length, 40);
  for (const bad of ['x'.repeat(31), undefined, { length: 32 }, 32, Array(32).fill(1)]) assert.throws(() => keyBytes('key', bad), /32 bytes/);
});

test('addresses of one connection share a key', () => {
  assert.equal(sourceKey('203.0.113.7:51234'), sourceKey('::ffff:203.0.113.7'));
  assert.notEqual(sourceKey('203.0.113.7'), sourceKey('203.0.113.8'));
  assert.equal(sourceKey('2001:db8:1:200::1'), sourceKey('2001:db8:1:2ff:ffff::9'));
  assert.notEqual(sourceKey('2001:db8:1:200::1'), sourceKey('2001:db8:1:300::1'));
  assert.equal(sourceKey('junk'), sourceKey(null));
});

test('an alert that fails does not stop anything', async (t) => {
  const log = t.mock.method(console, 'error', () => {});
  quiet(() => { throw new Error('no network'); })({});
  quiet(async () => { throw new Error('chat answered 429'); })({});
  quiet(() => Promise.reject(undefined))({});
  quiet()({});
  await new Promise(setImmediate);
  assert.equal(log.mock.callCount(), 3);
});

test('a record that cannot be stored stops the action, and a Promise is refused', () => {
  assert.throws(() => recorder('write', () => { throw new Error('disk full'); })('x'), /disk full/);
  assert.throws(() => recorder('write', async () => {})('x'), /synchronous/);
  assert.throws(() => recorder('write', () => Promise.reject(new Error('disk full')))('x'), /synchronous/);
  assert.throws(() => recorder('write', undefined), /write is required/);
  assert.doesNotThrow(() => recorder('write', () => 5)('x'));
});

test('once per hour means once for each key', () => {
  const time = { now: 1_800_000_000 };
  const once = createOncePerHour({ nowFn: () => time.now });
  assert.deepEqual([once('a', 1), once('a', 1), once('a', 2), once('a,1')], [true, false, true, true]);
  time.now += 3601;
  assert.equal(once('a', 1), true);
});
