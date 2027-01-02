'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const { createConfirmedActions } = require('./confirmedAction');

function setup(options = {}) {
  const clock = { now: 1_800_000_000 };
  const done = [];
  const confirmed = createConfirmedActions({ secret: crypto.randomBytes(32), nowFn: () => clock.now, ...options });
  const transfer = confirmed.protect('transfer', (caller, params) => { done.push([caller, params]); return 'sent'; });
  const who = { userId: 7, sessionId: 's-1' };
  const values = { to: '110-22', amount: 50000 };
  const proof = () => confirmed.issue({ ...who, action: 'transfer', params: values });
  const reason = async (caller, params) => { try { await transfer(caller, params); return 'ok'; } catch (e) { assert.equal(e.code, 'NOT_CONFIRMED'); return e.reason; } };
  return { clock, done, confirmed, transfer, who, values, proof, reason };
}

test('the action runs once with a fresh proof, in any order of the values', async () => {
  const { done, transfer, who, proof, reason, values } = setup();
  const p = proof();
  assert.equal(await transfer({ ...who, proof: p }, { amount: 50000, to: '110-22' }), 'sent');
  assert.deepEqual(done, [[who, values]]);
  assert.equal(await reason({ ...who, proof: p }, values), 'already_used');
  assert.equal(done.length, 1);
});

test('leaving the step out never reaches the function', async () => {
  const { done, who, values, reason } = setup();
  for (const proof of [undefined, null, '', true, {}, [], 'ok', `${'9'.repeat(12)}.${'A'.repeat(22)}.${'A'.repeat(43)}`]) {
    assert.match(await reason({ ...who, proof }, values), /^not_/);
  }
  assert.equal(await reason(undefined, values), 'not_confirmed');
  assert.equal(done.length, 0);
});

test('the proof is worthless for another person, session, action or value', async () => {
  const { done, confirmed, who, values, proof, reason } = setup();
  const wrong = [
    [{ ...who, userId: 8 }, values], [{ ...who, sessionId: 's-2' }, values], [who, { ...values, amount: 50001 }],
    [who, { ...values, to: '110-23' }], [who, { ...values, note: '' }], [who, { to: '110-22' }], [who, [values]], [who, null],
  ];
  for (const [caller, params] of wrong) assert.equal(await reason({ ...caller, proof: proof() }, params), 'not_what_was_confirmed', JSON.stringify(params));
  const other = await confirmed.verify({ ...who, action: 'export', params: values, proof: proof() });
  assert.equal(other.reason, 'not_what_was_confirmed');
  assert.equal(done.length, 0);
});

test('odd values and missing ids mean no, not a crash', async () => {
  const { done, who, proof, reason, confirmed } = setup();
  for (const params of [undefined, { a: undefined }, { a: NaN }, { a: () => 1 }, new Date()]) assert.equal(await reason({ ...who, proof: proof() }, params), 'bad_values');
  for (const caller of [{ userId: '', sessionId: 's-1' }, { userId: 7 }, { userId: {}, sessionId: 's-1' }]) assert.equal(await reason({ ...caller, proof: proof() }, {}), 'bad_values');
  assert.throws(() => confirmed.issue({ userId: 7, action: 'transfer', params: {} }), /sessionId/);
  assert.equal(done.length, 0);
});

test('a proof ends after its time, and a wrong guess does not use it up', async () => {
  const { clock, who, values, proof, reason } = setup();
  const p = proof();
  assert.equal(await reason({ ...who, proof: p }, { ...values, amount: 1 }), 'not_what_was_confirmed');
  clock.now += 299;
  assert.equal(await reason({ ...who, proof: p }, values), 'ok');
  const late = proof();
  clock.now += 300;
  assert.equal(await reason({ ...who, proof: late }, values), 'expired');
});

test('two calls at the same time share one proof: only one runs', async () => {
  const seen = new Set();
  const useOnce = async (id) => { const first = !seen.has(id); seen.add(id); await null; return first; };
  for (const options of [{}, { useOnce }]) {
    const { done, who, values, proof, reason } = setup(options);
    const p = proof();
    const answers = await Promise.all([1, 2, 3].map(() => reason({ ...who, proof: p }, values)));
    assert.deepEqual(answers.sort(), ['already_used', 'already_used', 'ok']);
    assert.equal(done.length, 1);
  }
});

test('changing the values while the proof is being checked changes nothing', async () => {
  const { done, transfer, who, proof } = setup({ useOnce: async () => { await null; return true; } });
  const params = { to: '110-22', amount: 50000 };
  const running = transfer({ ...who, proof: proof() }, params);
  params.amount = 9_999_999;
  await running;
  assert.equal(done[0][1].amount, 50000);
});

test('no answer from the shared store, or a full table, means no', async () => {
  for (const useOnce of [() => undefined, () => 1, async () => false]) {
    const { who, values, proof, reason } = setup({ useOnce });
    assert.equal(await reason({ ...who, proof: proof() }, values), 'already_used');
  }
  const alerts = [];
  const { who, values, proof, reason } = setup({ maxKeys: 1, onAlert: (a) => alerts.push(a.type) });
  assert.equal(await reason({ ...who, proof: proof() }, values), 'ok');
  assert.equal(await reason({ ...who, proof: proof() }, values), 'already_used');
  assert.deepEqual(alerts, ['table_full']);
});

test('a short secret, a wrong time or a missing function stops the start', () => {
  assert.throws(() => createConfirmedActions({ secret: 'short' }), /32 bytes/);
  assert.throws(() => createConfirmedActions({ secret: 'x'.repeat(32), ttlSec: 0 }), /ttlSec/);
  assert.throws(() => createConfirmedActions({ secret: 'x'.repeat(32) }).protect('transfer'), /function/);
  assert.throws(() => createConfirmedActions({ secret: 'x'.repeat(32) }).protect('', () => 1), /action/);
});

test('a restart, a second process or a clock that is set back does not make a used proof fresh again', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: 1_800_000_000_000 });
  const make = (options) => createConfirmedActions({ secret: 'x'.repeat(32), ...options });
  const call = { userId: 7, sessionId: 's-1', action: 'transfer', params: {} };
  const first = make();
  const proof = first.issue(call);
  assert.equal((await first.verify({ ...call, proof })).ok, true);
  assert.equal((await make().verify({ ...call, proof })).ok, false);
  t.mock.timers.setTime(1_799_999_000_000);
  assert.equal((await first.verify({ ...call, proof })).reason, 'already_used');
  const useOnce = () => true; // the shared store decides, so another server may check the proof
  assert.equal((await make({ useOnce }).verify({ ...call, proof: make({ useOnce }).issue(call) })).ok, true);
});
