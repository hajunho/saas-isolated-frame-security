'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { createApprovalDesk, checkPayoutBatch, canonical } = require('./twoPersonApproval');

function setup(options = {}) {
  const clock = { now: 1_800_000_000 };
  const events = [];
  const desk = createApprovalDesk({
    canApprove: (who) => ['lee', 'kim'].includes(who),
    nowFn: () => clock.now,
    onEvent: (e) => { events.push(e); },
    ...options,
  });
  return { clock, events, desk };
}

const what = { action: 'payout', params: { to: 'acct-1', amount: 2000, unit: 'KRW' } };
const job = { requestedBy: 'kim', ...what };
const byLee = { approvedBy: 'lee', ...what };

test('works once, with a second person, for exactly these parameters', () => {
  const { desk, events } = setup();
  const { id } = desk.request(job);
  assert.equal(desk.consume({ id, ...job }).reason, 'not_approved');
  assert.equal(desk.approve({ id, ...byLee }).ok, true);
  const used = desk.consume({ id, ...job, params: { unit: 'KRW', amount: 2000, to: 'acct-1' } }); // order does not matter
  assert.deepEqual(used, { ok: true, reason: 'ok', approvedBy: 'lee' });
  assert.equal(desk.consume({ id, ...job }).reason, 'unknown_or_expired');
  assert.deepEqual(events.map((e) => e.type), ['requested', 'approved', 'used']);
});

test('the person who asked cannot approve, whatever the spelling', () => {
  const { desk } = setup({ canApprove: () => true });
  const { id } = desk.request(job);
  for (const who of ['kim', ' Kim ', 'KIM', '', undefined, 'ｋｉｍ']) {
    assert.equal(desk.approve({ id, ...byLee, approvedBy: who }).reason, 'needs_another_person');
  }
  const seven = desk.request({ ...job, requestedBy: 7 });
  assert.equal(desk.approve({ id: seven.id, ...byLee, approvedBy: '7' }).reason, 'needs_another_person');
});

test('a user object is not a person: "[object Object]" would be somebody else', () => {
  const { desk } = setup({ canApprove: () => true });
  assert.throws(() => desk.request({ ...job, requestedBy: { id: 'kim' } }), /user object/);
  assert.throws(() => desk.request({ ...job, requestedBy: undefined }), /requestedBy/);
  const { id } = desk.request(job);
  assert.throws(() => desk.approve({ id, ...byLee, approvedBy: { id: 'kim' } }), /user object/);
});

test('only people with the right may approve, and only the requester may use it', () => {
  const { desk } = setup();
  const { id } = desk.request(job);
  assert.equal(desk.approve({ id, ...byLee, approvedBy: 'park' }).reason, 'may_not_approve');
  desk.approve({ id, ...byLee });
  assert.equal(desk.consume({ id, ...job, requestedBy: 'park' }).reason, 'someone_elses_request');
  assert.throws(() => createApprovalDesk({}), /canApprove/);
  assert.throws(() => setup({ ttlSec: NaN }), /ttlSec/);
  assert.throws(() => setup({ maxOpen: undefined, ttlSec: 0 }), /ttlSec/);
  assert.throws(() => setup({ maxOpen: NaN }), /maxOpen/);
});

test('an async canApprove does not approve everything', () => {
  const { desk } = setup({ canApprove: async () => false });
  const { id } = desk.request(job);
  assert.equal(desk.approve({ id, ...byLee }).reason, 'may_not_approve');
});

test('the approval is for what the approver saw', () => {
  const { desk, events } = setup();
  const { id } = desk.request({ ...job, params: { ...job.params, amount: 20_000_000 } });
  assert.equal(desk.approve({ id, ...byLee }).reason, 'not_what_was_requested');
  assert.equal(events.at(-1).alarm, true);
  assert.equal(desk.consume({ id, ...job, params: { ...job.params, amount: 20_000_000 } }).reason, 'not_approved');
  assert.throws(() => desk.approve({ id, approvedBy: 'lee' }), /action/);
});

test('a change after the approval is refused and reported', () => {
  const { desk, events } = setup();
  const { id } = desk.request(job);
  desk.approve({ id, ...byLee });
  for (const params of [{ ...job.params, unit: 'BTC' }, { ...job.params, amount: 20000 }, { ...job.params, memo: '' }, { ...job.params, amount: '2000' }]) {
    assert.equal(desk.consume({ id, ...job, params }).reason, 'changed_after_approval');
  }
  assert.equal(desk.consume({ id, ...job, action: 'refund' }).reason, 'changed_after_approval');
  assert.equal(events.filter((e) => e.alarm).length, 5);
  assert.equal(desk.consume({ id, ...job }).ok, true);
});

test('an action must be named', () => {
  const { desk } = setup();
  for (const action of [undefined, '', { type: 'payout' }]) assert.throws(() => desk.request({ ...job, action }), /action/);
});

test('requests expire and do not pile up', () => {
  const { desk, clock } = setup({ maxOpen: 1, ttlSec: 60 });
  const first = desk.request(job);
  assert.throws(() => desk.request(job), /Too many/);
  clock.now += 60;
  assert.equal(desk.approve({ id: first.id, ...byLee }).reason, 'unknown_or_expired');
  const second = desk.request(job);
  assert.equal(desk.approve({ id: second.id, ...byLee }).ok, true);
  clock.now += 60;
  assert.equal(desk.consume({ id: second.id, ...job }).reason, 'unknown_or_expired');
});

test('nothing happens that could not be recorded', () => {
  let full = false;
  const { desk } = setup({ onEvent: () => { if (full) throw new Error('disk full'); } });
  const { id } = desk.request(job);
  full = true;
  assert.throws(() => desk.request(job), /disk full/);
  assert.throws(() => desk.approve({ id, ...byLee }), /disk full/);
  full = false;
  assert.equal(desk.consume({ id, ...job }).reason, 'not_approved');
  desk.approve({ id, ...byLee });
  full = true;
  assert.throws(() => desk.consume({ id, ...job }), /disk full/);
  full = false;
  assert.equal(desk.consume({ id, ...job }).ok, true);
  assert.throws(() => setup({ onEvent: async () => {} }).desk.request(job), /synchronous/);
});

test('refuses parameters whose text would hide something', () => {
  assert.equal(canonical({ b: [1, null], a: 'x' }), '{"a":"x","b":[1,null]}');
  const hidden = Object.defineProperty({ a: 1 }, 'amount', { value: 5, enumerable: false });
  const bad = [{ a: undefined }, { a: NaN }, { a: 2 ** 53 }, { a: -0 }, { a: new Date() }, { a: () => 1 }, { a: 1n }, [, 1],
    { a: 1, [Symbol('amount')]: 5 }, hidden, Object.assign([1], { amount: 5 }), Object.assign([, 1], { amount: 5 })];
  for (const value of bad) assert.throws(() => canonical(value), TypeError);
  let deep = {};
  let list = [];
  for (let i = 0; i < 20; i += 1) {
    deep = { deep };
    list = [list];
  }
  assert.throws(() => canonical(deep), /deeply/);
  assert.throws(() => canonical(list), /deeply/);
});

test('payout check finds the wrong unit, the slipped digit and money that is not there', () => {
  const limits = { unit: 'KRW', maxPerItem: 50000, maxTotal: 1000000, maxItems: 100, available: 500000 };
  assert.deepEqual(checkPayoutBatch([{ to: 'a', amount: 2000, unit: 'KRW' }, { to: 'b', amount: 3000, unit: 'KRW' }], limits), { ok: true, total: 5000, problems: [] });
  const bad = (items, other = {}) => checkPayoutBatch(items, { ...limits, ...other }).problems.join();
  const many = (n) => Array.from({ length: n }, (_, i) => ({ to: `p${i}`, amount: 50000, unit: 'KRW' }));
  assert.equal(bad([{ to: 'a', amount: 2000, unit: 'BTC' }]), 'item 0: wrong_unit');
  assert.equal(bad([{ to: 'a', amount: 200000, unit: 'KRW' }]), 'item 0: over_item_limit');
  for (const amount of [1.5, '2000', -5, 0, NaN, undefined]) assert.equal(bad([{ to: 'a', amount, unit: 'KRW' }]), 'item 0: bad_amount');
  for (const to of [undefined, '', ' ', {}, 'x'.repeat(321)]) assert.equal(bad([{ to, amount: 1, unit: 'KRW' }]), 'item 0: no_recipient');
  for (const to of ['a', 'A', 'a ']) assert.equal(bad([{ to: 'a', amount: 1, unit: 'KRW' }, { to, amount: 1, unit: 'KRW' }]), 'item 1: same_recipient_twice');
  assert.equal(bad(many(20)), 'more_than_available');
  assert.equal(bad(many(21), { available: 9e9 }), 'over_total_limit');
  assert.equal(bad(many(101), { available: 9e9, maxTotal: 9e9 }), 'too_many_items: 101');
  assert.equal(checkPayoutBatch([], limits).ok, false);
  assert.equal(checkPayoutBatch([null], limits).ok, false);
  for (const missing of ['maxTotal', 'maxPerItem', 'maxItems', 'unit', 'available']) assert.throws(() => checkPayoutBatch([], { ...limits, [missing]: undefined }), new RegExp(missing));
});
