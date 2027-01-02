'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { createBulkReadGuard } = require('./bulkReadGuard');
const { createApprovalDesk } = require('./twoPersonApproval');

const people = (n, from = 0) => Array.from({ length: n }, (_, i) => `user-${from + i}`);

function setup(options = {}) {
  const clock = { now: 1_800_000_000 };
  const nowFn = () => clock.now;
  const alerts = [];
  const approvals = createApprovalDesk({ canApprove: (who, action) => who === 'lee' || (who === 'intern' && action === 'newsletter_preview'), nowFn });
  const guard = createBulkReadGuard({
    roles: { staff: { hour: 10, day: 30 }, customer: { hour: 2, day: 3 } },
    source: { alertPerHour: 20, denyPerHour: 50 },
    approvals,
    nowFn,
    onAlert: (a) => alerts.push(a),
    ...options,
  });
  const approved = (params, by = 'lee', action = 'export_customers') => {
    const { id } = approvals.request({ requestedBy: 'kim', action, params });
    approvals.approve({ id, approvedBy: by, action, params });
    return { id, params };
  };
  return { clock, alerts, approvals, approved, guard };
}

test('normal work passes, looking at the same person again costs nothing', () => {
  const { guard } = setup();
  const who = { actor: 'kim', role: 'staff', ip: '192.0.2.1' };
  assert.deepEqual(guard.request({ ...who, subjects: people(10) }), { ok: true, reason: 'ok', hour: 10, day: 10 });
  assert.equal(guard.request({ ...who, subjects: people(10) }).ok, true);
  assert.equal(guard.request({ ...who, subjects: ['user-10'] }).reason, 'account_budget');
  assert.equal(guard.request({ ...who, actor: 'park', subjects: ['user-10'] }).ok, true);
});

test('the day budget holds even when every hour stays small', () => {
  const { guard, clock, alerts } = setup();
  const who = { actor: 'kim', role: 'staff', ip: '192.0.2.1' };
  for (let h = 0; h < 3; h += 1) {
    assert.equal(guard.request({ ...who, subjects: people(10, h * 10) }).ok, true);
    clock.now += 3601;
  }
  for (let i = 0; i < 5; i += 1) assert.equal(guard.request({ ...who, subjects: ['user-99'] }).reason, 'account_budget');
  assert.equal(guard.request({ ...who, subjects: ['user-29'] }).ok, true);
  assert.deepEqual(alerts.map((a) => a.type), ['account_near_budget', 'account_over_budget']); // not one alert for each click
  clock.now += 86400;
  assert.equal(guard.request({ ...who, subjects: ['user-99'] }).ok, true);
});

test('forged logins: one address that opens many customers, each time as that customer', () => {
  const { guard, alerts } = setup();
  let served = 0;
  for (let i = 0; i < 200; i += 1) served += guard.request({ actor: `user-${i}`, role: 'customer', ip: '203.0.113.9', subjects: [`user-${i}`] }).ok ? 1 : 0;
  assert.equal(served, 50);
  assert.deepEqual(alerts.map((a) => [a.type, a.denied]), [['source_opens_many_people', false], ['source_opens_many_people', true]]);
  const refused = guard.request({ actor: 'user-99', role: 'customer', ip: '203.0.113.9', subjects: ['user-99'] });
  assert.deepEqual(refused, { ok: false, reason: 'source_budget', retryAfterSec: 3600 });
  assert.equal(guard.request({ actor: 'user-1', role: 'customer', ip: '203.0.113.10', subjects: ['user-1'] }).ok, true);
});

test('a look-up page without a login: every number that is typed in counts, also a wrong one', () => {
  const { guard, alerts } = setup({ roles: { visitor: { hour: 5, day: 10 } }, source: { alertPerHour: 20, denyPerHour: 50 }, totalPerHourAlert: 30 });
  const lookUp = (ip, number) => guard.request({ actor: ip, role: 'visitor', ip, subjects: [`parcel-${number}`] }).ok;
  let answered = 0;
  for (let number = 0; number < 1000; number += 1) answered += lookUp('203.0.113.9', number) ? 1 : 0;
  assert.equal(answered, 5);
  assert.equal(lookUp('203.0.113.9', 0), true); // the customer who reloads the page with the same number
  assert.equal(lookUp('192.0.2.1', 7), true);
  // many addresses, a few numbers each: nobody is refused, and only the total shows it
  for (let i = 1; i <= 10; i += 1) for (let n = 0; n < 3; n += 1) assert.equal(lookUp(`198.51.100.${i}`, 5000 + i * 10 + n), true);
  assert.deepEqual(alerts.map((a) => a.type), ['account_over_budget', 'unusual_total']);
});

test('the addresses of one IPv6 connection share a budget', () => {
  const { guard } = setup();
  const open = (i, ip) => guard.request({ actor: `user-${i}`, role: 'customer', ip, subjects: [`user-${i}`] });
  for (let i = 0; i < 50; i += 1) assert.equal(open(i, `2001:db8:1:${i.toString(16)}::1`).ok, true);
  assert.equal(open(50, '2001:db8:1:ff::1').reason, 'source_budget');
  assert.equal(open(51, '2001:db8:1:100::1').ok, true);
});

test('a larger export needs a second person, works once and only for the approved number', () => {
  const { guard, approvals, alerts } = setup();
  const who = { actor: 'kim', role: 'staff', ip: '192.0.2.1' };
  const params = { maxPeople: 40, purpose: 'tax report' };
  const { id } = approvals.request({ requestedBy: 'kim', action: 'export_customers', params });
  assert.equal(guard.request({ ...who, subjects: people(40), approval: { id, params } }).approval, 'not_approved');
  approvals.approve({ id, approvedBy: 'lee', action: 'export_customers', params });
  assert.equal(guard.request({ ...who, subjects: people(41), approval: { id, params } }).approval, 'no_valid_approval');
  assert.equal(guard.request({ ...who, subjects: people(41), approval: { id, params: { ...params, maxPeople: 41 } } }).approval, 'changed_after_approval');
  assert.equal(guard.request({ ...who, subjects: people(40), approval: { id, params } }).reason, 'approved');
  assert.deepEqual(alerts.at(-1), { type: 'approved_export', actor: 'kim', role: 'staff', people: 40, approvedBy: 'lee', denied: false });
  assert.equal(guard.request({ ...who, subjects: people(40), approval: { id, params } }).ok, false);
});

test('an approval for something harmless does not open an export', () => {
  const { guard, approved } = setup();
  const approval = approved({ maxPeople: 45 }, 'intern', 'newsletter_preview');
  const answer = guard.request({ actor: 'kim', role: 'staff', ip: '192.0.2.1', subjects: people(45), approval: { ...approval, action: 'newsletter_preview' } });
  assert.deepEqual(answer, { ok: false, reason: 'account_budget', approval: 'changed_after_approval' });
});

test('an approved export is not limited by the address and does not use up the budget of colleagues', () => {
  const { guard, approved } = setup();
  const office = '192.0.2.1';
  assert.equal(guard.request({ actor: 'kim', role: 'staff', ip: office, subjects: people(500), approval: approved({ maxPeople: 500 }) }).reason, 'approved');
  assert.equal(guard.request({ actor: 'park', role: 'staff', ip: office, subjects: ['user-900'] }).ok, true);
});

test('no budget, no access; a missing address or rows instead of ids are mistakes in the code', () => {
  const { guard } = setup();
  assert.equal(guard.request({ actor: 'x', role: 'partner', ip: '192.0.2.1', subjects: ['a'] }).reason, 'role_without_budget');
  assert.equal(guard.request({ actor: 'x', role: 'constructor', ip: '192.0.2.1', subjects: ['a'] }).reason, 'role_without_budget');
  assert.throws(() => guard.request({ actor: 'x', role: 'staff', subjects: ['a'] }), /ip is required/);
  assert.throws(() => guard.request({ actor: {}, role: 'staff', ip: null, subjects: ['a'] }), /actor/);
  for (const subjects of [[], 'user-1', [{ id: 1 }], [undefined], [people(5000)], ['']]) {
    assert.throws(() => guard.request({ actor: 'x', role: 'staff', ip: null, subjects }), /subject/, JSON.stringify(subjects).slice(0, 40));
  }
  assert.equal(guard.request({ actor: 'nightly-job', role: 'staff', ip: null, subjects: ['a', 7] }).ok, true);
});

test('full tables close and say so', () => {
  const full = (a) => a.type === 'table_full' && a.table;
  const a = setup({ maxKeys: 1 });
  assert.equal(a.guard.request({ actor: 'a', role: 'staff', ip: '192.0.2.1', subjects: ['a'] }).ok, true);
  assert.equal(a.guard.request({ actor: 'b', role: 'staff', ip: '192.0.2.1', subjects: ['a'] }).reason, 'table_full');
  assert.ok(a.alerts.some((x) => full(x) === 'accounts per hour'));
  const b = setup({ maxKeys: 1 }); // the same account from a second address: only the table of addresses is full
  assert.equal(b.guard.request({ actor: 'a', role: 'staff', ip: '192.0.2.1', subjects: ['a'] }).ok, true);
  assert.equal(b.guard.request({ actor: 'a', role: 'staff', ip: '192.0.2.2', subjects: ['a'] }).reason, 'table_full');
  assert.ok(b.alerts.some((x) => full(x) === 'addresses'));
});

test('one account cannot fill the table of addresses, and a refused address cannot fill the one of accounts', () => {
  const { guard, alerts } = setup({ maxKeys: 60 });
  const own = (ip) => guard.request({ actor: 'mallory', role: 'customer', ip, subjects: ['mallory'] });
  for (let i = 0; i < 20; i += 1) assert.equal(own(`198.51.100.${i}`).ok, true);
  for (let i = 20; i < 200; i += 1) assert.equal(own(`198.51.100.${i}`).reason, 'too_many_addresses');
  assert.equal(own('198.51.100.3').ok, true);
  assert.equal(alerts.filter((a) => a.type === 'account_uses_many_addresses').length, 1);

  const b = setup({ maxKeys: 60 });
  for (let i = 0; i < 1000; i += 1) b.guard.request({ actor: `c${i}`, role: 'customer', ip: '203.0.113.9', subjects: [`c${i}`] });
  assert.equal(b.guard.request({ actor: 'kim', role: 'customer', ip: '203.0.113.7', subjects: ['kim'] }).ok, true);
});

test('a slow leak over many addresses still shows up in the total', () => {
  const { guard, alerts } = setup({ totalPerHourAlert: 100 });
  const own = (i) => guard.request({ actor: `user-${i}`, role: 'customer', ip: `198.51.100.${i}`, subjects: [`user-${i}`] });
  for (let i = 0; i < 99; i += 1) for (let again = 0; again < 3; again += 1) own(i); // reloading a page is not another person
  assert.deepEqual(alerts, []);
  for (let i = 99; i < 120; i += 1) own(i);
  assert.deepEqual(alerts, [{ type: 'unusual_total', people: 100, denied: false }]);
  const b = setup({ totalPerHourAlert: 100 }); // approved exports are part of the total
  b.guard.request({ actor: 'kim', role: 'staff', ip: null, subjects: people(150), approval: b.approved({ maxPeople: 150 }) });
  assert.deepEqual(b.alerts.map((a) => a.type), ['approved_export', 'unusual_total']);
});

test('refuses to start without real limits', () => {
  assert.throws(() => createBulkReadGuard({}), /roles/);
  assert.throws(() => createBulkReadGuard({ roles: { staff: { hour: 10 } }, source: { alertPerHour: 1, denyPerHour: 1 } }), /staff\.day/);
  assert.throws(() => createBulkReadGuard({ roles: { staff: { day: 10 } }, source: { alertPerHour: 1, denyPerHour: 1 } }), /staff\.hour/);
  assert.throws(() => createBulkReadGuard({ roles: { staff: { hour: 1, day: 1 } } }), /source\.alertPerHour/);
  assert.throws(() => setup({ maxAddressesPerHour: NaN }), /maxAddressesPerHour/);
  assert.throws(() => setup({ totalPerHourAlert: 0 }), /totalPerHourAlert/);
});
