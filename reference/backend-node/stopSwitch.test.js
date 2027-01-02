'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createStopSwitch } = require('./stopSwitch');
const { createApprovalDesk } = require('./twoPersonApproval');

const home = fs.mkdtempSync(path.join(os.tmpdir(), 'stop-switch-'));
test.after(() => fs.rmSync(home, { recursive: true, force: true }));
let folders = 0;

function setup(options = {}) {
  folders += 1;
  const folder = path.join(home, String(folders), 'stops');
  const events = [];
  const clock = { now: 1_800_000_000 };
  const nowFn = () => clock.now;
  const approvals = createApprovalDesk({ canApprove: (who) => ['boss', 'deputy'].includes(who), nowFn });
  const make = () => createStopSwitch({ names: ['payout', 'export'], folder, approvals, mayStop: (who) => who !== 'guest', nowFn, onEvent: (e) => events.push(e), ...options });
  const stops = make();
  const approve = (by, second, name = 'payout') => {
    const params = { name, stop: stops.current(name) };
    const { id } = approvals.request({ requestedBy: by, action: 'resume', params });
    return { id, answer: approvals.approve({ id, approvedBy: second, action: 'resume', params }) };
  };
  return { folder, events, clock, make, stops, approve };
}

test('one person stops a function at once, the others keep running', () => {
  const { stops, events } = setup();
  assert.deepEqual(stops.check('payout'), { ok: true, reason: 'ok' });
  assert.equal(stops.stop('payout', { by: 'night-shift', reason: '이상한 이체' }).ok, true);
  assert.deepEqual(stops.check('payout'), { ok: false, reason: 'stopped' });
  assert.equal(stops.check('export').ok, true);
  assert.deepEqual(events, [{ type: 'stopped', name: 'payout', by: 'night-shift', since: 1_800_000_000, why: '이상한 이체' }]);
});

test('a stop survives a restart, is seen by other programs, and can be made by hand', () => {
  const { stops, make, folder } = setup();
  const other = make();
  stops.stop('export', { by: 'u-1' });
  assert.equal(other.check('export').ok, false);
  assert.equal(make().check('export').ok, false);
  fs.writeFileSync(path.join(folder, 'payout'), ''); // touch
  assert.equal(stops.check('payout').ok, false);
});

test('switching on again needs a second person, for exactly this function', () => {
  const { stops, approve, events } = setup();
  stops.stop('payout', { by: 'u-1' });
  stops.stop('export', { by: 'u-1' });
  assert.equal(stops.resume('payout', { by: 'boss' }).ok, false);
  assert.equal(approve('boss', 'boss').answer.reason, 'needs_another_person');
  assert.equal(stops.resume('payout', { by: 'boss', approvalId: approve('boss', 'deputy', 'export').id }).reason, 'changed_after_approval');
  const { id } = approve('boss', 'deputy');
  assert.equal(stops.resume('payout', { by: 'someone', approvalId: id }).reason, 'someone_elses_request');
  assert.equal(stops.check('payout').ok, false);
  assert.equal(stops.resume('payout', { by: 'boss', approvalId: id }).ok, true);
  assert.deepEqual(events.at(-1), { type: 'resumed', name: 'payout', by: 'boss', approvedBy: 'deputy' });
  assert.equal(stops.check('payout').ok, true);
  assert.equal(stops.check('export').ok, false);
  stops.stop('payout', { by: 'u-1' });
  assert.equal(stops.resume('payout', { by: 'boss', approvalId: id }).ok, false); // an approval works once
});

test('an approval lifts only the stop that the second person saw', () => {
  const { stops, approve, folder } = setup();
  const resume = (id) => stops.resume('payout', { by: 'boss', approvalId: id });
  assert.equal(stops.current('payout'), '');
  const early = approve('boss', 'deputy').id; // before anything was stopped
  stops.stop('payout', { by: 'u-1' });
  assert.equal(resume(early).reason, 'changed_after_approval');
  const first = approve('boss', 'deputy').id;
  stops.stop('payout', { by: 'u-2', reason: 'it goes on' }); // a second report while the first approval is on its way
  assert.equal(resume(first).reason, 'changed_after_approval');
  assert.equal(stops.check('payout').ok, false);
  assert.equal(resume(approve('boss', 'deputy').id).ok, true);

  // stops made by hand: an empty file each time
  const file = path.join(folder, 'payout');
  fs.writeFileSync(file, '');
  fs.utimesSync(file, 1_800_000_000, 1_800_000_000);
  const byHand = approve('boss', 'deputy').id;
  fs.utimesSync(file, 1_800_000_500, 1_800_000_500); // touched once more
  assert.equal(resume(byHand).reason, 'changed_after_approval');
  assert.equal(resume(approve('boss', 'deputy').id).ok, true);
  stops.stop('payout', { by: 'u-1' });
  for (const name of ['payouts', '../stops/payout', './payout', '__proto__', undefined]) assert.equal(stops.current(name), ''); // only names from the list
});

test('a folder that cannot be read means stopped', (t) => {
  const errors = t.mock.method(console, 'error', () => {});
  const { folder, stops } = setup();
  fs.rmSync(folder, { recursive: true });
  for (const name of ['payout', 'export']) assert.deepEqual(stops.check(name), { ok: false, reason: 'state_unreadable' });
  assert.equal(errors.mock.callCount(), 2);
  assert.throws(() => stops.stop('payout', { by: 'u-1' }), /ENOENT/); // never say "stopped" when nothing was written
});

test('a second report does not hide the first one', () => {
  const { stops, clock, folder, events } = setup();
  stops.stop('payout', { by: 'u-1', reason: 'first' });
  clock.now += 60;
  assert.equal(stops.stop('payout', { by: 'u-2', reason: 'second' }).ok, true);
  const reports = fs.readFileSync(path.join(folder, 'payout'), 'utf8').trim().split('\n').map((line) => JSON.parse(line));
  assert.deepEqual(reports.map((r) => [r.by, r.why, r.since]), [['u-1', 'first', 1_800_000_000], ['u-2', 'second', 1_800_000_060]]);
  assert.equal(events.length, 2);
});

test('a program that reports without end does not fill the disk', () => {
  const { stops, folder } = setup();
  const file = path.join(folder, 'payout');
  fs.writeFileSync(file, 'x'.repeat(100_001));
  fs.utimesSync(file, 1_800_000_000, 1_800_000_000);
  const before = stops.current('payout');
  assert.equal(stops.stop('payout', { by: 'u-1' }).ok, true);
  assert.equal(fs.statSync(file).size, 100_001);
  assert.notEqual(stops.current('payout'), before); // an approval from before is worthless all the same
});

test('unknown names and people without the right', () => {
  const { stops } = setup();
  for (const name of ['Payout', 'payouts', '../payout', 'constructor', '__proto__', undefined]) {
    assert.equal(stops.check(name).reason, 'unknown_name');
    assert.equal(stops.stop(name, { by: 'u-1' }).reason, 'unknown_name');
    assert.equal(stops.resume(name, { by: 'u-1' }).reason, 'unknown_name');
  }
  assert.equal(stops.stop('payout', { by: 'guest' }).reason, 'may_not_stop');
  assert.throws(() => stops.stop('payout', {}), /by/);
  assert.equal(setup({ mayStop: async () => false }).stops.stop('payout', { by: 'guest' }).ok, false);
  assert.equal(setup({ approvals: { consume: async () => ({ ok: false }) } }).stops.resume('payout', { by: 'boss' }).ok, false);
  assert.throws(() => stops.guard('payouts'), /payouts/);
  assert.equal(stops.check('payout').ok, true);
});

test('the guard answers 503 while a function is stopped, also when the alert fails', (t) => {
  t.mock.method(console, 'error', () => {});
  const { stops } = setup({ onEvent: () => { throw new Error('mail is down'); } });
  const call = () => {
    const res = { headers: {}, setHeader(k, v) { this.headers[k] = v; }, end(body) { this.body = body; } };
    let passed = false;
    stops.guard('payout')({}, res, () => { passed = true; });
    return { passed, res };
  };
  assert.equal(call().passed, true);
  stops.stop('payout', { by: 'u-1' });
  const { passed, res } = call();
  assert.equal(passed, false);
  assert.equal(res.statusCode, 503);
  assert.deepEqual(res.headers, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  assert.deepEqual(JSON.parse(res.body), { error: 'temporarily_stopped' });
});

test('wrong settings stop the start', () => {
  const good = { names: ['a'], folder: path.join(home, 'x'), approvals: { consume: () => ({ ok: false }) }, mayStop: () => true };
  for (const names of [[], undefined, ['../a'], ['A'], [''], ['a/b'], [null]]) assert.throws(() => createStopSwitch({ ...good, names }), /function|name/i);
  for (const folder of ['', 5]) assert.throws(() => createStopSwitch({ ...good, folder }), /folder/);
  for (const key of ['folder', 'approvals', 'mayStop']) assert.throws(() => createStopSwitch({ ...good, [key]: undefined }), new RegExp(key));
});

test('ids can be numbers, and an odd reason never keeps a stop from working', () => {
  const { stops, folder } = setup({ mayStop: (who) => who === 7 });
  assert.equal(stops.stop('payout', { by: 7, reason: { toString: 1 } }).ok, true);
  assert.deepEqual(JSON.parse(fs.readFileSync(path.join(folder, 'payout'), 'utf8')), { name: 'payout', by: '7', since: 1_800_000_000, why: '' });
});
