'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { createAgentGate, createSpendGuard } = require('./agentGuard');
const { createApprovalDesk } = require('./twoPersonApproval');

const NOW = 1_800_000_000;

function setup(options = {}) {
  const clock = { now: NOW };
  const events = [];
  const ran = [];
  const approvals = createApprovalDesk({ canApprove: (who) => ['lee', 'kim'].includes(who), nowFn: () => clock.now });
  const run = (tool) => async (params, ctx) => { ran.push([tool, params, ctx.actingFor]); return `${tool} done`; };
  const tools = {
    findOrder: { kind: 'read', run: run('findOrder') },
    readMail: { kind: 'read', readsOutside: true, run: run('readMail') },
    sendMail: { kind: 'change', sendsOutside: true, run: run('sendMail') },
    openPage: { kind: 'read', readsOutside: true, sendsOutside: true, run: run('openPage') },
    setNote: { kind: 'change', run: run('setNote') },
    deleteOrder: { kind: 'irreversible', run: run('deleteOrder') },
  };
  const gate = createAgentGate({ tools, approvals, onEvent: (e) => { events.push(e); }, ...options });
  const session = (more = {}) => gate.start({ actingFor: 'kim', allow: Object.keys(tools), ...more });
  return { clock, events, ran, approvals, tools, gate, session };
}

test('a tool runs with the id of the real user', async () => {
  const { session, ran, events } = setup();
  assert.deepEqual(await session().call('findOrder', { id: 7, actingFor: 'admin' }), { ok: true, reason: 'ok', result: 'findOrder done' });
  assert.deepEqual(ran, [['findOrder', { id: 7, actingFor: 'admin' }, 'kim']]);
  assert.deepEqual(events.map((e) => [e.type, e.tool, e.actingFor]), [['agent_call', 'findOrder', 'kim']]);
  await session({ actingFor: 7 }).call('findOrder');
  assert.equal(ran[1][2], 7); // a number stays a number, so that your owner check still fits
});

test('unknown and not allowed tools are refused, and nothing widens the list', async () => {
  const { session, ran, events, tools } = setup();
  const allow = ['findOrder'];
  const s = session({ allow });
  allow.push('deleteOrder');
  tools.deleteOrder.kind = 'read';
  assert.equal((await session().call('deleteOrder')).reason, 'needs_approval');
  for (const name of ['deleteOrder', 'findorder', 'findOrder ', 'ｆindOrder', '__proto__', 'constructor', '', null, undefined, {}, ['findOrder'], { toString: 1, valueOf: 1 }]) {
    assert.deepEqual(await s.call(name, {}, { allow: ['deleteOrder'] }), { ok: false, reason: 'tool_not_allowed' });
  }
  assert.equal(ran.length, 0);
  await s.call('setNote');
  const wanted = events.filter((e) => e.type === 'agent_wanted_forbidden_tool' && e.actingFor === 'kim');
  assert.equal(wanted.length, 13);
  assert.deepEqual(wanted.filter((e) => e.alarm).map((e) => e.tool), ['deleteOrder', 'findorder', 'setNote']); // one for all invented names
});

test('an irreversible tool waits for another person and runs once, with exactly these values', async () => {
  const { session, ran, approvals, events } = setup();
  const s = session();
  const asked = await s.call('deleteOrder', { id: 7 });
  assert.equal(asked.reason, 'needs_approval');
  assert.deepEqual([asked.action, asked.params], ['agent:deleteOrder', { id: 7 }]);
  const { approvalId } = asked;
  assert.equal((await s.call('deleteOrder', { id: 7 }, { approvalId })).reason, 'not_approved');
  const shown = { id: approvalId, action: asked.action, params: asked.params };
  assert.equal(approvals.approve({ ...shown, approvedBy: 'KIM' }).reason, 'needs_another_person');
  assert.equal(approvals.approve({ ...shown, approvedBy: 'lee' }).ok, true);
  for (const id of [8, '7', [7]]) assert.equal((await s.call('deleteOrder', { id }, { approvalId })).reason, 'changed_after_approval');
  assert.equal((await session({ actingFor: 'park' }).call('deleteOrder', { id: 7 }, { approvalId })).reason, 'someone_elses_request');
  assert.equal(ran.length, 0);
  const twice = await Promise.all([1, 2].map(() => s.call('deleteOrder', { id: 7 }, { approvalId })));
  assert.deepEqual(twice.map((r) => r.reason).sort(), ['ok', 'unknown_or_expired']);
  assert.equal(ran.length, 1);
  const done = events.filter((e) => e.type === 'agent_call');
  assert.deepEqual(done.map((e) => [e.tool, e.approvalId, e.approvedBy]), [['deleteOrder', approvalId, 'lee']]); // who agreed to what
});

test('the word of the model is not an approval, and an old approval ends', async () => {
  const { session, ran, approvals, clock } = setup();
  const s = session();
  for (const approvalId of ['approved', true, {}, '', 0]) assert.equal((await s.call('deleteOrder', { id: 7, approved: true }, { approvalId })).reason, 'unknown_or_expired');
  const { approvalId, action, params } = await s.call('deleteOrder', { id: 7 }, null);
  approvals.approve({ id: approvalId, approvedBy: 'lee', action, params });
  clock.now += 1800;
  assert.equal((await s.call('deleteOrder', { id: 7 }, { approvalId })).reason, 'unknown_or_expired');
  // An approval for the same action by hand is not one for the agent
  const byHand = { action: 'deleteOrder', params: { id: 7 } };
  const { id } = approvals.request({ requestedBy: 'kim', ...byHand });
  approvals.approve({ id, approvedBy: 'lee', ...byHand });
  assert.equal((await s.call('deleteOrder', { id: 7 }, { approvalId: id })).ok, false);
  assert.equal(ran.length, 0);
});

test('after outside content nothing leaves without a person', async () => {
  const { session, ran, approvals } = setup();
  const s = session();
  assert.equal((await s.call('sendMail', { to: 'a@example.com' })).ok, true);
  const [read, sent] = await Promise.all([s.call('readMail'), s.call('sendMail', { to: 'b@example.net' })]); // both at once
  assert.equal(read.ok, true);
  assert.equal(sent.reason, 'needs_approval');
  assert.equal((await s.call('openPage', { url: 'https://app.example.com/' })).reason, 'needs_approval');
  assert.equal((await s.call('setNote', { text: 'x' })).ok, true);
  approvals.approve({ id: sent.approvalId, approvedBy: 'lee', action: sent.action, params: sent.params });
  assert.equal((await s.call('sendMail', { to: 'b@example.net' }, { approvalId: sent.approvalId })).ok, true);
  assert.equal((await s.call('sendMail', { to: 'b@example.net' })).reason, 'needs_approval'); // once is not for ever
  assert.deepEqual(ran.map(([tool]) => tool), ['sendMail', 'readMail', 'setNote', 'sendMail']);
  for (const readOutside of [true, 'no', null]) assert.equal((await session({ readOutside }).call('sendMail')).reason, 'needs_approval');
  assert.equal((await session().call('sendMail')).ok, true);
});

test('a tool that failed has read outside content all the same, and the model does not see the error', async () => {
  const { tools } = setup();
  const readMail = { ...tools.readMail, run: () => { throw new Error('login to 203.0.113.9 refused'); } };
  const { session, events } = setup({ tools: { ...tools, readMail } });
  const s = session();
  assert.deepEqual(await s.call('readMail'), { ok: false, reason: 'tool_failed' });
  assert.match(events.at(-1).error, /203\.0\.113\.9/);
  assert.equal((await s.call('sendMail')).reason, 'needs_approval');

  const odd = setup({ tools: { odd: { kind: 'read', run: () => { throw Object.create(null); } } } });
  assert.deepEqual(await odd.session({ allow: ['odd'] }).call('odd'), { ok: false, reason: 'tool_failed' });
  assert.equal(odd.events.at(-1).type, 'agent_tool_failed');
});

test('the number of calls ends hard, refused and parallel ones included', async () => {
  const { session, ran, events } = setup({ maxCalls: 4 });
  const s = session();
  await s.call('nothing');
  await s.call('findOrder', null);
  const many = await Promise.all(Array.from({ length: 10 }, () => s.call('findOrder')));
  assert.equal(many.filter((r) => r.ok).length, 2);
  assert.equal(many.at(-1).reason, 'too_many_calls');
  assert.equal(ran.length, 2);
  assert.equal(events.filter((e) => e.type === 'agent_stopped').length, 1);
});

test('values that cannot be shown to a person are refused; later changes do not count', async () => {
  const { session, ran, approvals } = setup();
  const s = session();
  for (const params of [null, [], 'text', 7, { a: undefined }, { a: NaN }, { a: new Date() }, { a: () => 1 }, { a: 2 ** 53 }]) {
    assert.equal((await s.call('deleteOrder', params)).reason, 'bad_params');
  }
  const params = { id: 7 };
  const asked = await s.call('deleteOrder', params);
  assert.notEqual(asked.params, params); // the person sees a copy that nobody can change any more
  approvals.approve({ id: asked.approvalId, approvedBy: 'lee', action: asked.action, params: asked.params });
  const running = s.call('deleteOrder', params, { approvalId: asked.approvalId });
  params.id = 8;
  assert.equal((await running).ok, true);
  assert.deepEqual(ran, [['deleteOrder', { id: 7 }, 'kim']]);
});

test('a call that cannot be recorded does not happen', async () => {
  const a = setup({ onEvent: () => { throw new Error('disk full'); } });
  await assert.rejects(a.session().call('findOrder'), /disk full/);
  const b = setup({ onEvent: async () => {} });
  await assert.rejects(b.session().call('findOrder'), /synchronous/);
  assert.equal(a.ran.length + b.ran.length, 0);
});

test('a wrong setup stops at the start', () => {
  const { tools, gate } = setup();
  const run = () => 1;
  const bad = [undefined, {}, { x: null }, { x: { kind: 'write', run } }, { x: { kind: 'read' } }, { x: { kind: 'read', run, readOutside: true } },
    { x: { kind: 'read', run, readsOutside: 'yes' } }, { x: { kind: 'read', run, sendsOutside: null } }];
  for (const t of bad) assert.throws(() => setup({ tools: t }), undefined, JSON.stringify(t));
  for (const approvals of [undefined, {}, { request: run }, { consume: run }]) {
    assert.throws(() => setup({ approvals }), /approvals/);
    assert.throws(() => setup({ approvals, tools: { sendMail: tools.sendMail } }), /approvals/);
    setup({ approvals, tools: { findOrder: tools.findOrder } }); // not needed for reading
  }
  for (const maxCalls of [0, 2.5, NaN, null, '5']) assert.throws(() => setup({ maxCalls }), /maxCalls/);
  assert.throws(() => setup({ onEvent: null }), /onEvent/);
  for (const allow of [undefined, 'findOrder', ['unknown'], [null]]) assert.throws(() => gate.start({ actingFor: 'kim', allow }), /allow/);
  for (const actingFor of [undefined, null, '', {}]) assert.throws(() => gate.start({ actingFor, allow: [] }), /actingFor/);
});

// ---------------------------------------------------------------------------

function spendSetup(options = {}) {
  const clock = { now: Date.UTC(2027, 0, 2, 3) / 1000 }; // noon in Korea
  const alerts = [];
  const guard = createSpendGuard({ perUserPerDay: 100, perDay: 250, nowFn: () => clock.now, onAlert: (a) => { alerts.push(a); }, ...options });
  return { clock, alerts, guard, types: () => alerts.map((a) => a.type) };
}

test('a user and all users together have a hard limit until midnight in Korea', () => {
  const { clock, guard, types } = spendSetup();
  assert.equal(guard.reserve({ user: 'a', maxCost: 100 }).ok, true);
  assert.deepEqual(guard.reserve({ user: 'a', maxCost: 1 }), { ok: false, reason: 'user_limit', retryAfterSec: 12 * 3600 });
  assert.deepEqual(types(), ['ai_user_limit']);
  guard.reserve({ user: 'a', maxCost: 1 });
  assert.equal(guard.reserve({ user: 'b', maxCost: 100 }).ok, true);
  assert.equal(guard.reserve({ user: 'c', maxCost: 51 }).reason, 'day_limit');
  assert.equal(guard.reserve({ user: 'c', maxCost: 50 }).ok, true);
  assert.equal(guard.reserve({ user: 'd', maxCost: 1 }).reason, 'day_limit');
  assert.deepEqual(types(), ['ai_user_limit', 'ai_spend_warning', 'ai_spend_warning', 'ai_spend_limit']);
  clock.now += 12 * 3600 - 1;
  assert.equal(guard.reserve({ user: 'd', maxCost: 1 }).ok, false);
  clock.now += 1;
  assert.equal(guard.reserve({ user: 'a', maxCost: 100 }).ok, true);
  guard.reserve({ user: 'b', maxCost: 100 });
  assert.equal(types().filter((t) => t === 'ai_spend_warning').length, 4); // the new day warns again
});

test('one request that is too large for everybody does not use up the alarm of the day', () => {
  const { guard, types } = spendSetup();
  assert.equal(guard.reserve({ user: 'a', maxCost: 251 }).reason, 'user_limit');
  assert.deepEqual(types(), []);
  for (const user of ['a', 'b', 'c']) guard.reserve({ user, maxCost: 83 });
  assert.equal(guard.reserve({ user: 'd', maxCost: 2 }).reason, 'day_limit');
  assert.equal(types().at(-1), 'ai_spend_limit');
});

test('settling gives back what was not used, once; what is not settled counts in full', () => {
  const { guard, types } = spendSetup();
  const { id } = guard.reserve({ user: 'a', maxCost: 90 });
  for (const cost of [undefined, null, NaN, -5, 1.5, '10', Infinity]) assert.equal(guard.settle({ id, cost }).reason, 'bad_cost');
  assert.equal(guard.reserve({ user: 'a', maxCost: 11 }).ok, false);
  assert.equal(guard.settle({ id, cost: 10 }).ok, true);
  for (const other of [id, 99, String(id), null, undefined]) assert.equal(guard.settle({ id: other, cost: 0 }).reason, 'unknown_or_past');
  const next = guard.reserve({ user: 'a', maxCost: 90 });
  assert.equal(next.ok, true);
  guard.settle({ id: next.id, cost: 240 }); // more than reserved: it counts, and somebody hears of it
  assert.ok(types().includes('ai_cost_above_reserve'));
  assert.equal(guard.reserve({ user: 'b', maxCost: 1 }).reason, 'day_limit');
});

test('calls that are open at the same time are settled one by one, and a call can turn out free', () => {
  const { guard } = spendSetup();
  const [first, second] = [guard.reserve({ user: 'a', maxCost: 40 }), guard.reserve({ user: 'a', maxCost: 60 })];
  assert.equal(guard.settle({ id: first.id, cost: 0 }).ok, true);
  assert.equal(guard.reserve({ user: 'a', maxCost: 41 }).reason, 'user_limit');
  assert.equal(guard.settle({ id: second.id, cost: 0 }).ok, true);
  assert.equal(guard.reserve({ user: 'a', maxCost: 100 }).ok, true);
});

test('a clock that steps back over midnight opens no second budget', () => {
  const { clock, guard } = spendSetup();
  clock.now += 12 * 3600;
  const { id } = guard.reserve({ user: 'a', maxCost: 100 });
  clock.now -= 2;
  assert.equal(guard.reserve({ user: 'a', maxCost: 1 }).reason, 'user_limit');
  clock.now += 2;
  assert.equal(guard.reserve({ user: 'a', maxCost: 1 }).reason, 'user_limit');
  clock.now += 86400;
  assert.equal(guard.settle({ id, cost: 0 }).reason, 'unknown_or_past');
  clock.now += 9 * 365 * 86400; // wrong for a moment, then right again: the guard must not stay in that day
  guard.reserve({ user: 'a', maxCost: 100 });
  clock.now -= 9 * 365 * 86400;
  assert.equal(guard.reserve({ user: 'a', maxCost: 100 }).ok, true);
});

test('a full table, odd values and a broken alert channel', () => {
  const { guard, types } = spendSetup({ maxKeys: 1 });
  const { id } = guard.reserve({ user: 'a', maxCost: 1 });
  assert.equal(guard.reserve({ user: 'b', maxCost: 1 }).reason, 'table_full');
  assert.equal(guard.reserve({ user: 'a', maxCost: 1 }).reason, 'table_full');
  guard.settle({ id, cost: 1 });
  assert.equal(guard.reserve({ user: 'b', maxCost: 1 }).reason, 'table_full'); // also without an open call
  assert.equal(guard.reserve({ user: 'a', maxCost: 1 }).ok, true);
  assert.deepEqual(types(), ['table_full']);
  for (const maxCost of [0, -1, NaN, 1.5, '5', undefined, null, Infinity]) assert.throws(() => guard.reserve({ user: 'a', maxCost }), /maxCost/);
  for (const user of [undefined, null, '', {}, NaN]) assert.throws(() => guard.reserve({ user, maxCost: 1 }), /user/);

  const error = console.error;
  console.error = () => {};
  try {
    const broken = spendSetup({ onAlert: () => { throw new Error('chat down'); } });
    assert.equal(broken.guard.reserve({ user: 'a', maxCost: 100 }).ok, true);
    assert.equal(broken.guard.reserve({ user: 'b', maxCost: 100 }).ok, true);
  } finally {
    console.error = error;
  }
});

test('a wrong budget stops at the start', () => {
  for (const name of ['perUserPerDay', 'perDay', 'maxKeys']) for (const value of [0, NaN, null, undefined, '5']) {
    if (name === 'maxKeys' && value === undefined) continue; // the default
    assert.throws(() => spendSetup({ [name]: value }), new RegExp(name));
  }
  assert.throws(() => spendSetup({ perUserPerDay: 251 }), /larger/);
  spendSetup({ perUserPerDay: 250, warnAt: [1] }); // the largest values that are allowed
  for (const warnAt of [[50], [0], [NaN], 0.5, null]) assert.throws(() => spendSetup({ warnAt }), /warnAt/);
  assert.throws(() => spendSetup({ nowFn: Date.now }), /seconds/);
});
