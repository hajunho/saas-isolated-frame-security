'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { createRecoveryDesk } = require('./accountRecovery');

const NOW = 1_800_000_000;
const DAY = 86400;
const PHONE = '010-0000-0001';

/** Lets the work in the background finish, without waiting for the clock. */
async function settled() {
  for (let i = 0; i < 5; i += 1) await new Promise(setImmediate);
}

function setup(options = {}) {
  const clock = { now: NOW };
  const events = [];
  const sent = [];
  const lookups = [];
  const old = NOW - 100 * DAY;
  const people = {
    kim: { userId: 'kim', contacts: [{ to: 'kim@example.com', changedAt: old }, { to: PHONE, changedAt: old }] },
    park: { userId: 'park', contacts: [{ to: 'park@example.com', changedAt: old }] },
    admin: { userId: 'admin', contacts: [{ to: 'admin@example.com', changedAt: old }, { to: '010-0000-0009', changedAt: old }] },
  };
  const desk = createRecoveryDesk({
    contactsOf: async (account) => { lookups.push(account); return Object.hasOwn(people, account) ? people[account] : null; },
    send: async (message) => { sent.push(message); },
    mayAssist: (id) => ['lee', 'choi', 'kim'].includes(id),
    isPrivileged: (id) => id === 'admin',
    nowFn: () => clock.now,
    onEvent: (e) => { events.push(e); },
    ...options,
  });
  const tokens = () => sent.filter((m) => m.type === 'recovery_token').map((m) => m.token);
  const notices = () => sent.filter((m) => m.type === 'account_was_reset').map((m) => m.to);
  const types = () => events.map((e) => e.type);
  return { clock, events, sent, lookups, people, desk, tokens, notices, types };
}

const ip = '203.0.113.5';
const helped = { account: 'kim', askedBy: 'lee', calledBackOn: PHONE };

test('a token goes to the contact on file, works once and tells every contact', async () => {
  const { desk, sent, tokens, notices, events } = setup();
  desk.start({ account: 'kim', ip });
  await settled();
  assert.deepEqual(sent.map((m) => [m.to, m.type]), [['kim@example.com', 'recovery_token']]);
  assert.match(tokens()[0], /^[A-Za-z0-9_-]{43}$/);
  assert.equal(sent[0].expiresAt, NOW + 900);
  assert.deepEqual(desk.finish({ token: tokens()[0] }), { ok: true, reason: 'ok', userId: 'kim', restrictedUntil: NOW + DAY });
  assert.deepEqual(desk.finish({ token: tokens()[0] }), { ok: false, reason: 'unknown_or_expired' });
  await settled();
  assert.deepEqual(notices(), ['kim@example.com', PHONE]);
  assert.ok(!JSON.stringify(events).includes(tokens()[0]), 'the record must not contain the token');
});

test('the answer is the same for everybody and comes before the account is looked up', async () => {
  const { desk, lookups, sent, types } = setup();
  const tooLong = 'x'.repeat(321);
  const answers = ['kim', 'nobody', 'admin', '', null, undefined, {}, ['kim'], NaN, tooLong, '__proto__'].map((account) => desk.start({ account, ip }));
  assert.equal(lookups.length, 0);
  for (const answer of answers) assert.deepEqual(answer, { ok: true });
  await settled();
  assert.deepEqual(sent.map((m) => m.to), ['kim@example.com']);
  assert.ok(!types().includes('recovery_failed'));
  assert.ok(!lookups.includes(tooLong));
  assert.throws(() => desk.start({ account: 'kim' }), /ip is required/);
});

test('an address named by the caller is never used', async () => {
  const { desk, sent } = setup();
  const theirs = 'stranger@example.net';
  desk.start({ account: 'kim', ip, email: theirs, to: theirs, contacts: [{ to: theirs, changedAt: 1 }] });
  desk.start({ account: theirs, ip });
  await settled();
  assert.deepEqual(sent.map((m) => m.to), ['kim@example.com']);
});

test('a contact that was changed lately, or at an unknown time, gets no token', async () => {
  const { desk, people, tokens, sent, notices, types, clock } = setup({ maxPerSource: 100 });
  const odd = [NOW - 7 * DAY + 1, NOW, NOW + 5, NOW * 1000, 0, -1, null, undefined, NaN, '1', new Date(0)];
  for (const changedAt of odd) {
    people.kim.contacts = [{ to: 'new@example.net', changedAt }];
    desk.start({ account: 'kim', ip });
    await settled();
  }
  assert.equal(tokens().length, 0);
  assert.equal(types().filter((t) => t === 'no_settled_contact').length, 1);
  people.kim.contacts = [null, { to: '', changedAt: 1 }, { to: 'new@example.net', changedAt: NOW - 60 }, { to: 'kim@example.com', changedAt: NOW - 7 * DAY }];
  desk.start({ account: 'kim', ip });
  await settled();
  assert.deepEqual(sent.map((m) => m.to), ['kim@example.com']);
  clock.now += 10;
  desk.finish({ token: tokens()[0] });
  await settled();
  assert.deepEqual(notices(), ['new@example.net', 'kim@example.com']); // the notice goes to all of them
  people.park.contacts = [{ to: 'park@example.com', changedAt: 1 }]; // the same address since the sign-up
  desk.start({ account: 'park', ip });
  await settled();
  assert.equal(sent.at(-1).to, 'park@example.com');
});

test('tokens end: by time, by another reset, and when the clock jumps back', async () => {
  const { desk, clock, tokens } = setup();
  const ask = async () => { desk.start({ account: 'kim', ip }); await settled(); return tokens().at(-1); };
  const first = await ask();
  clock.now += 900;
  assert.equal(desk.finish({ token: first }).ok, false);
  const second = await ask();
  clock.now -= 3600;
  assert.equal(desk.finish({ token: second }).ok, false);
  clock.now += 3600;
  const third = await ask();
  assert.equal(desk.finish({ token: second }).ok, true);
  assert.equal(desk.finish({ token: third }).ok, false, 'one reset ends all tokens of the account');
  for (const token of ['', null, undefined, {}, [third], 1, `${third} `, third.toLowerCase(), 'x'.repeat(1e6)]) assert.equal(desk.finish({ token }).ok, false);
});

test('mail bombs are stopped per account and per address, without another answer', async () => {
  const a = setup();
  for (let i = 1; i <= 6; i += 1) assert.deepEqual(a.desk.start({ account: 'kim', ip: `203.0.113.${i}` }), { ok: true });
  await settled();
  assert.equal(a.tokens().length, 3);
  assert.equal(a.types().filter((t) => t === 'account_asked_too_often').length, 1);

  const b = setup({ maxPerSource: 2 });
  for (const account of ['nobody', 'park', 'kim', 'kim']) assert.deepEqual(b.desk.start({ account, ip }), { ok: true });
  await settled();
  assert.deepEqual(b.sent.map((m) => m.to), ['park@example.com']);
  assert.equal(b.types().filter((t) => t === 'source_asks_too_often').length, 1);
  b.clock.now += 3600;
  b.desk.start({ account: 'kim', ip });
  await settled();
  assert.equal(b.sent.at(-1).to, 'kim@example.com');
});

test('full tables and too much work at once mean no token', async () => {
  const a = setup({ maxKeys: 1 });
  a.desk.start({ account: 'kim', ip });
  a.desk.start({ account: 'park', ip });
  a.desk.start({ account: 'park', ip: '198.51.100.7' });
  await settled();
  assert.deepEqual(a.sent.map((m) => m.to), ['kim@example.com']);
  assert.equal(a.events.find((e) => e.type === 'table_full').alarm, true); // nobody gets a token any more

  const b = setup({ contactsOf: () => new Promise(() => {}), maxPerSource: 5000 });
  for (let i = 0; i < 1005; i += 1) assert.deepEqual(b.desk.start({ account: 'kim', ip }), { ok: true });
  assert.equal(b.types().filter((t) => t === 'recovery_too_busy').length, 1);

  const c = setup({ maxPerSource: 5000 }); // finished work makes room again
  for (let round = 0; round < 3; round += 1) {
    for (let i = 0; i < 900; i += 1) c.desk.start({ account: 'nobody', ip });
    await settled();
  }
  c.desk.start({ account: 'kim', ip });
  await settled();
  assert.deepEqual(c.sent.map((m) => m.to), ['kim@example.com']);

  const d = setup({ maxKeys: 2, maxPerAccount: 10 });
  const ask = async () => { d.desk.start({ account: 'kim', ip }); await settled(); return d.tokens().length; };
  assert.deepEqual([await ask(), await ask(), await ask()], [1, 2, 2]);
  assert.ok(d.types().includes('recovery_failed'));
  d.clock.now += 900; // ended tokens make room again
  assert.equal(await ask(), 3);
});

test('a lookup that answers in the wrong shape gives no token and no reset', async () => {
  for (const answer of [{ contacts: [{ to: PHONE, changedAt: 1 }] }, { userId: {}, contacts: [{ to: PHONE, changedAt: 1 }] }, { userId: 'kim' }, { userId: 'kim', contacts: PHONE }]) {
    const { desk, sent, types } = setup({ contactsOf: async () => answer });
    desk.start({ account: 'kim', ip });
    await settled();
    assert.deepEqual(types(), ['recovery_failed']);
    await assert.rejects(desk.assistedReset(helped), /contactsOf/);
    assert.equal(sent.length, 0);
  }
});

test('administrators get no token by mail, and an unclear answer counts as administrator', async () => {
  for (const isPrivileged of [() => true, async () => true, () => undefined, () => 'false', () => 0]) {
    const { desk, sent, types } = setup({ isPrivileged });
    desk.start({ account: 'kim', ip });
    await settled();
    assert.equal(sent.length, 0);
    desk.start({ account: 'kim', ip });
    await settled();
    assert.deepEqual(types(), ['privileged_account_needs_help_desk']); // one alarm, however often a stranger asks
    assert.equal((await desk.assistedReset(helped)).reason, 'needs_another_person');
  }
  const { desk, sent } = setup({ isPrivileged: async () => false });
  desk.start({ account: 'kim', ip });
  await settled();
  assert.equal(sent.length, 1);
});

test('help desk: only after a call to a number that is on file and not new', async () => {
  const { desk, people, notices, events } = setup({ maxPerSource: 100 });
  for (const calledBackOn of [undefined, null, '', '010-0000-0002', 'kim@example.com', 1000000001, {}, [PHONE], '0000001', `${PHONE} x`]) {
    assert.deepEqual(await desk.assistedReset({ ...helped, calledBackOn }), { ok: false, reason: 'not_a_registered_number' });
  }
  assert.equal(events.filter((e) => e.type === 'reset_refused' && e.alarm && e.askedBy === 'lee').length, 10);
  assert.equal(notices().length, 0);
  for (const calledBackOn of [PHONE, '01000000001', ' ０１０ 0000 0001 ']) {
    assert.deepEqual(await desk.assistedReset({ ...helped, calledBackOn }), { ok: true, reason: 'ok', userId: 'kim', restrictedUntil: NOW + DAY });
  }
  await settled();
  assert.equal(notices().length, 6);
  for (const [to, calledBackOn] of [['+82 10-0000-0001', PHONE], [PHONE, '+82 (0)10 0000 0001'], ['+82 2 000 0001', '02-000-0001'], ['820-0001', '8200001']]) {
    people.park.contacts = [{ to, changedAt: 1 }];
    assert.equal((await desk.assistedReset({ ...helped, account: 'park', calledBackOn })).ok, true, to);
  }
  people.park.contacts = [{ to: '820-0001', changedAt: 1 }];
  assert.equal((await desk.assistedReset({ ...helped, account: 'park', calledBackOn: '0-0-0-0-1' })).ok, false); // no country code
  for (const calledBackOn of ['+82 10-0000-0002', '+81 10-0000-0001', '10-0000-0001']) assert.equal((await desk.assistedReset({ ...helped, calledBackOn })).ok, false);
  people.kim.contacts[1].changedAt = NOW - DAY; // the caller had the number changed yesterday
  assert.equal((await desk.assistedReset(helped)).reason, 'not_a_registered_number');
});

test('help desk: administrators need a second person who is really another one', async () => {
  const { desk, events } = setup({ maxPerSource: 100 });
  const admin = { account: 'admin', askedBy: 'lee', calledBackOn: '010-0000-0009' };
  for (const secondPerson of [undefined, null, '', 'lee', ' LEE ', 'ｌｅｅ', 'stranger', { id: 'choi' }, ['choi']]) {
    assert.equal((await desk.assistedReset({ ...admin, secondPerson })).reason, 'needs_another_person');
  }
  assert.equal((await desk.assistedReset({ ...admin, secondPerson: 'choi' })).ok, true);
  assert.deepEqual([events.at(-1).by, events.at(-1).secondPerson], ['lee', 'choi']);
  // For an ordinary account the second person is optional, but a wrong one never gets into the record
  assert.equal((await desk.assistedReset({ ...helped, secondPerson: 'lee' })).reason, 'needs_another_person');
});

test('help desk: wrong people, own accounts, unknown accounts and too many resets', async () => {
  const { desk } = setup({ maxPerSource: 6 });
  for (const askedBy of ['stranger', undefined, null, {}, ['lee']]) assert.equal((await desk.assistedReset({ ...helped, askedBy })).reason, 'may_not_assist');
  assert.equal((await desk.assistedReset({ ...helped, askedBy: 'kim' })).reason, 'own_account');
  assert.equal((await desk.assistedReset({ ...helped, secondPerson: 'KIM' })).reason, 'own_account');
  for (const account of ['nobody', undefined, {}]) assert.equal((await desk.assistedReset({ ...helped, account })).reason, 'unknown_account');
  const many = await Promise.all(Array.from({ length: 10 }, () => desk.assistedReset(helped)));
  assert.equal(many.filter((r) => r.ok).length, 2); // four attempts of lee are used up already
  assert.equal(many.at(-1).reason, 'too_many_resets');
  const spelled = setup({ maxPerSource: 1, mayAssist: () => true });
  assert.deepEqual([(await spelled.desk.assistedReset(helped)).ok, (await spelled.desk.assistedReset({ ...helped, askedBy: 'LEE ' })).reason], [true, 'too_many_resets']);
  for (const mayAssist of [async () => false, () => 'no', () => 1, async () => undefined]) {
    assert.equal((await setup({ mayAssist }).desk.assistedReset(helped)).reason, 'may_not_assist');
  }
});

test('a reset by the help desk ends the tokens that are still open', async () => {
  const { desk, tokens, events } = setup();
  desk.start({ account: 'kim', ip });
  desk.start({ account: 'park', ip });
  await settled();
  await desk.assistedReset(helped);
  assert.deepEqual([events.at(-1).type, events.at(-1).by, events.at(-1).secondPerson], ['account_reset', 'lee', null]);
  assert.equal(desk.finish({ token: tokens()[0] }).ok, false);
  assert.equal(desk.finish({ token: tokens()[1] }).ok, true);
});

test('sensitive actions wait, and a missing value means no', () => {
  const { desk, clock } = setup();
  for (const value of [NOW + 1, null, undefined, NaN, Infinity, -1, '0', {}, true, NOW * 1000]) assert.equal(desk.mayDoSensitive(value), false, String(value));
  assert.equal(desk.mayDoSensitive(0), true);
  clock.now += DAY;
  assert.equal(desk.mayDoSensitive(NOW + DAY), true);
  clock.now -= 1;
  assert.equal(desk.mayDoSensitive(NOW + DAY), false);
});

test('a reset that cannot be recorded does not happen; a mail that fails is reported', async () => {
  let full = false;
  const a = setup({ onEvent: () => { if (full) throw new Error('disk full'); } });
  a.desk.start({ account: 'kim', ip });
  await settled();
  full = true;
  assert.throws(() => a.desk.finish({ token: a.tokens()[0] }), /disk full/);
  await assert.rejects(a.desk.assistedReset(helped), /disk full/);
  await settled();
  assert.equal(a.notices().length, 0);
  full = false;
  assert.equal(a.desk.finish({ token: a.tokens()[0] }).ok, true);

  const b = setup({ send: () => { throw new Error('mail server down'); } });
  assert.deepEqual(b.desk.start({ account: 'kim', ip }), { ok: true });
  assert.equal((await b.desk.assistedReset(helped)).ok, true);
  await settled();
  assert.deepEqual(b.types().sort(), ['account_reset', 'notice_failed', 'notice_failed', 'recovery_failed', 'recovery_started']);

  const c = setup({ contactsOf: async () => { throw new Error('database down'); } });
  assert.deepEqual(c.desk.start({ account: 'kim', ip }), { ok: true });
  await settled();
  assert.deepEqual(c.types(), ['recovery_failed']);
  await assert.rejects(c.desk.assistedReset(helped), /database down/);

  const d = setup();
  d.desk.start({ account: 'kim', ip });
  await settled();
  Object.defineProperty(d.people, 'kim', { get() { throw new Error('database down'); } });
  assert.equal(d.desk.finish({ token: d.tokens()[0] }).ok, true); // nobody gets a notice, so somebody has to know
  await settled();
  assert.equal(d.types().at(-1), 'notice_failed');
});

test('a failure that repeats is recorded every time and raises one alarm per hour', async () => {
  const count = (events, type) => [events.filter((e) => e.type === type).length, events.filter((e) => e.type === type && e.alarm).length];
  const a = setup({ contactsOf: async () => { throw Object.create(null); } }); // not even an Error
  for (let i = 1; i <= 50; i += 1) a.desk.start({ account: 'kim', ip: `203.0.113.${i}` });
  await settled();
  assert.deepEqual(count(a.events, 'recovery_failed'), [50, 1]);

  const b = setup({ maxPerSource: 1 });
  for (let i = 0; i < 20; i += 1) await b.desk.assistedReset({ ...helped, askedBy: 'customer' });
  assert.deepEqual(count(b.events, 'reset_refused'), [20, 1]);
  for (let i = 0; i < 20; i += 1) await b.desk.assistedReset(helped);
  assert.deepEqual(count(b.events, 'reset_refused'), [39, 2]);
});

test('the notice never goes to another person who has the account name by now', async () => {
  const { desk, people, tokens, notices, types } = setup();
  desk.start({ account: 'kim', ip });
  await settled();
  people.kim = people.park;
  assert.equal(desk.finish({ token: tokens()[0] }).userId, 'kim');
  await settled();
  assert.deepEqual(notices(), []);
  assert.equal(types().at(-1), 'notice_failed');
});

test('a wrong configuration stops at the start', () => {
  for (const name of ['contactsOf', 'send', 'mayAssist', 'isPrivileged', 'onEvent']) assert.throws(() => setup({ [name]: null }), new RegExp(name));
  for (const name of ['codeTtlSec', 'contactAgeSec', 'restrictSec', 'maxPerAccount', 'maxPerSource', 'maxKeys']) {
    for (const value of [0, NaN, null, '5']) assert.throws(() => setup({ [name]: value }), new RegExp(name));
  }
  assert.throws(() => setup({ nowFn: Date.now }), /seconds/);
});
