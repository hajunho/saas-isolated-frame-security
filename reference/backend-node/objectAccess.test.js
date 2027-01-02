'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const { newPublicId, isPublicId, createObjectGate, createFieldView, createObjectLinkSigner } = require('./objectAccess');

const orders = new Map([['ord_a', { id: 'ord_a', customerId: 'kim' }], ['ord_b', { id: 'ord_b', customerId: 'lee' }], ['ord_guest', { id: 'ord_guest', customerId: null }]]);
const load = async (id) => orders.get(id);

function setup(options = {}) {
  const clock = { now: 1_800_000_000 };
  const alerts = [];
  const gate = createObjectGate({
    rules: {
      order: {
        read: (actor, order) => Boolean(actor?.id) && order.customerId === actor.id,
        careless: (actor, order) => order.customerId === actor.id,
        refund: async (actor) => actor.role === 'staff',
        broken: () => 'yes',
      },
    },
    nowFn: () => clock.now,
    onAlert: (a) => alerts.push(a),
    ...options,
  });
  const read = (who, id, extra = {}) => gate.open({ actor: { id: who }, caller: who, type: 'order', action: 'read', id, load, ...extra });
  return { clock, alerts, gate, read };
}

test('opens your own order; someone else\'s looks exactly like one that does not exist', async () => {
  const { read } = setup();
  const mine = await read('kim', 'ord_a');
  assert.equal(mine.ok, true);
  assert.equal(mine.object.id, 'ord_a');
  const other = await read('kim', 'ord_b');
  const none = await read('kim', 'ord_x');
  assert.deepEqual([other.ok, other.status], [none.ok, none.status]);
  assert.equal(other.status, 404);
  assert.equal(other.object, undefined);
  assert.equal(other.reason, 'not_yours');
});

test('no rule, an inherited name or a rule that is not exactly true stays closed', async () => {
  const { read, alerts } = setup();
  for (let i = 0; i < 3; i += 1) assert.equal((await read('kim', 'ord_a', { action: 'delete' })).reason, 'no_rule');
  assert.equal((await read('kim', 'ord_a', { action: 'constructor' })).reason, 'no_rule');
  assert.equal((await read('kim', 'ord_a', { type: '__proto__', action: 'toString' })).reason, 'no_rule');
  assert.equal(alerts.filter((a) => a.type === 'no_rule').length, 3); // one for each missing rule, not one for each click
  assert.equal((await read('kim', 'ord_a', { action: 'broken' })).ok, false);
  assert.equal((await read('kim', 'ord_a', { action: 'refund' })).ok, false);
  assert.equal((await read('kim', 'ord_a', { action: 'refund', actor: { id: 'kim', role: 'staff' } })).ok, true);
});

test('counting through the ids is stopped, others are not affected', async () => {
  const { read, alerts, clock } = setup({ missLimit: 5 });
  for (let i = 0; i < 5; i += 1) assert.equal((await read('mallory', i % 2 ? 'ord_b' : `ord_${i}`)).status, 404);
  assert.deepEqual(alerts, [{ type: 'id_guessing', caller: 'mallory', object: 'order', misses: 5 }]);
  const stopped = await read('mallory', 'ord_b', { load: () => assert.fail('no database access for a stopped caller') });
  assert.equal(stopped.status, 429);
  assert.equal(stopped.retryAfterSec, 600);
  assert.equal((await read('kim', 'ord_a')).ok, true);
  clock.now += 601;
  assert.equal((await read('mallory', 'ord_b')).status, 404);
});

test('asking for objects of other people counts as much as asking for missing ones', async () => {
  const { read } = setup({ missLimit: 5 });
  for (let i = 0; i < 5; i += 1) assert.equal((await read('mallory', 'ord_b')).reason, 'not_yours');
  assert.equal((await read('mallory', 'ord_b')).status, 429);
});

test('a burst of parallel requests gets no more tries than a slow one', async () => {
  const { read, alerts } = setup();
  const answers = await Promise.all(Array.from({ length: 500 }, (_, i) => read('mallory', `ord_${i}`)));
  assert.equal(answers.filter((a) => a.status === 404).length, 20);
  assert.equal(answers.filter((a) => a.status === 429).length, 480);
  assert.equal(alerts.length, 1);
});

test('visitors are counted by connection, and a forgotten caller is a mistake in the code', async () => {
  const { read, gate } = setup({ missLimit: 5 });
  for (let i = 0; i < 5; i += 1) await read('x', 'ord_b', { actor: undefined, caller: `2001:db8:1:2::${i}` });
  assert.equal((await read('x', 'ord_b', { caller: '2001:db8:1:2:ffff::1' })).status, 429);
  assert.equal((await read('x', 'ord_b', { caller: '2001:db8:2::1' })).status, 404);
  for (const caller of [undefined, null, '', {}]) {
    await assert.rejects(gate.open({ actor: { id: 'kim' }, caller, type: 'order', action: 'read', id: 'ord_a', load }), /caller/);
  }
});

test('a visitor without an account owns nothing, and a rule that fails looks like a missing order', async () => {
  const { read, alerts } = setup({ missLimit: 3 });
  for (const actor of [undefined, null, { id: null }, {}]) assert.equal((await read('x', 'ord_guest', { actor, caller: `v${JSON.stringify(actor)}` })).status, 404);
  for (let i = 0; i < 3; i += 1) assert.equal((await read('x', 'ord_a', { actor: undefined, caller: 'visitor', action: 'careless' })).status, 404);
  assert.equal((await read('x', 'ord_a', { actor: undefined, caller: 'visitor', action: 'careless' })).status, 429);
  assert.deepEqual(alerts.map((a) => a.type), ['rule_failed', 'id_guessing']);
});

test('a full table stops only callers who miss', async () => {
  const { read, alerts } = setup({ maxKeys: 2 });
  for (const who of ['m1', 'm2', 'm3', 'm4']) await read(who, 'ord_x');
  assert.equal((await read('m3', 'ord_x')).reason, 'table_full');
  assert.equal((await read('m3', 'ord_b')).ok, false);
  assert.equal((await read('kim', 'ord_a')).ok, true);
  assert.deepEqual(alerts, [{ type: 'table_full', table: 'callers with misses', keys: 2 }]);
});

test('ids are random, have a fixed shape and do not accept other prefixes', () => {
  const a = newPublicId('ord');
  assert.notEqual(a, newPublicId('ord'));
  assert.equal(isPublicId('ord', a), true);
  assert.equal(isPublicId('inv', a), false);
  assert.equal(isPublicId('ord', '20270102001'), false);
  assert.equal(isPublicId('ord', `${a}x`), false);
  assert.throws(() => newPublicId('Ord_'), /prefix/);
});

test('a signed link works for one object, one purpose, a limited time, and survives a key change', () => {
  const clock = { now: 1_800_000_000 };
  const nowFn = () => clock.now;
  const oldKey = crypto.randomBytes(32);
  const newKey = crypto.randomBytes(32);
  const what = { type: 'order', id: 'ord_a', purpose: 'view' };
  const link = createObjectLinkSigner({ secrets: [oldKey], nowFn }).sign({ ...what, ttlSec: 100 });
  const signer = createObjectLinkSigner({ secrets: [newKey, oldKey], nowFn });
  assert.equal(signer.verify(link, what).ok, true);
  for (const other of [{ id: 'ord_b' }, { purpose: 'cancel' }, { type: 'invoice' }]) assert.equal(signer.verify(link, { ...what, ...other }).reason, 'bad_signature');
  assert.equal(signer.verify(`9${link}`, what).ok, false);
  assert.equal(signer.verify(undefined, what).reason, 'malformed');
  clock.now += 100;
  assert.equal(signer.verify(link, what).reason, 'expired');
  assert.ok(signer.sign({ ...what, ttlSec: 30 * 86400 }));
  assert.throws(() => signer.sign({ ...what, ttlSec: 30 * 86400 + 1 }), /longer/);
});

test('a link is never signed for "undefined", and every secret must be long enough', () => {
  const secret = crypto.randomBytes(32);
  const signer = createObjectLinkSigner({ secrets: [secret] });
  const what = { type: 'order', id: 7, purpose: 'view', ttlSec: 60 };
  assert.equal(signer.verify(signer.sign(what), { type: 'order', id: '7', purpose: 'view' }).ok, true); // ids come back from the address as text
  for (const bad of [{ id: undefined }, { id: { _id: 1 } }, { purpose: undefined }, { type: '' }]) assert.throws(() => signer.sign({ ...what, ...bad }), TypeError);
  assert.equal(signer.verify(signer.sign(what), { type: 'order', purpose: 'view' }).reason, 'malformed');
  for (const secrets of [undefined, [], ['short'], [secret, 'short'], [{ length: 32 }]]) assert.throws(() => createObjectLinkSigner({ secrets }), /secret/);
  assert.throws(() => createObjectLinkSigner({ secrets: [secret], maxTtlSec: NaN }), /maxTtlSec/);
  assert.throws(() => signer.sign({ ...what, ttlSec: undefined }), /ttlSec/);
  assert.throws(() => setup({ missLimit: NaN }), /missLimit/);
});

const member = { id: 'm_1', nickname: 'kim', phone: '010-0000-0001', address: '서울', joined: new Date(0), tags: ['a', 'b'] };

test('only the fields on the list leave the server; a new column stays inside', () => {
  const view = createFieldView({ member: { everybody: ['id', 'nickname'], owner: ['id', 'nickname', 'phone', 'joined', 'tags'] } });
  assert.deepEqual(view('member', 'everybody', member), { id: 'm_1', nickname: 'kim' });
  assert.deepEqual(view('member', 'everybody', [member, { ...member, id: 'm_2', rrn: 'x' }]), [{ id: 'm_1', nickname: 'kim' }, { id: 'm_2', nickname: 'kim' }]);
  assert.deepEqual(view('member', 'owner', member), { id: 'm_1', nickname: 'kim', phone: '010-0000-0001', joined: new Date(0), tags: ['a', 'b'] });
  assert.deepEqual(view('member', 'everybody', { id: 0, nickname: null }), { id: 0, nickname: null });
  assert.deepEqual(view('member', 'everybody', { nickname: 'lee', phone: 'x' }), { nickname: 'lee' });
  assert.equal(view('member', 'everybody', null), null);
  assert.equal(member.phone, '010-0000-0001'); // the row itself stays as it is
});

test('a row that came along with a join is opened field by field, or not at all', () => {
  const review = { id: 7, text: 'good', author: member, photos: [{ url: '/1.jpg', gps: '37.5' }, [{ url: '/2.jpg', gps: '37.5' }]] };
  const view = createFieldView({ review: { everybody: ['id', 'author.nickname', 'photos.url'], careless: ['id', 'author'], deep: ['author.team'], list: ['photos'], log: ['id'] } });
  assert.deepEqual(view('review', 'everybody', review), { id: 7, author: { nickname: 'kim' }, photos: [{ url: '/1.jpg' }, [{ url: '/2.jpg' }]] });
  assert.throws(() => view('review', 'careless', review), /author is an object/);
  assert.throws(() => view('review', 'deep', { author: { team: { phone: 'x' } } }), /^TypeError: author\.team is an object/);
  assert.throws(() => view('review', 'list', review), /photos is an object/);
  assert.throws(() => view('review', 'careless', { author: () => member }), /author is an object/);
  assert.deepEqual(view('review', 'log', review), { id: 7 });
});

test('rows of an ORM: getters are read, and its own JSON, text or list class does not bring the rest back', () => {
  class Row { // like Sequelize and Mongoose: the values are behind getters, and as JSON or as a text it shows all of them
    #all;
    constructor(all) { this.#all = all; }
    get id() { return this.#all.id; }
    get nickname() { return this.#all.nickname; }
    toJSON() { return this.#all; }
    toString() { return JSON.stringify(this.#all); }
  }
  class Rows extends Array { map() { return [...this]; } }
  const row = new Row(member);
  const view = createFieldView({ member: { everybody: ['id', 'nickname'] }, review: { everybody: ['author.nickname'], careless: ['author'] } });
  assert.equal(JSON.stringify(view('member', 'everybody', Rows.of(row, row))), '[{"id":"m_1","nickname":"kim"},{"id":"m_1","nickname":"kim"}]');
  assert.deepEqual(view('review', 'everybody', { author: row }), { author: { nickname: 'kim' } });
  assert.throws(() => view('review', 'careless', { author: row }), /author is an object/);
  for (const wrongOrder of [['member', row, 'everybody'], [row, 'member', 'everybody']]) {
    assert.throws(() => view(...wrongOrder), (error) => /no list of fields/.test(error.message) && !error.message.includes(member.phone));
  }
});

test('an id of MongoDB and a decimal are one value; bytes, maps and sets are not', () => {
  const asJson = (value) => ({ toJSON: () => value, rest: 'x' });
  const view = createFieldView({ item: { everybody: ['_id', 'price', 'until'] } });
  assert.deepEqual(view('item', 'everybody', { _id: asJson('65a0'), price: asJson(12.5), until: asJson(null) }), { _id: '65a0', price: 12.5, until: null });
  for (const value of [Buffer.from('x'), new Map([['a', 1]]), new Set(['a']), asJson(member), asJson(['a']), asJson(() => 1)]) {
    assert.throws(() => view('item', 'everybody', { _id: value }), /_id is an object, not one value/);
  }
});

test('a missing list is an error, never the whole row', () => {
  const view = createFieldView({ member: { everybody: ['id'] } });
  for (const [type, viewer] of [['member', 'admin'], ['order', 'everybody'], ['member', 'constructor'], ['__proto__', 'everybody'], ['member', undefined]]) {
    assert.throws(() => view(type, viewer, member), /no list of fields/);
  }
  assert.throws(() => createFieldView({ 'order item': { staff: ['id'] } })('order', 'item staff', member), /no list of fields/);
  for (const fields of [[], undefined, 'id', [''], ['a..b'], ['.a'], ['a b'], [null], ['id', 'id'], ['author', 'author.id'], ['author.id', 'author']]) {
    assert.throws(() => createFieldView({ member: { everybody: fields } }), /fields of member for everybody/, String(fields));
  }
});
