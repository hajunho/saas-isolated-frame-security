'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const { createFieldCipher, createBlindIndex, createPasswordHasher, hashPassword } = require('./dataAtRest');

const oldKey = crypto.randomBytes(32);
const newKey = crypto.randomBytes(32);
const row = { table: 'customers', column: 'account_no', rowId: 7 };
const fast = { N: 2 ** 10, r: 8, p: 1 }; // only to keep the tests quick

test('a value opens only in its own row and column', () => {
  const box = createFieldCipher({ keys: { k1: oldKey }, activeKeyId: 'k1' });
  const stored = box.encrypt('110-123-456789 한글', row);
  assert.equal(box.decrypt(stored, row), '110-123-456789 한글');
  assert.equal(box.decrypt(stored, { ...row, rowId: 7n }), '110-123-456789 한글');
  assert.ok(!stored.includes('110-123'));
  assert.notEqual(stored, box.encrypt('110-123-456789 한글', row));
  for (const other of [{ ...row, rowId: 8 }, { ...row, column: 'memo' }, { ...row, table: 'staff' }]) assert.throws(() => box.decrypt(stored, other));
  for (const value of [1234, undefined, Buffer.from('x')]) assert.throws(() => box.encrypt(value, row), /Only text/);
});

test('a row id that would be the same text for every row is refused', () => {
  const box = createFieldCipher({ keys: { k1: oldKey }, activeKeyId: 'k1' });
  for (const rowId of [undefined, null, '', {}, { id: 1 }, NaN, 1.5, Promise.resolve(1), [1]]) assert.throws(() => box.encrypt('x', { ...row, rowId }), /rowId/);
  assert.throws(() => box.encrypt('x', { ...row, table: undefined }), /table/);
});

test('changed, cut or foreign values do not open', () => {
  const box = createFieldCipher({ keys: { k1: oldKey }, activeKeyId: 'k1' });
  const parts = box.encrypt('secret value', row).split('.');
  const change = (i, v) => parts.with(i, v).join('.');
  const flip = (s) => (s[0] === 'A' ? 'B' : 'A') + s.slice(1);
  for (const bad of [change(4, flip(parts[4])), change(3, flip(parts[3])), change(2, flip(parts[2])), change(3, parts[3].slice(0, 6)),
    change(1, 'k2'), change(0, 'v2'), `${parts.join('.')}.x`, 'plain text', '', null]) assert.throws(() => box.decrypt(bad, row), undefined, String(bad));
  assert.throws(() => box.decrypt(change(3, parts[3].slice(0, 6)), row), /damaged/);
  assert.throws(() => box.decrypt(change(1, 'k2'), row), /unknown format or key/);
  const other = createFieldCipher({ keys: { k1: newKey }, activeKeyId: 'k1' });
  assert.throws(() => other.decrypt(parts.join('.'), row));
});

test('old values stay readable while the key changes', () => {
  const stored = createFieldCipher({ keys: { k1: oldKey }, activeKeyId: 'k1' }).encrypt('value', row);
  const box = createFieldCipher({ keys: { k1: oldKey, k2: newKey }, activeKeyId: 'k2' });
  assert.equal(box.decrypt(stored, row), 'value');
  assert.equal(box.needsReencrypt(stored), true);
  assert.equal(box.needsReencrypt(box.encrypt('value', row)), false);
});

test('refuses weak or missing keys', () => {
  for (const k1 of ['short', 'a'.repeat(32), { length: 32 }, Buffer.alloc(31), undefined]) assert.throws(() => createFieldCipher({ keys: { k1 }, activeKeyId: 'k1' }), /32 random bytes/);
  assert.throws(() => createFieldCipher({ keys: { k1: oldKey }, activeKeyId: 'k2' }), /activeKeyId/);
  assert.throws(() => createFieldCipher({ keys: { 'a.b': oldKey }, activeKeyId: 'a.b' }), /key id/);
  assert.throws(() => createBlindIndex({ key: 'short', scope: 'phone' }), /32 random bytes/);
  assert.throws(() => createBlindIndex({ key: oldKey }), /scope/);
});

test('the index finds the same number in every spelling, but not across columns or keys', () => {
  const phone = createBlindIndex({ key: oldKey, scope: 'phone' });
  for (const same of ['010 1234 5678', '(010)1234-5678', '010.1234.5678', '０１０１２３４５６７８']) assert.equal(phone(same), phone('010-1234-5678'), same);
  assert.notEqual(phone('01012345678'), phone('01012345679'));
  assert.notEqual(phone('01012345678'), createBlindIndex({ key: oldKey, scope: 'fax' })('01012345678'));
  assert.notEqual(phone('01012345678'), createBlindIndex({ key: newKey, scope: 'phone' })('01012345678'));
});

test('names and e-mail addresses do not fall together in an index that is made for numbers', () => {
  const index = createBlindIndex({ key: oldKey, scope: 'name' });
  for (const value of ['홍길동', 'kim.lee@example.com', '+82 10-1234-5678', '', '---', undefined, { length: 3 }]) assert.throws(() => index(value), TypeError);
  const names = createBlindIndex({ key: oldKey, scope: 'name', normalize: (v) => v.normalize('NFC').trim() });
  assert.notEqual(names('홍길동'), names('김철수'));
});

test('passwords: salted, slow, upgraded after the next login', async () => {
  const quick = createPasswordHasher({ params: fast });
  const today = createPasswordHasher({ params: { ...fast, N: 2 ** 11 } });
  const stored = await quick.hashPassword('correct horse 말');
  assert.notEqual(stored, await quick.hashPassword('correct horse 말'));
  assert.deepEqual(await quick.verifyPassword('correct horse 말', stored), { ok: true, needsRehash: false });
  assert.deepEqual(await quick.verifyPassword('wrong', stored), { ok: false, needsRehash: false });
  assert.deepEqual(await today.verifyPassword('correct horse 말', stored), { ok: true, needsRehash: true });
  for (const bad of ['x'.repeat(1025), '', 5, undefined]) await assert.rejects(quick.hashPassword(bad), TypeError);
  for (const bad of [null, undefined, 5, {}]) assert.deepEqual(await quick.verifyPassword(bad, stored), { ok: false, needsRehash: false });
  assert.match(await hashPassword('default setting'), /^scrypt\$17\$8\$1\$/);
});

test('stored settings outside of the limits are never calculated', async () => {
  const { hashPassword: hash, verifyPassword } = createPasswordHasher({ params: fast });
  const password = 'correct horse';
  const salt = crypto.randomBytes(16);
  // Right hashes, only with settings that are too weak or too expensive
  for (const [log2N, r, p] of [[9, 8, 1], [10, 33, 1], [10, 1, 17]]) {
    const key = crypto.scryptSync(password, salt, 32, { N: 2 ** log2N, r, p, maxmem: 2 ** 30 });
    const stored = ['scrypt', log2N, r, p, salt.toString('base64url'), key.toString('base64url')].join('$');
    assert.deepEqual(await verifyPassword(password, stored), { ok: false, needsRehash: false }, stored.slice(0, 16));
  }
  const long = 'x'.repeat(1024);
  assert.equal((await verifyPassword(long, await hash(long))).ok, true);
  assert.equal((await verifyPassword(`${long}x`, await hash(long))).ok, false);
  for (const params of [{ N: 2 ** 21, r: 8, p: 1 }, { N: 1000, r: 8, p: 1 }, { N: 2 ** 14, r: 0, p: 1 }]) assert.throws(() => createPasswordHasher({ params }), /range/);
});

test('an unknown account costs the same work as a real one', async (t) => {
  const scrypt = t.mock.method(crypto, 'scrypt');
  delete require.cache[require.resolve('./dataAtRest')]; // load it again, now with the counting scrypt
  const { verifyPassword } = require('./dataAtRest').createPasswordHasher({ params: fast });
  for (const stored of [undefined, null, '', 'md5$abc', 'scrypt$30$8$1$x$y']) {
    const before = scrypt.mock.callCount();
    assert.deepEqual(await verifyPassword('guess', stored), { ok: false, needsRehash: false });
    assert.equal(scrypt.mock.callCount(), before + 1);
  }
});

test('a flood of logins is turned away instead of stopping the server', async () => {
  const { hashPassword: hash } = createPasswordHasher({ params: fast, parallel: 2, waiting: 3 });
  const settled = await Promise.allSettled(Array.from({ length: 10 }, () => hash('x')));
  assert.equal(settled.filter((s) => s.status === 'fulfilled').length, 5);
  assert.ok(settled.filter((s) => s.status === 'rejected').every((s) => s.reason.code === 'BUSY'));
  const again = await Promise.allSettled(Array.from({ length: 5 }, () => hash('x'))); // every place is free again
  assert.ok(again.every((s) => s.status === 'fulfilled'));
  for (const name of ['parallel', 'waiting']) assert.throws(() => createPasswordHasher({ params: fast, [name]: NaN }), new RegExp(name));
});
