'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const { createSigningKeyRing, createMemoryTokenRegister } = require('./signingKeyRing');

const b64u = (v) => Buffer.from(typeof v === 'string' ? v : JSON.stringify(v)).toString('base64url');

/** A ring whose key generator leaks the private keys, to play the former employee. */
function setup(options = {}) {
  const clock = { now: 1_800_000_000 };
  const stolen = [];
  const events = [];
  const register = createMemoryTokenRegister({ nowFn: () => clock.now });
  const ring = createSigningKeyRing({
    issuer: 'https://api.example.com',
    audience: 'app',
    register,
    nowFn: () => clock.now,
    onEvent: (e) => events.push(e),
    generateKeyPair: () => {
      const pair = crypto.generateKeyPairSync('ed25519');
      stolen.push(pair);
      return pair;
    },
    ...options,
  });
  const forge = (pair, kid, claims = {}, header = {}) => {
    const input = `${b64u({ alg: 'EdDSA', typ: 'at+jwt', kid, ...header })}.${b64u({
      iss: 'https://api.example.com', aud: 'app', sub: 'customer-1', jti: crypto.randomBytes(16).toString('base64url'),
      iat: clock.now, exp: clock.now + 600, ...claims,
    })}`;
    return `${input}.${crypto.sign(null, Buffer.from(input), pair.privateKey).toString('base64url')}`;
  };
  return { clock, stolen, events, register, ring, forge, kid: () => ring.publicKeys().at(-1).kid };
}

/** Two processes with one register, as they would exchange their lists. */
function twoProcesses(options = {}) {
  const clock = { now: 1_800_000_000 };
  const nowFn = () => clock.now;
  const register = createMemoryTokenRegister({ nowFn });
  const make = () => createSigningKeyRing({ issuer: 'i', audience: 'a', register, nowFn, ...options });
  const [one, two] = [make(), make()];
  const exchange = () => {
    one.publicKeys().forEach(two.addPeerKey);
    two.publicKeys().forEach(one.addPeerKey);
  };
  return { clock, one, two, make, exchange };
}

test('issues and verifies a token, and keeps reserved claims out of the caller\'s hands', async () => {
  const { ring } = setup();
  const { token } = await ring.issue('customer-1', { plan: 'free', sub: 'admin', exp: 9_999_999_999, iss: 'evil' });
  const r = await ring.verify(token);
  assert.equal(r.ok, true);
  assert.equal(r.claims.sub, 'customer-1');
  assert.equal(r.claims.plan, 'free');
  assert.equal(r.claims.exp - r.claims.iat, 900);
  await assert.rejects(ring.issue('customer-1', { note: 'x'.repeat(4000) }), /too large/);
  for (const sub of ['', undefined, 7, {}]) await assert.rejects(ring.issue(sub), /sub must be/);
});

test('a token forged with the real signing key is refused and raises an alarm', async () => {
  const s = setup();
  const r = await s.ring.verify(s.forge(s.stolen[0], s.kid()));
  assert.deepEqual(r, { ok: false, reason: 'not_issued_here' });
  const alarm = s.events.find((e) => e.alarm);
  assert.equal(alarm.reason, 'not_issued_here');
  assert.equal(alarm.sub, 'customer-1');
});

test('a forger with an ordinary account cannot reuse its id for more rights, more time or another customer', async () => {
  const s = setup();
  const own = await s.ring.issue('mallory', { role: 'customer' });
  const claims = JSON.parse(Buffer.from(own.token.split('.')[1], 'base64url'));
  assert.equal((await s.ring.verify(s.forge(s.stolen[0], s.kid(), claims))).ok, false); // even the same content in another order
  for (const change of [{ role: 'admin' }, { exp: claims.exp - 1 }, { sub: 'customer-2' }]) {
    assert.equal((await s.ring.verify(s.forge(s.stolen[0], s.kid(), { ...claims, ...change }))).reason, 'not_issued_here');
  }
  s.clock.now += 20 * 86400;
  assert.equal((await s.ring.verify(s.forge(s.stolen[0], s.kid(), { ...claims, iat: s.clock.now, exp: s.clock.now + 600 }))).reason, 'not_issued_here');
  assert.equal(s.events.filter((e) => e.alarm).length, 5);
});

test('keys replace themselves; the old key vouches only for tokens issued before it was retired', async () => {
  const s = setup({ maxKeyAgeSec: 3600 });
  const firstKid = s.kid();
  s.clock.now += 3590;
  const old = await s.ring.issue('customer-1');
  s.clock.now += 20;
  const fresh = await s.ring.issue('customer-1');
  assert.notEqual(s.kid(), firstKid);
  assert.equal((await s.ring.verify(old.token)).ok, true);
  assert.equal((await s.ring.verify(fresh.token)).ok, true);
  s.clock.now += 60;
  assert.equal((await s.ring.verify(s.forge(s.stolen[0], firstKid))).reason, 'issued_after_retirement');
  // Once the last token of the old key has expired, the key itself is forgotten
  s.clock.now += 3600;
  await s.ring.issue('customer-1');
  assert.equal(s.ring.publicKeys().some((k) => k.kid === firstKid), false);
});

test('a key gets too old even when its process never issues a token again', async () => {
  const s = setup({ maxKeyAgeSec: 3600 });
  s.clock.now += 365 * 86400;
  assert.equal((await s.ring.verify(s.forge(s.stolen[0], s.kid()))).reason, 'issued_after_retirement');
  const t = twoProcesses({ maxKeyAgeSec: 3600 });
  const late = t.one.publicKeys()[0];
  t.clock.now += 365 * 86400;
  t.two.addPeerKey(late);
  assert.equal(t.two.publicKeys().length, 1); // nobody needs the key of a process that stopped a year ago
});

test('replaceAllKeys after somebody leaves stops every older token at once', async () => {
  const s = setup();
  const other = createSigningKeyRing({ issuer: 'https://api.example.com', audience: 'app', register: s.register, nowFn: () => s.clock.now });
  other.publicKeys().forEach(s.ring.addPeerKey);
  const before = [await s.ring.issue('customer-1'), await other.issue('customer-1')];
  for (const { token } of before) assert.equal((await s.ring.verify(token)).ok, true);
  const { revoked, active } = s.ring.replaceAllKeys('person left');
  assert.equal(revoked.length, 2);
  assert.deepEqual(s.events.filter((e) => e.type === 'key_revoked').map((e) => [e.kid, e.why]), revoked.map((kid) => [kid, 'person left']));
  for (const { token } of before) assert.equal((await s.ring.verify(token)).reason, 'key_revoked');
  const after = await s.ring.issue('customer-1');
  assert.equal(JSON.parse(Buffer.from(after.token.split('.')[0], 'base64url')).kid, active);
  assert.equal((await s.ring.verify(after.token)).ok, true);
});

test('one key can be stopped alone', async () => {
  const s = setup();
  const { token } = await s.ring.issue('customer-1');
  assert.equal(s.ring.revokeKey('unknown-key'), false);
  assert.equal(s.ring.revokeKey(s.kid(), 'laptop stolen'), true);
  assert.equal(s.ring.revokeKey(s.ring.publicKeys()[0].kid, 'again'), true);
  assert.equal((await s.ring.verify(token)).reason, 'key_revoked');
  assert.equal((await s.ring.verify((await s.ring.issue('customer-1')).token)).ok, true);
  assert.deepEqual(s.events.map((e) => e.type), ['key_created', 'key_revoked', 'key_created']);
});

test('the emergency stop works although nobody can be told about it', async (t) => {
  t.mock.method(console, 'error', () => {});
  const s = setup({ onEvent: () => { throw new Error('disk full'); } });
  const { token } = await s.ring.issue('customer-1');
  assert.equal(s.ring.replaceAllKeys('leak').revoked.length, 1);
  assert.equal((await s.ring.verify(token)).reason, 'key_revoked');
});

test('a stop that happens while the register answers still counts', async () => {
  const s = setup();
  const { token } = await s.ring.issue('customer-1');
  const get = s.register.get;
  s.register.get = async (jti) => { s.ring.replaceAllKeys('leak'); return get(jti); };
  assert.equal((await s.ring.verify(token)).reason, 'key_revoked');
});

test('refuses long lifetimes, wrong audience, future, expired and tampered tokens', async () => {
  const s = setup();
  const pair = s.stolen[0];
  const check = async (claims, header) => {
    s.events.length = 0;
    const { reason } = await s.ring.verify(s.forge(pair, s.kid(), claims, header));
    return [reason, s.events.some((e) => e.alarm && e.reason === reason)];
  };
  // A right signature with wrong content means that the key is in the wrong hands: alarm
  assert.deepEqual(await check({ exp: s.clock.now + 10 * 365 * 86400 }), ['lifetime_too_long', true]);
  assert.deepEqual(await check({ iat: s.clock.now - 300, exp: s.clock.now + 60 }), ['issued_before_key', true]);
  for (const bad of [{ aud: 'other' }, { iss: 'other' }, { sub: '' }, { exp: `${s.clock.now + 600}` }, { jti: undefined }, { jti: 'abc' }]) assert.deepEqual(await check(bad), ['bad_claims', true]);
  // These also happen to honest people
  assert.deepEqual(await check({ iat: s.clock.now + 60, exp: s.clock.now + 600 }), ['issued_in_the_future', false]);
  assert.deepEqual(await check({ iat: s.clock.now - 600, exp: s.clock.now - 1 }), ['expired', false]);
  assert.deepEqual(await check({}, { crit: ['x'] }), ['bad_header', false]);
  assert.deepEqual(await check({}, { typ: 'JWT' }), ['bad_header', false]);
  assert.deepEqual(await check({}, { kid: '__proto__' }), ['unknown_key', false]);

  const { token } = await s.ring.issue('customer-1');
  const [h, p, sig] = token.split('.');
  const claims = JSON.parse(Buffer.from(p, 'base64url'));
  assert.equal((await s.ring.verify(`${h}.${b64u({ ...claims, sub: 'admin' })}.${sig}`)).reason, 'bad_signature');
  assert.equal((await s.ring.verify(`${token}=`)).reason, 'bad_signature');
  assert.equal((await s.ring.verify(`${token}.x`)).reason, 'malformed');
  assert.equal((await s.ring.verify(undefined)).reason, 'malformed');
});

test('does not accept other algorithms, not even HMAC with the public key as the secret', async () => {
  const s = setup();
  const { kid, x } = s.ring.publicKeys()[0];
  for (const alg of ['none', 'HS256', 'ES256']) {
    const input = `${b64u({ alg, typ: 'at+jwt', kid })}.${b64u({ sub: 'admin' })}`;
    const sig = crypto.createHmac('sha256', Buffer.from(x, 'base64url')).update(input).digest('base64url');
    assert.equal((await s.ring.verify(`${input}.${sig}`)).reason, 'bad_header');
  }
});

test('a clock that steps back does not make our own tokens look forged', async () => {
  const s = setup();
  s.clock.now -= 60;
  assert.equal((await s.ring.verify((await s.ring.issue('customer-1')).token)).ok, true);
  assert.equal(s.events.some((e) => e.alarm), false);
});

test('logout ends a session without an alarm; an unreachable register refuses everyone', async () => {
  const s = setup();
  const a = await s.ring.issue('customer-1');
  const b = await s.ring.issue('customer-1');
  s.register.end(a.jti);
  assert.equal((await s.ring.verify(a.token)).reason, 'session_ended');
  assert.equal((await s.ring.verify(b.token)).ok, true);
  assert.equal(s.register.endSubject('customer-1'), 1);
  assert.equal((await s.ring.verify(b.token)).reason, 'session_ended');
  assert.equal(s.register.endSubject('nobody'), 0);
  assert.equal(s.events.some((e) => e.alarm), false);

  const broken = createSigningKeyRing({ issuer: 'i', audience: 'a', register: { add: () => {}, get: () => { throw new Error('down'); } } });
  assert.equal((await broken.verify((await broken.issue('x')).token)).reason, 'register_unavailable');
});

test('two processes share public keys and one register, never a private key', async () => {
  const { one, two, make, exchange } = twoProcesses();
  assert.equal(JSON.stringify(one.publicKeys()).includes('"d"'), false);
  const { token } = await one.issue('customer-1');
  assert.equal((await two.verify(token)).reason, 'unknown_key');
  exchange();
  assert.equal((await two.verify(token)).ok, true);
  const entry = one.publicKeys()[0];
  assert.throws(() => two.addPeerKey({ ...make().publicKeys()[0], kid: entry.kid }), /already uses/);
  for (const bad of [{ kid: 'x' }, { kty: 'RSA' }, { crv: 'X25519' }, { createdAt: '1' }, { revokedAt: 'yes' }, { retiredAt: NaN }]) assert.throws(() => two.addPeerKey({ ...entry, ...bad }), /Not a public/, JSON.stringify(bad));
  two.addPeerKey({ ...two.publicKeys()[0], retiredAt: 1 }); // nobody else can retire our own key
  assert.equal((await two.verify((await two.issue('customer-1')).token)).ok, true);
});

test('after the lists were exchanged, replaceAllKeys stops the keys of every process', async () => {
  const { one, two, exchange } = twoProcesses();
  exchange();
  const old = await two.issue('customer-1');
  one.replaceAllKeys('person left');
  exchange();
  assert.equal((await two.verify(old.token)).reason, 'key_revoked');
  const fresh = await two.issue('customer-1');
  assert.equal((await two.verify(fresh.token)).ok, true);
  exchange();
  assert.equal((await one.verify(fresh.token)).ok, true);
});

test('an older copy of a list brings no key back', async () => {
  const { clock, one, two, exchange } = twoProcesses({ maxKeyAgeSec: 3600 });
  const { token } = await one.issue('customer-1');
  const old = one.publicKeys();
  one.replaceAllKeys('leak');
  exchange();
  old.forEach(two.addPeerKey);
  assert.equal((await two.verify(token)).reason, 'key_revoked');
  clock.now += 4600; // by now both have forgotten the key
  await two.issue('customer-1');
  old.forEach(two.addPeerKey);
  assert.equal(two.publicKeys().some((k) => k.kid === old[0].kid), false);

  const t = twoProcesses({ maxKeyAgeSec: 3600 });
  t.exchange();
  const own = t.one.publicKeys()[0].kid;
  t.clock.now += 3601;
  await t.one.issue('customer-1');
  t.two.publicKeys().forEach(t.one.addPeerKey); // process two still has our key as an active one
  assert.notEqual(t.one.publicKeys().find((k) => k.kid === own).retiredAt, null);
});

test('refuses to start without a register, and to forget live tokens when it is full', () => {
  assert.throws(() => createSigningKeyRing({ issuer: 'i', audience: 'a' }), /register/);
  assert.throws(() => createSigningKeyRing({ issuer: 'i', audience: 'a', register: createMemoryTokenRegister(), ttlSec: NaN }), /ttlSec/);
  const clock = { now: 1000 };
  const register = createMemoryTokenRegister({ nowFn: () => clock.now, maxEntries: 2 });
  const entry = (exp) => ({ sub: 's', exp, digest: 'd', ended: false });
  register.add('a', entry(1100));
  register.add('b', entry(1100));
  assert.throws(() => register.add('c', entry(1100)), /full/);
  clock.now = 1101;
  register.add('c', entry(1200));
  assert.equal(register.get('a'), undefined);
  assert.deepEqual(register.get('c'), entry(1200));
  register.add('d', { ...entry(1200), sub: 'other' });
  clock.now = 1201;
  register.add('e', { ...entry(1300), sub: 'third' }); // expired tokens of everybody make room
  assert.deepEqual(['c', 'd'].map(register.get), [undefined, undefined]);
  for (const bad of [{ maxEntries: NaN }, { maxPerSubject: 0 }]) assert.throws(() => createMemoryTokenRegister(bad), new RegExp(Object.keys(bad)[0]));
  for (const bad of [{ issuer: '' }, { audience: undefined }, { register: { add() {} } }]) assert.throws(() => createSigningKeyRing({ issuer: 'i', audience: 'a', register, ...bad }), /required/);
});

test('one account cannot use up the register', async () => {
  const s = setup();
  for (let i = 0; i < 50; i += 1) await s.ring.issue('mallory');
  await assert.rejects(s.ring.issue('mallory'), /too many live tokens/);
  assert.equal((await s.ring.verify((await s.ring.issue('kim')).token)).ok, true);
  s.clock.now += 901;
  assert.equal((await s.ring.verify((await s.ring.issue('mallory')).token)).ok, true);
});
