'use strict';

const crypto = require('crypto');
const { clock, positive, quiet } = require('./shared');

/**
 * Signing keys that no person holds, for short-lived access tokens (Node.js stdlib, Ed25519).
 *
 * The incident behind it: a former employee kept a signing key that was never replaced and made valid
 * logins for customers with it. See docs/KOREA_INCIDENTS_2025_2026.md.
 *
 * Four checks, so that getting past one is not enough:
 * 1. The private key is created in this process, is never returned, and replaces itself at
 *    `maxKeyAgeSec`. Nobody has to remember it and nobody can take it home.
 * 2. A retired key only vouches for tokens that were issued before it was retired.
 * 3. `revokeKey()` and `replaceAllKeys()` work at once in this process. Call the second one when
 *    somebody who could reach the server leaves: everyone has to log in again, which is the price of
 *    being sure.
 * 4. The register of issued tokens keeps a digest of every token. A forged token has a correct signature
 *    and no entry, even when it copies the id of a real one. That is the loudest alarm here:
 *    `onEvent({ alarm: true })`.
 *
 * Several processes: one ring each and one shared register (Redis or the database). No private key ever
 * travels. Exchange `publicKeys()` in both directions through `addPeerKey()`, every minute and right
 * after `revokeKey()` or `replaceAllKeys()`: until then the others go on accepting the old keys.
 *
 * It does not help against someone who controls the running process or can write to the register.
 */

const KID_RX = /^[A-Za-z0-9_-]{8,64}$/;
const JTI_RX = /^[A-Za-z0-9_-]{16,64}$/;
const MAX_TOKEN_LENGTH = 4096;
// Each of these comes after a correct signature, so it points to a key in the wrong hands
const ALARMS = new Set(['bad_claims', 'issued_after_retirement', 'issued_before_key', 'lifetime_too_long', 'not_issued_here']);

const b64u = (value) => Buffer.from(value).toString('base64url');
const digestOf = (claimsSegment) => crypto.createHash('sha256').update(claimsSegment).digest('base64url');

/** Decodes base64url, but refuses other spellings of the same bytes, so that a token has exactly one form. */
function fromB64u(text) {
  const buf = Buffer.from(text, 'base64url');
  return buf.toString('base64url') === text ? buf : null;
}

function parseObject(segment) {
  const buf = fromB64u(segment);
  if (!buf) return null;
  try {
    const value = JSON.parse(buf.toString('utf8'));
    return value && typeof value === 'object' && !Array.isArray(value) ? value : null;
  } catch {
    return null;
  }
}

/**
 * Register of issued tokens for one process. Over Redis the same four methods keep the entry as JSON until
 * it expires (`SET jti <entry> EX <seconds>`, `GET jti`). A logout sets `ended`. Do not delete the entry
 * instead, or the next click of that customer raises the alarm for a forged token.
 *
 * One subject may have `maxPerSubject` tokens that have not expired, so that one account cannot use up the
 * room of all others. Give guests an id each, and limit every route that issues tokens without a password.
 */
function createMemoryTokenRegister({ nowFn, maxEntries = 100000, maxPerSubject = 50 } = {}) {
  positive('maxEntries', maxEntries);
  positive('maxPerSubject', maxPerSubject);
  const time = clock(nowFn);
  const entries = new Map(); // jti -> { sub, exp, digest, ended }
  const bySubject = new Map(); // sub -> Set of jti
  let lastSweep = -Infinity;

  function forget(jti, { sub }) {
    entries.delete(jti);
    const own = bySubject.get(sub);
    own.delete(jti);
    if (own.size === 0) bySubject.delete(sub);
  }

  return {
    add(jti, entry) {
      const { sub } = entry;
      const now = time();
      const own = [...(bySubject.get(sub) ?? [])].map((id) => [id, entries.get(id)]);
      const expired = own.filter(([, e]) => e.exp <= now);
      if (own.length - expired.length >= maxPerSubject) throw new Error('This account has too many live tokens.');
      expired.forEach(([id, e]) => forget(id, e));
      if (entries.size >= maxEntries && Math.abs(now - lastSweep) >= 1) {
        lastSweep = now;
        for (const [id, e] of entries) if (e.exp <= now) forget(id, e);
      }
      // Dropping a live entry would turn an honest customer into a false alarm
      if (entries.size >= maxEntries) throw new Error('The register of issued tokens is full.');
      entries.set(jti, { ...entry });
      bySubject.set(sub, (bySubject.get(sub) ?? new Set()).add(jti));
    },
    /** The stored entry { sub, exp, digest, ended }, or undefined */
    get: (jti) => entries.get(jti),
    /** Logout of one session */
    end(jti) {
      const e = entries.get(jti);
      if (e) e.ended = true;
    },
    /** Logout everywhere: password change, stolen device, closed account */
    endSubject(sub) {
      const live = [...(bySubject.get(sub) ?? [])].map((jti) => entries.get(jti)).filter((e) => !e.ended);
      for (const e of live) e.ended = true;
      return live.length;
    },
  };
}

function createSigningKeyRing(options = {}) {
  const { issuer, audience, register } = options;
  const time = clock(options.nowFn);
  const tell = quiet(options.onEvent);
  const generateKeyPair = options.generateKeyPair || (() => crypto.generateKeyPairSync('ed25519'));
  const ttlSec = positive('ttlSec', options.ttlSec ?? 900);
  const maxKeyAgeSec = positive('maxKeyAgeSec', options.maxKeyAgeSec ?? 30 * 86400);
  const skewSec = positive('clockSkewSec', options.clockSkewSec ?? 5);
  if (!issuer || !audience) throw new Error('issuer and audience are required.');
  if (!register || typeof register.add !== 'function' || typeof register.get !== 'function') {
    throw new Error('A register of issued tokens is required: a signature alone does not prove that you issued the token.');
  }

  const keys = new Map(); // kid -> { kid, publicKey, privateKey, createdAt, retiredAt, revokedAt }
  let activeKid = null;
  // By then every token of a key has expired. Until then the key stays known, so that an old copy of
  // another process's list cannot bring a revoked key back.
  const isPast = (createdAt) => time() - createdAt > maxKeyAgeSec + ttlSec + skewSec;

  function createKey() {
    const { publicKey, privateKey } = generateKeyPair();
    const kid = crypto.randomBytes(12).toString('base64url');
    keys.set(kid, { kid, publicKey, privateKey, createdAt: time(), retiredAt: null, revokedAt: null });
    activeKid = kid;
    tell({ type: 'key_created', kid, alarm: false });
    return keys.get(kid);
  }

  function activeKey() {
    const now = time();
    const current = keys.get(activeKid);
    const usable = current && current.revokedAt === null;
    // A key "from the future" was made while the clock was wrong; its tokens would look forged
    if (usable && now - current.createdAt < maxKeyAgeSec && current.createdAt <= now + skewSec) return current;
    if (usable) {
      current.retiredAt = now;
      current.privateKey = null;
      tell({ type: 'key_retired', kid: current.kid, alarm: false });
    }
    for (const [kid, k] of keys) if (isPast(k.createdAt)) keys.delete(kid);
    return createKey();
  }

  async function issue(sub, extraClaims = {}) {
    if (typeof sub !== 'string' || !sub) throw new TypeError('sub must be a non-empty string.');
    const key = activeKey();
    const jti = crypto.randomBytes(16).toString('base64url');
    const iat = Math.floor(time());
    const exp = iat + ttlSec;
    const header = b64u(JSON.stringify({ alg: 'EdDSA', typ: 'at+jwt', kid: key.kid }));
    const claims = b64u(JSON.stringify({ ...extraClaims, iss: issuer, aud: audience, sub, jti, iat, exp }));
    const signature = crypto.sign(null, Buffer.from(`${header}.${claims}`), key.privateKey).toString('base64url');
    const token = `${header}.${claims}.${signature}`;
    if (token.length > MAX_TOKEN_LENGTH) throw new TypeError('extraClaims are too large for a token.');
    // Nobody gets the token before the register knows it: an unknown token is an alarm
    await register.add(jti, { sub, exp, digest: digestOf(claims), ended: false });
    return { token, jti, exp };
  }

  async function verify(token) {
    const refuse = (reason, detail = {}) => {
      if (ALARMS.has(reason)) tell({ type: 'token_refused', reason, alarm: true, ...detail });
      return { ok: false, reason };
    };
    if (typeof token !== 'string' || token.length > MAX_TOKEN_LENGTH) return refuse('malformed');
    const parts = token.split('.');
    if (parts.length !== 3) return refuse('malformed');

    const header = parseObject(parts[0]);
    if (!header || Object.keys(header).sort().join() !== 'alg,kid,typ' || header.alg !== 'EdDSA'
      || header.typ !== 'at+jwt' || typeof header.kid !== 'string' || !KID_RX.test(header.kid)) return refuse('bad_header');
    const key = keys.get(header.kid);
    if (!key) return refuse('unknown_key');
    const signature = fromB64u(parts[2]);
    if (!signature || !crypto.verify(null, Buffer.from(`${parts[0]}.${parts[1]}`), key.publicKey, signature)) {
      return refuse('bad_signature');
    }
    if (key.revokedAt !== null) return refuse('key_revoked');

    // The signature is right. Anything odd from here on points to a key in the wrong hands.
    const c = parseObject(parts[1]);
    if (!c || c.iss !== issuer || c.aud !== audience || typeof c.sub !== 'string' || !c.sub
      || typeof c.jti !== 'string' || !JTI_RX.test(c.jti)
      || !Number.isSafeInteger(c.iat) || !Number.isSafeInteger(c.exp)) return refuse('bad_claims', { kid: key.kid });
    const now = time();
    const detail = { kid: key.kid, sub: c.sub, jti: c.jti };
    if (c.exp <= now) return refuse('expired');
    if (c.iat > now + skewSec) return refuse('issued_in_the_future');
    if (c.exp - c.iat > ttlSec) return refuse('lifetime_too_long', detail);
    if (c.iat < key.createdAt - skewSec - 1) return refuse('issued_before_key', detail);
    // The age counts too: nobody announces the retirement of a key whose process has stopped
    const retired = Math.min(key.retiredAt ?? Infinity, key.createdAt + maxKeyAgeSec);
    if (c.iat > retired + skewSec) return refuse('issued_after_retirement', detail);

    let entry;
    try {
      entry = await register.get(c.jti);
    } catch {
      return refuse('register_unavailable'); // fail closed
    }
    if (key.revokedAt !== null) return refuse('key_revoked'); // it may have happened while we waited
    if (!entry || entry.digest !== digestOf(parts[1])) return refuse('not_issued_here', detail);
    if (entry.ended !== false) return refuse('session_ended');
    return { ok: true, reason: 'ok', claims: c };
  }

  function revoke(key) {
    key.revokedAt = time();
    key.privateKey = null;
  }

  function revokeKey(kid, why = '') {
    const key = keys.get(kid);
    if (!key) return false;
    if (key.revokedAt === null) {
      revoke(key);
      tell({ type: 'key_revoked', kid, why, alarm: false });
    }
    return true;
  }

  /** For a leaver or a suspected leak: every key stops now, every token signed with them too. */
  function replaceAllKeys(why = '') {
    const old = [...keys.values()].filter((key) => key.revokedAt === null);
    old.forEach(revoke); // all of them before anything else can fail
    for (const { kid } of old) tell({ type: 'key_revoked', kid, why, alarm: false });
    return { revoked: old.map((key) => key.kid), active: createKey().kid };
  }

  /** Public halves only, safe to share with the other processes and services. */
  function publicKeys() {
    return [...keys.values()].map((k) => {
      const { kty, crv, x } = k.publicKey.export({ format: 'jwk' });
      return { kid: k.kid, kty, crv, x, createdAt: k.createdAt, retiredAt: k.retiredAt, revokedAt: k.revokedAt };
    });
  }

  /** Accept (or update) another process's public key. What ended once stays ended. */
  function addPeerKey({ kid, kty, crv, x, createdAt, retiredAt = null, revokedAt = null }) {
    const isTime = (value) => Number.isFinite(value) && value >= 0;
    if (typeof kid !== 'string' || !KID_RX.test(kid) || kty !== 'OKP' || crv !== 'Ed25519' || !isTime(createdAt)
      || ![retiredAt, revokedAt].every((t) => t === null || isTime(t))) throw new Error('Not a public Ed25519 key entry.');
    const publicKey = crypto.createPublicKey({ key: { kty, crv, x }, format: 'jwk' });
    const known = keys.get(kid);
    if (known) {
      if (!known.publicKey.equals(publicKey)) throw new Error(`Another key already uses the id ${kid}.`);
      if (revokedAt !== null) revokeKey(kid, 'revoked by another process'); // this holds for our own key as well
      if (!known.privateKey) known.retiredAt ??= retiredAt;
    } else if (!isPast(createdAt)) {
      keys.set(kid, { kid, publicKey, privateKey: null, createdAt, retiredAt, revokedAt });
    }
  }

  createKey();
  return { issue, verify, revokeKey, replaceAllKeys, publicKeys, addPeerKey };
}

module.exports = { createSigningKeyRing, createMemoryTokenRegister };
