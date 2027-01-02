'use strict';

const crypto = require('crypto');
const net = require('net');
const { canonicalClientKey } = require('./securityGateway');
const { normalizeAccount } = require('./loginGuard');
const { clock, positive, idText, quiet, createWindows, secondsLeft } = require('./shared');

/**
 * Admin pages: known networks plus a second factor (Node.js stdlib, RFC 6238).
 *
 * The incidents behind it: admin pages that the whole internet could open, guarded by one password that
 * somebody had guessed, stolen or reused. Fines often name one of these two gaps, also for small companies.
 *
 * 1. `createNetworkAllowList()`: the office, the VPN. Check it before you show the login form.
 * 2. `createSecondFactor()`: the six digits from a phone app, after the password was right.
 *
 * Passkeys (WebAuthn) are better where you can use them: a fake login page can pass six digits on within
 * seconds, a passkey does not work there. Ask again before money, permissions or exports, not only at login.
 */

/** networks: ['203.0.113.0/24', '2001:db8:1::/48', '198.51.100.7']. Returns (ip) => boolean. */
function createNetworkAllowList(networks) {
  if (!Array.isArray(networks) || networks.length === 0) throw new Error('Name at least one network.');
  const list = new net.BlockList();
  for (const entry of networks) {
    const [address, bits, ...rest] = String(entry).split('/');
    const version = net.isIP(address);
    const max = version === 4 ? 32 : 128;
    const prefix = bits === undefined ? max : /^\d{1,3}$/.test(bits) ? Number(bits) : NaN;
    if (!version || rest.length || !(prefix >= 1 && prefix <= max)) throw new Error(`Not a network: ${entry}`); // a /0 would let everybody in
    list.addSubnet(address, prefix, version === 4 ? 'ipv4' : 'ipv6');
  }
  // '::/1' and '::ffff:0:0/96' also contain every IPv4 address
  if (['0.0.0.0', '255.255.255.255'].every((ip) => list.check(ip, 'ipv4'))) throw new Error('These networks contain the whole internet.');
  return (ip) => {
    const address = canonicalClientKey(ip); // ::ffff:203.0.113.5 and 203.0.113.5 are the same caller
    const version = net.isIP(address);
    return version !== 0 && list.check(address, version === 4 ? 'ipv4' : 'ipv6');
  };
}

const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function base32(bytes) {
  let bits = '';
  for (const b of bytes) bits += b.toString(2).padStart(8, '0');
  return bits.match(/.{1,5}/g).map((g) => B32[parseInt(g.padEnd(5, '0'), 2)]).join('');
}

/** A new secret for one person. Store `secret` encrypted (dataAtRest.js), show `uri` once as a QR code. */
function newTotpSecret({ issuer, account }) {
  if (!issuer || !account) throw new Error('issuer and account are required.');
  const secret = crypto.randomBytes(20);
  const label = encodeURIComponent(`${issuer}:${account}`);
  return { secret, uri: `otpauth://totp/${label}?secret=${base32(secret)}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=6&period=30` };
}

function totp(secret, step) {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const mac = crypto.createHmac('sha1', secret).update(counter).digest(); // SHA-1 is what the phone apps support; HMAC keeps it safe here
  const at = mac[19] & 15;
  return String((mac.readUInt32BE(at) & 0x7fffffff) % 1e6).padStart(6, '0');
}

/**
 * useOnce(account, step) must return true only the first time, and it must be atomic when you run several
 * servers or processes (Redis `SET key 1 NX EX 120`). Without it each of them would accept the same code once.
 * Each process also counts the wrong codes by itself: four processes allow four times `maxFailures`.
 */
function createSecondFactor({ maxFailures = 5, windowSec = 900, useOnce, maxKeys = 50000, nowFn, onAlert } = {}) {
  positive('maxFailures', maxFailures);
  const time = clock(nowFn);
  const steady = nowFn ?? (() => performance.now() / 1000); // setting the clock back must not open a lock
  const alert = quiet(onAlert);
  const failures = createWindows({ name: 'second factor', windowSec, maxKeys, nowFn: steady, onFull: alert, create: () => ({ count: 0 }) });
  const used = createWindows({ name: 'used codes', windowSec: 120, maxKeys, nowFn: steady, onFull: alert, create: () => ({ taken: false }) });
  const inMemory = (account, step) => {
    const state = used(JSON.stringify([account, step]));
    if (!state || state.taken) return false;
    state.taken = true;
    return true;
  };
  const once = useOnce || inMemory;

  /** Call this only after the password was right, so that a stranger cannot lock the account. */
  async function verify({ account, secret, code }) {
    const name = normalizeAccount(idText('account', account)); // 'Admin' and 'admin' must not get five guesses each
    // The raw bytes, not the base32 text from the QR code: with that no code would ever fit
    if (!(secret instanceof Uint8Array) || secret.length < 16) throw new Error('The secret must be a Buffer of at least 16 bytes.');
    const key = Buffer.from(secret);
    const state = failures(name);
    if (!state) return { ok: false, reason: 'table_full' };
    if (state.count >= maxFailures) return { ok: false, reason: 'locked', retryAfterSec: secondsLeft(state, steady) };
    state.count += 1; // count first: parallel guesses must not share one attempt

    const given = typeof code === 'string' ? code.replace(/\s/g, '') : '';
    const now = Math.floor(time() / 30);
    let match = -1;
    if (/^\d{6}$/.test(given)) {
      for (const step of [now, now - 1, now + 1]) { // phone clocks differ a little
        if (match < 0 && crypto.timingSafeEqual(Buffer.from(totp(key, step)), Buffer.from(given))) match = step;
      }
    }
    if (match < 0) {
      if (state.count === maxFailures) alert({ type: 'second_factor_locked', account: name });
      return { ok: false, reason: 'wrong_code' };
    }
    if ((await once(name, match)) !== true) return { ok: false, reason: 'already_used' };
    state.count = 0;
    return { ok: true, reason: 'ok' };
  }

  return { verify };
}

module.exports = { createNetworkAllowList, newTotpSecret, createSecondFactor, totp };
