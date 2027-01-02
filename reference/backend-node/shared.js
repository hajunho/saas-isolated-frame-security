'use strict';

const { canonicalSubnetKey } = require('./securityGateway');

/**
 * Small helpers that the other modules in this folder use. Copy this file together with them.
 * Every time value in these modules is the Unix time in seconds.
 */

const systemNow = () => Date.now() / 1000;

/** Checks once that a clock counts seconds: with `Date.now` every time limit would end 1000 times too early. */
function clock(nowFn = systemNow) {
  const now = nowFn();
  if (typeof now !== 'number' || !(now < 1e11)) throw new Error('nowFn must return the Unix time in seconds.');
  return nowFn;
}

function positive(name, value) {
  // NaN compares false with everything, which would switch a limit off without a word
  if (!Number.isFinite(value) || value <= 0) throw new Error(`${name} must be a positive number.`);
  return value;
}

const isId = (value) => (typeof value === 'string' && value.trim() !== '') || Number.isSafeInteger(value);

/** An id as text. A whole row, a Promise or a forgotten value would turn into the same text for everybody. */
function idText(name, value) {
  if (!isId(value)) throw new TypeError(`${name} must be a text or a whole number.`);
  return String(value);
}

/** A secret for HMAC: bytes, or a long random text from the environment. */
function keyBytes(name, value) {
  // Buffer.from({ length: 32 }) would be a key of 32 zeros
  const key = typeof value === 'string' || value instanceof Uint8Array ? Buffer.from(value) : Buffer.alloc(0);
  if (key.length < 32) throw new Error(`${name} must be at least 32 bytes.`);
  return key;
}

/**
 * What one connection gets: one IPv4 address, or an IPv6 /56 (homes get a /64 or a /56, companies often a /48).
 * It is not one person: offices, schools and mobile carriers put many customers behind one IPv4 address.
 */
const sourceKey = (ip) => String(canonicalSubnetKey(ip, 32, 56));

/** Alerts go to mail or chat, and those fail now and then. The request must be answered all the same. */
function quiet(fn = () => {}) {
  const failed = (e) => console.error('An alert could not be sent:', e?.message ?? e);
  return (event) => {
    try {
      Promise.resolve(fn(event)).catch(failed); // an unhandled rejection would end the process
    } catch (e) {
      failed(e);
    }
  };
}

/** For a record that must be stored before the action happens. An error here stops the action. */
function recorder(name, fn) {
  if (typeof fn !== 'function') throw new Error(`${name} is required.`);
  return (value) => {
    const answer = fn(value);
    if (typeof answer?.then !== 'function') return;
    answer.then(undefined, () => {});
    throw new TypeError(`${name} must be synchronous (fs.appendFileSync). A Promise reports a full disk after the action.`);
  };
}

/**
 * One state object per key for a fixed time window, with a ceiling on the number of keys (CWE-770).
 *
 * `get(key)` returns null when there is no room left. Treat that as suspicious, never as "no history":
 * an attacker can fill the table on purpose. `get.peek(key)` only looks and does not take a place, and
 * `onFull` is told once an hour at most. The state lives in this process; several processes need the same
 * counters in Redis (`INCR` + `EXPIRE`, `SADD` for sets).
 */
function createWindows({ name, windowSec, create, maxKeys = 50000, nowFn, onFull = () => {} }) {
  positive('windowSec', windowSec);
  positive('maxKeys', maxKeys);
  const time = clock(nowFn);
  const states = new Map();
  let lastSweep = -Infinity;
  let lastTold = -Infinity;
  // A state that ends too far ahead was made while the clock was wrong. It must not last until then.
  const isLive = (state, now) => state.resetAt > now && state.resetAt <= now + windowSec + 60;

  function get(key) {
    const now = time();
    const known = states.get(key);
    if (known && isLive(known, now)) return known;
    if (!known && states.size >= maxKeys) {
      // At most one full sweep per second, or a full table would cost CPU on every request
      if (Math.abs(now - lastSweep) >= 1) {
        lastSweep = now;
        for (const [k, s] of states) if (!isLive(s, now)) states.delete(k);
      }
      if (states.size >= maxKeys) {
        if (Math.abs(now - lastTold) >= 3600) {
          lastTold = now;
          onFull({ type: 'table_full', table: name, keys: states.size });
        }
        return null;
      }
    }
    const fresh = Object.assign(create(), { resetAt: now + windowSec });
    states.set(key, fresh);
    return fresh;
  }

  get.peek = (key) => {
    const state = states.get(key);
    return state && isLive(state, time()) ? state : undefined;
  };
  return get;
}

/** True only the first time a key comes up within an hour, so that one caller cannot flood the alert channel. */
function createOncePerHour({ nowFn, onFull }) {
  const told = createWindows({ name: 'alerts', windowSec: 3600, maxKeys: 1000, nowFn, onFull, create: () => ({ done: false }) });
  return (...key) => {
    const state = told(JSON.stringify(key));
    if (!state || state.done) return false;
    state.done = true;
    return true;
  };
}

/** Whole seconds until a state ends, for the `Retry-After` header. */
const secondsLeft = (state, nowFn) => Math.max(1, Math.ceil(state.resetAt - nowFn()));

module.exports = {
  clock, positive, isId, idText, keyBytes, sourceKey, quiet, recorder, createWindows, createOncePerHour, secondsLeft,
};
