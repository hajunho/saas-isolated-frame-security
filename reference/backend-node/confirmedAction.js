'use strict';

const crypto = require('crypto');
const { clock, positive, idText, keyBytes, quiet, createWindows } = require('./shared');
const { canonical } = require('./twoPersonApproval');

/**
 * A fresh confirmation for one exact action: a transfer, an export, a new e-mail address (Node.js stdlib).
 *
 * The incidents behind it: the screens asked for the second factor, but the server function of the next step
 * never looked whether that had happened. Whoever called its address directly moved money or read records.
 *
 *   const confirmed = createConfirmedActions({ secret: process.env.CONFIRM_KEY });
 *   const transfer = confirmed.protect('transfer', (caller, params) => bank.transfer(params));
 *
 *   // right after adminGate.js or a passkey has confirmed this person for these values:
 *   const proof = confirmed.issue({ userId, sessionId, action: 'transfer', params });
 *   // the only way to the transfer. Without the step there is no proof:
 *   await transfer({ userId, sessionId, proof }, params);
 *
 * The proof covers person, session, action and every value. It works once and for a few minutes.
 * With several servers or processes pass useOnce(id, ttlSec): true only the first time (Redis `SET id 1 NX EX ttl`).
 * Without it a proof is good only for the object that issued it, and a restart ends all open proofs.
 *
 * What it cannot do: it does not judge the second factor, and it protects only the function that goes through
 * `protect()`. Keep the bare function private to its file. A second address that calls it directly would be
 * the same hole again; reference/ops-python/two_account_check.py helps to find such addresses.
 */
function createConfirmedActions({ secret, ttlSec = 300, useOnce, maxKeys = 50000, nowFn, onAlert }) {
  const key = keyBytes('secret', secret);
  positive('ttlSec', ttlSec);
  // Without useOnce a proof belongs to this process and its steady clock. Otherwise a restart, a second process or
  // a clock that is set back would forget that the proof has been used.
  const home = useOnce ? '' : crypto.randomUUID();
  const time = clock(nowFn ?? (useOnce ? undefined : () => performance.now() / 1000));
  const used = createWindows({ name: 'used confirmations', windowSec: ttlSec + 60, maxKeys, nowFn: time, onFull: quiet(onAlert), create: () => ({ taken: false }) });
  const once = useOnce || ((id) => {
    const state = used(id);
    if (!state || state.taken) return false;
    state.taken = true;
    return true;
  });
  const mac = (exp, id, { userId, sessionId, action }, values) => crypto.createHmac('sha256', key)
    .update(canonical(['confirmed-action-v1', home, exp, id, idText('userId', userId), idText('sessionId', sessionId), idText('action', action), values])).digest();

  /** Call this only after the second factor was right, with the values that the person had on the screen. */
  function issue({ userId, sessionId, action, params }) {
    const exp = Math.floor(time() + ttlSec);
    const id = crypto.randomBytes(16).toString('base64url');
    return `${exp}.${id}.${mac(exp, id, { userId, sessionId, action }, canonical(params)).toString('base64url')}`;
  }

  /** Returns { ok, reason, params }. `params` is a copy of what was confirmed: use it, not the original. */
  async function verify({ userId, sessionId, action, params, proof }) {
    const no = (reason) => ({ ok: false, reason });
    const m = /^(\d{1,12})\.([A-Za-z0-9_-]{22})\.([A-Za-z0-9_-]{43})$/.exec(typeof proof === 'string' ? proof : '');
    if (!m) return no('not_confirmed');
    let values;
    let expected;
    try {
      values = canonical(params);
      expected = mac(Number(m[1]), m[2], { userId, sessionId, action }, values);
    } catch {
      return no('bad_values');
    }
    if (!crypto.timingSafeEqual(Buffer.from(m[3], 'base64url'), expected)) return no('not_what_was_confirmed');
    if (Number(m[1]) <= time()) return no('expired');
    if ((await once(m[2], ttlSec + 60)) !== true) return no('already_used');
    return { ok: true, reason: 'ok', params: JSON.parse(values) };
  }

  /** Wraps the function that does the work. Throws an error with the code NOT_CONFIRMED instead of calling it. */
  function protect(action, run) {
    if (typeof run !== 'function') throw new TypeError('protect() needs the function that does the work.');
    idText('action', action);
    return async ({ userId, sessionId, proof } = {}, params) => {
      const answer = await verify({ userId, sessionId, action, params, proof });
      if (!answer.ok) throw Object.assign(new Error(`Not confirmed: ${answer.reason}`), { code: 'NOT_CONFIRMED', reason: answer.reason });
      return run({ userId, sessionId }, answer.params);
    };
  }

  return { issue, verify, protect };
}

module.exports = { createConfirmedActions };
