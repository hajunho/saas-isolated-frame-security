'use strict';

const crypto = require('crypto');
const { clock, positive, isId, recorder } = require('./shared');

/**
 * Two people for actions that cannot be taken back: payouts, mass exports, deletions, key changes
 * (Node.js stdlib).
 *
 * The incidents behind it: a wrong unit typed by one person paid out a fortune, and single employees
 * copied customer data for months. The approval covers the exact parameters: change one digit and it is
 * worthless. It works once, for a short time, and never for the person who asked.
 *
 * `request()`, `approve()` and `consume()` all name the same action and params. Pass to `approve()` what
 * the approver had on the screen, and to `consume()` what will really be used.
 */

/** JSON with sorted keys, so that the same content always has the same digest. Refuses what JSON would drop or change. */
function canonical(value, depth = 0) {
  if (depth > 16) throw new TypeError('params are nested too deeply.');
  if (value === null || typeof value === 'boolean' || typeof value === 'string') return JSON.stringify(value);
  if (typeof value === 'number') {
    if (!Number.isFinite(value) || Object.is(value, -0) || (Number.isInteger(value) && !Number.isSafeInteger(value))) throw new TypeError('params contain a number that is not exact.');
    return JSON.stringify(value);
  }
  const isList = Array.isArray(value);
  if (isList || (typeof value === 'object' && [Object.prototype, null].includes(Object.getPrototypeOf(value)))) {
    const names = Object.keys(value);
    // Symbols, hidden members, gaps and names in a list would vanish from the text
    const all = Reflect.ownKeys(value).length - (isList ? 1 : 0); // a list also owns "length"
    const isPlainList = names.length === value.length && names.every((name, i) => name === String(i));
    if (names.length !== all || (isList && !isPlainList)) throw new TypeError('params contain members that JSON cannot show.');
    if (isList) return `[${value.map((v) => canonical(v, depth + 1)).join(',')}]`;
    return `{${names.sort().map((k) => `${JSON.stringify(k)}:${canonical(value[k], depth + 1)}`).join(',')}}`;
  }
  throw new TypeError('params may only contain plain objects, arrays, strings, numbers, booleans and null.');
}

/** One spelling for one person. Use the same kind of id in every call: an e-mail address and a number never match. */
function person(id) {
  if (id === undefined || id === null || id === '') return '';
  if (!isId(id) || String(id).length > 320) throw new TypeError('A person is named by an id (text or whole number), not by a user object.');
  return String(id).normalize('NFKC').trim().toLowerCase();
}

/**
 * canApprove(approver, action) must return true for people who may approve this kind of action.
 * onEvent(event) writes your record. It runs before the step takes effect, so when it throws, nothing
 * has been requested, approved or used. Events with `alarm: true` should reach a person.
 */
function createApprovalDesk({ canApprove, ttlSec = 1800, maxOpen = 1000, nowFn, onEvent = () => {} }) {
  if (typeof canApprove !== 'function') throw new Error('canApprove is required.');
  positive('ttlSec', ttlSec);
  positive('maxOpen', maxOpen);
  const time = clock(nowFn);
  const record = recorder('onEvent', onEvent);
  const open = new Map();
  const digest = (action, params) => {
    if (typeof action !== 'string' || !action) throw new TypeError('action must be a non-empty text.');
    return crypto.createHash('sha256').update(canonical([action, params])).digest('hex');
  };
  const find = (id) => {
    const r = open.get(id);
    return r && r.exp > time() ? r : null;
  };

  function request({ requestedBy, action, params }) {
    if (!person(requestedBy)) throw new Error('requestedBy is required.');
    const now = time();
    for (const [id, r] of open) if (r.exp <= now) open.delete(id);
    if (open.size >= maxOpen) throw new Error('Too many open requests.');
    const id = crypto.randomBytes(16).toString('base64url');
    const entry = { requestedBy: person(requestedBy), action, digest: digest(action, params), exp: now + ttlSec, approvedBy: null };
    record({ type: 'requested', id, action, by: requestedBy });
    open.set(id, entry);
    return { id, expiresAt: entry.exp };
  }

  /** Ask the approver for a fresh passkey or one-time code first. */
  function approve({ id, approvedBy, action, params }) {
    const r = find(id);
    if (!r) return { ok: false, reason: 'unknown_or_expired' };
    if (!person(approvedBy) || person(approvedBy) === r.requestedBy) return { ok: false, reason: 'needs_another_person' };
    if (canApprove(approvedBy, r.action) !== true) return { ok: false, reason: 'may_not_approve' };
    if (r.digest !== digest(action, params)) {
      record({ type: 'not_what_was_requested', id, action, by: approvedBy, alarm: true });
      return { ok: false, reason: 'not_what_was_requested' };
    }
    record({ type: 'approved', id, action, by: approvedBy });
    r.approvedBy = person(approvedBy);
    return { ok: true, reason: 'ok' };
  }

  /** Call this right before the action. */
  function consume({ id, requestedBy, action, params }) {
    const r = find(id);
    if (!r) return { ok: false, reason: 'unknown_or_expired' };
    if (!r.approvedBy) return { ok: false, reason: 'not_approved' };
    if (person(requestedBy) !== r.requestedBy) return { ok: false, reason: 'someone_elses_request' };
    if (r.digest !== digest(action, params)) {
      record({ type: 'changed_after_approval', id, action, by: requestedBy, alarm: true });
      return { ok: false, reason: 'changed_after_approval' };
    }
    record({ type: 'used', id, action, by: requestedBy });
    open.delete(id); // works once
    return { ok: true, reason: 'ok', approvedBy: r.approvedBy };
  }

  return { request, approve, consume };
}

/**
 * Checks a list of payouts (points, refunds, coupons, coins) before anybody is asked to approve it.
 * Amounts are whole numbers in the smallest unit. Every limit must be set: a missing one is an error.
 */
function checkPayoutBatch(items, { unit, maxPerItem, maxTotal, maxItems, available }) {
  for (const [name, v] of Object.entries({ maxPerItem, maxTotal, maxItems })) positive(name, v);
  if (!unit || !Number.isSafeInteger(available) || available < 0) throw new Error('unit and available are required.');
  if (!Array.isArray(items) || items.length === 0) return { ok: false, total: 0, problems: ['empty'] };
  if (items.length > maxItems) return { ok: false, total: 0, problems: [`too_many_items: ${items.length}`] };
  const problems = [];
  const seen = new Set();
  let total = 0;
  items.forEach((item, i) => {
    const { to, amount, unit: itemUnit } = item || {};
    const recipient = isId(to) && String(to).length <= 320 ? person(to) : ''; // ' Acct-1' and 'acct-1' are the same one
    if (!recipient) problems.push(`item ${i}: no_recipient`);
    else if (seen.has(recipient)) problems.push(`item ${i}: same_recipient_twice`);
    seen.add(recipient);
    if (itemUnit !== unit) problems.push(`item ${i}: wrong_unit`);
    if (!Number.isSafeInteger(amount) || amount <= 0) problems.push(`item ${i}: bad_amount`);
    else {
      if (amount > maxPerItem) problems.push(`item ${i}: over_item_limit`);
      total += amount;
    }
  });
  if (!Number.isSafeInteger(total) || total > maxTotal) problems.push('over_total_limit');
  if (total > available) problems.push('more_than_available'); // never pay out what you do not hold
  return { ok: problems.length === 0, total, problems };
}

module.exports = { createApprovalDesk, checkPayoutBatch, canonical };
