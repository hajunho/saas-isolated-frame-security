'use strict';

const crypto = require('crypto');
const { format } = require('util');
const { normalizeAccount } = require('./loginGuard');
const { clock, positive, isId, sourceKey, quiet, recorder, createWindows, createOncePerHour } = require('./shared');

/**
 * "Forgot password" and the help desk, without the help desk as the way in (Node.js stdlib).
 *
 * The incidents behind it: callers pretended to be a locked-out colleague or customer, answered questions
 * that anybody can look up, and got the password and the second factor reset. In another case a support
 * chatbot sent the reset link to an address that the stranger had typed into the chat.
 *
 * So who somebody is gets decided by what the server had on file before the conversation, never by what is
 * said in it:
 *
 *   desk.start({ account, ip });                      // always the same answer: "If the account exists, ..."
 *   const r = desk.finish({ token });                 // the form with the new password was sent
 *   const r = await desk.assistedReset({ account, askedBy, secondPerson, calledBackOn });  // help desk
 *   if (r.ok) { store r.restrictedUntil with r.userId; replace the old password; then END ALL SESSIONS }
 *   if (!desk.mayDoSensitive(user.restrictedUntil)) refuse();   // exports, payouts, change of contact data
 *
 * - After every reset end all sessions of that person, or a thief who is logged in stays logged in
 *   (`endSubject()` in signingKeyRing.js), and raise the epoch of the device marks (loginGuard.js). Do it
 *   after the old password is gone: with the old one the thief could log in again in between.
 * - `finish()` proves access to one mailbox and nothing more. Keep asking for the second factor afterwards.
 * - Mail scanners open links. Let the link show a form, and call `finish()` only when the form is sent.
 * - `restrictedUntil` is a number in a column with the default 0. Anything else there means "not allowed".
 *
 * What it does not do:
 * - It cannot hear whether the call back took place, nor whether the person who answered is the right one.
 *   Let staff pick the number from your own records. For administrators a video call or a meeting is better.
 * - A mailbox in the wrong hands, or a phone number moved to another SIM card, still receives the token.
 *   Put the mail address before the phone number. The notices and the restricted day are for this case.
 * - It does not know when a contact was swapped. Your code must store `changedAt` with every change and tell
 *   the old address about it.
 * - Tokens and counters live in this process. A restart ends open tokens; people simply ask again.
 */

const DAY = 86400;
const MAX_RUNNING = 1000;
const SAME_ANSWER = Object.freeze({ ok: true });
const digestOf = (token) => crypto.createHash('sha256').update(token).digest('base64url');
const errorText = (e) => format('%s', e?.message ?? e); // String() throws for an object without a prototype
const same = (a, b) => normalizeAccount(a) === normalizeAccount(b);

/**
 * Digits of a phone number, or '' for anything else, so that a mail address never counts as a call back.
 * +82 10-... and 010-... are the same Korean number.
 */
function phoneDigits(value) {
  const text = typeof value === 'string' ? value.slice(0, 40).normalize('NFKC').trim() : '';
  return /^\+?[\d ().-]{7,30}$/.test(text) ? text.replace(/\D/g, '').replace(/^820?(?=\d{8,10}$)/, '0') : '';
}

/**
 * contactsOf(account)   your lookup: { userId, contacts: [{ to, changedAt }] }, or null. Best contact first.
 *                       changedAt = when this contact was stored or last changed (Unix time in seconds).
 *                       New customers forget passwords too: for a confirmed address that is the same
 *                       since the sign-up return 1, or they get no token in the first week.
 * send(message)         { to, type: 'recovery_token', token, expiresAt } or { to, type: 'account_was_reset',
 *                       restrictedUntil }. Build the link from a fixed address in your settings, never from
 *                       the Host header. Write into the message that nobody will ever ask for the code.
 * mayAssist(staffId)    true for people who may reset accounts
 * isPrivileged(userId)  false for ordinary accounts. Administrators get no token by mail: only the help desk
 *                       with a second person can reset them.
 * onEvent(event)        your record. A reset that cannot be recorded does not happen. Events with
 *                       `alarm: true` should reach a person.
 * maxPerAccount, maxPerSource: requests per hour, the second one per client address and per staff member.
 */
function createRecoveryDesk({
  contactsOf, send, mayAssist, isPrivileged, codeTtlSec = 900, contactAgeSec = 7 * DAY, restrictSec = DAY,
  maxPerAccount = 3, maxPerSource = 20, maxKeys = 50000, nowFn, onEvent,
}) {
  for (const [name, fn] of Object.entries({ contactsOf, send, mayAssist, isPrivileged })) {
    if (typeof fn !== 'function') throw new Error(`${name} is required.`);
  }
  for (const [name, v] of Object.entries({ codeTtlSec, contactAgeSec, restrictSec, maxPerAccount, maxPerSource })) positive(name, v);
  const time = clock(nowFn);
  const record = recorder('onEvent', onEvent);
  const tell = quiet(onEvent);
  const onFull = (event) => tell({ ...event, alarm: true }); // from now on people get no token
  const once = createOncePerHour({ nowFn, onFull });
  const table = (name) => createWindows({ name, windowSec: 3600, maxKeys, nowFn, onFull, create: () => ({ count: 0 }) });
  const perSource = table('recovery addresses');
  const perAccount = table('recovery accounts');
  const perHelper = table('recovery staff');
  const tokens = new Map(); // digest -> { userId, account, exp }
  let running = 0;

  function take(counters, key, max) {
    const state = counters(key);
    if (!state || state.count >= max) return false;
    state.count += 1;
    return true;
  }

  // The second half refuses a token that was made while the clock was wrong
  const isLive = (t) => t !== undefined && t.exp > time() && t.exp <= time() + codeTtlSec + 60;
  const isSettled = ({ changedAt }) => Number.isFinite(changedAt) && changedAt > 0 && time() - changedAt >= contactAgeSec;

  async function lookUp(account) {
    if (!isId(account) || String(account).length > 320) return null;
    const found = await contactsOf(String(account));
    if (found === null || found === undefined) return null;
    if (!isId(found.userId) || !Array.isArray(found.contacts)) throw new TypeError('contactsOf must return { userId, contacts } or null.');
    return { userId: found.userId, contacts: found.contacts.filter((c) => typeof c?.to === 'string' && c.to.trim() !== '') };
  }

  async function sendToken(account) {
    const found = await lookUp(account);
    if (!found) return;
    const { userId } = found;
    if ((await isPrivileged(userId)) !== false) {
      if (once('privileged', String(userId))) tell({ type: 'privileged_account_needs_help_desk', userId, alarm: true });
      return;
    }
    const contact = found.contacts.find(isSettled);
    if (!contact) {
      if (once('contact', String(userId))) tell({ type: 'no_settled_contact', userId, alarm: false });
      return;
    }
    if (!take(perAccount, String(userId), maxPerAccount)) {
      if (once('account', String(userId))) tell({ type: 'account_asked_too_often', userId, alarm: true });
      return;
    }
    for (const [digest, t] of tokens) if (!isLive(t)) tokens.delete(digest);
    if (tokens.size >= maxKeys) throw new Error('Too many open recovery tokens.');
    const token = crypto.randomBytes(32).toString('base64url');
    const expiresAt = time() + codeTtlSec;
    tokens.set(digestOf(token), { userId, account, exp: expiresAt });
    tell({ type: 'recovery_started', userId, alarm: false });
    await send({ to: contact.to, type: 'recovery_token', token, expiresAt });
  }

  /**
   * Never pass on an address that the visitor or a chatbot names: there is no parameter for it. The answer
   * comes before the account is looked up, so neither its text nor its time tells whether the account exists.
   */
  function start({ account, ip }) {
    if (ip === undefined) throw new TypeError('ip is required, or all visitors would share one counter.');
    const source = sourceKey(ip);
    if (!take(perSource, source, maxPerSource)) {
      if (once('source', source)) tell({ type: 'source_asks_too_often', source, alarm: true });
    } else if (running >= MAX_RUNNING) {
      if (once('busy')) tell({ type: 'recovery_too_busy', alarm: true });
    } else {
      running += 1;
      setImmediate(() => sendToken(account)
        .catch((e) => tell({ type: 'recovery_failed', error: errorText(e), alarm: once('failed') }))
        .finally(() => { running -= 1; }));
    }
    return SAME_ANSWER;
  }

  function reset(userId, detail) {
    const restrictedUntil = Math.ceil(time() + restrictSec);
    record({ type: 'account_reset', userId, restrictedUntil, ...detail, alarm: false });
    for (const [digest, t] of tokens) if (String(t.userId) === String(userId)) tokens.delete(digest);
    return { ok: true, reason: 'ok', userId, restrictedUntil };
  }

  /** In the background: a mail server that is down must not stop the reset, but somebody has to know. */
  async function notify(userId, restrictedUntil, loadContacts) {
    const failed = (e) => tell({ type: 'notice_failed', userId, error: errorText(e), alarm: true });
    try {
      for (const { to } of await loadContacts()) {
        (async () => send({ to, type: 'account_was_reset', restrictedUntil }))().catch(failed);
      }
    } catch (e) {
      failed(e);
    }
  }

  /** Works once. Check the new password first: a refused password must not cost the person the token. */
  function finish({ token }) {
    const t = typeof token === 'string' && token.length === 43 ? tokens.get(digestOf(token)) : undefined;
    if (!isLive(t)) return { ok: false, reason: 'unknown_or_expired' };
    const done = reset(t.userId, { by: 'token' });
    notify(t.userId, done.restrictedUntil, async () => {
      const found = await lookUp(t.account);
      if (String(found?.userId) !== String(t.userId)) throw new Error('The account name now belongs to nobody or to somebody else.');
      return found.contacts;
    });
    return done;
  }

  const isHelper = async (id) => isId(id) && (await mayAssist(id)) === true;

  /**
   * Staff hangs up, calls back on a number from your records, and only then comes here.
   * askedBy and secondPerson are ids from two logins of their own (for example `approvedBy` from
   * twoPersonApproval.js), never a field that the first person fills in. Use the same kind of id as userId.
   */
  async function assistedReset({ account, askedBy, secondPerson, calledBackOn }) {
    const refuse = (reason, alarm = true) => {
      tell({ type: 'reset_refused', reason, account, askedBy, secondPerson, alarm });
      return { ok: false, reason };
    };
    if (!(await isHelper(askedBy))) return refuse('may_not_assist', once('helper', isId(askedBy) && askedBy));
    if (!take(perHelper, normalizeAccount(askedBy), maxPerSource)) return refuse('too_many_resets', once('resets', askedBy));
    const found = await lookUp(account);
    if (!found) return refuse('unknown_account');
    const { userId, contacts } = found;
    if (same(askedBy, userId) || same(secondPerson, userId)) return refuse('own_account');
    const needsSecond = (await isPrivileged(userId)) !== false || (secondPerson !== undefined && secondPerson !== null);
    if (needsSecond && (same(askedBy, secondPerson) || !(await isHelper(secondPerson)))) return refuse('needs_another_person');
    const number = phoneDigits(calledBackOn);
    if (!number || !contacts.some((c) => isSettled(c) && phoneDigits(c.to) === number)) return refuse('not_a_registered_number');
    const done = reset(userId, { by: askedBy, secondPerson: secondPerson ?? null });
    notify(userId, done.restrictedUntil, () => contacts);
    return done;
  }

  /** false for a missing value too: a forgotten column must not open the payouts. */
  const mayDoSensitive = (restrictedUntil) => Number.isFinite(restrictedUntil) && restrictedUntil >= 0 && time() >= restrictedUntil;

  return { start, finish, assistedReset, mayDoSensitive };
}

module.exports = { createRecoveryDesk };
