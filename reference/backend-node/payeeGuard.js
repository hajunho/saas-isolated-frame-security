'use strict';

const { domainToASCII, domainToUnicode } = require('url');
const { clock, positive, isId, idText, quiet, recorder, createWindows } = require('./shared');

/**
 * Money goes to the right account, and not all of it within minutes (Node.js stdlib).
 *
 * The incidents behind it: somebody reads along in the mailbox of a supplier, or writes from an address that
 * looks almost the same, and announces a new bank account. The next invoice is paid to a stranger, and courts
 * have told the payer to pay the supplier again. In other cases one stolen login was enough to send out a
 * fortune within minutes.
 *
 * 1. `createPayeeGuard()`: a new account counts only after a second person has called the number that was on
 *    file before, and after some days of waiting.
 * 2. `similarDomain()`: warns about a sender domain that only looks like the one of a partner.
 * 3. `createPayoutPace()`: a brake for the amount and the number of payouts.
 *
 * The record of a payee is plain JSON in your own database. Every step gives back a new one, also `mayPay`:
 *
 *   let step = guard.propose(newPayee('supplier-7'), { phone, requestedBy: 'kim', via: 'contract' });
 *   step = guard.confirm(step.record, { phone, calledNumber: phone, confirmedBy: 'lee' });
 *   step = guard.propose(step.record, { account: 'EXAMPLEBANK 110-222-333444', requestedBy: 'kim', via: 'email' });
 *   step = guard.confirm(step.record, { account, calledNumber, confirmedBy: 'lee' });  // starts the waiting time
 *   const check = guard.mayPay(row, { account, amount });                             // right before the payment
 *
 * Save `record` after every `ok`, before you pay, and only if `rev` in the database is still the one you read
 * (UPDATE ... WHERE id = ? AND rev = ?). Otherwise two steps at the same moment would undo each other.
 *
 * Honest limits:
 * - It cannot hear the phone call. Somebody who types the number without calling defeats it.
 * - For the very first number there is nothing older to compare with. Both people must take it from the contract
 *   or the official website, never from the message with the invoice.
 * - Who can write to your database, or pays in the online banking past this code, is not stopped.
 */

/** Asks the clock for a real time on every call: a NaN would be stored as null, and no window would ever fill up. */
function strictClock(nowFn) {
  const time = clock(nowFn);
  return () => positive('The time', time());
}

function whole(name, value) {
  if (!Number.isSafeInteger(value) || value <= 0) throw new Error(`${name} must be a positive whole number.`);
  return value;
}

const person = (id) => (isId(id) && String(id).length <= 320 ? String(id).normalize('NFKC').trim().toLowerCase() : '');

/** One spelling for an account: bank and number (or IBAN) in one text. '' when it cannot be one. */
function accountText(value) {
  if (typeof value !== 'string' || value.length > 200) return '';
  const text = value.normalize('NFKC').replace(/[\s\p{P}~\u2212]/gu, '').toUpperCase().normalize('NFKC');
  return /^[\p{L}\p{N}]{6,128}$/u.test(text) ? text : '';
}

/** One spelling for a phone number: +82 2-555-0100 and 02-555-0100 are the same line. */
function phoneText(value) {
  if (typeof value !== 'string' || value.length > 50) return '';
  const text = value.normalize('NFKC').replace(/[\s\p{Pd}\u2212.()]/gu, '').replace(/^\+820?/, '0');
  return /^\+?\d{7,15}$/.test(text) ? text : '';
}

const CLEAN = { account: accountText, phone: phoneText };
const lastFour = (value) => value.replace(/\D/g, '').slice(-4);

/**
 * An empty record. For partners you have paid for years, write `{ ...newPayee(id), account, phone }` once. Always
 * with the phone number, and only one in that field: a record that cannot be read is answered with unknown_payee.
 * `trial` counts the first payments to a new account; null means that this time is over.
 */
const newPayee = (payee) => ({ payee: idText('payee', payee), rev: 0, account: null, phone: null, trial: null, changes: { account: null, phone: null } });

function isChange(what, c) {
  return c === null || (typeof c === 'object' && CLEAN[what](c.value) === c.value && person(c.requestedBy) !== '' && Number.isFinite(c.askedAt)
    && (c.call === null ? what === 'phone' : phoneText(c.call) === c.call)
    && (c.from === null || (Number.isFinite(c.from) && !['', c.requestedBy].includes(person(c.confirmedBy)))));
}

/** A checked copy, in which a change whose waiting time is over has taken effect. null = not readable, so nothing is allowed. */
function readRecord(record, now) {
  if (!record || typeof record !== 'object' || !isId(record.payee) || !Number.isSafeInteger(record.rev)) return null;
  const { trial, changes } = record;
  if (!changes || !isChange('account', changes.account) || !isChange('phone', changes.phone)) return null;
  const isTrial = trial && (trial.since === null || Number.isFinite(trial.since)) && Number.isSafeInteger(trial.total) && trial.total >= 0;
  if (trial !== null && !isTrial) return null;
  const r = { ...record, changes: { ...changes } };
  for (const what of ['account', 'phone']) {
    if (r[what] !== null) r[what] = CLEAN[what](r[what]);
    if (r[what] === '') return null;
    const change = changes[what];
    if (!change || change.from === null || change.from > now) continue;
    r[what] = change.value;
    r.changes[what] = null;
    if (what === 'account') r.trial = { since: null, total: 0 };
  }
  return r;
}

/**
 * firstPaymentMax: how much may go to a new account until `holdSec` after its first payment, all payments
 * together. That leaves time to ask the partner whether the money arrived.
 * canConfirm(person) must return true for people who may confirm. Take all names from the login, not from a form.
 * onEvent(event) writes your record and runs before the step counts: when it throws, nothing has changed. Tell the
 * partner at `event.tell` about every change. That is the number from before the change, and never the new one.
 */
function createPayeeGuard({ holdSec = 3 * 86400, firstPaymentMax, canConfirm, nowFn, onEvent }) {
  positive('holdSec', holdSec);
  whole('firstPaymentMax', firstPaymentMax);
  if (typeof canConfirm !== 'function') throw new Error('canConfirm is required.');
  const now = strictClock(nowFn);
  const record = recorder('onEvent', onEvent);

  function open(given, { account, phone }) {
    if ((account === undefined) === (phone === undefined)) throw new TypeError('Name either an account or a phone number.');
    const what = phone === undefined ? 'account' : 'phone';
    const value = CLEAN[what](phone === undefined ? account : phone);
    const at = now();
    const r = readRecord(given, at);
    const no = (reason) => ({ ok: false, reason, record: given });
    const yes = (changed) => ({ ok: true, reason: 'ok', record: { ...r, rev: r.rev + 1, changes: { ...r.changes, [what]: changed } } });
    const note = (type, by, more) => record({ type, payee: r.payee, what, ending: lastFour(value), by, tell: r.phone, ...more });
    return { what, value, r, at, no, yes, note };
  }

  /**
   * Somebody asks for another account or phone number. While an account change waits, nothing is paid to this
   * payee, not even to the old account: either that one is closed, or a stranger is writing in the name of the
   * partner. In both cases a person should look first. `via` is a short word: email, phone, letter.
   */
  function propose(given, { requestedBy, via, ...named }) {
    const { what, value, r, at, no, yes, note } = open(given, named);
    if (!person(requestedBy)) throw new TypeError('requestedBy must be an id.');
    if (typeof via !== 'string' || !/^[a-z_]{1,30}$/.test(via)) throw new TypeError('via must be a short word such as email.');
    if (!r) return no('unknown_payee');
    if (!value) return no('not_readable');
    if (r.changes[what]) return no('change_waiting'); // cancel() that one first, so that nothing is swapped unseen
    if (r[what] === value) return no('already_on_file');
    if (what === 'account' && !r.phone) return no('no_phone_on_file');
    // `call` is kept now: a number that comes later cannot confirm this change
    note('change_requested', requestedBy, { via });
    return yes({ value, requestedBy: person(requestedBy), via, askedAt: at, call: r.phone, confirmedBy: null, from: null });
  }

  /**
   * Another person has called `changes.account.call` and read the new number to the partner. `calledNumber` is what
   * that person dialled. A new phone number is confirmed by a call to the old one and waits like an account does.
   * Nobody answers there any more? Then visit the partner or ask by letter, and do not use the number from the message.
   */
  function confirm(given, { confirmedBy, calledNumber, ...named }) {
    const { what, value, r, at, no, yes, note } = open(given, named);
    if (!r) return no('unknown_payee');
    const change = r.changes[what];
    if (!change) return no('nothing_to_confirm');
    if (change.from !== null) return no('already_confirmed'); // must not start the waiting time again
    if (!person(confirmedBy) || person(confirmedBy) === change.requestedBy) return no('needs_another_person');
    if (canConfirm(confirmedBy) !== true) return no('may_not_confirm');
    if (value !== change.value) {
      note('not_what_was_requested', confirmedBy, { alarm: true });
      return no('not_what_was_requested');
    }
    // Also when the number on file is another one by now: the old line may belong to somebody else
    if (phoneText(calledNumber) !== (change.call ?? change.value) || r.phone !== change.call) {
      note('wrong_number_called', confirmedBy, { alarm: true });
      return no('not_the_number_on_file');
    }
    // Only the first number of a partner without an account need not wait: the account after it will
    const from = Math.max(at, change.askedAt) + (change.call === null && r.account === null ? 0 : holdSec);
    note('change_confirmed', confirmedBy, { from });
    return yes({ ...change, confirmedBy: person(confirmedBy), from });
  }

  /** Drops a change that waits, also a confirmed one: this is for the partner who says "that was not us". */
  function cancel(given, { cancelledBy, ...named }) {
    const { what, value, r, no, yes, note } = open(given, named);
    if (!person(cancelledBy)) throw new TypeError('cancelledBy must be an id.');
    if (!r) return no('unknown_payee');
    if (!r.changes[what]) return no('nothing_waiting');
    if (value !== r.changes[what].value) return no('not_what_was_requested');
    note('change_cancelled', cancelledBy);
    return yes(null);
  }

  /** Right before the payment. `amount` in whole units. Counts the payment in `record`: save that, then pay. */
  function mayPay(given, { account, amount }) {
    const at = now();
    const r = readRecord(given, at);
    const no = (reason, waitUntil = null) => ({ ok: false, reason, waitUntil, record: given });
    if (!r) return no('unknown_payee');
    const value = accountText(account);
    const change = r.changes.account;
    const isNew = change !== null && value === change.value;
    if (!value || (!isNew && value !== r.account)) {
      record({ type: 'account_not_on_file', payee: r.payee, what: 'account', ending: lastFour(value), tell: r.phone, alarm: true });
      return no('account_not_on_file');
    }
    if (isNew) return change.from === null ? no('not_confirmed') : no('on_hold', change.from);
    if (change) return no('change_waiting');
    if (!Number.isSafeInteger(amount) || amount <= 0) return no('bad_amount');
    let { trial } = r;
    const trialEnds = trial === null || trial.since === null ? null : trial.since + holdSec;
    if (trialEnds !== null && trialEnds <= at) trial = null;
    if (trial) {
      if (trial.total + amount > firstPaymentMax) return no('first_payment_too_large', trialEnds);
      if (trial.since === null) record({ type: 'first_payment', payee: r.payee, what: 'account', ending: lastFour(value), tell: r.phone });
      trial = { since: trial.since ?? at, total: trial.total + amount };
    }
    return { ok: true, reason: 'ok', waitUntil: null, record: { ...r, rev: r.rev + 1, trial } };
  }

  return { propose, confirm, cancel, mayPay };
}

// Letters that look alike get the same letter. The right side holds Cyrillic, Greek, Armenian and special Latin letters.
const TWINS = new Map(Object.entries({
  a: 'аαɑ', b: 'вьβ', c: 'сϲ', d: 'ԁɗđ', e: 'еєε', g: 'ɡց', h: 'һհ', j: 'ј', k: 'кκ', l: '1iіιıӏłɩ', m: 'м', n: 'пηո', o: '0оοσօø',
  p: 'рρ', q: 'ԛ', r: 'г', s: 'ѕ', t: 'тτ', u: 'υս', v: 'νѵ', w: 'ѡԝω', x: 'хχ', y: 'уγү',
}).flatMap(([letter, twins]) => [...twins].map((twin) => [twin, letter])));

const fold = (name) => [...name.normalize('NFD').replace(/\p{M}|-/gu, '')].map((c) => TWINS.get(c) ?? c).join('').replace(/rn/g, 'm').replace(/vv/g, 'w');

/** How many letters were changed, added, left out or swapped with the next one. */
function changedLetters(a, b) {
  const rows = [Array.from({ length: b.length + 1 }, (_, j) => j)];
  for (let i = 1; i <= a.length; i += 1) {
    rows[i] = [i];
    for (let j = 1; j <= b.length; j += 1) {
      rows[i][j] = Math.min(rows[i - 1][j] + 1, rows[i][j - 1] + 1, rows[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) rows[i][j] = Math.min(rows[i][j], rows[i - 2][j - 2] + 1);
    }
  }
  return rows[a.length][b.length];
}

// co.kr, com.au, ac.uk, and hs.kr for schools
const SECOND_LEVEL = new Set(['co', 'or', 'go', 'ac', 'ne', 're', 'pe', 'kg', 'es', 'ms', 'hs', 'sc', 'com', 'net', 'org', 'gov', 'edu']);
// A service gives names below these five to everybody free of charge.
const FREE_KR = ['kro', 'o-r', 'n-e', 'p-e', 'r-e'];
// Only under .kr (https://krnic.kisa.or.kr/jsp/resources/domainInfo/krDomainInfo.jsp)
const SECOND_LEVEL_KR = new Set(['ai', 'io', 'it', 'me', 'mil', 'seoul', 'busan', 'daegu', 'incheon', 'gwangju', 'daejeon', 'ulsan', 'gyeonggi', 'gangwon', 'chungbuk', 'chungnam', 'jeonbuk', 'jeonnam', 'gyeongbuk', 'gyeongnam', 'jeju', ...FREE_KR]);
const isSecondLevel = (label, top) => top.length === 2 && (SECOND_LEVEL.has(label) || (top === 'kr' && SECOND_LEVEL_KR.has(label)));

function readDomain(text) {
  if (typeof text !== 'string' || text.length > 253) return null;
  const plain = text.trim().normalize('NFKC');
  if (/[\p{C}\p{Z}\p{DI}/\\?#%@:]/u.test(plain)) return null; // domainToASCII would cut 'a.com/b' down to 'a.com'
  const ascii = domainToASCII(plain).replace(/\.$/, '');
  if (!/^([a-z0-9_-]+\.)+[a-z][a-z0-9-]*$/.test(ascii)) return null;
  const labels = domainToUnicode(ascii).split('.');
  if (labels.some((label) => label.startsWith('xn--'))) return null; // Node 26 gives back what it cannot decode
  const ending = labels.splice(labels.length > 2 && isSecondLevel(labels.at(-2), labels.at(-1)) ? -2 : -1).join('.');
  return { ascii, labels, ending, name: labels.at(-1), folded: fold(labels.at(-1)) };
}

/**
 * `domain` is the part after the @ of the sender, `knownDomains` the domains of your partners and your own ones.
 * Returns null when it is one of them or a real subdomain, or when it looks like none of them. Otherwise
 * { looksLike, why }, and `why` is one of: unreadable, letters_look_alike, other_alphabet, letters_changed,
 * same_name_other_ending, name_inside_other_domain, other_part_of_shared_domain.
 *
 * null does not mean "genuine": the mailbox of the partner may be hacked, and a sender address can be forged when
 * the domain has no DMARC. So the call is needed in any case. In names of up to four letters only look-alike
 * letters and other endings are noticed (up to three letters: only similar endings, .co for .com), because one
 * changed letter usually is just another company. A name inside a longer one is found from six letters on, with
 * five only between hyphens (hello-pay.com, not hellopay.com). Korean names are counted by the letters inside the
 * syllables: 대한 has five, so 대현.한국 is reported next to it. The list of look-alike letters is not complete.
 * Free mail (one domain for everybody) needs a comparison of the whole address. Put the main domain of a partner on
 * the list (example.com, not mail.example.com), or its other subdomains are reported as other_part_of_shared_domain.
 */
function similarDomain(domain, knownDomains) {
  if (!Array.isArray(knownDomains) || knownDomains.length === 0) throw new Error('Name at least one known domain.');
  const known = knownDomains.map((text) => {
    const k = readDomain(text);
    // With co.kr on the list, every company in the country would be a real subdomain
    if (!k || (k.labels.length === 1 && isSecondLevel(k.name, k.ending))) throw new Error(`Not the domain of a partner: ${text}`);
    return k;
  });
  const d = readDomain(domain);
  if (!d) return { looksLike: null, why: 'unreadable' };
  // The parent of a known domain is fine too: only its owner can give out the names below it
  if (known.some((k) => d.ascii === k.ascii || d.ascii.endsWith(`.${k.ascii}`) || k.ascii.endsWith(`.${d.ascii}`))) return null;
  for (const k of known) {
    const why = reason(d, k);
    if (!why) continue;
    const isForeign = (x) => /[^\0-\x7f]/.test(x.labels.join(''));
    return { looksLike: k.ascii, why: isForeign(d) && !isForeign(k) ? 'other_alphabet' : why };
  }
  return null;
}

function reason(d, k) {
  const plain = (x) => x.name.normalize('NFD').replace(/\p{M}|-/gu, ''); // before rn becomes m
  const size = [...plain(k)].length;
  const likeEnding = changedLetters(d.ending, k.ending) <= 1; // .co for .com
  if (d.name === k.name && d.ending === k.ending) return 'other_part_of_shared_domain';
  if (d.folded === k.folded && (likeEnding || size >= 4)) return d.name === k.name ? 'same_name_other_ending' : 'letters_look_alike';
  // Another ending counts as one change. The length counts as it is compared: learn is leam there, and team is another company.
  const isNear = (a, b) => changedLetters(a, b) <= (b.length >= 7 ? 2 : b.length >= 5 ? 1 : 0) - (likeEnding ? 0 : 1);
  if (isNear(d.folded, k.folded) || isNear(plain(d), plain(k))) return 'letters_changed';
  const isInside = `.${d.ascii}.`.includes(`.${k.ascii}.`)
    || [...d.labels, d.labels.join('')].some((label) => (size >= 6 && fold(label).includes(k.folded)) || (size >= 5 && label.split('-').some((part) => fold(part) === k.folded)));
  if (isInside) return 'name_inside_other_domain';
  // A partner with a free name: whoever writes from another name of the same service is a stranger
  return d.ending === k.ending && FREE_KR.some((label) => k.ending === `${label}.kr`) ? 'other_part_of_shared_domain' : null;
}

/**
 * A brake for payouts. Call `take()` right before each one; without `ok` nothing may go out.
 *
 *   const pace = createPayoutPace({
 *     windowSec: 3600, perAccount: { count: 3, total: 1_000_000 },
 *     overall: { count: 50, total: 10_000_000, newRecipients: 10 }, onStop: callSomebody,
 *   });
 *   if (!pace.take({ account, amount, newRecipient }).ok) return later();
 *
 * Above a limit of one account this account stops, above an overall limit everything stops, until a person has
 * looked and calls `resumeAccount(account)` or `resume()`. That gives full limits again, so let two people decide
 * (twoPersonApproval.js). Check the daily limit of a customer in your form first, or a typing mistake needs a person.
 *
 * - The state lives in this process. Send all payouts through one process, and keep a stop from `onStop` in your
 *   database: after a restart call `stop()` or `stopAccount(account)` again before the first payout.
 * - Around the end of a window, or when the clock jumps, up to twice the limit can go out. Limits are for what you can bear to lose.
 * - It belongs where the money leaves. An attacker who reaches the bank or the wallet directly passes by it.
 */
function createPayoutPace({ windowSec, perAccount, overall, maxKeys = 50000, nowFn, onStop }) {
  if (typeof onStop !== 'function') throw new Error('onStop is required, or nobody learns that payouts stand still.');
  const limits = (name, given, parts) => Object.fromEntries(parts.map((part) => [part, whole(`${name}.${part}`, given?.[part])]));
  const accountLimits = limits('perAccount', perAccount, ['count', 'total']);
  const overallLimits = limits('overall', overall, ['count', 'total', 'newRecipients']);
  if (accountLimits.count > overallLimits.count || accountLimits.total > overallLimits.total) throw new Error('perAccount must not be larger than overall.');
  const tell = quiet(onStop);
  const now = strictClock(nowFn);
  const fresh = () => ({ count: 0, total: 0, newRecipients: 0 });
  const newTable = () => createWindows({ name: 'payouts', windowSec, maxKeys, nowFn: now, create: fresh });
  let accounts = newTable();
  const all = createWindows({ name: 'all payouts', windowSec, maxKeys: 1, nowFn: now, create: fresh });
  const stopped = new Set(); // no time limit here: only a person ends a stop
  let allStopped = null; // or the limit that was broken
  /** 'Acct-1' and 'acct-1 ' are the same one, or each spelling would get its own limits. */
  const keyOf = (account) => idText('account', person(account));

  const broken = (state, add, limit) => Object.keys(limit).find((part) => state[part] + add[part] > limit[part]);

  function stop(limit = 'by_hand') {
    if (allStopped) return;
    allStopped = limit;
    tell({ type: 'payouts_stopped', account: null, limit });
  }

  function stopAccount(account, limit = 'by_hand') {
    const key = keyOf(account);
    if (stopped.has(key)) return;
    if (stopped.size >= maxKeys) return stop('table_full');
    stopped.add(key);
    tell({ type: 'payouts_stopped', account: key, limit });
  }

  /** `account`: whose money it is, or who sends it. `newRecipient` counts as true unless you pass false. */
  function take({ account, amount, newRecipient }) {
    const key = keyOf(account);
    const no = (reason) => ({ ok: false, reason });
    if (allStopped) return no('stopped');
    if (stopped.has(key)) return no('account_stopped');
    if (!Number.isSafeInteger(amount) || amount <= 0) return no('bad_amount');
    const add = { count: 1, total: amount, newRecipients: newRecipient === false ? 0 : 1 };
    const mine = accounts(key);
    if (!mine) {
      stop('table_full');
      return no('stopped');
    }
    // The own limit comes first, so that one customer with a huge amount does not stop everybody
    const mineBroken = broken(mine, add, accountLimits);
    if (mineBroken) {
      stopAccount(key, mineBroken);
      return no('account_stopped');
    }
    const total = all('all');
    const allBroken = broken(total, add, overallLimits);
    if (allBroken) {
      stop(allBroken);
      return no('stopped');
    }
    for (const part of Object.keys(add)) {
      mine[part] += add[part];
      total[part] += add[part];
    }
    return { ok: true, reason: 'ok' };
  }

  function resume() {
    Object.assign(all('all'), fresh()); // or the next payout would stop everything again
    if (allStopped === 'table_full') accounts = newTable();
    allStopped = null;
  }

  function resumeAccount(account) {
    const key = keyOf(account);
    Object.assign(accounts.peek(key) ?? {}, fresh());
    stopped.delete(key);
  }

  return { take, stop, stopAccount, resume, resumeAccount };
}

module.exports = { newPayee, createPayeeGuard, similarDomain, createPayoutPace };
