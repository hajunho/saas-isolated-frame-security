'use strict';

const crypto = require('crypto');
const { clock, positive, isId, idText, keyBytes, sourceKey, quiet, createWindows, secondsLeft } = require('./shared');

/**
 * Login guard against credential stuffing: lists of e-mail addresses and passwords stolen elsewhere,
 * tried one by one (Node.js stdlib).
 *
 * The incident behind it: shops and job sites lost personal data although nobody broke in. The
 * passwords were simply right, because customers reuse them. So a correct password is not enough here:
 * on a device we have not seen before, `after()` answers `step_up`. Ask for a passkey or a one-time
 * code before you show any personal data. When somebody gives up at that point, the password is
 * probably known to a stranger: tell the customer to change it.
 *
 * Nobody is locked out by guesses against the own account: they lead to a challenge. Only an address
 * that tries many different accounts is refused, and even then not for devices that we know.
 *
 * Honest limits:
 * - Offices, schools and mobile carriers put many people behind one address. A raid from there means a
 *   refusal for 15 minutes for the new devices behind it, and a challenge for the known ones.
 * - A slow attack spread over many home connections stays below these counters. Step-up on new devices
 *   is what stops it. Refuse leaked passwords at sign-up too (`breachedPasswordCount`).
 */

// NFKC takes quadratic time for a long row of combining marks: 100 KB would stop the server for seconds
function normalizeAccount(account) {
  return String(account ?? '').slice(0, 320).normalize('NFKC').trim().toLowerCase();
}

function createLoginGuard(options = {}) {
  const { maxKeys = 50000, nowFn } = options;
  const time = clock(nowFn);
  const alert = quiet(options.onAlert);
  const windowSec = positive('windowSec', options.windowSec ?? 900);
  const wrongPerAccount = positive('wrongPerAccount', options.wrongPerAccount ?? 5);
  const challengeAt = positive('accountsPerSourceChallenge', options.accountsPerSourceChallenge ?? 10);
  const denyAt = positive('accountsPerSourceDeny', options.accountsPerSourceDeny ?? 50);
  const attackFailures = positive('attackFailures', options.attackFailures ?? 300);
  const attackShare = positive('attackShare', options.attackShare ?? 0.6);
  if (denyAt < challengeAt) throw new Error('accountsPerSourceDeny must not be smaller than accountsPerSourceChallenge.');
  if (attackShare > 1) throw new Error('attackShare is a share between 0 and 1, not a percentage.');

  const pepper = crypto.randomBytes(32); // the tables hold no readable account names
  const accountKey = (account) => crypto.createHmac('sha256', pepper).update(normalizeAccount(account)).digest('base64url').slice(0, 22);
  const addressKey = (ip) => {
    if (ip === undefined) throw new TypeError('ip is required, or all visitors would share one counter.');
    return sourceKey(ip);
  };

  // `running` = passwords that are being checked right now. Without it a burst would pass every limit.
  const table = (name, create) => createWindows({ name, windowSec, maxKeys, nowFn, onFull: alert, create });
  const accounts = table('accounts', () => ({ wrong: 0, running: 0, wasRight: false }));
  const sources = table('addresses', () => ({ tried: new Set(), right: new Set(), running: 0, warned: false, rightWarned: false }));
  const totals = createWindows({ name: 'total', windowSec, maxKeys: 1, nowFn, create: () => ({ right: 0, failed: 0, warned: false }) });

  function underAttack() {
    const t = totals('all');
    return t.failed >= attackFailures && t.failed / (t.failed + t.right) >= attackShare;
  }

  /**
   * Before the password is checked. `challenge` = CAPTCHA or passkey, then check the password as usual.
   * Call `after()` for every password that was checked. `knownDevice` is the answer of `createDeviceMarks().check()`.
   */
  function before({ account, ip, knownDevice = false }) {
    const known = knownDevice === true; // a Promise or the text 'false' must not count as known
    const source = sources(addressKey(ip));
    if (!source) return { action: 'challenge', reason: 'table_full' };
    if (source.tried.size >= denyAt && !known) {
      return { action: 'deny', reason: 'source_tries_many_accounts', retryAfterSec: secondsLeft(source, time) };
    }
    const atSource = source.tried.size + source.running;
    source.running += 1;
    if (atSource >= challengeAt) return { action: 'challenge', reason: 'source_tries_many_accounts' };

    const key = accountKey(account);
    const seen = accounts.peek(key);
    if (!known && seen && seen.wrong + seen.running >= wrongPerAccount) return { action: 'challenge', reason: 'account_under_attack' };
    if (!known && underAttack()) return { action: 'challenge', reason: 'attack_mode' };
    // Only an allowed attempt takes a place, so that one address cannot fill the table with invented names
    const acc = accounts(key);
    if (!acc) return { action: 'challenge', reason: 'table_full' };
    acc.running += 1;
    return { action: 'allow', reason: 'ok' };
  }

  /** After the password check. Only `allow` may open personal data. */
  function after({ account, ip, passwordOk, knownDevice = false }) {
    const known = knownDevice === true;
    const address = addressKey(ip);
    const source = sources(address);
    const key = accountKey(account);
    const acc = accounts(key);
    const t = totals('all');
    if (source?.running > 0) source.running -= 1;
    if (acc?.running > 0) acc.running -= 1;

    if (passwordOk !== true) {
      t.failed += 1;
      if (acc) acc.wrong += 1;
      if (source && source.tried.size < denyAt) source.tried.add(key);
      if (source && !source.warned && source.tried.size >= challengeAt) {
        source.warned = true;
        alert({ type: 'source_tries_many_accounts', source: address, accounts: source.tried.size });
      }
      if (!t.warned && underAttack()) {
        t.warned = true;
        alert({ type: 'attack_mode', failed: t.failed, right: t.right });
      }
      return { action: 'reject', reason: 'wrong_password' };
    }

    if (acc && !acc.wasRight) { // once per account, or an attacker lowers the share of failures with an own account
      acc.wasRight = true;
      t.right += 1;
    }
    if (!source || !acc) return { action: 'step_up', reason: 'table_full' };
    if (!known && source.right.size < denyAt) source.right.add(key);
    if (!source.rightWarned && source.right.size >= challengeAt) { // a list of stolen passwords that fit
      source.rightWarned = true;
      alert({ type: 'source_knows_many_passwords', source: address, accounts: source.right.size });
    }
    if (source.tried.size >= challengeAt) return { action: 'step_up', reason: 'source_tries_many_accounts' };
    if (!known) return { action: 'step_up', reason: acc.wrong >= wrongPerAccount ? 'account_under_attack' : 'new_device' };
    acc.wrong = 0;
    return { action: 'allow', reason: 'ok' };
  }

  return { before, after };
}

/**
 * Marks a device after a passed step-up. Store the value in a `__Host-` cookie. It is tied to one user
 * and to `epoch`: raise that number (for example with every password change) and all marks end.
 * `userId` is your internal id, not the name that people type: 'Kim' and 'kim' could be two accounts.
 */
function createDeviceMarks({ secret, ttlSec = 180 * 86400, nowFn }) {
  const key = keyBytes('secret', secret);
  positive('ttlSec', ttlSec);
  const time = clock(nowFn);
  const mac = (userId, epoch, exp) => crypto.createHmac('sha256', key)
    .update(JSON.stringify(['device-mark-v1', String(userId), epoch, exp])).digest('base64url');
  return {
    issue(userId, epoch) {
      if (!Number.isSafeInteger(epoch)) throw new TypeError('epoch must be a whole number.');
      const exp = Math.floor(time()) + ttlSec;
      return `${exp}.${mac(idText('userId', userId), epoch, exp)}`;
    },
    /** false for an unknown account as well, so that it gets the same answer as a real one. */
    check(value, userId, epoch) {
      const m = /^(\d{1,12})\.([A-Za-z0-9_-]{43})$/.exec(String(value ?? ''));
      if (!m || !isId(userId) || !Number.isSafeInteger(epoch) || Number(m[1]) <= time()) return false;
      return crypto.timingSafeEqual(Buffer.from(m[2]), Buffer.from(mac(userId, epoch, Number(m[1]))));
    },
  };
}

/**
 * How often a password appears in known leaks. Only the first five characters of its SHA-1 leave your
 * server (k-anonymity), so `fetchRange(prefix)` may ask a public service such as Pwned Passwords or a
 * local copy. It returns lines of the form `SUFFIX:COUNT`. An unusable answer throws: an error page is
 * not "never leaked". Decide yourself whether the sign-up goes on without this check.
 */
async function breachedPasswordCount(password, fetchRange) {
  const sha1 = crypto.createHash('sha1').update(String(password), 'utf8').digest('hex').toUpperCase();
  const answer = String(await fetchRange(sha1.slice(0, 5))).toUpperCase();
  const counts = new Map([...answer.matchAll(/^([0-9A-F]{35}):(\d+)\s*$/gm)].map(([, suffix, n]) => [suffix, Number(n)]));
  if (counts.size === 0) throw new Error('The leak check gave no usable answer.');
  return counts.get(sha1.slice(5)) ?? 0;
}

module.exports = { createLoginGuard, createDeviceMarks, breachedPasswordCount, normalizeAccount };
