'use strict';

const crypto = require('crypto');
const { clock, keyBytes, recorder } = require('./shared');

/**
 * Access log that shows later changes (Node.js stdlib).
 *
 * The incidents behind it: investigations that could not say what was taken, because logs were missing,
 * too short or already deleted. Every line carries the code of the line before it, so a changed or
 * inserted line, or one removed from the middle, breaks the chain.
 *
 * Honest limits:
 * - Anybody can cut off the last lines or empty the file, and an administrator of this server can read
 *   `key` and write a new chain. So send `head()` (one short line) to another system that this server
 *   cannot change, for example every ten minutes and at midnight: a mailbox, another cloud account, the
 *   security officer's PC. With these anchors `verifyAuditChain()` finds a rewritten or shortened log.
 *   Without any it answers `anchored: false`: nothing was proven about the end.
 * - Ship the lines themselves off the server as well. The chain proves that something is missing, it
 *   cannot bring it back.
 * - One chain has one writer. Give every process its own file, or the two break each other's chain.
 */

// Who, when, from where, whose data, what: the five fields of the Korean safety standard (Article 2(3)).
const FIELDS = ['actor', 'action', 'source', 'subject', 'result'];
const GENESIS = { seq: 0, mac: '0'.repeat(43) };

const macOf = (key, e) => crypto.createHmac('sha256', key)
  .update(JSON.stringify(['audit-v1', e.seq, e.at, e.prev, ...FIELDS.map((f) => e[f])])).digest('base64url');
const sha256 = (text) => crypto.createHash('sha256').update(text).digest();

/** A head that went through a mail or a file must still be one: text in place of a number would never match anything. */
function checkedHead(name, head) {
  if (!Number.isSafeInteger(head?.seq) || head.seq < 0 || !/^[A-Za-z0-9_-]{43}$/.test(head.mac)) {
    throw new TypeError(`${name} must be { seq: number, mac: text } as head() returns it.`);
  }
  return { seq: head.seq, mac: head.mac };
}

/** write(line) must throw when it cannot store the line. `resumeFrom` = head() of the previous file. */
function createAuditChain({ key, write, resumeFrom = GENESIS, nowFn }) {
  const k = keyBytes('key', key);
  const store = recorder('write', write);
  const time = clock(nowFn);
  let last = checkedHead('resumeFrom', resumeFrom);

  /** Record first, act second: if this throws, do not carry out the action. */
  function record(entry) {
    const e = { seq: last.seq + 1, at: new Date(time() * 1000).toISOString(), prev: last.mac };
    for (const f of FIELDS) {
      const v = entry?.[f];
      if (typeof v !== 'string' || !v || v.length > 512) throw new TypeError(`${f} must be a text of 1 to 512 characters.`);
      e[f] = v;
    }
    e.mac = macOf(k, e);
    store(`${JSON.stringify(e)}\n`);
    last = { seq: e.seq, mac: e.mac };
    return { ...last };
  }

  return { record, head: () => ({ ...last }) };
}

/**
 * lines: text or array of lines. anchors: heads that you stored elsewhere.
 * Returns { ok, reason, seq } where seq is the first entry you cannot trust any more, or the last entry
 * when all is well. `anchored` is true when at least one of your anchors was found in these lines.
 */
function verifyAuditChain(lines, { key, anchors = [], resumeFrom = GENESIS }) {
  const k = keyBytes('key', key);
  const rows = (Array.isArray(lines) ? lines : String(lines).split('\n')).filter((l) => l !== '');
  const start = checkedHead('resumeFrom', resumeFrom);
  const wanted = new Map([[start.seq, start.mac]]);
  for (const a of anchors) {
    const { seq, mac } = checkedHead('An anchor', a);
    // Two heads for one place: both were sent by this server, so the log was written twice
    if (wanted.has(seq) && wanted.get(seq) !== mac) return { ok: false, reason: 'log_was_rewritten', seq };
    wanted.set(seq, mac);
  }

  let last = start;
  let proven = start.seq;
  for (const line of rows) {
    const seq = last.seq + 1;
    let e;
    try {
      e = JSON.parse(line);
    } catch {
      return { ok: false, reason: 'unreadable_line', seq };
    }
    if (!e || e.seq !== seq || e.prev !== last.mac) return { ok: false, reason: 'line_missing_or_moved', seq };
    // Compare the whole line with the one record() would write. An added or repeated member is not part of the code.
    const mac = macOf(k, e);
    const own = { seq, at: e.at, prev: e.prev };
    for (const f of FIELDS) own[f] = e[f];
    own.mac = mac;
    if (!crypto.timingSafeEqual(sha256(line.trimEnd()), sha256(JSON.stringify(own)))) return { ok: false, reason: 'line_changed', seq };
    if (wanted.has(seq)) {
      if (wanted.get(seq) !== mac) return { ok: false, reason: 'log_was_rewritten', seq: proven + 1 };
      proven = seq;
    }
    last = { seq, mac };
  }
  if (Math.max(...wanted.keys()) > last.seq) return { ok: false, reason: 'end_is_missing', seq: last.seq + 1 };
  return { ok: true, reason: 'ok', ...last, anchored: proven > start.seq };
}

module.exports = { createAuditChain, verifyAuditChain, FIELDS };
