'use strict';

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { clock, isId, idText, quiet } = require('./shared');

/**
 * An emergency stop for single functions: payouts, mass exports, the connection to another company (Node.js stdlib).
 *
 * The incidents behind it: a bank that switched its services off quickly lost little. Another bank in the same
 * country did it late and lost about forty times as much.
 *
 *   const stops = createStopSwitch({ names: ['payout', 'export'], folder: '/var/lib/shop/stops', approvals, mayStop });
 *   app.post('/payouts', stops.guard('payout'), ...);                 // answers 503 while it is stopped
 *   stops.stop('payout', { by: 'u-7', reason: 'strange transfers' });  // works at once, nobody has to agree
 *
 * A stop is a small file with that name in the folder. So it survives a restart, all programs on the server
 * see it, and in an emergency an administrator can do it by hand: `sudo touch /var/lib/shop/stops/payout`.
 * The folder must be on a disk that stays (in a container: a volume). Several servers need a shared folder.
 *
 * Switching on again needs a second person (twoPersonApproval.js), because the attacker may be using the
 * account of the first one: request and approve the action 'resume' with the params
 * { name: 'payout', stop: stops.current('payout') }. Show both people who stopped it and why. Whoever stops
 * it again meanwhile makes that approval worthless.
 *
 * Try the switch once a month, and write down who may use it (templates/sme-ops/OUTAGE_PLAN.md).
 * It stops new calls. It does not call back what is already on its way to the bank.
 *
 * mayStop(person, name) must return true. Be generous here: a needless stop costs little.
 */
function createStopSwitch({ names, folder, approvals, mayStop, nowFn, onEvent }) {
  if (!Array.isArray(names) || names.length === 0) throw new Error('Name at least one function.');
  for (const name of names) if (typeof name !== 'string' || !/^[a-z][a-z0-9-]{0,40}$/.test(name)) throw new Error(`A name has small letters, digits and hyphens: ${name}`);
  if (typeof folder !== 'string' || !folder) throw new Error('folder is required.');
  if (typeof approvals?.consume !== 'function') throw new Error('approvals (twoPersonApproval.js) is required.');
  if (typeof mayStop !== 'function') throw new Error('mayStop is required.');
  const known = new Set(names);
  const time = clock(nowFn);
  const tell = quiet(onEvent);
  const fileOf = (name) => path.join(folder, name);
  fs.mkdirSync(folder, { recursive: true, mode: 0o700 });

  /** Ask right before the action, not once at the start. */
  function check(name) {
    if (!known.has(name)) return { ok: false, reason: 'unknown_name' }; // a typing error must not run unprotected
    try {
      if (!fs.readdirSync(folder).includes(name)) return { ok: true, reason: 'ok' };
    } catch (e) {
      console.error('The folder of the emergency stop cannot be read:', e?.message);
      return { ok: false, reason: 'state_unreadable' }; // not knowing counts as stopped
    }
    return { ok: false, reason: 'stopped' };
  }

  /** `by` may also be a program, for example the guard that counts payouts. */
  function stop(name, { by, reason }) {
    if (!known.has(name)) return { ok: false, reason: 'unknown_name' };
    const who = idText('by', by);
    if (mayStop(by, name) !== true) return { ok: false, reason: 'may_not_stop' };
    const entry = { name, by: who, since: Math.floor(time()), why: isId(reason) ? String(reason).slice(0, 300) : '' };
    const file = fileOf(name);
    // One line per report, and the first one stays. A program that reports without end only moves the time.
    if (fs.statSync(file, { throwIfNoEntry: false })?.size > 100000) fs.utimesSync(file, new Date(), new Date());
    else fs.appendFileSync(file, `${JSON.stringify(entry)}\n`, { mode: 0o600 });
    tell({ type: 'stopped', ...entry });
    return { ok: true, reason: 'ok' };
  }

  /** A short text for the stop that is on now. It changes with every report, and is '' when nothing is stopped. */
  function current(name) {
    if (!known.has(name)) return '';
    try {
      const hash = crypto.createHash('sha256').update(`${fs.statSync(fileOf(name)).mtimeMs} `); // a file made by hand is empty
      return hash.update(fs.readFileSync(fileOf(name))).digest('hex').slice(0, 16);
    } catch {
      return '';
    }
  }

  function resume(name, { by, approvalId }) {
    if (!known.has(name)) return { ok: false, reason: 'unknown_name' };
    const used = approvals.consume({ id: approvalId, requestedBy: by, action: 'resume', params: { name, stop: current(name) } });
    if (!used.ok) return { ok: false, reason: used.reason };
    fs.rmSync(fileOf(name), { force: true });
    tell({ type: 'resumed', name, by, approvedBy: used.approvedBy });
    return { ok: true, reason: 'ok' };
  }

  /** For Express and similar servers. */
  function guard(name) {
    if (!known.has(name)) throw new Error(`There is no stop switch "${name}".`);
    return (req, res, next) => {
      if (check(name).ok) return next();
      res.statusCode = 503;
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.setHeader('Cache-Control', 'no-store');
      return res.end(JSON.stringify({ error: 'temporarily_stopped' }));
    };
  }

  return { check, stop, current, resume, guard };
}

module.exports = { createStopSwitch };
