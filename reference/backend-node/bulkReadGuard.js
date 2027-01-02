'use strict';

const { clock, positive, idText, sourceKey, quiet, createWindows, createOncePerHour, secondsLeft } = require('./shared');

/**
 * A budget for opening personal data: how many different people one account, or one address, may look
 * at per hour and per day (Node.js stdlib).
 *
 * The incidents behind it: customer pages opened one by one for months, and employees who collected
 * customer lists with perfectly valid access. No door was broken, so only the amount gave them away.
 *
 * Call `request()` BEFORE you read the data, with the ids of the people concerned. Two budgets apply:
 * - `roles`: per signed-in account, partner or service key. A role without a budget gets nothing.
 * - `source`: per client address, across all accounts. This is the one that notices forged or stolen
 *   logins, where every request claims to be another customer.
 *
 * A page that works WITHOUT a login (track a parcel, change a delivery, find a booking) needs it most: in 2026
 * strangers typed in number after number and read the names and addresses behind them for days. Give such
 * visitors a role of their own, use the address as the actor and the number that was typed as the subject, and
 * ask before you look it up, so that wrong guesses count as well:
 *   guard.request({ actor: ip, role: 'visitor', ip, subjects: [`parcel-${number}`] })
 * The budget of this role counts per address, so choose it like `source.denyPerHour` below.
 * Ask for a second detail too, such as the last digits of the phone number, and send only what the page shows
 * (createFieldView in objectAccess.js).
 *
 * A larger export needs the approval of a second person (twoPersonApproval.js). It is not counted
 * against the address, or colleagues in the same office could not work for the rest of the hour.
 *
 * Choose the numbers from your own logs:
 * - `source.denyPerHour`: mobile carriers and offices put many honest customers behind one address.
 *   Look up your busiest address first, and start with the alert alone if you are not sure.
 * - `maxKeys` must be larger than the number of accounts that you serve in a day.
 * - `totalPerHourAlert`: a little above your busiest normal hour. Somebody patient with many addresses
 *   stays below both budgets, and only this number shows it.
 */

const HOUR = 3600;
const DAY = 86400;

function createBulkReadGuard(options = {}) {
  const { roles, source, approvals, exportAction = 'export_customers', maxKeys = 50000, nowFn } = options;
  if (!roles || Object.keys(roles).length === 0) throw new Error('roles is required.');
  for (const [name, b] of Object.entries(roles)) {
    positive(`roles.${name}.hour`, b.hour);
    positive(`roles.${name}.day`, b.day);
  }
  const sourceAlert = positive('source.alertPerHour', source?.alertPerHour);
  const sourceDeny = positive('source.denyPerHour', source?.denyPerHour);
  const totalAlert = options.totalPerHourAlert === undefined ? Infinity : positive('totalPerHourAlert', options.totalPerHourAlert);
  const maxAddresses = positive('maxAddressesPerHour', options.maxAddressesPerHour ?? 20);
  const time = clock(nowFn);
  const alert = quiet(options.onAlert);
  const once = createOncePerHour({ nowFn, onFull: alert });

  const table = (name, windowSec, create) => createWindows({ name, windowSec, maxKeys, nowFn, onFull: alert, create });
  const perHour = table('accounts per hour', HOUR, () => ({ seen: new Set(), addresses: new Set() }));
  const perDay = table('accounts per day', DAY, () => ({ seen: new Set(), warned: false }));
  const perSource = table('addresses', HOUR, () => ({ seen: new Set(), warned: false }));
  const totals = createWindows({ name: 'total', windowSec: HOUR, maxKeys: 1, nowFn, create: () => ({ count: 0, warned: false }) });

  const deny = (reason, extra = {}) => ({ ok: false, reason, ...extra });

  function addToTotal(people) {
    const total = totals('all');
    total.count += people;
    if (!total.warned && total.count >= totalAlert) {
      total.warned = true;
      alert({ type: 'unusual_total', people: total.count, denied: false });
    }
  }

  /**
   * ip: the verified client address, or null for a job that runs inside your own server.
   * approval: { id, params } from the approval desk, requested for the action `exportAction`.
   * `params.maxPeople` is the approved number.
   */
  function request({ actor, role, ip, subjects, approval }) {
    const who = idText('actor', actor);
    if (!Array.isArray(subjects) || subjects.length === 0) throw new TypeError('subjects must list the people whose data is opened.');
    if (ip === undefined) throw new TypeError('ip is required (null only for jobs inside your own server).');
    const ids = [...new Set(subjects.map((s) => idText('Each subject', s)))]; // rows instead of ids would all count as one person
    const budget = Object.hasOwn(roles, role) ? roles[role] : null;
    if (!budget) return deny('role_without_budget');

    // First look without taking a place in any table: a refused caller must not be able to fill them
    const key = JSON.stringify([role, who]);
    const address = ip === null ? null : sourceKey(ip);
    const added = (state) => (state ? ids.filter((id) => !state.seen.has(id)) : ids).length;
    const after = (state) => (state?.seen.size ?? 0) + added(state);

    if (after(perHour.peek(key)) > budget.hour || after(perDay.peek(key)) > budget.day) {
      const allowed = approval?.params?.maxPeople;
      const used = approvals && Number.isSafeInteger(allowed) && ids.length <= allowed
        ? approvals.consume({ id: approval.id, requestedBy: actor, action: exportAction, params: approval.params })
        : { ok: false, reason: 'no_valid_approval' };
      if (!used.ok) {
        if (once('account', key)) alert({ type: 'account_over_budget', actor, role, people: ids.length, denied: true });
        return deny('account_budget', { approval: used.reason });
      }
      alert({ type: 'approved_export', actor, role, people: ids.length, approvedBy: used.approvedBy, denied: false });
      addToTotal(ids.length);
      return { ok: true, reason: 'approved', hour: perHour.peek(key)?.seen.size ?? 0, day: perDay.peek(key)?.seen.size ?? 0 };
    }

    if (address !== null) {
      const known = perSource.peek(address);
      if (after(known) > sourceDeny) {
        if (once('address', address)) alert({ type: 'source_opens_many_people', ip, people: after(known), denied: true });
        return deny('source_budget', known ? { retryAfterSec: secondsLeft(known, time) } : {});
      }
    }

    const hour = perHour(key);
    const day = perDay(key);
    if (!hour || !day) return deny('table_full');
    if (address !== null && !hour.addresses.has(address)) {
      if (hour.addresses.size >= maxAddresses) { // a shared or stolen login, and it could fill the table of addresses
        if (once('addresses of account', key)) alert({ type: 'account_uses_many_addresses', actor, role, addresses: hour.addresses.size, denied: true });
        return deny('too_many_addresses');
      }
      hour.addresses.add(address);
    }
    const src = address === null ? null : perSource(address);
    if (address !== null && !src) return deny('table_full');

    addToTotal(added(hour));
    for (const state of [hour, day, src]) if (state) ids.forEach((id) => state.seen.add(id));
    if (!day.warned && day.seen.size >= budget.day * 0.8) {
      day.warned = true;
      alert({ type: 'account_near_budget', actor, role, people: day.seen.size, denied: false });
    }
    if (src && !src.warned && src.seen.size >= sourceAlert) {
      src.warned = true;
      alert({ type: 'source_opens_many_people', ip, people: src.seen.size, denied: false });
    }
    return { ok: true, reason: 'ok', hour: hour.seen.size, day: day.seen.size };
  }

  return { request };
}

module.exports = { createBulkReadGuard };
