'use strict';

const crypto = require('crypto');
const { INVALID_CLIENT_KEY } = require('./securityGateway');
const { clock, positive, isId, idText, keyBytes, sourceKey, quiet, createWindows, createOncePerHour, secondsLeft } = require('./shared');

/**
 * Object-level access: "is this order really yours?" (Node.js stdlib, CWE-639 / OWASP API1:2023).
 *
 * The incident behind it: order pages that opened for everybody who changed the number in the address.
 * Three parts:
 * 1. `newPublicId()`: ids that cannot be counted up. This only makes guessing harder. It is not a
 *    permission check, because ids leak through links, logs and screenshots.
 * 2. `createObjectGate()`: one place that loads an object and asks the rule. No rule means no access.
 *    "Does not exist" and "is not yours" look the same from outside (404).
 * 3. Somebody who keeps asking for things that are not theirs is stopped, and you get an alert.
 *
 * For order look-up without an account use `createObjectLinkSigner()`: the link in the confirmation
 * message proves that its owner received it. `createFieldView()` decides which fields leave the server.
 */

const PREFIX_RX = /^[a-z][a-z0-9]{1,11}$/;

function newPublicId(prefix) {
  if (!PREFIX_RX.test(prefix)) throw new Error('prefix must be 2-12 lower-case letters or digits.');
  return `${prefix}_${crypto.randomBytes(16).toString('base64url')}`;
}

function isPublicId(prefix, value) {
  return typeof value === 'string' && value.startsWith(`${prefix}_`) && /^[A-Za-z0-9_-]{22}$/.test(value.slice(prefix.length + 1));
}

/**
 * rules: { order: { read: (actor, order) => Boolean(actor?.id) && order.customerId === actor.id } }.
 * Check `actor.id` as well: without it a visitor (no id) would own every order without a customer.
 * A rule may be async. Only the value `true` opens the object.
 */
function createObjectGate({ rules, missLimit = 20, windowSec = 600, maxKeys = 50000, nowFn, onAlert }) {
  positive('missLimit', missLimit);
  const time = clock(nowFn);
  const alert = quiet(onAlert);
  const once = createOncePerHour({ nowFn, onFull: alert });
  const misses = createWindows({ name: 'callers with misses', windowSec, maxKeys, nowFn, onFull: alert, create: () => ({ count: 0 }) });

  function stopped(who) {
    const state = misses.peek(who);
    if (!state || state.count < missLimit) return null;
    return { ok: false, status: 429, reason: 'too_many_misses', retryAfterSec: secondsLeft(state, time) };
  }

  /** `caller` = what you count by: the account id when there is one, otherwise the client address. */
  async function open({ actor, caller, type, action, id, load }) {
    const text = idText('caller', caller);
    const address = sourceKey(text);
    const who = address === INVALID_CLIENT_KEY ? text : address;
    const before = stopped(who);
    if (before) return before;

    const forType = Object.hasOwn(rules, type) ? rules[type] : null;
    const rule = forType && Object.hasOwn(forType, action) ? forType[action] : null;
    if (typeof rule !== 'function') {
      if (once('no_rule', type, action)) alert({ type: 'no_rule', object: type, action }); // a programming error: say so, stay closed
      return { ok: false, status: 404, reason: 'no_rule' };
    }

    const object = await load(id);
    let mine = false;
    try {
      mine = Boolean(object) && (await rule(actor, object)) === true;
    } catch (error) {
      // A rule that fails means no. An error page instead of 404 would tell that the object exists.
      if (once('rule_failed', type, action)) alert({ type: 'rule_failed', object: type, action, error: error?.message });
    }
    const meanwhile = stopped(who); // other requests of this caller may have missed while we waited
    if (meanwhile) return meanwhile;
    if (mine) return { ok: true, status: 200, reason: 'ok', object };

    // Only a miss takes a place in the table. When it is full, honest callers do not notice.
    const state = misses(who);
    if (!state) return { ok: false, status: 429, reason: 'table_full' };
    state.count += 1;
    if (state.count === missLimit) alert({ type: 'id_guessing', caller: who, object: type, misses: state.count });
    return { ok: false, status: 404, reason: object ? 'not_yours' : 'missing' }; // `reason` is for your log, not for the answer
  }

  return { open };
}

/**
 * Sends only the fields that a screen needs (CWE-201, OWASP API3:2023).
 *
 * The incident behind it: the profile page of other members did not show their phone number and address, but the
 * server sent both to every device. A program collected them in three periods within five years.
 *
 *   const view = createFieldView({
 *     member: { everybody: ['id', 'nickname'], owner: ['id', 'nickname', 'phone'] },
 *     review: { everybody: ['id', 'text', 'author.nickname', 'photos.url'], log: ['id'] },
 *   });
 *   const viewer = actor?.id && member.id === actor.id ? 'owner' : 'everybody'; // two missing ids are equal, too
 *   res.json(view('member', viewer, member));
 *
 * A new column in the database stays inside until somebody adds it here. Lists of objects work too.
 * A text that holds JSON counts as one value: parse it first, or everything in it goes out.
 * A `log` view is a good way to write an order into a log file without the address.
 */
function createFieldView(lists) {
  const trees = new Map();
  const nameOf = (type, viewer) => JSON.stringify([type, viewer]);
  for (const [type, viewers] of Object.entries(lists)) {
    for (const [viewer, fields] of Object.entries(viewers)) {
      const where = `the fields of ${type} for ${viewer}`;
      if (!Array.isArray(fields) || fields.length === 0) throw new Error(`Write down ${where}.`);
      const tree = new Map();
      for (const field of fields) {
        if (typeof field !== 'string' || !/^[^.\s]+(\.[^.\s]+)*$/.test(field)) throw new Error(`${field} is not a name, in ${where}.`);
        const path = field.split('.');
        let at = tree;
        path.forEach((name, i) => {
          const isLast = i === path.length - 1;
          if (at.has(name) && (isLast || at.get(name) === null)) throw new Error(`${field} is there twice, in ${where}.`);
          if (!at.has(name)) at.set(name, isLast ? null : new Map());
          at = at.get(name);
        });
      }
      trees.set(nameOf(type, viewer), tree);
    }
  }

  function pick(tree, value, where) {
    if (value === null || value === undefined) return value;
    if (Array.isArray(value)) return Array.from(value, (item) => pick(tree, item, where)); // a list from a library may have its own map()
    if (tree === null) { // the end of a name: one value, never a whole row that came along with a join
      if (value instanceof Date) return value;
      const plain = typeof value.toJSON === 'function' ? value.toJSON() : value; // an id of MongoDB or a decimal becomes a text
      if (plain !== null && ['object', 'function'].includes(typeof plain)) throw new TypeError(`${where} is an object, not one value. List its fields, such as ${where}.id.`);
      return plain;
    }
    return Object.fromEntries([...tree].map(([name, below]) => [name, pick(below, value[name], where ? `${where}.${name}` : name)])
      .filter(([, picked]) => picked !== undefined));
  }

  const shown = (name) => (typeof name === 'string' ? name : typeof name); // a row in the wrong place must not get into the error text
  return function view(type, viewer, value) {
    const tree = trees.get(nameOf(type, viewer));
    if (!tree) throw new Error(`There is no list of fields of ${shown(type)} for ${shown(viewer)}.`); // better an error page than everything
    return pick(tree, value, '');
  };
}

/** Signed links for one object, one purpose and a limited time. Keep several secrets while you rotate them. */
function createObjectLinkSigner({ secrets, maxTtlSec = 30 * 86400, nowFn }) {
  if (!Array.isArray(secrets) || secrets.length === 0) throw new Error('At least one secret is required.');
  const keys = secrets.map((s) => keyBytes('Each secret', s));
  positive('maxTtlSec', maxTtlSec);
  const time = clock(nowFn);
  const mac = (key, { type, id, purpose }, exp) => crypto.createHmac('sha256', key)
    .update(JSON.stringify(['object-link-v1', idText('type', type), idText('id', id), idText('purpose', purpose), exp])).digest('base64url');

  return {
    sign({ type, id, purpose, ttlSec }) {
      positive('ttlSec', ttlSec);
      if (ttlSec > maxTtlSec) throw new Error(`ttlSec must not be longer than ${maxTtlSec}.`);
      const exp = Math.floor(time() + ttlSec);
      return `${exp}.${mac(keys[0], { type, id, purpose }, exp)}`;
    },
    verify(signature, { type, id, purpose }) {
      const m = /^(\d{1,12})\.([A-Za-z0-9_-]{43})$/.exec(String(signature ?? ''));
      if (!m || !isId(id)) return { ok: false, reason: 'malformed' };
      const exp = Number(m[1]);
      const given = Buffer.from(m[2]);
      if (!keys.some((k) => crypto.timingSafeEqual(given, Buffer.from(mac(k, { type, id, purpose }, exp))))) return { ok: false, reason: 'bad_signature' };
      return exp > time() ? { ok: true, reason: 'ok' } : { ok: false, reason: 'expired' };
    },
  };
}

module.exports = { newPublicId, isPublicId, createObjectGate, createFieldView, createObjectLinkSigner };
