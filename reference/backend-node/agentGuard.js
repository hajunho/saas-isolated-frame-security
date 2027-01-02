'use strict';

const { format } = require('util');
const { clock, positive, idText, quiet, recorder } = require('./shared');
const { canonical } = require('./twoPersonApproval');

/**
 * Limits for an AI agent or chatbot that may use functions of your service (Node.js stdlib).
 *
 * The incidents behind it: an agent found a key with rights for everything and deleted a live database to
 * solve another problem, a support chatbot changed accounts for strangers, an agent looked for another way
 * after it had been refused, and a stolen AI key cost a small company a fortune within two days.
 *
 * A model can be mistaken, and a web page or a mail can contain orders for it. So the model only proposes.
 * This code decides, by rules that no text can change:
 *
 *   const gate = createAgentGate({ approvals, onEvent, tools: {
 *     findOrder:   { kind: 'read', run: (params, { actingFor }) => orders.findFor(actingFor, params.orderId) },
 *     readMail:    { kind: 'read', readsOutside: true, run: ... },
 *     sendMail:    { kind: 'change', sendsOutside: true, run: ... },
 *     deleteOrder: { kind: 'irreversible', run: ... },
 *   } });
 *   const session = gate.start({ actingFor: user.id, allow: ['findOrder', 'deleteOrder'] });
 *   const answer = await session.call(name, params);   // name and params come from the model
 *   // needs_approval: show answer.action and answer.params to a colleague and call approvals.approve() after
 *   // the click. Then: session.call(name, params, { approvalId: answer.approvalId })
 *
 * How to sort your tools:
 * - 'irreversible': deletes, pays, or changes a login, a contact address or somebody's rights.
 * - readsOutside: returns anything that a stranger may have written: web pages, mails, uploads, and also
 *   reviews and support tickets in your own database.
 * - sendsOutside: mails, webhooks, and every request to an address that the model chooses. A tool that opens
 *   any web page has both flags, because the address itself can carry data away.
 *
 * What it does not do:
 * - It only sees calls that go through it. An agent with a command line or with a key on its computer walks
 *   around it. Keep live keys away from there, and keep backups where no such key can delete them.
 * - Every tool must still check that the data belongs to `actingFor` (objectAccess.js). Pass the id of the
 *   person who is logged in, never a service account that may see everything.
 * - Changes inside your service are not stopped after outside content was read. Mark the tool as
 *   'irreversible' if a wrong change would hurt. Answers can be wrong or misleading all the same.
 */

const KINDS = ['read', 'change', 'irreversible'];
const TOOL_KEYS = ['kind', 'run', 'readsOutside', 'sendsOutside'];

/** Own copy of a checked tool, so that nobody can loosen it later. A misspelt flag would protect nothing. */
function checkTool(name, tool) {
  const { kind, run, readsOutside = false, sendsOutside = false } = tool ?? {};
  if (!KINDS.includes(kind) || typeof run !== 'function') throw new Error(`Tool ${name} needs a kind (${KINDS.join(', ')}) and run().`);
  if (typeof readsOutside !== 'boolean' || typeof sendsOutside !== 'boolean') throw new Error(`Tool ${name}: the flags are true or false.`);
  const unknown = Object.keys(tool).filter((key) => !TOOL_KEYS.includes(key));
  if (unknown.length) throw new Error(`Tool ${name} has unknown settings: ${unknown.join(', ')}`);
  return { kind, run, readsOutside, sendsOutside };
}

/** The exact values that a person can approve: an own copy, which cannot change while somebody thinks about it. */
function copyParams(params) {
  try {
    const copy = JSON.parse(canonical(params));
    return copy !== null && typeof copy === 'object' && !Array.isArray(copy) ? copy : null;
  } catch {
    return null;
  }
}

/**
 * approvals: createApprovalDesk() from twoPersonApproval.js. Its canApprove() sees the action `agent:<tool>`.
 * The person whose agent asks cannot approve it. Somebody who works alone does such things by hand.
 * Give the agents a desk of their own: every wish takes a place for half an hour, and visitors of a chatbot
 * could fill the desk that your staff needs for payouts.
 * onEvent(event) is your record of what the AI did. A call that cannot be recorded does not happen: call()
 * throws then, and also when the approval desk is full.
 */
function createAgentGate({ tools, approvals, maxCalls = 30, onEvent }) {
  units('maxCalls', maxCalls);
  const list = new Map(Object.entries(tools ?? {}).map(([name, tool]) => [name, checkTool(name, tool)]));
  if (list.size === 0) throw new Error('tools is required.');
  if ([...list.values()].some((t) => t.kind === 'irreversible' || t.sendsOutside)
    && (typeof approvals?.request !== 'function' || typeof approvals?.consume !== 'function')) {
    throw new Error('approvals is required for tools that are irreversible or send data outside.');
  }
  const record = recorder('onEvent', onEvent);
  const tell = quiet(onEvent);

  /**
   * One session per conversation. `allow` comes from your code and fits the task, not the model's wish.
   * Set readOutside when a mail, a web page or an upload is already part of the conversation.
   */
  function start({ actingFor, allow, readOutside = false }) {
    idText('actingFor', actingFor);
    if (!Array.isArray(allow) || !allow.every((name) => list.has(name))) throw new Error('allow must list names of known tools.');
    const allowed = new Set(allow);
    let hasReadOutside = readOutside !== false;
    let calls = 0;
    const warned = new Set();

    /** Gives { ok, reason, result }. The model may see the reason: it is no help to get around the rule. */
    async function call(name, params = {}, options = {}) {
      const refuse = (reason, extra = {}) => ({ ok: false, reason, ...extra });
      calls += 1; // refused calls count too: a model that tries every door has to come to an end
      if (calls > maxCalls) {
        if (calls === maxCalls + 1) tell({ type: 'agent_stopped', actingFor, calls: maxCalls, alarm: true });
        return refuse('too_many_calls');
      }
      if (!allowed.has(name)) {
        const which = list.has(name) ? name : ''; // models invent names: one alarm for all of these together
        tell({ type: 'agent_wanted_forbidden_tool', actingFor, tool: typeof name === 'string' ? name.slice(0, 100) : typeof name, alarm: !warned.has(which) });
        warned.add(which);
        return refuse('tool_not_allowed');
      }
      const tool = list.get(name);
      const given = copyParams(params);
      if (!given) return refuse('bad_params');

      const approval = {};
      if (tool.kind === 'irreversible' || (tool.sendsOutside && hasReadOutside)) {
        const wish = { requestedBy: actingFor, action: `agent:${name}`, params: given };
        const id = options?.approvalId;
        if (id === undefined || id === null) {
          const { id: approvalId } = approvals.request(wish);
          return refuse('needs_approval', { approvalId, action: wish.action, params: given });
        }
        const used = approvals.consume({ id, ...wish });
        if (used?.ok !== true) return refuse(used?.reason ?? 'not_approved');
        Object.assign(approval, { approvalId: id, approvedBy: used.approvedBy });
      }

      record({ type: 'agent_call', actingFor, tool: name, kind: tool.kind, call: calls, ...approval, alarm: false });
      if (tool.readsOutside) hasReadOutside = true; // before the await: another call may already be on its way
      try {
        return { ok: true, reason: 'ok', result: await tool.run(given, { actingFor }) };
      } catch (e) {
        // An error text can contain addresses or keys, so it goes to your record, not to the model
        tell({ type: 'agent_tool_failed', actingFor, tool: name, error: format('%s', e?.message ?? e), alarm: false });
        return refuse('tool_failed');
      }
    }

    return { call };
  }

  return { start };
}

const DAY = 86400;
const KOREA = 9 * 3600; // a day ends at midnight in Korea

function units(name, value) {
  if (!Number.isSafeInteger(value) || value <= 0) throw new TypeError(`${name} must be a positive whole number.`);
  return value;
}

/**
 * A daily budget for calls to an AI provider, per user and for everybody together. Count in whole units that
 * are small enough, for example 1/1000 won or tokens.
 *
 *   const r = spend.reserve({ user: user.id, maxCost });   // the most this call can cost
 *   if (!r.ok) return sorry();                             // hard no until midnight
 *   const answer = await callProvider({ maxOutputTokens, ... });
 *   spend.settle({ id: r.id, cost });                      // what it really cost
 *
 * A call that is never settled (crash, timeout, no usage in the answer) counts in full. Give each guest an id
 * of their own, otherwise all guests share one budget.
 *
 * It does not see calls that somebody else makes with a stolen key. Keep the key on the server, allow it only
 * for this one service, and set a limit at the provider too. The numbers live in this process: a restart begins
 * at zero, and every process counts for itself.
 */
function createSpendGuard({ perUserPerDay, perDay, warnAt = [0.5, 0.8], maxKeys = 50000, nowFn, onAlert }) {
  units('perUserPerDay', perUserPerDay);
  units('perDay', perDay);
  positive('maxKeys', maxKeys);
  if (perUserPerDay > perDay) throw new Error('perUserPerDay must not be larger than perDay.');
  if (!Array.isArray(warnAt) || !warnAt.every((share) => share > 0 && share <= 1)) throw new Error('warnAt lists shares between 0 and 1, not percentages.');
  const time = clock(nowFn);
  const alert = quiet(onAlert);
  const users = new Map(); // user -> { spent, told }
  const open = new Map(); // id -> { state, maxCost }, where state is the entry of the user
  let day = -Infinity;
  let total = 0;
  let nextId = 0;
  let told = new Set();

  function startDay() {
    const today = Math.floor((time() + KOREA) / DAY);
    // A clock that steps back over midnight must not open a second budget. Two days back: it was wrong before.
    if (today <= day && today >= day - 1) return;
    day = today;
    total = 0;
    told = new Set();
    users.clear();
    open.clear();
  }

  const tellOnce = (key, event) => {
    if (told.has(key)) return;
    told.add(key);
    alert(event);
  };

  function add(state, amount) {
    state.spent += amount;
    total += amount;
    for (const share of warnAt) if (total >= perDay * share) tellOnce(share, { type: 'ai_spend_warning', share, total, perDay, alarm: true });
  }

  function reserve({ user, maxCost }) {
    const name = idText('user', user);
    units('maxCost', maxCost);
    startDay();
    const refuse = (reason) => ({ ok: false, reason, retryAfterSec: Math.ceil((day + 1) * DAY - KOREA - time()) });
    const state = users.get(name) ?? { spent: 0, told: false };
    if (state.spent + maxCost > perUserPerDay) {
      if (!state.told && users.has(name)) alert({ type: 'ai_user_limit', user: name, spent: state.spent, perUserPerDay, alarm: false });
      state.told = true;
      return refuse('user_limit');
    }
    // After the limit of the user, or one oversized request would use up the alarm of the day
    if (total + maxCost > perDay) {
      tellOnce('limit', { type: 'ai_spend_limit', total, perDay, alarm: true });
      return refuse('day_limit');
    }
    if (open.size >= maxKeys || (!users.has(name) && users.size >= maxKeys)) {
      tellOnce('full', { type: 'table_full', table: 'ai spend', alarm: true });
      return refuse('table_full');
    }
    users.set(name, state);
    add(state, maxCost);
    nextId += 1;
    open.set(nextId, { state, maxCost });
    return { ok: true, reason: 'ok', id: nextId };
  }

  /** Works once per id. After midnight there is nothing left to settle: the call stays in yesterday's budget. */
  function settle({ id, cost }) {
    startDay();
    const entry = open.get(id);
    if (!entry) return { ok: false, reason: 'unknown_or_past' };
    if (!Number.isSafeInteger(cost) || cost < 0) return { ok: false, reason: 'bad_cost' }; // it goes on counting in full
    open.delete(id);
    add(entry.state, cost - entry.maxCost);
    if (cost > entry.maxCost) tellOnce('above', { type: 'ai_cost_above_reserve', cost, maxCost: entry.maxCost, alarm: true });
    return { ok: true, reason: 'ok' };
  }

  return { reserve, settle };
}

module.exports = { createAgentGate, createSpendGuard };
