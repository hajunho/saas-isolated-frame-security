'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const { createAuditChain, verifyAuditChain } = require('./auditChain');

const key = crypto.randomBytes(32);
const entry = (i, extra = {}) => ({ actor: 'staff-7', action: 'customer.read', source: '192.0.2.1', subject: `user-${i}`, result: 'denied', ...extra });

function log(n, options = {}, extra = {}) {
  const lines = [];
  const chain = createAuditChain({ key, write: (l) => { lines.push(l.trimEnd()); }, nowFn: () => 1_800_000_000, ...options });
  for (let i = chain.head().seq + 1; lines.length < n; i += 1) chain.record(entry(i, extra));
  return { lines, chain };
}
const check = (lines, options = {}) => { const { ok, reason, seq } = verifyAuditChain(lines, { key, ...options }); return ok ? 'ok' : [reason, seq]; };

test('an untouched log verifies, also as one text and with anchors', () => {
  const { lines, chain } = log(5);
  const head = chain.head();
  assert.deepEqual(verifyAuditChain(lines, { key }), { ok: true, reason: 'ok', ...head, anchored: false });
  assert.deepEqual(verifyAuditChain(`${lines.join('\n')}\n`, { key, anchors: [head] }), { ok: true, reason: 'ok', ...head, anchored: true });
  assert.equal(check(lines.join('\r\n'), { anchors: [head] }), 'ok'); // copied through a Windows editor
  assert.deepEqual(Object.keys(JSON.parse(lines[0])).sort(), ['action', 'actor', 'at', 'mac', 'prev', 'result', 'seq', 'source', 'subject']);
});

test('finds a changed, removed, moved, repeated or unreadable line', () => {
  const { lines } = log(5);
  for (const [from, to] of [['user-3', 'user-9'], ['staff-7', 'staff-8'], ['customer.read', 'customer.list'], ['192.0.2.1', '192.0.2.2'], ['denied', 'ok'], ['2027-01-15', '2027-01-16']]) {
    assert.ok(lines[2].includes(from), from);
    assert.deepEqual(check(lines.with(2, lines[2].replace(from, to))), ['line_changed', 3], from);
  }
  assert.deepEqual(check(lines.toSpliced(2, 1)), ['line_missing_or_moved', 3]);
  assert.deepEqual(check([lines[0], lines[2], lines[1], lines[3], lines[4]]), ['line_missing_or_moved', 2]);
  assert.deepEqual(check([lines[0], lines[0]]), ['line_missing_or_moved', 2]);
  assert.deepEqual(check(lines.with(1, '{broken')), ['unreadable_line', 2]);
  assert.deepEqual(check(lines.with(1, 'null')), ['line_missing_or_moved', 2]);
  assert.deepEqual(check(lines.slice(1)), ['line_missing_or_moved', 1]);
});

test('finds additions that the code does not cover', () => {
  const { lines } = log(3);
  const line = lines[1];
  for (const bad of [line.replace(/}$/, ',"note":"test account"}'), line.replace('{', '{"actor":"staff-9",'), line.replace('staff', '\\u0073taff'),
    ` ${line}`, line.replace(/"mac":"[^"]+"/, `"mac":"${'é'.repeat(43)}"`), line.replace(/,"mac":"[^"]+"/, '')]) {
    assert.deepEqual(check(lines.with(1, bad)), ['line_changed', 2], bad);
  }
});

test('a line with the same number from another log does not fit', () => {
  const a = log(3);
  const b = log(3, {}, { actor: 'staff-8' });
  assert.deepEqual(check([a.lines[0], b.lines[1], b.lines[2]]), ['line_missing_or_moved', 2]);
});

test('only an anchor kept elsewhere shows a shortened or completely rewritten log', () => {
  const { lines, chain } = log(5);
  const anchor = chain.head();
  const shortened = lines.slice(0, 3);
  assert.equal(verifyAuditChain(shortened, { key }).ok, true); // this is why you need anchors
  assert.equal(verifyAuditChain('', { key }).anchored, false);
  assert.deepEqual(check(shortened, { anchors: [anchor] }), ['end_is_missing', 4]);
  assert.deepEqual(check('', { anchors: [anchor] }), ['end_is_missing', 1]);
  const forged = log(5, {}, { actor: 'nobody' });
  assert.equal(check(forged.lines), 'ok');
  assert.deepEqual(check(forged.lines, { anchors: [anchor] }), ['log_was_rewritten', 1]);
});

test('names the first entry that is not proven any more', () => {
  const first = log(5);
  const rest = { resumeFrom: first.chain.head() };
  const real = log(95, rest);
  const forged = [...first.lines, ...log(95, rest, { actor: 'nobody' }).lines];
  assert.deepEqual(check(forged, { anchors: [first.chain.head(), real.chain.head()] }), ['log_was_rewritten', 6]);
});

test('a bad or a second anchor cannot hide the real one', () => {
  const { lines, chain } = log(5);
  const anchor = chain.head();
  const forged = log(5, {}, { actor: 'nobody' });
  for (const anchors of [[anchor, forged.chain.head()], [forged.chain.head(), anchor]]) assert.deepEqual(check(forged.lines, { anchors }), ['log_was_rewritten', 5]);
  for (const bad of [{}, { seq: '5', mac: anchor.mac }, { seq: 5 }, { seq: 5, mac: 'x' }, null, { seq: NaN, mac: anchor.mac }]) {
    assert.throws(() => check(lines.slice(0, 3), { anchors: [anchor, bad] }), /anchor/i);
  }
});

test('continues in a new file and notices when the join does not fit', () => {
  const first = log(3);
  const resumeFrom = first.chain.head();
  const second = log(2, { resumeFrom });
  assert.equal(verifyAuditChain(second.lines, { key, resumeFrom }).seq, 5);
  assert.notEqual(check(second.lines), 'ok');
  assert.equal(check([...first.lines, ...second.lines]), 'ok');
  for (const bad of [{}, { ok: false, reason: 'line_changed', seq: 3 }, { seq: '3', mac: resumeFrom.mac }, { seq: -1, mac: resumeFrom.mac }, null]) {
    assert.throws(() => createAuditChain({ key, write: () => {}, resumeFrom: bad }), /resumeFrom/);
  }
});

test('does not move on when a line could not be stored, and refuses incomplete entries', () => {
  let full = true;
  const lines = [];
  const chain = createAuditChain({ key, write: (l) => { if (full) throw new Error('disk full'); lines.push(l); } });
  assert.throws(() => chain.record(entry(1)), /disk full/);
  assert.equal(chain.head().seq, 0);
  full = false;
  chain.record(entry(1));
  assert.equal(check(lines.map((l) => l.trimEnd())), 'ok');
  for (const bad of [{ subject: '' }, { source: undefined }, { actor: 7 }, { result: 'x'.repeat(513) }]) assert.throws(() => chain.record(entry(2, bad)), new RegExp(Object.keys(bad)[0]));
  assert.throws(() => createAuditChain({ key: 'short', write: () => {} }), /32 bytes/);
  assert.throws(() => createAuditChain({ key }), /write is required/);
});

test('an asynchronous write is refused, because its error would come after the action', () => {
  const chain = createAuditChain({ key, write: async () => { throw new Error('no such folder'); } });
  assert.throws(() => chain.record(entry(1)), /synchronous/);
  assert.equal(chain.head().seq, 0);
});

test('text with line breaks cannot fake another entry', () => {
  const lines = [];
  const chain = createAuditChain({ key, write: (l) => { lines.push(l); } });
  chain.record(entry(1, { subject: 'user-1"}\n{"seq":2' }));
  const text = lines.join('');
  assert.equal(text.split('\n').length, 2);
  assert.equal(check(text), 'ok');
});
