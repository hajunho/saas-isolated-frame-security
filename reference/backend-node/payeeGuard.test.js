'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { newPayee, createPayeeGuard, similarDomain, createPayoutPace } = require('./payeeGuard');

const DAY = 86400;
const PHONE = '02-555-0100';
const OLD = 'EXAMPLEBANK 110-222-333444';
const NEW = 'OTHERBANK 987-65-4321098';

function setup(options = {}) {
  const clock = { now: 1_800_000_000 };
  const events = [];
  const guard = createPayeeGuard({
    firstPaymentMax: 1_000_000,
    canConfirm: (who) => who !== 'trainee',
    nowFn: () => clock.now,
    onEvent: (e) => { events.push(e); },
    ...options,
  });
  const known = freeze({ ...newPayee('supplier-7'), account: OLD, phone: PHONE });
  const ask = (record, named = { account: NEW }) => must(guard.propose(record, { requestedBy: 'kim', via: 'email', ...named }));
  const call = (record, named = { account: NEW }) => must(guard.confirm(record, { confirmedBy: 'lee', calledNumber: PHONE, ...named }));
  return { clock, events, guard, known, ask, call };
}

function freeze(value) { // a step that changes the record it was given throws in strict mode
  if (value && typeof value === 'object') Object.values(Object.freeze(value)).forEach(freeze);
  return value;
}

/** What the database gives back: JSON and nothing else. */
function must(step) {
  assert.equal(step.reason, 'ok');
  return freeze(JSON.parse(JSON.stringify(step.record)));
}

test('a changed account is paid only after the call and the waiting time', () => {
  const { clock, guard, known, ask, call } = setup();
  const pay = (record, account) => { const { ok, reason, waitUntil } = guard.mayPay(record, { account, amount: 500_000 }); return [ok, reason, waitUntil]; };
  assert.deepEqual(pay(known, OLD), [true, 'ok', null]);
  assert.deepEqual(pay(known, NEW), [false, 'account_not_on_file', null]);
  const asked = ask(known);
  assert.deepEqual(pay(asked, NEW), [false, 'not_confirmed', null]);
  assert.deepEqual(pay(asked, OLD), [false, 'change_waiting', null]);
  const confirmed = call(asked);
  const until = clock.now + 3 * DAY;
  clock.now = until - 1;
  assert.deepEqual(pay(confirmed, NEW), [false, 'on_hold', until]);
  assert.deepEqual(pay(confirmed, OLD), [false, 'change_waiting', null]);
  clock.now = until;
  assert.deepEqual(pay(confirmed, NEW), [true, 'ok', null]);
  assert.deepEqual(pay(confirmed, OLD), [false, 'account_not_on_file', null]);
  clock.now -= 10 * DAY; // a clock that jumps back only makes it wait longer
  assert.deepEqual(pay(confirmed, NEW), [false, 'on_hold', until]);
});

test('only the number that was on file before counts, never the one from the message', () => {
  const { events, guard, known, ask } = setup();
  const asked = ask(known);
  const dial = (calledNumber) => guard.confirm(asked, { account: NEW, confirmedBy: 'lee', calledNumber }).reason;
  for (const wrong of ['010-0000-9999', '', null, undefined, 25550100, [PHONE], {}, '02-555-010']) assert.equal(dial(wrong), 'not_the_number_on_file', String(wrong));
  assert.ok(events.slice(1).every((e) => e.alarm && e.type === 'wrong_number_called' && e.tell === PHONE.replaceAll('-', '')));
  for (const same of [PHONE, '025550100', '+82 2-555-0100', '+82 (0)2 555 0100', '０２－５５５－０１００']) assert.equal(dial(same), 'ok', same);
});

test('a new phone number cannot confirm anything before it is confirmed and old enough', () => {
  const { clock, events, guard, known, ask, call } = setup();
  const phone = '010-0000-9999';
  const askedPhone = ask(known, { phone });
  const byNew = (record, named) => guard.confirm(record, { confirmedBy: 'lee', calledNumber: phone, ...named }).reason;
  assert.equal(byNew(askedPhone, { phone }), 'not_the_number_on_file');
  assert.equal(byNew(ask(askedPhone), { account: NEW }), 'not_the_number_on_file');
  const confirmedPhone = call(askedPhone, { phone });
  const both = ask(confirmedPhone);
  assert.equal(byNew(both, { account: NEW }), 'not_the_number_on_file');
  assert.ok(events.every((e) => e.tell === '025550100'), 'the old contact is told');
  clock.now += 3 * DAY;
  // The account was asked for while the number was new, so neither number will do: cancel and ask again
  assert.equal(byNew(both, { account: NEW }), 'not_the_number_on_file');
  assert.equal(guard.confirm(both, { account: NEW, confirmedBy: 'lee', calledNumber: PHONE }).reason, 'not_the_number_on_file');
  const again = ask(must(guard.cancel(both, { account: NEW, cancelledBy: 'kim' })));
  assert.equal(byNew(again, { account: NEW }), 'ok');
});

test('the one who entered it cannot confirm it, whatever the spelling, nor can people without the right', () => {
  const { guard, known, ask } = setup();
  const asked = ask(known);
  const by = (confirmedBy, g = guard) => g.confirm(asked, { account: NEW, calledNumber: PHONE, confirmedBy }).reason;
  for (const who of ['kim', ' KIM ', 'ｋｉｍ', '', null, undefined, { id: 'lee' }, NaN, 'x'.repeat(400)]) assert.equal(by(who), 'needs_another_person', String(who));
  assert.equal(by('trainee'), 'may_not_confirm');
  for (const canConfirm of [async () => true, () => 1, () => 'yes', () => undefined]) assert.equal(by('lee', setup({ canConfirm }).guard), 'may_not_confirm');
});

test('confirming other digits, twice, or nothing at all', () => {
  const { clock, events, guard, known, ask, call } = setup();
  const confirm = (record, account = NEW) => guard.confirm(record, { account, confirmedBy: 'lee', calledNumber: PHONE }).reason;
  const asked = ask(known);
  for (const other of [`${NEW}1`, OLD, null, {}]) assert.equal(confirm(asked, other), 'not_what_was_requested');
  assert.equal(events.at(-1).alarm, true);
  assert.equal(confirm(asked, 'otherbank ９８７654321098'), 'ok'); // the same account in another spelling
  const confirmed = call(asked);
  clock.now += DAY;
  assert.equal(confirm(confirmed), 'already_confirmed');
  assert.equal(confirm(known), 'nothing_to_confirm');
  assert.equal(guard.propose(confirmed, { account: 'THIRDBANK 555555', requestedBy: 'kim', via: 'email' }).reason, 'change_waiting');
  assert.equal(guard.propose(known, { account: OLD, requestedBy: 'kim', via: 'email' }).reason, 'already_on_file');
});

test('"that was not us": the partner can stop a confirmed change during the waiting time', () => {
  const { clock, events, guard, known, ask, call } = setup();
  const confirmed = call(ask(known));
  assert.throws(() => guard.cancel(confirmed, { account: NEW }), /cancelledBy/);
  assert.equal(guard.cancel(confirmed, { account: OLD, cancelledBy: 'kim' }).reason, 'not_what_was_requested');
  const back = must(guard.cancel(confirmed, { account: NEW, cancelledBy: 'kim' }));
  assert.equal(events.at(-1).type, 'change_cancelled');
  clock.now += 30 * DAY;
  assert.equal(guard.mayPay(back, { account: NEW, amount: 1 }).reason, 'account_not_on_file');
  assert.equal(guard.mayPay(back, { account: OLD, amount: 9_000_000 }).ok, true);
  assert.equal(guard.cancel(confirmed, { account: NEW, cancelledBy: 'kim' }).reason, 'nothing_waiting'); // too late
});

test('a new partner: first the phone number, then the account, then small payments', () => {
  const { clock, events, guard, ask, call } = setup();
  const empty = freeze(newPayee('supplier-8'));
  const first = { account: OLD, requestedBy: 'kim', via: 'email' };
  assert.equal(guard.propose(empty, first).reason, 'no_phone_on_file');
  const phoneAsked = ask(empty, { phone: PHONE });
  assert.equal(guard.propose(phoneAsked, first).reason, 'no_phone_on_file');
  let record = call(ask(call(phoneAsked, { phone: PHONE }), { account: OLD }), { account: OLD });
  clock.now += 3 * DAY;
  const pay = (amount) => { const step = guard.mayPay(record, { account: OLD, amount }); if (step.ok) record = must(step); return [step.reason, step.waitUntil]; };
  assert.deepEqual(pay(1_000_001), ['first_payment_too_large', null]);
  assert.deepEqual(pay(1), ['ok', null]);
  const until = clock.now + 3 * DAY;
  assert.deepEqual(pay(1_000_000), ['first_payment_too_large', until]); // one unit first does not open the door
  clock.now += DAY;
  assert.deepEqual(pay(999_999), ['ok', null]); // and does not make the time longer
  assert.deepEqual(pay(1), ['first_payment_too_large', until]); // nor do many small ones
  clock.now = until;
  assert.deepEqual(pay(50_000_000), ['ok', null]);
  assert.equal(events.filter((e) => e.type === 'first_payment').length, 1);
});

test('the first number of a partner who already has an account waits too', () => {
  const { clock, guard, known, ask, call } = setup();
  const phone = '010-0000-9999'; // from the same message as the new account
  const record = call(ask({ ...known, phone: null }, { phone }), { phone, calledNumber: phone });
  const named = { account: NEW, requestedBy: 'kim', via: 'email' };
  assert.equal(guard.propose(record, named).reason, 'no_phone_on_file');
  assert.equal(guard.mayPay(record, { account: OLD, amount: 9_000_000 }).ok, true);
  clock.now += 3 * DAY;
  assert.equal(guard.propose(record, named).reason, 'ok');
});

test('a new phone number leaves the payments alone, and a clock that jumps back shortens no waiting time', () => {
  const { clock, guard, known, ask, call } = setup();
  const phone = '010-0000-9999';
  const waiting = call(ask(known, { phone }), { phone });
  const begun = call(ask({ ...known, account: null, trial: { since: clock.now + 2 * DAY, total: 900_000 } }, { phone }), { phone });
  const asked = ask(known);
  const askedAt = clock.now;
  clock.now -= 30 * DAY;
  assert.equal(call(asked).changes.account.from, askedAt + 3 * DAY);
  clock.now = askedAt + 3 * DAY;
  assert.equal(guard.mayPay(waiting, { account: OLD, amount: 9_000_000 }).ok, true);
  assert.equal(guard.mayPay({ ...begun, account: OLD }, { account: OLD, amount: 100_001 }).reason, 'first_payment_too_large');
  const empty = call(ask(newPayee('supplier-8'), { phone: PHONE }), { phone: PHONE });
  assert.equal(call(ask(empty, { phone }), { phone }).changes.phone.from, clock.now + 3 * DAY); // also without an account
});

test('an account as people write it is readable, and hidden characters are not', () => {
  const { guard, known, ask } = setup();
  for (const account of ['예시은행 110-222-333 (주)예시상사', '예시은행: 110\u2212222\u2212333, (주)예시상사', '예시은행_110·222·333 [주] 예시상사']) {
    assert.equal(guard.mayPay({ ...known, account }, { account: '예시은행 110222333 주예시상사', amount: 1 }).reason, 'ok', account);
  }
  for (const account of ['EXAMPLEBANK 110\u202e222', 'EXAMPLEBANK 110\u200b222', 'EXAMPLEBANK 110+222']) assert.equal(guard.propose(known, { account, requestedBy: 'kim', via: 'email' }).reason, 'not_readable');
  assert.equal(guard.confirm(ask(known), { account: NEW, confirmedBy: 'lee', calledNumber: '02\u2212555\u22120100' }).reason, 'ok');
});

test('an unreadable record or amount means no payment', () => {
  const { guard, known, ask } = setup();
  const asked = ask(known);
  const change = (values) => ({ ...asked, changes: { ...asked.changes, account: { ...asked.changes.account, ...values } } });
  const broken = [
    null, undefined, '', JSON.stringify(known), [], {}, { ...known, payee: '' }, { ...known, rev: undefined }, { ...known, changes: undefined }, { ...known, changes: {} },
    { ...known, account: 5 }, { ...known, trial: undefined }, { ...known, trial: {} }, { ...known, trial: { since: NaN, total: 0 } }, { ...known, trial: { since: null, total: -5 } },
    change({ from: undefined }), change({ from: '0' }), change({ from: NaN }), change({ requestedBy: '' }), change({ call: null }), change({ value: 'x' }), change({ askedAt: null }),
    change({ from: 5 }), change({ from: 5, confirmedBy: 'KIM' }), // a waiting time that nobody else has started
  ];
  for (const record of broken) {
    assert.equal(guard.mayPay(record, { account: OLD, amount: 1 }).reason, 'unknown_payee', JSON.stringify(record));
    assert.equal(guard.confirm(record, { account: NEW, confirmedBy: 'lee', calledNumber: PHONE }).reason, 'unknown_payee');
    assert.equal(guard.propose(record, { account: NEW, requestedBy: 'kim', via: 'email' }).reason, 'unknown_payee');
  }
  for (const amount of [0, -1, 1.5, NaN, Infinity, '100', null, undefined, 2 ** 53, 5n]) assert.equal(guard.mayPay(known, { account: OLD, amount }).reason, 'bad_amount', String(amount));
  for (const account of ['', null, undefined, {}, 110222333444, 'x'.repeat(1e6)]) assert.equal(guard.mayPay(known, { account, amount: 1 }).reason, 'account_not_on_file');
});

test('events show four digits of an account, and a failed record stops the step', () => {
  const { clock, events, guard, known, ask, call } = setup();
  const confirmed = call(ask(known));
  guard.mayPay(known, { account: 'EVILBANK 1234567890', amount: 1 });
  clock.now += 3 * DAY;
  guard.mayPay(confirmed, { account: NEW, amount: 1 });
  assert.deepEqual(events.map((e) => [e.type, e.ending]), [['change_requested', '1098'], ['change_confirmed', '1098'], ['account_not_on_file', '7890'], ['first_payment', '1098']]);
  const text = JSON.stringify(events);
  for (const full of ['9876543', '987-65', '110222', '110-222', '123456']) assert.ok(!text.includes(full), full);

  const deaf = setup({ onEvent: () => { throw new Error('disk full'); } });
  assert.throws(() => deaf.ask(deaf.known), /disk full/);
  const late = setup({ onEvent: async () => {} });
  assert.throws(() => late.ask(late.known), /synchronous/);
});

test('every step raises rev, so that the database can refuse the second of two parallel steps', () => {
  const { guard, known, ask, call } = setup();
  const asked = ask(known);
  const steps = [known, asked, call(asked), must(guard.cancel(asked, { account: NEW, cancelledBy: 'kim' }))];
  assert.deepEqual(steps.map((r) => r.rev), [0, 1, 2, 2]);
  assert.equal(guard.mayPay(known, { account: OLD, amount: 1 }).record.rev, 1);
  const refused = guard.mayPay(asked, { account: NEW, amount: 1 });
  assert.equal(refused.record, asked); // unchanged
});

test('a wrong setting or a wrong call is an error', () => {
  for (const bad of [{ holdSec: 0 }, { holdSec: NaN }, { firstPaymentMax: undefined }, { firstPaymentMax: 1.5 }, { canConfirm: undefined }, { onEvent: undefined }, { nowFn: Date.now }]) assert.throws(() => setup(bad), undefined, JSON.stringify(bad));
  const { clock, guard, known } = setup();
  const ask = { account: NEW, requestedBy: 'kim', via: 'email' };
  for (const bad of [{ requestedBy: undefined }, { requestedBy: { id: 'kim' } }, { via: undefined }, { via: null }, { via: ['email'] }, { via: `new account ${NEW}` }, { phone: PHONE }, { account: undefined }]) assert.throws(() => guard.propose(known, { ...ask, ...bad }), TypeError);
  for (const payee of [undefined, '', {}]) assert.throws(() => newPayee(payee), /payee/);
  clock.now = NaN;
  assert.throws(() => guard.mayPay(known, { account: OLD, amount: 1 }), /time/);
});

const PARTNERS = ['example.com', 'shop-partner.co.kr', 'abc.com'];

test('the real domain and its subdomains raise no warning', () => {
  for (const fine of ['example.com', 'EXAMPLE.com', 'mail.example.com', 'a.b.example.com.', 'ｅｘａｍｐｌｅ.com', 'shop-partner.co.kr', 'mail.abc.com']) assert.equal(similarDomain(fine, PARTNERS), null, fine);
  assert.equal(similarDomain('example.com', ['mail.example.com']), null);
});

test('domains that look like a partner are noticed', () => {
  const cases = {
    letters_look_alike: ['examp1e.com', 'exampie.com', 'exarnple.com', 'ex-ample.com', 'mail.examp1e.com', 'examp1e.net', 'sh0p-partner.co.kr', 'shoppartner.co.kr', 'a-bc.com'],
    letters_changed: ['exampel.com', 'exmple.com', 'exammple.com', 'examqle.com', 'exomqle.com', 'examples.com', 'shop-partnar.co.kr'],
    same_name_other_ending: ['example.co', 'example.cm', 'example.com.co', 'example.co.kr', 'shop-partner.com', 'shop-partner.kr', 'abc.co'],
    name_inside_other_domain: ['example.com.evil.net', 'example.evil.net', 'example-pay.com', 'notexample.com', 'secure-examp1e.com', 'examplebilling.com', 'abc.com.evil.net', 'shop.partner.co.kr'],
    other_alphabet: ['ex\u0430mple.com', 'xn--exmple-4nf.com', '\u0435\u0445\u0430\u043c\u0440\u04cf\u0435.com', 'ex\u00e4mple.com', 'ex\u0430mple-pay.com', '\u0430bc.com', 'exam\u03c1le.com'],
  };
  for (const [why, domains] of Object.entries(cases)) for (const domain of domains) assert.equal(similarDomain(domain, PARTNERS)?.why, why, domain);
  assert.deepEqual(similarDomain('vvidget.com', ['widget.com']), { looksLike: 'widget.com', why: 'letters_look_alike' });
  assert.equal(similarDomain('hlelo.com', ['hello.com']).why, 'letters_changed');
  assert.equal(similarDomain('hello-pay.com', ['hello.com']).why, 'name_inside_other_domain');
  assert.equal(similarDomain('예시샹점.한국', ['예시상점.한국']).why, 'letters_changed');
  assert.equal(similarDomain('예시상점.한국'.normalize('NFD'), ['예시상점.한국']), null);
  assert.equal(similarDomain('evil.pages.example', ['partner.pages.example']).why, 'other_part_of_shared_domain');
  for (const known of ['partner.seoul.kr', 'partner.ai.kr', 'partner.kro.kr']) assert.equal(similarDomain('partner.kr', [known]).why, 'same_name_other_ending', known);
  assert.equal(similarDomain('born.net', ['born.com']).why, 'same_name_other_ending'); // r and n are two letters, although rn looks like m
  assert.equal(similarDomain('modernpay.com', ['modern.com']).why, 'name_inside_other_domain');
  for (const near of ['leern.com', 'laern.com', 'learm.com']) assert.equal(similarDomain(near, ['learn.com'])?.why, 'letters_changed', near);
  assert.equal(similarDomain('leam.com', ['learn.com']).why, 'letters_look_alike');
  // Everybody can have a name below kro.kr
  assert.equal(similarDomain('partnar.kro.kr', ['partner.co.kr']).why, 'letters_changed');
  for (const other of ['partner.co.kr', 'partner.o-r.kr']) assert.equal(similarDomain(other, ['partner.kro.kr']).why, 'same_name_other_ending', other);
  for (const [other, known] of [['hana2.kro.kr', 'hana.kro.kr'], ['abd.kro.kr', 'abc.kro.kr'], ['evil.o-r.kr', 'partner.o-r.kr'], ['evil.kro.kr', 'mail.partner.kro.kr']]) assert.equal(similarDomain(other, [known])?.why, 'other_part_of_shared_domain', other);
  assert.equal(similarDomain('mail.partner.kro.kr', ['partner.kro.kr']), null);
  // learn is compared as leam. That must not turn every company with four letters into a neighbour.
  for (const [other, known] of [['team.com', 'learn.com'], ['lead.com', 'learn.com'], ['step.com', 'stern.com'], ['temu.com', 'terna.com'], ['bump.com', 'burnt.com']]) assert.equal(similarDomain(other, [known]), null, other);
});

test('other companies raise no warning, above all with short names', () => {
  for (const other of ['abd.com', 'abcd.com', 'xbc.com', 'abc-mart.com', 'abc.de', 'sample.org', 'simple.net', 'partner.co.kr', 'shop.co.kr', 'other.co.kr', '한글회사.kr']) assert.equal(similarDomain(other, PARTNERS), null, other);
  assert.equal(similarDomain('hama.com', ['hana.com']), null);
  assert.equal(similarDomain('haver.de', ['naver.com']), null);
  assert.equal(similarDomain('other-school.hs.kr', ['example-school.hs.kr']), null);
  assert.equal(similarDomain('other-company.seoul.kr', ['partner.seoul.kr']), null);
});

test('what is not a domain is not fine, and an empty list is an error', () => {
  for (const odd of ['', ' ', null, undefined, {}, ['example.com'], 5, 'example', 'example.com/evil', 'example.com?x', 'example.com#', 'pay@example.com', 'exam\u200bple.com', 'exam\ufe0fple.com', 'exam\u034fple.com', 'exam\u3164ple.com', 'example..com', '.example.com', 'xn--a.com', 'pay.xn--zzzzzz.com', 'XN--A.com', '203.0.113.5', '%65xample.com', 'example.com\n', `${'a'.repeat(300)}.com`]) {
    if (odd === 'example.com\n') assert.equal(similarDomain(odd, PARTNERS), null); // spaces around it come from copying
    else assert.deepEqual(similarDomain(odd, PARTNERS), { looksLike: null, why: 'unreadable' }, String(odd));
  }
  for (const list of [undefined, [], 'example.com', ['example.com', null], ['example'], ['example.com', 'co.kr'], ['example.com', 'seoul.kr'], ['example.com', 'kro.kr']]) assert.throws(() => similarDomain('example.com', list));
});

function pace(options = {}) {
  const clock = { now: 1_800_000_000 };
  const stops = [];
  const brake = createPayoutPace({
    windowSec: 3600, perAccount: { count: 3, total: 1000 }, overall: { count: 10, total: 2500, newRecipients: 2 },
    nowFn: () => clock.now, onStop: (e) => { stops.push(e); }, ...options,
  });
  const take = (account, amount = 1, newRecipient = false) => brake.take({ account, amount, newRecipient }).reason;
  return { clock, stops, brake, take };
}

test('one account over its limit stops alone, once told, until a person resumes it', () => {
  const { clock, stops, brake, take } = pace();
  assert.deepEqual([take('a', 600), take('a', 400), take('a', 1), take('a', 1)], ['ok', 'ok', 'account_stopped', 'account_stopped']);
  assert.deepEqual(stops, [{ type: 'payouts_stopped', account: 'a', limit: 'total' }]);
  assert.equal(take('b', 1000), 'ok');
  clock.now += 30 * DAY;
  assert.equal(take('a'), 'account_stopped'); // time alone does not end it
  brake.resume();
  assert.equal(take('a'), 'account_stopped'); // nor does the other switch
  brake.resumeAccount('a');
  assert.deepEqual([take('a'), take('a'), take('a'), take('a')], ['ok', 'ok', 'ok', 'account_stopped']);
  assert.equal(stops.at(-1).limit, 'count');
  brake.resumeAccount('a');
  assert.equal(take('a', 1000), 'ok'); // full limits again
});

test('another spelling of an account gets no limits of its own', () => {
  const { stops, brake, take } = pace();
  assert.equal(take('Acct-1', 1000), 'ok');
  assert.equal(take(' acct-1'), 'account_stopped');
  for (const same of ['ACCT-1', 'ａｃｃｔ-1']) assert.equal(take(same), 'account_stopped');
  assert.equal(stops.length, 1);
  brake.resumeAccount('ACCT-1');
  assert.equal(take('acct-1'), 'ok');
  assert.throws(() => take('x'.repeat(1000)), /account/); // long ids would fill the memory
});

test('many accounts together stop everything', () => {
  const { clock, stops, brake, take } = pace();
  assert.deepEqual([take('a', 1000), take('b', 1000), take('c', 501), take('d', 1)], ['ok', 'ok', 'stopped', 'stopped']);
  assert.deepEqual(stops, [{ type: 'payouts_stopped', account: null, limit: 'total' }]);
  clock.now += 30 * DAY;
  assert.equal(take('d'), 'stopped');
  brake.resume();
  assert.equal(take('d', 1000), 'ok');

  const many = pace();
  for (let i = 0; i < 10; i += 1) assert.equal(many.take(`n${i}`), 'ok');
  assert.equal(many.take('n10'), 'stopped');
  many.brake.resume();
  assert.equal(many.take('n10'), 'ok'); // full limits at once, in the same window
  const fresh = pace();
  assert.equal(fresh.brake.take({ account: 'a', amount: 1 }).ok, true); // not said means new
  assert.equal(fresh.brake.take({ account: 'b', amount: 1, newRecipient: 'false' }).ok, true);
  assert.equal(fresh.take('c'), 'ok');
  assert.equal(fresh.take('d', 1, true), 'stopped');
  assert.equal(fresh.stops[0].limit, 'newRecipients');
});

test('a slow payout in parallel cannot pass the limit, and a new window starts again', async () => {
  const { clock, brake, take } = pace();
  const payOut = async () => { const place = brake.take({ account: 'a', amount: 300, newRecipient: false }); await null; return place.ok; };
  assert.equal((await Promise.all(Array.from({ length: 20 }, payOut))).filter(Boolean).length, 3);
  const quietDay = pace();
  for (let hour = 0; hour < 5; hour += 1) { assert.equal(quietDay.take('a', 1000), 'ok'); quietDay.clock.now += 3601; }
  clock.now -= 30 * DAY;
  assert.equal(take('a'), 'account_stopped');
});

test('a huge amount stops the account that asked for it, not everybody; odd amounts take no place', () => {
  const { stops, take } = pace();
  for (const amount of [0, -5, 1.5, NaN, Infinity, '5', null, 2 ** 53, 5n]) assert.equal(take('a', amount), 'bad_amount', String(amount));
  assert.equal(stops.length, 0);
  assert.equal(take('a', Number.MAX_SAFE_INTEGER), 'account_stopped');
  assert.equal(take('b', 1000), 'ok');
});

test('a full table stops everything, and a person can stop by hand, for example after a restart', () => {
  const small = pace({ maxKeys: 2 });
  assert.deepEqual([small.take('a'), small.take('b'), small.take('c'), small.take('a')], ['ok', 'ok', 'stopped', 'stopped']);
  assert.equal(small.stops[0].limit, 'table_full');
  small.brake.resume();
  assert.equal(small.take('d'), 'ok'); // not stopped again by the table that is still full
  const names = pace({ maxKeys: 1 });
  names.brake.stopAccount('a');
  names.brake.stopAccount('b');
  assert.equal(names.take('c'), 'stopped');
  const { stops, brake, take } = pace();
  brake.stopAccount('a');
  brake.stopAccount('a');
  assert.deepEqual([take('a'), take('b')], ['account_stopped', 'ok']);
  brake.stop();
  brake.stop();
  assert.equal(take('b'), 'stopped');
  assert.equal(stops.length, 2);
});

test('a failed alert does not open the brake, and wrong settings are errors', async (t) => {
  t.mock.method(console, 'error', () => {});
  for (const onStop of [() => { throw new Error('mail down'); }, async () => { throw new Error('mail down'); }]) {
    const { take } = pace({ onStop });
    assert.equal(take('a', 2000), 'account_stopped');
    assert.equal(take('a'), 'account_stopped');
  }
  await null;
  const overall = { count: 10, total: 2500, newRecipients: 2 };
  for (const bad of [
    { onStop: undefined }, { windowSec: NaN }, { perAccount: undefined }, { perAccount: { count: 3 } }, { perAccount: { count: 3, total: NaN } }, { perAccount: { count: 3, total: 9999 } }, { perAccount: { count: 11, total: 1000 } },
    { overall: { ...overall, newRecipients: undefined } }, { overall: { ...overall, total: '2500' } }, { maxKeys: 0 }, { nowFn: Date.now },
  ]) assert.throws(() => pace(bad), undefined, JSON.stringify(bad));
  const { clock, brake, take } = pace();
  for (const account of [undefined, null, '', {}]) assert.throws(() => take(account), /account/);
  assert.throws(() => brake.resumeAccount(undefined), /account/);
  clock.now = NaN;
  assert.throws(() => take('a'), /time/);
});
