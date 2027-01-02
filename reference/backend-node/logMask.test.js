'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { mask, maskText } = require('./logMask');

// Test numbers of the card companies and invented values, put together so that no secret scanner reports this file
const CARD = ['4111', '1111', '1111', '1111'];
const AMEX = `3782${'822463'}10005`;
const DINERS = `3056${'930902'}5904`;
const RRN = `900101-${'1234567'}`;
const JWT = `eyJ${'hbGciOiJIUzI1NiJ9'}.${'eyJzdWIiOiI3In0'}.${'c2lnbmF0dXJl'}`;

test('card numbers go, in every usual spelling, also as a number', () => {
  for (const text of [CARD.join(''), CARD.join(' '), CARD.join('-'), AMEX, DINERS, CARD.join('').replace(/\d/g, (d) => String.fromCharCode(0xff10 + Number(d)))]) {
    const out = maskText(`card ${text} refused`);
    assert.match(out, /^card \[card \.\.\.\d{4}\] refused$/, text);
  }
  assert.equal(mask({ no: Number(CARD.join('')) }).no, '[card ...1111]');
  assert.equal(mask([BigInt(CARD.join(''))])[0], '[card ...1111]');
});

test('other long numbers stay readable', () => {
  for (const text of ['order 2027010212345678', 'sum 1234567890123', 'id 4111111111111112', '0000000000000000', 'at 1800000000000', '3.1415926535897932', 'tel 010-1234-5678']) {
    assert.equal(maskText(text), text);
  }
  assert.deepEqual(mask({ at: 1_800_000_000_000, price: 15000 }), { at: 1_800_000_000_000, price: 15000 });
});

test('a value goes when its name says what it is', () => {
  const body = {
    password: 'pw-1', newPassword: 'x', user_pw: 'keep?', pw: 'x', 'Card-Number': '1', cvc: 123, CVV2: '123', pin: 1234, otp: '123456', Authorization: 'x', 'set-cookie': ['a=1'],
    access_token: 'x', clientSecret: { a: 1 }, 'x-api-key': 'x', 비밀번호: 'x', 주민등록번호: 'x', 카드번호: 'x', door_code: '1234#', entranceCode: 'x', '공동현관 출입번호': 'x',
    checkInDoorCode: 'x', doorLockPin: 'x', '공동현관 번호': 'x', '도어락 코드': 'x', 출입방법: 'x', deliveryMemo: 'x', shipping_message: 'x', '배송 메모': 'x', 배송메시지: 'x', 배송요청사항: 'x',
  };
  const out = mask(body);
  for (const [name, value] of Object.entries(out)) if (name !== 'user_pw') assert.equal(value, '[hidden]', name);
  assert.equal(body.password, 'pw-1'); // the original stays as it is
});

test('harmless neighbours stay', () => {
  const fine = { passwordChangedAt: '2027-01-02', tokenCount: 3, inputTokens: 1200, hasPassword: true, passwordRequired: 'yes', token: null, pinned: 'x', company: 'x', span: 4, expand: 'x', session_count: 2, name: '홍길동',
    outdoorCode: 'x', indoor_code: 'x', indoorOutdoorCode: 'x', 수출입번호: 'x', '수출입 코드': 'x', 출입문: 'x', 현관: 'x', door: 'x', entrance: 'x', doorCodeRequired: 'yes', deliveryMessageId: 'x', 배송상태: 'x' };
  assert.deepEqual(mask(fine), fine);
});

test('secrets inside a text: addresses, JSON in JSON, headers', () => {
  const cases = {
    'GET /reset?token=abc123&lang=ko': 'GET /reset?token=[hidden]&lang=ko',
    'password=hunter2 user=kim': 'password=[hidden] user=kim',
    '{"password":"a b","id":7}': '{"password":"[hidden]","id":7}',
    "pw: 'x y', id: 7": "pw: '[hidden]', id: 7",
    '비밀번호: abcd': '비밀번호: [hidden]',
    '공동현관 출입번호: 1234#, 302호': '공동현관 출입번호: [hidden], 302호',
    'Authorization: Bearer abcdefghijkl': 'Authorization: [hidden]',
    'sent Basic dXNlcjpwYXNz to host': 'sent Basic [hidden] to host',
    'passwordRequired=true token=null': 'passwordRequired=true token=null',
  };
  for (const [text, wanted] of Object.entries(cases)) assert.equal(maskText(text), wanted);
  assert.deepEqual(JSON.parse(JSON.parse(maskText(JSON.stringify(JSON.stringify({ password: 'hunter2', a: 1 }))))), { password: '[hidden]', a: 1 });
});

test('resident registration numbers and well-known keys', () => {
  for (const text of [RRN, RRN.replace('-', ''), RRN.replace('-', ' ')]) assert.equal(maskText(`id ${text}.`), 'id [resident number].');
  const keys = [JWT, `AK${'IA'}${'ABCDEFGHIJKLMNOP'}`, `gh${'p_'}${'a'.repeat(36)}`, `AI${'za'}${'b'.repeat(35)}`, `sk_${'live_'}${'c'.repeat(24)}`, `sk-${'ant-'}${'d'.repeat(30)}`, `xo${'xb-'}${'1'.repeat(12)}-abc`,
    `-----BEGIN ${'PRIVATE KEY'}-----\nabc\n-----END ${'PRIVATE KEY'}-----`, `-----BEGIN RSA ${'PRIVATE KEY'}-----\ncut off`];
  for (const key of keys) assert.equal(maskText(`x ${key}`), 'x [key]', key.slice(0, 12));
});

test('errors, maps, sets, dates, bytes', () => {
  const error = Object.assign(new Error(`declined ${CARD.join('')}`, { cause: new Error('password=abc') }), { code: 'E1', token: 'x' });
  const out = mask(error);
  assert.equal(out.message, 'declined [card ...1111]');
  assert.ok(!out.stack.includes(CARD.join('')));
  assert.equal(out.cause.message, 'password=[hidden]');
  assert.equal(out.code, 'E1');
  assert.equal(out.token, '[hidden]');
  assert.deepEqual(mask(new Map([['password', 'x'], ['a', 1]])), { password: '[hidden]', a: 1 });
  assert.deepEqual(mask(new Set(['password=x'])), ['password=[hidden]']);
  assert.equal(mask(new Date(0)), '1970-01-01T00:00:00.000Z');
  assert.equal(mask(new Date(NaN)), '[invalid date]');
  assert.equal(mask(Buffer.from('secret')), '[6 bytes]');
});

test('odd values never break the log line', () => {
  const ring = { a: 1 };
  ring.self = ring;
  assert.deepEqual(mask(ring), { a: 1, self: '[again]' });
  const same = { b: 2 };
  assert.deepEqual(mask([same, same]), [{ b: 2 }, { b: 2 }]); // twice, but not a ring
  const trap = Object.defineProperty({}, 'x', { enumerable: true, get() { throw new Error('no'); } });
  assert.deepEqual(mask(trap), { x: '[unreadable]' });
  assert.equal(mask(new Proxy({}, { ownKeys() { throw new Error('no'); } })), '[could not be logged]');
  let deep = {};
  for (let i = 0; i < 5000; i += 1) deep = { deep };
  assert.match(JSON.stringify(mask(deep)), /too deep/);
  let nested = [];
  for (let i = 0; i < 5000; i += 1) nested = [nested];
  assert.match(JSON.stringify(mask(nested)), /too deep/);
  for (const v of [undefined, null, true, NaN, '', 0]) assert.deepEqual(mask(v), v);
  assert.equal(mask(() => 1), '[function]');
  const planted = mask(JSON.parse('{"__proto__":{"admin":true},"a":1}'));
  assert.equal(planted.admin, undefined);
  assert.equal(Object.getPrototypeOf(planted), Object.prototype);
});

test('huge input is cut and stays fast', () => {
  const start = process.hrtime.bigint();
  const big = mask({ text: 'a'.repeat(1e6), list: Array.from({ length: 100000 }, (_, i) => i) });
  assert.ok(big.list.length <= 2001);
  assert.match(big.text, /more characters\]$/);
  const wide = mask(Object.fromEntries(Array.from({ length: 100000 }, (_, i) => [`k${i}`, i])));
  assert.ok(Object.keys(wide).length <= 2001 && wide['[more]'] === true);
  for (const nasty of ['password'.repeat(5000), '1 '.repeat(20000), '1-'.repeat(20000), `eyJ${'a'.repeat(30000)}`, `-----BEGIN ${'PRIVATE KEY'}-----`.repeat(700), '='.repeat(20000), 'a='.repeat(10000), '\\"'.repeat(10000), ' '.repeat(20000)]) maskText(nasty);
  assert.ok(process.hrtime.bigint() - start < 2_000_000_000n);
});

test('a secret behind a harmless name, and in a value with quotes, lists or odd signs', () => {
  const cases = {
    'Error: password=hunter2': 'Error: password=[hidden]',
    '"url":"/reset?token=abc123&x=1"': '"url":"/reset?token=[hidden]&x=1"',
    'next=%2Freset%3Ftoken%3Dabc123': 'next=%2Freset%3Ftoken%3D[hidden]',
    'next=%2Fa%3Fotp%3D123456': 'next=%2Fa%3Fotp%3D[hidden]',
    'user%5Bpassword%5D=hunter2&a=1': 'user%5Bpassword%5D=[hidden]&a=1',
    '[password] => hunter2': '[password] => [hidden]',
    'Cookie: a=1; connect.sid=abcd\r\nHost: x': 'Cookie: [hidden]\r\nHost: x',
    'Authorization: Token abcd1234\nHost: x': 'Authorization: [hidden]\nHost: x',
    '배송메모: 문앞. 현관 1234# 누르세요\nid: 7': '배송메모: [hidden]\nid: 7',
    'deliveryMemo=1234%23&id=7': 'deliveryMemo=[hidden]&id=7',
    '{"set-cookie":["sid=a; Path=/","b"],"x":1}': '{"set-cookie":[hidden],"x":1}',
    '{\\"set-cookie\\":[\\"sid=a]\\",\\"b\\"],\\"x\\":1}': '{\\"set-cookie\\":[hidden],\\"x\\":1}',
    [`postgres://app:${'hunter2'}@db.example.com/shop`]: 'postgres://app:[hidden]@db.example.com/shop',
  };
  for (const [text, wanted] of Object.entries(cases)) assert.equal(maskText(text), wanted);
  for (const password of ['ab"cd', '"cd', 'ab\\', 'a\\"b', "it's", '}],', 'x'.repeat(5000)]) {
    let text = JSON.stringify({ password, a: 1 });
    for (let level = 0; level < 4; level += 1) {
      let out = maskText(text);
      for (let i = 0; i <= level; i += 1) out = JSON.parse(out);
      assert.deepEqual(out, { password: '[hidden]', a: 1 });
      text = JSON.stringify(text);
    }
  }
  assert.ok(!mask(new Error('password=hunter2')).stack.includes('hunter2'));
  const hidden = mask({ rawHeaders: ['Cookie', 'sid=a'], userPwd: 'x', loginPw: 'x', cardCvc: 'x', otpCode: 'x', PHPSESSID: 'x', refreshTokens: ['x'], 패스워드: 'x' });
  for (const [name, value] of Object.entries(hidden)) assert.equal(value, '[hidden]', name);
});

test('card and resident numbers next to other numbers and in form bodies', () => {
  const card = CARD.join(' ');
  for (const [text, wanted] of [[`${card} 12/29 123`, '[card ...1111] 12/29 123'], [`2 ${card}`, '2 [card ...1111]'], [`2027 ${card}`, '2027 [card ...1111]'],
    [`No.${CARD.join('')}`, 'No.[card ...1111]'], [`a=${CARD.join('+')}`, 'a=[card ...1111]'], [`a=%20${CARD.join('%20')}`, 'a=%20[card ...1111]'],
    [RRN.replace('-', ' - '), '[resident number]'], [RRN.replace('-', '+'), '[resident number]']]) assert.equal(maskText(text), wanted);
  assert.equal(mask(9490220000000002), '[card ...0002]'); // larger than the safe whole numbers
  for (const before of [19985, 19995]) assert.doesNotMatch(maskText(`${'a '.repeat(before / 2)}${CARD.join('')} b`), /4111/); // cut in the middle
});

test('no false alarm for stack lines, barcodes, prose and the time', (t) => {
  for (const text of ['at f (/app/tokenService.js:10:5)', 'Basic authentication failed', 'token: undefined', 'isbn 9780000000008', 'parcel 6000000000004']) assert.equal(maskText(text), text);
  t.mock.timers.enable({ apis: ['Date'], now: 1_801_153_000_000 });
  assert.equal(mask(Date.now()), 1_801_153_000_000); // reads like a number of 2018-01-15
  assert.equal(maskText(`180115${'3000003'}`), '[resident number]'); // the same day with a right check digit
});

test('many long texts are cut, too', () => {
  const out = mask(Array.from({ length: 2000 }, () => 'name=kim '.repeat(2000)));
  assert.ok(out.length < 20 && out.at(-1) === '[more]');
});
