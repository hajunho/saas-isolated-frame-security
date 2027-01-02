'use strict';

/**
 * Takes card numbers, passwords and keys out of what goes into a log file (Node.js stdlib).
 *
 * The incidents behind it: an order failed, the error log kept the whole request, and card numbers with their
 * security codes lay in a file, although the shop never stored them on purpose. Passwords in plain text were
 * found in log tables, too, and the door codes of delivery addresses in the error log of an app.
 *
 *   const { mask } = require('./logMask');
 *   console.error(mask({ msg: 'payment failed', body: req.body, error }));
 *
 * Two rules: a value is hidden when its name says what it is (`password`, `cvc`, `token`, `비밀번호`), and when
 * the text itself looks like a card number, a resident registration number or a well-known kind of key.
 *
 * Inside a text it reads `name=value`, `name: value`, `name => value`, JSON, headers and web addresses.
 *
 * What it cannot do: it does not know a password or a door code in the middle of a sentence, in XML, in an upload
 * form (multipart) or in a list of SQL values. The better protection is to log only the fields that you need.
 * It does not clean logs that exist already, and a copy may lie in the backup.
 */

// Compared without case, blanks, hyphens and underscores: card_number, cardNumber and Card-Number are the same.
const PART = /password|passwd|passphrase|pwd|secret|token|authorization|cookie|credential|apikey|accesskey|privatekey|cardn(?:o|um)|cvc|cvv|securitycode|sess(?:ion)?id|residentn(?:o|um)|jumin|비밀번호|패스워드|비번|암호|카드번호|보안코드|주민(?:등록)?번호|인증번호/;
// The code of the front door, and the delivery memo, where customers write it. Not outdoorCode, indoorCode or 수출입번호 (import and export).
const DOOR = /(?:(?<!out|^in)door(?:lock)?|entrance)(?:code|pin)|(?:(?<!수)출입|현관|도어락)(?:번호|코드|방법)|(?:delivery|shipping)(?:memo|message)$|배송(?:메모|메시지|요청사항)/;
const WHOLE = /^(?:pass|pin|pan|otp|otpcode|authcode|cvn|csc|ssn|rrn|auth|session|sid|jwt|signature|rawheaders)$|pw$/;
const HARMLESS = /(?:count|length|size|limit|type|at|expires|expiry|expiresin|ttl|changed|enabled|required|valid)$/;
const plainName = (name) => name.normalize('NFKC').toLowerCase().replace(/%5[bd]|[\s_.\-[\]]/g, '');
const isSensitive = (name) => {
  const plain = plainName(name);
  return WHOLE.test(plain) || ((PART.test(plain) || DOOR.test(plain)) && !HARMLESS.test(plain));
};
const isCount = (name, value) => /tokens$/i.test(name) && /^\d+$/.test(value); // inputTokens: 1200, but not refreshTokens: [...]

const KEYS = new RegExp([
  '-----BEGIN [A-Z ]{0,30}PRIVATE KEY-----[\\s\\S]{0,8000}?(?:-----END [A-Z ]{0,30}PRIVATE KEY-----|$)',
  'eyJ[\\w-]{8,1500}\\.[\\w-]{8,8000}\\.[\\w-]{0,2000}', // signed login token
  '(?:AKIA|ASIA)[0-9A-Z]{16}', 'AIza[\\w-]{35}', 'gh[opusr]_[A-Za-z0-9]{30,255}', 'github_pat_\\w{30,255}', 'xox[abeoprs]-[\\w-]{10,255}',
  '\\b[sr]k[-_](?:live|test|proj|ant)[-_][\\w-]{10,255}',
].join('|'), 'g');
const SCHEME = /\b([Bb]earer|BEARER|[Bb]asic|BASIC)\s{1,5}(?![A-Z]?[a-z]+(?![\w.~+/=-]))[\w.~+/=-]{8,8000}/g; // not "Basic authentication"
const URL_LOGIN = /(:\/\/[^\s:@/?#"']{0,200}:)[^\s/"']{1,500}(?=@)/g; // postgres://user:password@host
const NAME = /(?:%[\da-f]{2})?((?:%5[bd]|[\w가-힣.\-[\]]){2,60})(\\{0,15}["']?\s{0,5}(?:=>|[=:]|%3[ad])\s{0,5})/gi;
const QUOTE = /(\\{0,15})(["'])/y;
const PLAIN = /[^\s"'&,;<>{}\\]+/y;
const LINE = /[^\r\n"'\\]+/y;
const SOURCE_LINE = /\.(?:[cm]?[jt]sx?|py|java|kt|php|rb|go)$/; // tokenService.js:10:5 in a stack

/** [start, end] of the text in quotes at this place. JSON inside JSON has 1, 3, 7 ... backslashes before a quote. */
function quoted(text, at) {
  QUOTE.lastIndex = at;
  const m = QUOTE.exec(text);
  if (!m) return null;
  const level = m[1].length;
  const from = QUOTE.lastIndex;
  for (let q = text.indexOf(m[2], from); q >= 0; q = text.indexOf(m[2], q + 1)) {
    let slashes = 0;
    while (q - slashes > from && text[q - slashes - 1] === '\\') slashes += 1;
    if (slashes % (2 * level + 2) === level) return [from, q - level];
  }
  return [from, text.length];
}

/** The end of a list or an object in JSON. */
function endOfBrackets(text, at) {
  let depth = 0;
  for (let i = at; i < text.length; i += 1) {
    const inQuotes = /[\\"']/.test(text[i]) && quoted(text, i);
    if (inQuotes) { [, i] = inQuotes; while (text[i] === '\\') i += 1; } // on the closing quote
    else if ('[{'.includes(text[i])) depth += 1;
    else if (']}'.includes(text[i]) && (depth -= 1) === 0) return i + 1;
  }
  return text.length;
}

function valueAt(text, at, name, sep) {
  const inQuotes = quoted(text, at);
  if (inQuotes) return inQuotes;
  if (/[[{]/.test(text[at]) && !text.startsWith('[key]', at)) return [at, endOfBrackets(text, at)];
  // A header line or a memo goes up to its end: "Cookie: a=1; sid=2", "Authorization: Token abc", "배송메모: 현관 1234#"
  const form = sep.includes(':') && /^(?:(?:proxy)?authorization|(?:set)?cookie)$|(?:memo|message|메모|메시지|요청사항|방법)$/.test(plainName(name)) ? LINE : PLAIN;
  form.lastIndex = at;
  return [at, form.test(text) ? form.lastIndex : at];
}

function hideNamed(text) {
  let out = '';
  let done = 0;
  NAME.lastIndex = 0;
  for (let m = NAME.exec(text); m; m = NAME.exec(text)) { // goes on after a harmless name: "Error: password=x"
    if (!isSensitive(m[1])) continue;
    const [from, to] = valueAt(text, NAME.lastIndex, m[1], m[2]);
    const value = text.slice(from, to);
    if (/^(?:|true|false|null|undefined|\[key\])$/.test(value) || isCount(m[1], value)) continue;
    if (SOURCE_LINE.test(m[1]) && /^\d+(?::\d+)?\)?$/.test(value)) continue;
    out += `${text.slice(done, from)}[hidden]`;
    done = to;
    NAME.lastIndex = to;
  }
  return out + text.slice(done);
}

const GAP = '(?:[ +\\u00a0\\u2010-\\u2015-]|%20)'; // in a form a blank is sent as + or %20
const CARD = new RegExp(`(?:(?<!\\d|\\d\\.)|(?<=%20))\\d{4,19}(?:${GAP}\\d{4,19}){0,4}(?:${GAP}\\d{1,3})?(?!\\d)`, 'g');
const LAST_GROUP = new RegExp(`${GAP}\\d+$`);
const RRN = new RegExp(`(?:(?<!\\d)|(?<=%20))\\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\\d|3[01])${GAP}{0,3}[1-8]\\d{6}(?!\\d)`, 'g');

function isCard(digits) {
  let sum = 0;
  for (let i = 0; i < digits.length; i += 1) {
    const n = Number(digits[digits.length - 1 - i]) * (i % 2 ? 2 : 1);
    sum += n > 9 ? n - 9 : n;
  }
  return sum % 10 === 0 && /^(?:4\d{12}|(?:[3-6]|2[2-7])\d{12,17}\d|9\d{15})$/.test(digits) && !/^(\d)\1+$/.test(digits);
}

function hideCards(text) {
  let out = '';
  let done = 0;
  CARD.lastIndex = 0;
  for (let m = CARD.exec(text); m; m = CARD.exec(text)) {
    let [run] = m;
    const digits = () => run.replace(/%20|\D/g, '');
    while (run && !isCard(digits())) run = run.slice(0, Math.max(0, run.search(LAST_GROUP))); // "4111 ... 1111 12/29"
    if (!run) { CARD.lastIndex = m.index + 1; continue; } // "2 4111 ...": try again from the next group
    out += `${text.slice(done, m.index)}[card ...${digits().slice(-4)}]`;
    done = m.index + run.length;
    CARD.lastIndex = done;
  }
  return out + text.slice(done);
}

/** In 2027 `Date.now()` can look like the number of a child born in 2018. Those numbers have a check digit. */
const isTime = (text) => /^\d{13}$/.test(text) && Math.abs(Number(text) - Date.now()) < 3.2e10
  && (11 - ([...'234567892345'].reduce((sum, weight, i) => sum + weight * text[i], 0) % 11)) % 10 !== Number(text[12]);

const MAX_TEXT = 20000;

function maskText(text) {
  let wide = /[０-９]/.test(text) ? text.replace(/[０-９]/g, (c) => String.fromCharCode(c.charCodeAt(0) - 0xfee0)) : text; // １２３ from a Japanese keyboard
  if (wide.length > MAX_TEXT) {
    let end = MAX_TEXT; // half a card number or half a key would not be recognized
    while (end > MAX_TEXT - 5000 && /[\w .+/=~%-]/.test(wide[end - 1])) end -= 1;
    wide = `${wide.slice(0, end)} [${wide.length - end} more characters]`;
  }
  const named = hideNamed(wide.replace(KEYS, '[key]').replace(SCHEME, '$1 [hidden]').replace(URL_LOGIN, '$1[hidden]'));
  return hideCards(named.replace(RRN, (all) => (isTime(all) ? all : '[resident number]')));
}

/** A copy for the log. Never throws and never changes the original: a log line must not break an order. */
function mask(value) {
  const open = new Set();
  let left = 2000; // members in total, and 100 characters count as one: a huge object must not stop the server

  function copy(v, depth) {
    if (typeof v === 'string') { left -= Math.min(v.length, MAX_TEXT) / 100; return maskText(v); }
    if (typeof v === 'number') return Number.isInteger(v) && v > 1e11 ? copyNumber(v) : v; // a card number can be a number, too
    if (typeof v === 'bigint') return maskText(String(v));
    if (v === null || typeof v !== 'object') return typeof v === 'function' || typeof v === 'symbol' ? `[${typeof v}]` : v;
    if (v instanceof Date) return Number.isNaN(v.getTime()) ? '[invalid date]' : v.toISOString();
    if (ArrayBuffer.isView(v) || v instanceof ArrayBuffer) return `[${v.byteLength} bytes]`;
    if (open.has(v)) return '[again]';
    if (depth > 8) return '[too deep]';
    open.add(v);
    try {
      if (v instanceof Map) return object([...v].map(([k, item]) => [typeof k === 'object' ? '[object]' : String(k), () => item]), depth);
      if (Array.isArray(v) || v instanceof Set) return list([...v], depth);
      const names = Object.keys(v);
      if (v instanceof Error) names.unshift('name', 'message', 'stack', ...('cause' in v ? ['cause'] : []));
      return object([...new Set(names)].map((name) => [name, () => v[name]]), depth);
    } finally {
      open.delete(v);
    }
  }

  const copyNumber = (v) => { const text = maskText(String(v)); return text === String(v) ? v : text; };
  const list = (items, depth) => {
    const out = [];
    for (const item of items) {
      if (left <= 0) { out.push('[more]'); break; }
      left -= 1;
      out.push(copy(item, depth + 1));
    }
    return out;
  };
  const object = (members, depth) => {
    const out = {};
    const set = (name, item) => Object.defineProperty(out, name, { value: item, enumerable: true, configurable: true, writable: true });
    for (const [name, read] of members) {
      if (left <= 0) { set('[more]', true); break; }
      left -= 1;
      let item;
      try { item = read(); } catch { item = '[unreadable]'; }
      const hide = isSensitive(name) && item !== null && item !== undefined && typeof item !== 'boolean' && !isCount(name, String(typeof item === 'object' ? '' : item));
      set(maskText(name), hide ? '[hidden]' : copy(item, depth + 1));
    }
    return out;
  };

  try {
    return copy(value, 0);
  } catch {
    return '[could not be logged]';
  }
}

module.exports = { mask, maskText };
