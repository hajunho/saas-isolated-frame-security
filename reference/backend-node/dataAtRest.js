'use strict';

const crypto = require('crypto');
const { promisify } = require('util');
const { positive, isId } = require('./shared');

const scrypt = promisify(crypto.scrypt);

/**
 * Stored personal data: field encryption, a search index, and password hashes (Node.js stdlib).
 *
 * The incidents behind it: resident registration numbers, account numbers and passwords that were
 * stored as plain text or with a weak method, so that one stolen table was enough.
 *
 * - `createFieldCipher()`: AES-256-GCM. Each value is bound to its table, column and row, so a value
 *   that somebody copies into another row does not open.
 * - `createBlindIndex()`: lets you find a row by an exact value ("is this number already registered?")
 *   without decrypting the column.
 * - `hashPassword()` / `verifyPassword()`: scrypt with a random salt.
 *
 * Honest limit: this helps against a stolen database, backup or disk. It does not help when the
 * application itself is taken over, because the application holds the keys. Keep the keys outside the
 * database and its backups (secret manager or KMS), and read them in small numbers (bulkReadGuard.js).
 * Never send the key to a browser. Best protection: do not collect the value at all.
 */

const KEY_ID_RX = /^[A-Za-z0-9_-]{1,32}$/;

/** Bytes only. A text of 32 letters is a passphrase, not a key: decode it first with Buffer.from(text, 'base64'). */
function key32(name, value) {
  if (!(value instanceof Uint8Array) || value.length !== 32) throw new Error(`${name} must be a Buffer of exactly 32 random bytes.`);
  return Buffer.from(value);
}

/**
 * keys: { '2026-12': <32 bytes>, '2027-01': <32 bytes> }. New values use `activeKeyId`, old ones stay
 * readable until you have written them again (see needsReencrypt).
 */
function createFieldCipher({ keys, activeKeyId }) {
  const ring = new Map(Object.entries(keys || {}).map(([id, k]) => {
    if (!KEY_ID_RX.test(id)) throw new Error('A key id may contain letters, digits, _ and - only.');
    return [id, key32(`keys.${id}`, k)];
  }));
  if (!ring.has(activeKeyId)) throw new Error('activeKeyId must name one of the keys.');
  const aad = ({ table, column, rowId }) => {
    // A whole row, NaN or a Promise would turn into the same text for every row
    for (const v of [table, column, rowId]) if (!isId(v) && typeof v !== 'bigint') throw new TypeError('table, column and rowId must be texts or whole numbers.');
    return Buffer.from(JSON.stringify(['field-v1', String(table), String(column), String(rowId)]));
  };

  return {
    encrypt(plain, where) {
      if (typeof plain !== 'string') throw new TypeError('Only text can be encrypted.');
      const iv = crypto.randomBytes(12);
      const c = crypto.createCipheriv('aes-256-gcm', ring.get(activeKeyId), iv);
      c.setAAD(aad(where));
      const body = Buffer.concat([c.update(plain, 'utf8'), c.final()]);
      return ['v1', activeKeyId, iv.toString('base64url'), c.getAuthTag().toString('base64url'), body.toString('base64url')].join('.');
    },
    /** Throws when the value was changed, moved to another row, or its key is missing. */
    decrypt(stored, where) {
      const [version, keyId, iv, tag, body, ...rest] = String(stored).split('.');
      const k = version === 'v1' && rest.length === 0 && body !== undefined ? ring.get(keyId) : undefined;
      if (!k) throw new Error('Cannot open this value: unknown format or key.');
      const tagBytes = Buffer.from(tag, 'base64url');
      if (tagBytes.length !== 16) throw new Error('Cannot open this value: damaged.'); // a shorter tag would be easier to forge
      const d = crypto.createDecipheriv('aes-256-gcm', k, Buffer.from(iv, 'base64url'), { authTagLength: 16 });
      d.setAAD(aad(where));
      d.setAuthTag(tagBytes);
      return Buffer.concat([d.update(Buffer.from(body, 'base64url')), d.final()]).toString('utf8');
    },
    needsReencrypt: (stored) => String(stored).split('.')[1] !== activeKeyId,
  };
}

/** Numbers and codes in one spelling: 010-1234-5678, 010 1234 5678 and full-width digits are the same. */
function plainNumber(value) {
  const text = value.slice(0, 200).normalize('NFKC').replace(/[\s().\/-]/g, '');
  if (!/^[0-9A-Za-z]+$/.test(text)) throw new TypeError('This is not a number or code. Pass your own normalize for names and e-mail addresses.');
  return text;
}

/**
 * Use another key than for encryption, and another `scope` for each column. Resident numbers and phone
 * numbers can be counted through, so whoever has this key can find them all: protect it like the other one.
 */
function createBlindIndex({ key, scope, normalize = plainNumber }) {
  const k = key32('key', key);
  if (!scope) throw new Error('scope is required.');
  return (value) => {
    if (!isId(value)) throw new TypeError('The value must be a text or a whole number.');
    return crypto.createHmac('sha256', k).update(JSON.stringify(['index-v1', String(scope), normalize(String(value))])).digest('base64url');
  };
}

// OWASP Password Storage Cheat Sheet: scrypt N=2^17, r=8, p=1.
const SCRYPT = { N: 2 ** 17, r: 8, p: 1 };
const MAX_PASSWORD_BYTES = 1024;
const isUsable = ({ N, r, p }) => Number.isInteger(Math.log2(N)) && N >= 2 ** 10 && N <= 2 ** 20 && r >= 1 && r <= 32 && p >= 1 && p <= 16;

/**
 * One calculation takes about 128 MiB and half a second, on one of the four threads that Node.js also needs
 * for files and DNS. So only `parallel` of them run at a time and `waiting` more wait. Beyond that an error
 * with `code: 'BUSY'` comes: answer 503. Otherwise a flood of logins would stop the whole server.
 */
function createPasswordHasher({ params = SCRYPT, parallel = 2, waiting = 20 } = {}) {
  if (!isUsable(params)) throw new Error('These scrypt settings are outside of the accepted range.');
  positive('parallel', parallel);
  positive('waiting', waiting);
  const queue = [];
  let running = 0;

  async function derive(password, salt, { N, r, p }) {
    if (running < parallel) running += 1;
    else if (queue.length < waiting) await new Promise((resolve) => queue.push(resolve));
    else throw Object.assign(new Error('Too many password checks at the same time.'), { code: 'BUSY' });
    try {
      return await scrypt(password.normalize('NFKC'), salt, 32, { N, r, p, maxmem: 256 * N * r });
    } finally {
      const next = queue.shift();
      if (next) next(); // hands its place over
      else running -= 1;
    }
  }

  async function hashPassword(password) {
    if (typeof password !== 'string' || !password || Buffer.byteLength(password) > MAX_PASSWORD_BYTES) throw new TypeError('password must be a text of 1 to 1024 bytes.');
    const salt = crypto.randomBytes(16);
    const hash = await derive(password, salt, params);
    return ['scrypt', Math.log2(params.N), params.r, params.p, salt.toString('base64url'), hash.toString('base64url')].join('$');
  }

  /**
   * Call it for unknown accounts too (`stored` undefined): the answer takes as long as for a real one,
   * otherwise its speed tells everybody who your customers are.
   * `needsRehash` is true when the stored hash is weaker than today's setting: hash again after this login.
   */
  async function verifyPassword(password, stored) {
    if (typeof password !== 'string' || Buffer.byteLength(password) > MAX_PASSWORD_BYTES) return { ok: false, needsRehash: false };
    const m = /^scrypt\$(\d{1,2})\$(\d{1,2})\$(\d{1,2})\$([\w-]{22})\$([\w-]{43})$/.exec(String(stored));
    const old = m && { N: 2 ** Number(m[1]), r: Number(m[2]), p: Number(m[3]) };
    if (!old || !isUsable(old)) {
      await derive(password, Buffer.alloc(16), params);
      return { ok: false, needsRehash: false };
    }
    const hash = await derive(password, Buffer.from(m[4], 'base64url'), old);
    const ok = crypto.timingSafeEqual(hash, Buffer.from(m[5], 'base64url'));
    return { ok, needsRehash: ok && old.N * old.r * old.p < params.N * params.r * params.p };
  }

  return { hashPassword, verifyPassword };
}

const { hashPassword, verifyPassword } = createPasswordHasher();

module.exports = { createFieldCipher, createBlindIndex, createPasswordHasher, hashPassword, verifyPassword };
