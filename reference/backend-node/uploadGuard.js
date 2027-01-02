'use strict';

const crypto = require('crypto');

/**
 * Uploaded files: look at the content, give a new name, and never let the server run them (Node.js stdlib).
 *
 * The incidents behind it: a script uploaded as a "picture" (web shell) that the web server then executed.
 * From there the attacker reached the customer database, in one case twice in the same way.
 *
 * Three steps, all of them needed:
 * 1. `checkUpload()` accepts only the types you name, by their first bytes. Name and type sent by the
 *    browser are ignored. You store the file under `storedName`, which the sender cannot choose.
 * 2. Keep the files outside the web root, or switch execution off there: templates/nginx/uploads-no-exec.conf.
 * 3. Send them back with `downloadHeaders()`.
 *
 * Honest limit: this is not a virus scanner. A document can still attack the program that opens it.
 * SVG and HTML are not in the list on purpose, because they can carry scripts. Pictures are safest
 * when you decode them and save them again. Who may open the file is decided by objectAccess.js.
 */

const starts = (hex) => { const sig = Buffer.from(hex, 'hex'); return (b) => b.subarray(0, sig.length).equals(sig); };
const isZip = starts('504b0304');
// File names stand uncompressed in a zip file, so looking for them is enough to tell the office formats apart
const office = (main) => (b) => isZip(b) && b.includes('[Content_Types].xml') && b.includes(main) && !b.includes('vbaProject.bin');

const TYPES = {
  png: { mime: 'image/png', is: starts('89504e470d0a1a0a') },
  jpg: { mime: 'image/jpeg', is: starts('ffd8ff') },
  gif: { mime: 'image/gif', is: (b) => ['GIF87a', 'GIF89a'].includes(b.toString('latin1', 0, 6)) },
  webp: { mime: 'image/webp', is: (b) => b.toString('latin1', 0, 4) === 'RIFF' && b.toString('latin1', 8, 12) === 'WEBP' },
  pdf: { mime: 'application/pdf', is: (b) => b.toString('latin1', 0, 5) === '%PDF-' },
  docx: { mime: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document', is: office('word/document') },
  xlsx: { mime: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', is: office('xl/workbook') },
  hwpx: { mime: 'application/hwp+zip', is: (b) => isZip(b) && b.subarray(0, 100).includes('application/hwp+zip') },
  hwp: { mime: 'application/x-hwp', is: (b) => starts('d0cf11e0a1b11ae1')(b) && b.includes(Buffer.from('FileHeader', 'utf16le')) },
};

/** allow: ['png', 'jpg', 'pdf']. Cut the connection at `maxBytes` while you receive, not only here. */
function checkUpload({ bytes, allow, maxBytes }) {
  if (!Buffer.isBuffer(bytes)) throw new TypeError('bytes must be a Buffer.');
  if (!Number.isSafeInteger(maxBytes) || maxBytes <= 0) throw new Error('maxBytes must be a positive whole number.');
  if (!Array.isArray(allow) || allow.length === 0 || allow.some((t) => !Object.hasOwn(TYPES, t))) throw new Error(`allow must name types out of: ${Object.keys(TYPES).join(', ')}`);
  if (bytes.length === 0) return { ok: false, reason: 'empty' };
  if (bytes.length > maxBytes) return { ok: false, reason: 'too_large' };
  const type = allow.find((t) => TYPES[t].is(bytes));
  if (!type) return { ok: false, reason: 'type_not_allowed' };
  // Only a second net: a real picture with a script inside still gets a harmless name
  // (only the long tag: shorter ones turn up by chance in every large photo)
  if (/<\?php/i.test(bytes.toString('latin1'))) return { ok: false, reason: 'script_inside' };
  return { ok: true, reason: 'ok', type, mime: TYPES[type].mime, storedName: `${crypto.randomBytes(16).toString('hex')}.${type}` };
}

/**
 * `fileName` may be the name the sender gave: it is only shown to the person who saves the file. It always gets
 * the ending of the checked type. A "PDF" that is saved as bill.html would run its script when it is opened.
 */
function downloadHeaders({ type, fileName = 'file' }) {
  if (!Object.hasOwn(TYPES, type)) throw new Error('Unknown type.');
  const given = String(fileName).replace(/[\u0000-\u001f\u007f/\\:*?"<>|\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, '_').slice(-150).toWellFormed();
  const name = given.toLowerCase().endsWith(`.${type}`) ? given : `${given}.${type}`;
  const encoded = encodeURIComponent(name).replace(/['()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
  return {
    'Content-Type': TYPES[type].mime,
    'Content-Disposition': `${TYPES[type].mime.startsWith('image/') ? 'inline' : 'attachment'}; filename*=UTF-8''${encoded}`,
    'X-Content-Type-Options': 'nosniff',
    'Content-Security-Policy': "default-src 'none'; sandbox",
    'Cross-Origin-Resource-Policy': 'same-site',
    'Cache-Control': 'private, no-store',
  };
}

module.exports = { checkUpload, downloadHeaders, UPLOAD_TYPES: Object.keys(TYPES) };
