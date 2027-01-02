'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const { checkUpload, downloadHeaders, UPLOAD_TYPES } = require('./uploadGuard');

const png = Buffer.concat([Buffer.from('89504e470d0a1a0a', 'hex'), Buffer.alloc(40, 7)]);
const zip = (...names) => Buffer.concat([Buffer.from('504b0304', 'hex'), Buffer.alloc(26), Buffer.from(names.join('\0\0'))]);
const samples = {
  png,
  jpg: Buffer.from('ffd8ffe000104a46', 'hex'),
  gif: Buffer.from('GIF89a......'),
  webp: Buffer.from('RIFF....WEBPVP8 '),
  pdf: Buffer.from('%PDF-1.7\n...'),
  docx: zip('[Content_Types].xml', 'word/document.xml'),
  xlsx: zip('[Content_Types].xml', 'xl/workbook.xml'),
  hwpx: zip('mimetypeapplication/hwp+zip', 'Contents/section0.xml'),
  hwp: Buffer.concat([Buffer.from('d0cf11e0a1b11ae1', 'hex'), Buffer.alloc(600), Buffer.from('FileHeader', 'utf16le')]),
};
const check = (bytes, allow = UPLOAD_TYPES, maxBytes = 10_000) => checkUpload({ bytes, allow, maxBytes });

test('accepts each type by its content and only under its own name', () => {
  assert.deepEqual(Object.keys(samples).sort(), [...UPLOAD_TYPES].sort());
  for (const [type, bytes] of Object.entries(samples)) {
    const r = check(bytes);
    assert.equal(r.type, type);
    assert.match(r.storedName, new RegExp(`^[0-9a-f]{32}\\.${type}$`));
    for (const other of UPLOAD_TYPES.filter((t) => t !== type)) assert.equal(check(bytes, [other]).reason, 'type_not_allowed', `${type} as ${other}`);
  }
  assert.notEqual(check(png).storedName, check(png).storedName);
});

test('refuses scripts, programs, active pictures and macro documents', () => {
  for (const text of ['<?php system($_GET["c"]);', '<%@ page import="java.util.*" %>', '<svg onload="alert(1)">', '<!doctype html>', '#!/bin/sh', 'MZ\x90\0', ' \x89PNG']) {
    assert.equal(check(Buffer.from(text, 'latin1')).ok, false, text);
  }
  assert.equal(check(zip('[Content_Types].xml', 'word/document.xml', 'word/vbaProject.bin')).ok, false);
  assert.equal(check(zip('META-INF/MANIFEST.MF')).ok, false);
  // The same first bytes as an allowed type, but something else: a sound file, and an old Word file that can carry macros
  assert.equal(check(Buffer.from('RIFF....WAVEfmt ')).reason, 'type_not_allowed');
  assert.equal(check(Buffer.from('....0000WEBPVP8 ')).reason, 'type_not_allowed');
  assert.equal(check(Buffer.concat([Buffer.from('d0cf11e0a1b11ae1', 'hex'), Buffer.alloc(600), Buffer.from('WordDocument', 'utf16le')])).reason, 'type_not_allowed');
  assert.equal(check(Buffer.concat([png, Buffer.from('<?pHp echo 1;')])).reason, 'script_inside');
});

test('large photos full of random bytes are not taken for scripts', () => {
  const photo = Buffer.concat([png, crypto.randomBytes(4_000_000), Buffer.from('<?= <% $_')]);
  assert.equal(check(photo, ['png'], 5_000_000).ok, true);
});

test('size limits and wrong calls', () => {
  assert.equal(check(Buffer.alloc(0)).reason, 'empty');
  assert.equal(check(png, ['png'], png.length).ok, true);
  assert.equal(check(png, ['png'], png.length - 1).reason, 'too_large');
  for (const bytes of ['text', undefined, [1, 2]]) assert.throws(() => check(bytes), /bytes must be a Buffer/);
  assert.throws(() => check(png, []), /allow/);
  assert.throws(() => check(png, ['svg']), /allow/);
  assert.throws(() => check(png, ['constructor']), /allow/);
  for (const maxBytes of [undefined, 0, -1, NaN]) assert.throws(() => checkUpload({ bytes: png, allow: ['png'], maxBytes }), /maxBytes/);
});

test('answers cannot be turned into a page or a second header', () => {
  const h = downloadHeaders({ type: 'pdf', fileName: '계약서 "최종"\r\nSet-Cookie: a=b.pdf' });
  assert.match(h['Content-Disposition'], /^attachment; filename\*=UTF-8''[\w%.~!-]+$/);
  assert.ok(decodeURIComponent(h['Content-Disposition'].split("''")[1]).startsWith('계약서 _최종_'));
  assert.equal(h['X-Content-Type-Options'], 'nosniff');
  assert.equal(h['Content-Security-Policy'], "default-src 'none'; sandbox");
  assert.equal(h['Cache-Control'], 'private, no-store');
  assert.match(downloadHeaders({ type: 'png' })['Content-Disposition'], /^inline;/);
  assert.ok(!decodeURIComponent(downloadHeaders({ type: 'pdf', fileName: 'a\u202Efdp.exe' })['Content-Disposition']).includes('\u202E'));
  assert.doesNotThrow(() => downloadHeaders({ type: 'pdf', fileName: `${'x'.repeat(200)}\ud83d` }));
  assert.throws(() => downloadHeaders({ type: 'html' }), /Unknown/);
});

test('the name of a download always ends with the checked type', () => {
  const ending = (type, fileName) => downloadHeaders({ type, fileName })['Content-Disposition'].split("''")[1];
  assert.equal(ending('pdf', 'bill.html'), 'bill.html.pdf'); // "%PDF-<script>" would run as a page
  assert.equal(ending('pdf', 'bill.PDF'), 'bill.PDF');
  assert.equal(ending('docx', `${'x'.repeat(200)}.hta`).slice(-9), '.hta.docx');
  assert.equal(ending('png'), 'file.png');
});

test('office files are told apart by their main part, not by three letters in a picture', () => {
  assert.equal(check(zip('[Content_Types].xml', 'word/document2.xml', '..xl/..'), ['xlsx', 'docx']).type, 'docx');
  assert.equal(check(zip('[Content_Types].xml', 'ppt/presentation.xml', '..xl/..word/..')).ok, false);
});
