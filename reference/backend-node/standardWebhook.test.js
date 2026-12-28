'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const { signStandardWebhook, createStandardWebhookVerifier } = require('./standardWebhook');

test('signs and verifies Standard Webhooks v1 with whsec_ base64 secret and key rotation', () => {
  const oldSec = 'whsec_' + crypto.randomBytes(24).toString('base64');
  const newSec = 'whsec_' + crypto.randomBytes(24).toString('base64');
  let now = 1765000000;
  const verifier = createStandardWebhookVerifier({
    secrets: [newSec, oldSec],
    maxSkewSec: 300,
    nowFn: () => now,
  });

  const body = Buffer.from('{"event":"invoice.paid","amount":1000}', 'utf8');
  const hdrs = signStandardWebhook(body, oldSec, { webhookId: 'msg_rotation_001', timestamp: now });
  hdrs['webhook-signature'] = 'v1,invalidSigHere ' + hdrs['webhook-signature'];

  const r1 = verifier.verify(body, hdrs);
  assert.equal(r1.ok, true);
  assert.equal(r1.reason, 'ok');

  // Replaying exact same webhook-id within tolerance window must fail
  now += 5;
  const r2 = verifier.verify(body, hdrs);
  assert.equal(r2.ok, false);
  assert.equal(r2.reason, 'nonce_replayed');
});

test('rejects expired timestamps, tampered payloads, and invalid headers', () => {
  const secret = 'test-webhook-signing-secret-32bytes';
  let now = 1765000000;
  const verifier = createStandardWebhookVerifier({
    secrets: [secret],
    maxSkewSec: 300,
    nowFn: () => now,
  });

  const body = Buffer.from('{"event":"license.revoked"}', 'utf8');
  const hdrs = signStandardWebhook(body, secret, { webhookId: 'msg_skew_check_01', timestamp: now });

  // Tampered body rejected
  const badBody = verifier.verify(Buffer.from('{"event":"license.active"}', 'utf8'), hdrs);
  assert.equal(badBody.ok, false);
  assert.equal(badBody.reason, 'signature_mismatch');

  // Timestamp outside +/-300s rejected
  now += 305;
  const stale = verifier.verify(body, hdrs);
  assert.equal(stale.ok, false);
  assert.equal(stale.reason, 'timestamp_out_of_window');

  // Missing/invalid webhook-id rejected
  now = 1765000000;
  assert.equal(verifier.verify(body, { ...hdrs, 'webhook-id': '../bad' }).reason, 'invalid_webhook_id');
  assert.equal(verifier.verify(body, { ...hdrs, 'webhook-timestamp': 'not-a-ts' }).reason, 'invalid_timestamp');
});

// ── Regressions ──────────────────────────────────────────────────────────────
const SECRET = 'test-webhook-signing-secret-32bytes';
const T0 = 1765000000;

test('a parsed object is refused instead of sharing one signature with every other object', () => {
  // Regression: String({...}) is "[object Object]", so a signature for amount 1 verified amount 999999.
  assert.throws(() => signStandardWebhook({ amount: 1 }, SECRET), TypeError);
  const hdrs = signStandardWebhook('[object Object]', SECRET, { webhookId: 'msg_object_01', timestamp: T0 });
  const verifier = createStandardWebhookVerifier({ secret: SECRET, nowFn: () => T0 });
  for (const body of [{ amount: 999999 }, [1], null, undefined, 42]) {
    assert.deepEqual(verifier.verify(body, hdrs), { ok: false, reason: 'invalid_body_type' });
  }
});

test('Buffer, Uint8Array and string bodies carry the same signature', () => {
  const text = '{"name":"한글"}';
  const padded = Buffer.from(`xx${text}`, 'utf8');
  const hdrs = signStandardWebhook(text, SECRET, { webhookId: 'msg_bytes_001', timestamp: T0 });
  for (const body of [text, Buffer.from(text, 'utf8'), new TextEncoder().encode(text), padded.subarray(2)]) {
    assert.equal(createStandardWebhookVerifier({ secret: SECRET, nowFn: () => T0 }).verify(body, hdrs).ok, true);
  }
});

test('dotted ids are refused, non-ASCII signatures do not crash', () => {
  // Signed text is "id.timestamp.body": "a.1765000000" + "1765000001" re-splits into another message.
  assert.throws(() => signStandardWebhook('{}', SECRET, { webhookId: 'msg_a.1765000000' }), /Invalid webhookId/);
  const hdrs = signStandardWebhook('{}', SECRET, { webhookId: 'msg_ascii_001', timestamp: T0 });
  const verifier = createStandardWebhookVerifier({ secret: SECRET, nowFn: () => T0 });
  assert.equal(verifier.verify('{}', { ...hdrs, 'webhook-id': 'msg_a.1765000000' }).reason, 'invalid_webhook_id');
  assert.equal(verifier.verify('{}', { ...hdrs, 'webhook-signature': 'v1,éé' }).reason, 'signature_mismatch');
});

test('maxSkewSec: 0 is the strictest window, and a non-number does not switch the check off', () => {
  const stale = signStandardWebhook('{}', SECRET, { webhookId: 'msg_stale_001', timestamp: T0 - 200 });
  const strict = createStandardWebhookVerifier({ secret: SECRET, maxSkewSec: 0, nowFn: () => T0 });
  assert.equal(strict.verify('{}', stale).reason, 'timestamp_out_of_window');
  assert.throws(() => createStandardWebhookVerifier({ secret: SECRET, maxSkewSec: 'abc' }), /must be numbers/);
});

test('a retry is accepted after release(), a replay is refused while its timestamp is valid', () => {
  let now = T0;
  const verifier = createStandardWebhookVerifier({ secret: SECRET, nowFn: () => now });
  const sign = (timestamp) => signStandardWebhook('{}', SECRET, { webhookId: 'msg_retry_001', timestamp });
  assert.equal(verifier.verify('{}', sign(now)).ok, true);
  now += 5;
  assert.equal(verifier.verify('{}', sign(now)).reason, 'nonce_replayed');
  verifier.release('msg_retry_001');
  const ahead = sign(now + 300);
  assert.equal(verifier.verify('{}', ahead).ok, true);
  now += 600; // last instant at which that timestamp is still accepted
  assert.equal(verifier.verify('{}', ahead).reason, 'nonce_replayed');
});
