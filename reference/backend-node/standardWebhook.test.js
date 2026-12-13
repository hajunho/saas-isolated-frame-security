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
