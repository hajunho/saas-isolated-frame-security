'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { ScopedFrameTokenService } = require('./frameToken');

const SECRET = 'demo-only-unit-test-secret-key-32-chars-min';
const SANDBOX_ORIGIN = 'https://sandbox.example-secure.net';

test('issues, verifies, and enforces single-use anti-replay on frame tokens', () => {
  let now = 1_700_000_000_000;
  const svc = new ScopedFrameTokenService({ secret: SECRET, defaultTtlSec: 300, nowMs: () => now });

  const issued = svc.issue({
    userId: 'user-42',
    purpose: 'credential_update',
    sandboxOrigin: SANDBOX_ORIGIN,
  });
  assert.ok(issued.token.split('.').length === 3);

  const verified = svc.verifyAndConsume({
    token: issued.token,
    expectedPurpose: 'credential_update',
    expectedSandboxOrigin: SANDBOX_ORIGIN,
    consume: true,
  });
  assert.equal(verified.userId, 'user-42');
  assert.equal(verified.purpose, 'credential_update');

  // Replay must be rejected
  assert.throws(() => {
    svc.verifyAndConsume({
      token: issued.token,
      expectedPurpose: 'credential_update',
      expectedSandboxOrigin: SANDBOX_ORIGIN,
      consume: true,
    });
  }, /replay rejected/i);
});

test('rejects mismatched origin, mismatched purpose, tampered signature, and expired token', () => {
  let now = 1_700_000_000_000;
  const svc = new ScopedFrameTokenService({ secret: SECRET, defaultTtlSec: 60, nowMs: () => now });

  const { token } = svc.issue({
    userId: 'admin-1',
    purpose: 'admin_credit_adjust',
    sandboxOrigin: SANDBOX_ORIGIN,
  });

  // Wrong origin
  assert.throws(() => {
    svc.verifyAndConsume({
      token,
      expectedPurpose: 'admin_credit_adjust',
      expectedSandboxOrigin: 'https://evil.example.org',
      consume: false,
    });
  }, /origin binding mismatch/i);

  // Wrong purpose
  assert.throws(() => {
    svc.verifyAndConsume({
      token,
      expectedPurpose: 'account_delete',
      expectedSandboxOrigin: SANDBOX_ORIGIN,
      consume: false,
    });
  }, /purpose mismatch/i);

  // Tampered signature
  const tampered = token.slice(0, -4) + 'AAAA';
  assert.throws(() => {
    svc.verifyAndConsume({
      token: tampered,
      expectedPurpose: 'admin_credit_adjust',
      expectedSandboxOrigin: SANDBOX_ORIGIN,
      consume: false,
    });
  }, /signature/i);

  // Expired after TTL
  now += 65_000;
  assert.throws(() => {
    svc.verifyAndConsume({
      token,
      expectedPurpose: 'admin_credit_adjust',
      expectedSandboxOrigin: SANDBOX_ORIGIN,
      consume: false,
    });
  }, /expired/i);
});
