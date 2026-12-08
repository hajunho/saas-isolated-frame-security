'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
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

test('fails closed when the verifier omits the purpose or origin binding', () => {
  const svc = new ScopedFrameTokenService({ secret: SECRET });
  const { token } = svc.issue({ userId: 'user-7', purpose: 'newsletter_prefs', sandboxOrigin: SANDBOX_ORIGIN });

  // Regression: these calls used to succeed, so a token minted for a low-risk form
  // unlocked any endpoint whose handler forgot to pass expectedPurpose.
  for (const args of [
    { token },
    { token, expectedSandboxOrigin: SANDBOX_ORIGIN },
    { token, expectedPurpose: '', expectedSandboxOrigin: SANDBOX_ORIGIN },
    { token, expectedPurpose: 'newsletter_prefs' },
  ]) {
    assert.throws(() => svc.verifyAndConsume(args), /required/i);
  }

  // Argument errors must not burn the token.
  const ok = svc.verifyAndConsume({
    token,
    expectedPurpose: 'newsletter_prefs',
    expectedSandboxOrigin: SANDBOX_ORIGIN,
  });
  assert.equal(ok.purpose, 'newsletter_prefs');
});

test('purpose mismatch errors do not reveal the expected purpose', () => {
  const svc = new ScopedFrameTokenService({ secret: SECRET });
  const { token } = svc.issue({ userId: 'user-7', purpose: 'newsletter_prefs', sandboxOrigin: SANDBOX_ORIGIN });
  assert.throws(
    () => svc.verifyAndConsume({ token, expectedPurpose: 'admin_grant', expectedSandboxOrigin: SANDBOX_ORIGIN }),
    (err) => /purpose mismatch/i.test(err.message) && !err.message.includes('admin_grant'),
  );
});

test('rejects another HS256 token signed with the same secret (token confusion)', () => {
  const svc = new ScopedFrameTokenService({ secret: SECRET });
  const b64 = (obj) => Buffer.from(JSON.stringify(obj)).toString('base64url');
  const nowSec = Math.floor(Date.now() / 1000);
  const header = b64({ alg: 'HS256', typ: 'JWT' }); // e.g. a session JWT sharing the key
  const payload = b64({
    sub: 'user-7',
    pur: 'credential_update',
    aud: SANDBOX_ORIGIN,
    jti: 'session-jti-1',
    iat: nowSec,
    exp: nowSec + 60,
  });
  const sig = crypto.createHmac('sha256', SECRET).update(`${header}.${payload}`).digest('base64url');
  assert.throws(
    () => svc.verifyAndConsume({
      token: `${header}.${payload}.${sig}`,
      expectedPurpose: 'credential_update',
      expectedSandboxOrigin: SANDBOX_ORIGIN,
    }),
    /token type/i,
  );
});
