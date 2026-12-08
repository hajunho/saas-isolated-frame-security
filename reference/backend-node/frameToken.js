'use strict';

const crypto = require('node:crypto');

/**
 * Short-Lived, Single-Use, Origin-Bound Frame Token (Zero External Dependencies)
 *
 * Solves third-party cookie blocking (Safari ITP / Chrome) when isolating sensitive
 * forms inside a cross-site sandbox iframe without exposing main session JWTs or cookies.
 *
 * Security properties:
 * - Signed with HMAC-SHA256 using a dedicated server secret
 * - Bound to exact `userId`, `purpose` (e.g., "api_key_update", "admin_grant"), and `sandboxOrigin`
 * - Short TTL (default 5 minutes)
 * - Anti-replay JTI tracking (single-use consumption on form submit)
 * - Timing-safe signature comparison
 */
class ScopedFrameTokenService {
  /**
   * @param {object} options
   * @param {string} options.secret Dedicated HMAC signing secret (>= 32 bytes recommended)
   * @param {number} [options.defaultTtlSec=300] Default token lifetime in seconds (max 600s)
   * @param {() => number} [options.nowMs] Clock provider for deterministic testing
   */
  constructor({ secret, defaultTtlSec = 300, nowMs = () => Date.now() }) {
    if (!secret || typeof secret !== 'string' || secret.length < 16) {
      throw new Error('ScopedFrameTokenService requires a dedicated secret (>= 16 chars; 32+ chars recommended).');
    }
    this.secret = secret;
    this.defaultTtlSec = Math.min(Math.max(defaultTtlSec, 30), 600);
    this.nowMs = nowMs;
    /** @type {Map<string, number>} jti -> expEpochSec */
    this.consumedJtis = new Map();
  }

  /**
   * Issue a short-lived frame token for a single sensitive form action.
   * Call this ONLY after verifying the user's authenticated session (and step-up Passkey/MFA if required).
   */
  issue({ userId, purpose, sandboxOrigin, ttlSec = this.defaultTtlSec }) {
    if (!userId || !purpose || !sandboxOrigin) {
      throw new Error('userId, purpose, and sandboxOrigin are required.');
    }
    const clampedTtl = Math.min(Math.max(Number(ttlSec) || this.defaultTtlSec, 30), 600);
    const iat = Math.floor(this.nowMs() / 1000);
    const exp = iat + clampedTtl;
    const jti = crypto.randomBytes(16).toString('base64url');

    const payload = {
      sub: String(userId),
      pur: String(purpose),
      aud: String(sandboxOrigin).replace(/\/+$/, ''),
      jti,
      iat,
      exp,
    };

    const headerB64 = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'ZFT' })).toString('base64url');
    const payloadB64 = Buffer.from(JSON.stringify(payload)).toString('base64url');
    const signingInput = `${headerB64}.${payloadB64}`;
    const sigB64 = this._sign(signingInput);

    return {
      token: `${signingInput}.${sigB64}`,
      jti,
      expiresAt: new Date(exp * 1000).toISOString(),
      ttlSec: clampedTtl,
    };
  }

  /**
   * Verify and optionally consume (single-use) a frame token.
   * Always verify the HTTP `Origin` header matches `expectedSandboxOrigin` on sensitive POST endpoints.
   *
   * `expectedPurpose` and `expectedSandboxOrigin` are mandatory. Skipping a binding when the
   * caller forgets to pass it (fail-open) would let a token minted for a low-risk form unlock
   * a high-risk endpoint (confused deputy). Argument errors are thrown before anything is consumed.
   */
  verifyAndConsume({ token, expectedPurpose, expectedSandboxOrigin, consume = true } = {}) {
    if (typeof expectedPurpose !== 'string' || expectedPurpose.length === 0) {
      throw new Error('expectedPurpose is required (fail-closed purpose binding).');
    }
    if (typeof expectedSandboxOrigin !== 'string' || expectedSandboxOrigin.length === 0) {
      throw new Error('expectedSandboxOrigin is required (fail-closed origin binding).');
    }
    this._sweepExpired();

    if (!token || typeof token !== 'string') {
      throw new Error('Missing frame token.');
    }
    const parts = token.split('.');
    if (parts.length !== 3) {
      throw new Error('Malformed frame token.');
    }
    const [headerB64, payloadB64, sigB64] = parts;
    const expectedSig = this._sign(`${headerB64}.${payloadB64}`);

    const actualBuf = Buffer.from(sigB64);
    const expectedBuf = Buffer.from(expectedSig);
    if (actualBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(actualBuf, expectedBuf)) {
      throw new Error('Invalid frame token signature.');
    }

    let header;
    let payload;
    try {
      header = JSON.parse(Buffer.from(headerB64, 'base64url').toString('utf8'));
      payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
    } catch {
      throw new Error('Corrupted frame token payload.');
    }
    // Accept only the exact header issue() writes, so another HS256 token that happens to be
    // signed with the same secret (e.g. a session JWT) can never pass as a frame token.
    if (!header || header.alg !== 'HS256' || header.typ !== 'ZFT') {
      throw new Error('Unexpected frame token type.');
    }
    if (!payload || typeof payload !== 'object') {
      throw new Error('Corrupted frame token payload.');
    }

    const nowSec = Math.floor(this.nowMs() / 1000);
    if (typeof payload.exp !== 'number' || nowSec > payload.exp) {
      throw new Error('Frame token has expired.');
    }
    // Keep the expected purpose out of the message: callers often echo errors to clients.
    if (payload.pur !== expectedPurpose) {
      throw new Error('Frame token purpose mismatch.');
    }
    if (payload.aud !== expectedSandboxOrigin.replace(/\/+$/, '')) {
      throw new Error('Frame token origin binding mismatch.');
    }
    if (typeof payload.jti !== 'string' || !payload.jti || this.consumedJtis.has(payload.jti)) {
      throw new Error('Frame token has already been used (replay rejected).');
    }

    if (consume) {
      this.consumedJtis.set(payload.jti, payload.exp);
    }

    return {
      userId: payload.sub,
      purpose: payload.pur,
      sandboxOrigin: payload.aud,
      jti: payload.jti,
      exp: payload.exp,
    };
  }

  _sign(input) {
    return crypto.createHmac('sha256', this.secret).update(input).digest('base64url');
  }

  _sweepExpired() {
    const nowSec = Math.floor(this.nowMs() / 1000);
    for (const [jti, exp] of this.consumedJtis.entries()) {
      if (nowSec > exp) {
        this.consumedJtis.delete(jti);
      }
    }
  }
}

module.exports = { ScopedFrameTokenService };
