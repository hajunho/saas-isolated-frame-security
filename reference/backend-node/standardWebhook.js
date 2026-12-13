'use strict';

const crypto = require('crypto');

/**
 * Vendor-Neutral Standard Webhooks v1 HMAC-SHA256 Signer & Replay-Protected Verifier (Node.js stdlib).
 *
 * Implements:
 * - Signed content: `${webhook-id}.${webhook-timestamp}.${rawBody}`
 * - Support for `whsec_<base64>` and raw UTF-8 secrets (>=16 bytes)
 * - Zero-downtime key rotation (multiple active secrets & space-delimited `v1,<b64>` signatures)
 * - Constant-time verification (`crypto.timingSafeEqual`)
 * - Timestamp skew tolerance window (default +/-300s) + bounded `webhook-id` anti-replay nonce cache
 */

const WEBHOOK_ID_RX = /^[A-Za-z0-9._-]{8,128}$/;

function decodeWebhookSecret(secret) {
  const s = String(secret || '').trim();
  if (!s) throw new Error('Webhook secret must not be empty.');
  if (s.startsWith('whsec_')) {
    const buf = Buffer.from(s.slice(6), 'base64');
    if (buf.length < 16) throw new Error('Decoded whsec_ secret must be at least 16 bytes.');
    return buf;
  }
  const buf = Buffer.from(s, 'utf8');
  if (buf.length < 16) throw new Error('Webhook secret must be at least 16 bytes.');
  return buf;
}

function timingSafeStrEqual(a, b) {
  const ba = Buffer.from(String(a), 'utf8');
  const bb = Buffer.from(String(b), 'utf8');
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

function signStandardWebhook(rawBody, secret, options = {}) {
  const bodyBuf = Buffer.isBuffer(rawBody) ? rawBody : Buffer.from(String(rawBody), 'utf8');
  const key = decodeWebhookSecret(secret);
  const webhookId = options.webhookId || `msg_${crypto.randomBytes(12).toString('hex')}`;
  if (!WEBHOOK_ID_RX.test(webhookId)) {
    throw new Error('Invalid webhookId format.');
  }
  const tsNum = options.timestamp !== undefined ? Math.trunc(Number(options.timestamp)) : Math.floor(Date.now() / 1000);
  const webhookTimestamp = String(tsNum);
  const signedContent = Buffer.concat([Buffer.from(`${webhookId}.${webhookTimestamp}.`, 'utf8'), bodyBuf]);
  const sigB64 = crypto.createHmac('sha256', key).update(signedContent).digest('base64');
  return {
    'webhook-id': webhookId,
    'webhook-timestamp': webhookTimestamp,
    'webhook-signature': `v1,${sigB64}`,
  };
}

function createStandardWebhookVerifier(options = {}) {
  const rawSecrets = Array.isArray(options.secrets)
    ? options.secrets
    : options.secret
      ? [options.secret]
      : [];
  if (rawSecrets.length === 0) {
    throw new Error('At least one signing secret is required.');
  }
  const keys = rawSecrets.map(decodeWebhookSecret);
  const maxSkewSec = Math.max(1, Number(options.maxSkewSec || 300));
  const maxNonces = Math.max(16, Number(options.maxNonces || 10000));
  const nowFn = typeof options.nowFn === 'function' ? options.nowFn : () => Math.floor(Date.now() / 1000);
  const seenNonces = new Map();

  function verify(rawBody, headers) {
    const bodyBuf = Buffer.isBuffer(rawBody) ? rawBody : Buffer.from(String(rawBody), 'utf8');
    const hLow = Object.create(null);
    if (headers && typeof headers === 'object') {
      for (const [k, v] of Object.entries(headers)) {
        hLow[String(k).toLowerCase()] = String(v == null ? '' : v).trim();
      }
    }
    const whId = hLow['webhook-id'] || '';
    const whTsStr = hLow['webhook-timestamp'] || '';
    const whSigHdr = hLow['webhook-signature'] || '';

    if (!whId || !WEBHOOK_ID_RX.test(whId)) {
      return { ok: false, reason: 'invalid_webhook_id' };
    }
    if (!/^\d{9,12}$/.test(whTsStr)) {
      return { ok: false, reason: 'invalid_timestamp' };
    }
    if (!whSigHdr) {
      return { ok: false, reason: 'missing_signature' };
    }

    const whTs = Number(whTsStr);
    const nowSec = Number(nowFn());
    if (Math.abs(nowSec - whTs) > maxSkewSec) {
      return { ok: false, reason: 'timestamp_out_of_window', webhookId: whId, timestamp: whTs };
    }

    const signedContent = Buffer.concat([Buffer.from(`${whId}.${whTsStr}.`, 'utf8'), bodyBuf]);
    const expectedSigs = keys.map((k) => crypto.createHmac('sha256', k).update(signedContent).digest('base64'));

    let matched = false;
    for (const token of whSigHdr.split(/\s+/)) {
      if (!token.startsWith('v1,')) continue;
      const cand = token.slice(3).trim();
      if (!cand) continue;
      for (const exp of expectedSigs) {
        if (timingSafeStrEqual(cand, exp)) {
          matched = true;
          break;
        }
      }
      if (matched) break;
    }

    if (!matched) {
      return { ok: false, reason: 'signature_mismatch', webhookId: whId, timestamp: whTs };
    }

    const prevExp = seenNonces.get(whId);
    if (prevExp !== undefined && prevExp > nowSec) {
      return { ok: false, reason: 'nonce_replayed', webhookId: whId, timestamp: whTs };
    }
    if (seenNonces.size >= maxNonces) {
      for (const [k, exp] of seenNonces.entries()) {
        if (exp <= nowSec) seenNonces.delete(k);
      }
    }
    if (seenNonces.size >= maxNonces) {
      const dropN = Math.max(1, Math.floor(seenNonces.size / 5));
      let dropped = 0;
      for (const k of seenNonces.keys()) {
        seenNonces.delete(k);
        dropped += 1;
        if (dropped >= dropN) break;
      }
    }
    seenNonces.set(whId, nowSec + Math.max(60, maxSkewSec * 2));
    return { ok: true, reason: 'ok', webhookId: whId, timestamp: whTs };
  }

  return { verify };
}

module.exports = {
  decodeWebhookSecret,
  signStandardWebhook,
  createStandardWebhookVerifier,
};
