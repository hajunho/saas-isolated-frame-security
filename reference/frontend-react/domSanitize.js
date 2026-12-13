'use strict';

/**
 * Vendor-Neutral Client-Side DOM XSS & Prototype Pollution Defense Helpers (ES2020+).
 *
 * Defends against:
 * - Prototype-chain lookup bugs (e.g., hash/route table dispatch hitting #constructor or #toString)
 * - Prototype pollution via __proto__, constructor, or prototype keys in shallow merges
 * - Open-redirect / javascript: / control-character / backslash protocol-relative (/\evil.com) href injection
 * - Inline <script> / JSON-LD </script> breakout and U+2028/U+2029 line-separator injection
 */

const FORBIDDEN_MERGE_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function hasOwn(obj, key) {
  return obj != null && Object.prototype.hasOwnProperty.call(obj, key);
}

function safeAssign(target, source) {
  if (!target || typeof target !== 'object') return target;
  if (!source || typeof source !== 'object') return target;
  for (const key of Object.keys(source)) {
    if (FORBIDDEN_MERGE_KEYS.has(key)) continue;
    target[key] = source[key];
  }
  return target;
}

function safeHref(rawUrl, fallback = '#') {
  const cleaned = String(rawUrl == null ? '' : rawUrl)
    .replace(/[\x00-\x1f\x7f]/g, '')
    .trim();
  if (/^https?:\/\//i.test(cleaned)) return cleaned;
  if (cleaned.startsWith('/') && !cleaned.startsWith('//') && !cleaned.startsWith('/\\')) {
    return cleaned;
  }
  return fallback;
}

function serializeScriptJson(value) {
  return JSON.stringify(value)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026')
    .replace(/'/g, '\\u0027')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');
}

module.exports = {
  FORBIDDEN_MERGE_KEYS,
  hasOwn,
  safeAssign,
  safeHref,
  serializeScriptJson,
};
