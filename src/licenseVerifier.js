'use strict';

/**
 * Markdown Secret Redactor — Zero-Server Offline Ed25519 Pro License Verifier
 * ZERO network calls. ZERO Node built-ins. Desktop + iOS + Android compatible.
 * Only the 32-byte Ed25519 PUBLIC key is embedded here.
 *
 * Token format: MSRPRO1.<base64url(canonical_json)>.<base64url(64B_ed25519_sig)>
 *
 * Brand: AnityaLab (Zhiyang Guo / 无常) | https://anitya.fun
 */

const { verifyEd25519 } = require('./ed25519');

const LICENSE_PREFIX = 'MSRPRO1';
const PRODUCT_ID = 'markdown-secret-redactor';
const EMBEDDED_PUBLIC_KEY_B64URL = 'klwA3dvfpHQVgrGa_iKbdN-NWIDUp-bTRXhPctfwTFc';

const B64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

function decodeBase64Pure(b64) {
  const clean = b64.replace(/=+$/, '');
  const outLen = Math.floor((clean.length * 3) / 4);
  const out = new Uint8Array(outLen);
  let outIdx = 0;
  let buffer = 0;
  let bits = 0;
  for (let i = 0; i < clean.length; i++) {
    const val = B64_ALPHABET.indexOf(clean[i]);
    if (val === -1) {
      throw new Error('Invalid base64 character');
    }
    buffer = (buffer << 6) | val;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[outIdx++] = (buffer >> bits) & 0xff;
    }
  }
  return out;
}

function base64UrlToBytes(b64url) {
  if (typeof b64url !== 'string' || !b64url || !/^[A-Za-z0-9_-]+$/.test(b64url)) {
    throw new Error('Invalid base64url encoding');
  }
  const padLen = (4 - (b64url.length % 4)) % 4;
  const base64 = b64url.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat(padLen);
  if (typeof atob === 'function') {
    const binary = atob(base64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  }
  return decodeBase64Pure(base64);
}

/**
 * Verify an offline Ed25519 Pro license key.
 * @param {string} token
 * @param {{
 *   publicKeyB64Url?: string,
 *   nowDate?: string,
 *   forcePureJs?: boolean
 * }} [options]
 * @returns {Promise<{ valid: boolean, reason?: string, payload?: object, engine?: string }>}
 */
async function verifyLicenseToken(token, options = {}) {
  const {
    publicKeyB64Url = EMBEDDED_PUBLIC_KEY_B64URL,
    nowDate = null,
    forcePureJs = false
  } = options;

  if (typeof token !== 'string' || !token.trim()) {
    return { valid: false, reason: 'EMPTY_TOKEN' };
  }

  const trimmed = token.trim();
  const parts = trimmed.split('.');
  if (parts.length !== 3 || parts[0] !== LICENSE_PREFIX) {
    return { valid: false, reason: 'MALFORMED_TOKEN' };
  }

  let pubBytes;
  let payloadBytes;
  let sigBytes;
  try {
    pubBytes = base64UrlToBytes(publicKeyB64Url);
    payloadBytes = base64UrlToBytes(parts[1]);
    sigBytes = base64UrlToBytes(parts[2]);
  } catch {
    return { valid: false, reason: 'INVALID_ENCODING' };
  }

  if (pubBytes.length !== 32) {
    return { valid: false, reason: 'INVALID_PUBLIC_KEY' };
  }
  if (sigBytes.length !== 64) {
    return { valid: false, reason: 'INVALID_SIGNATURE_LENGTH' };
  }

  const signingInput = new TextEncoder().encode(`${parts[0]}.${parts[1]}`);
  let sigResult;
  try {
    sigResult = await verifyEd25519(sigBytes, signingInput, pubBytes, { forcePureJs });
  } catch (err) {
    return { valid: false, reason: `CRYPTO_ERROR:${err && err.message ? err.message : 'unknown'}` };
  }

  if (!sigResult.valid) {
    return { valid: false, reason: 'INVALID_SIGNATURE', engine: sigResult.engine };
  }

  let payload;
  try {
    payload = JSON.parse(new TextDecoder().decode(payloadBytes));
  } catch {
    return { valid: false, reason: 'INVALID_PAYLOAD_JSON', engine: sigResult.engine };
  }

  if (!payload || payload.prod !== PRODUCT_ID) {
    return { valid: false, reason: 'PRODUCT_MISMATCH', engine: sigResult.engine };
  }
  if (!['pro', 'team'].includes(payload.plan)) {
    return { valid: false, reason: 'UNSUPPORTED_PLAN', engine: sigResult.engine };
  }

  if (payload.exp) {
    const today = nowDate || new Date().toISOString().slice(0, 10);
    if (today > String(payload.exp)) {
      return { valid: false, reason: 'EXPIRED', payload, engine: sigResult.engine };
    }
  }

  return { valid: true, payload, engine: sigResult.engine };
}

module.exports = {
  LICENSE_PREFIX,
  PRODUCT_ID,
  EMBEDDED_PUBLIC_KEY_B64URL,
  base64UrlToBytes,
  verifyLicenseToken
};
