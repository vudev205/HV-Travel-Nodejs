const crypto = require('crypto');

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function base32Encode(buffer) {
  let bits = 0;
  let value = 0;
  let output = '';
  for (const byte of buffer) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
}

function base32Decode(str) {
  const clean = String(str || '').toUpperCase().replace(/[^A-Z2-7]/g, '');
  let bits = 0;
  let value = 0;
  const bytes = [];
  for (const ch of clean) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx === -1) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Buffer.from(bytes);
}

const { getSecret } = require('./secrets');

function generateTotpSecret() {
  return base32Encode(crypto.randomBytes(20));
}

function generateHotp(secretBase32, counter) {
  const key = base32Decode(secretBase32);
  const msg = Buffer.alloc(8);
  let c = BigInt(counter);
  for (let i = 7; i >= 0; i--) {
    msg[i] = Number(c & 0xffn);
    c >>= 8n;
  }
  const hmac = crypto.createHmac('sha1', key).update(msg).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const binary = ((hmac[offset] & 0x7f) << 24)
    | ((hmac[offset + 1] & 0xff) << 16)
    | ((hmac[offset + 2] & 0xff) << 8)
    | (hmac[offset + 3] & 0xff);
  return String(binary % 1000000).padStart(6, '0');
}

function generateTotpCode(secretBase32, timestampMs = Date.now(), stepSec = 30) {
  const counter = Math.floor(timestampMs / 1000 / stepSec);
  return generateHotp(secretBase32, counter);
}

/**
 * Returns the matching time-step counter (so callers can reject replays of an already-used code),
 * or null when the code is invalid for the current ±window steps.
 */
function matchTotpCounter(secretBase32, token, window = 1, timestampMs = Date.now(), stepSec = 30) {
  const clean = String(token || '').replace(/\s+/g, '');
  if (!secretBase32 || !/^\d{6}$/.test(clean)) return null;
  const counter = Math.floor(timestampMs / 1000 / stepSec);
  let matched = null;
  // Check every step (no early exit) so timing does not reveal which window position matched
  for (let delta = -window; delta <= window; delta++) {
    const expected = generateHotp(secretBase32, counter + delta);
    const a = Buffer.from(clean);
    const b = Buffer.from(expected);
    if (a.length === b.length && crypto.timingSafeEqual(a, b) && matched === null) {
      matched = counter + delta;
    }
  }
  return matched;
}

function verifyTotpCode(secretBase32, token, window = 1, timestampMs = Date.now(), stepSec = 30) {
  return matchTotpCounter(secretBase32, token, window, timestampMs, stepSec) !== null;
}

// Manual-entry fallback when the QR code cannot be scanned: base32 key in groups of 4 ("ABCD EFGH ...").
// Authenticator apps ignore the spaces; grouping just makes it easy to read and type.
function formatManualKey(secretBase32) {
  return (String(secretBase32 || '').replace(/\s+/g, '').toUpperCase().match(/.{1,4}/g) || []).join(' ');
}

function buildOtpAuthUri({ secret, accountName, issuer = 'HV Travel Admin' }) {
  const label = encodeURIComponent(`${issuer}:${accountName}`);
  const iss = encodeURIComponent(issuer);
  return `otpauth://totp/${label}?secret=${encodeURIComponent(secret)}&issuer=${iss}&algorithm=SHA1&digits=6&period=30`;
}

function generateRecoveryCodes(count = 6) {
  const codes = [];
  for (let i = 0; i < count; i++) {
    const raw = crypto.randomBytes(4).toString('hex').toUpperCase();
    codes.push(`${raw.slice(0, 4)}-${raw.slice(4, 8)}`);
  }
  return codes;
}

function normalizeRecoveryCode(code) {
  return String(code || '').trim().toUpperCase().replace(/[^A-Z0-9]/g, '');
}

function hashRecoveryCode(code) {
  return crypto.createHmac('sha256', getSecret('recovery-code')).update(normalizeRecoveryCode(code)).digest('hex');
}

// Recovery codes issued before per-purpose key separation were keyed directly with JWT_SECRET
function hashRecoveryCodeLegacy(code) {
  const secret = process.env.JWT_SECRET || 'hv-travel-2fa-salt';
  return crypto.createHmac('sha256', secret).update(normalizeRecoveryCode(code)).digest('hex');
}

/** Returns the stored hash that matches (current or legacy scheme) so it can be $pull-ed, or null. */
function findMatchingRecoveryHash(code, storedHashes = []) {
  if (!Array.isArray(storedHashes) || !normalizeRecoveryCode(code)) return null;
  for (const candidate of [hashRecoveryCode(code), hashRecoveryCodeLegacy(code)]) {
    if (storedHashes.includes(candidate)) return candidate;
  }
  return null;
}

module.exports = {
  generateTotpSecret,
  generateTotpCode,
  verifyTotpCode,
  matchTotpCounter,
  findMatchingRecoveryHash,
  formatManualKey,
  buildOtpAuthUri,
  generateRecoveryCodes,
  hashRecoveryCode
};
