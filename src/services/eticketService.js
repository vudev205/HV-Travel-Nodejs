// Cryptographically signed E-Ticket QR payloads (HMAC-SHA256 via HKDF-derived 'eticket-sig' key).
// Prevents passengers or attackers from forging/editing QR strings (booking code, guest count, departure date)
// and allows Staff/Admin to verify authenticity + perform single-use check-in.
const crypto = require('crypto');
const { getSecret } = require('./secrets');

const ETICKET_VERSION = 'HVET1';
const SIG_HEX_LEN = 24; // 96-bit truncated HMAC-SHA256 (compact for QR, cryptographically unforgeable)

function cleanField(val, fallback = '') {
  return String(val ?? fallback).replace(/[|\r\n]/g, '').trim();
}

function normalizeStartDateIso(startDate) {
  if (!startDate) return 'OPEN';
  const d = new Date(startDate);
  if (Number.isNaN(d.getTime())) return 'OPEN';
  return d.toISOString().slice(0, 10);
}

function computeEticketSignature(canonical) {
  return crypto
    .createHmac('sha256', getSecret('eticket-sig'))
    .update(canonical)
    .digest('hex')
    .slice(0, SIG_HEX_LEN)
    .toUpperCase();
}

function signEticketPayload(booking) {
  const bookingCode = cleanField(booking?.bookingCode, 'UNKNOWN');
  const receipt = cleanField(booking?.receiptNumber || booking?.bookingCode, bookingCode);
  const paxCount = Math.max(1, Number(booking?.participantsCount || 1));
  const startDateIso = normalizeStartDateIso(booking?.tourSnapshot?.startDate);
  const canonical = `${ETICKET_VERSION}|${bookingCode}|${receipt}|${paxCount}|${startDateIso}`;
  const signature = computeEticketSignature(canonical);
  return {
    version: ETICKET_VERSION,
    bookingCode,
    receipt,
    paxCount,
    startDateIso,
    canonical,
    signature,
    payload: `${canonical}|${signature}`
  };
}

/**
 * Verifies the format and HMAC-SHA256 signature of a scanned/pasted E-Ticket QR payload.
 * @returns {{ valid: boolean, reason: string, data?: { version, bookingCode, receipt, paxCount, startDateIso, signature } }}
 */
function verifyEticketPayload(rawPayload) {
  const text = String(rawPayload || '').trim();
  if (!text) {
    return { valid: false, reason: 'empty' };
  }
  const parts = text.split('|');
  if (parts.length !== 6 || parts[0] !== ETICKET_VERSION) {
    return { valid: false, reason: 'invalid_format' };
  }
  const [version, bookingCode, receipt, paxRaw, startDateIso, givenSig] = parts;
  const paxCount = Number(paxRaw);
  if (!bookingCode || !receipt || !Number.isInteger(paxCount) || paxCount < 1 || !/^[0-9A-F]{24}$/i.test(givenSig)) {
    return { valid: false, reason: 'invalid_format' };
  }

  const canonical = `${version}|${bookingCode}|${receipt}|${paxCount}|${startDateIso}`;
  const expectedSig = computeEticketSignature(canonical);
  const a = Buffer.from(expectedSig);
  const b = Buffer.from(givenSig.toUpperCase());
  const sigMatch = a.length === b.length && crypto.timingSafeEqual(a, b);
  if (!sigMatch) {
    return {
      valid: false,
      reason: 'forged_signature',
      data: { version, bookingCode, receipt, paxCount, startDateIso, signature: givenSig.toUpperCase() }
    };
  }
  return {
    valid: true,
    reason: 'valid_signature',
    data: { version, bookingCode, receipt, paxCount, startDateIso, signature: expectedSig }
  };
}

module.exports = {
  ETICKET_VERSION,
  signEticketPayload,
  verifyEticketPayload
};
