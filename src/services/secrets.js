const crypto = require('crypto');

/**
 * Per-purpose secret derivation (key separation).
 *
 * Previously JWT signing, CSRF tokens, e-mail OTP hashes, booking access tokens, IP hashing and 2FA recovery
 * codes all used JWT_SECRET directly, so one leaked/cracked value compromised every mechanism at once.
 *
 * Now each purpose gets its own key:
 *   1. an explicit env var if provided (e.g. CSRF_SECRET, OTP_SECRET, BOOKING_TOKEN_SECRET), otherwise
 *   2. HKDF-SHA256(master = JWT_SECRET, info = "hv-travel:<purpose>") — independent keys from one master,
 *      so existing deployments keep working without new configuration.
 */
const PURPOSE_ENV = {
  csrf: 'CSRF_SECRET',
  otp: 'OTP_SECRET',
  'booking-token': 'BOOKING_TOKEN_SECRET',
  'api-token': 'API_TOKEN_SECRET',
  'ip-hash': 'IP_HASH_SECRET',
  'recovery-code': 'RECOVERY_CODE_SECRET',
  'login-throttle': 'LOGIN_THROTTLE_SECRET',
  'field-encryption': 'FIELD_ENCRYPTION_SECRET',
  'audit-log': 'AUDIT_LOG_SECRET',
  'eticket-sig': 'ETICKET_SIG_SECRET',
  'passkey-challenge': 'PASSKEY_CHALLENGE_SECRET'
};

const DEV_FALLBACK_MASTER = 'hv-travel-nodejs-dev-secret-change-in-prod';
const cache = new Map();

function getMasterSecret() {
  const secret = String(process.env.JWT_SECRET || '').trim();
  if (process.env.NODE_ENV === 'production' && secret.length < 32) {
    throw new Error('FATAL: JWT_SECRET environment variable must be configured (>= 32 characters) in production.');
  }
  return secret || DEV_FALLBACK_MASTER;
}

function getSecret(purpose) {
  const envName = PURPOSE_ENV[purpose];
  const explicit = envName ? String(process.env[envName] || '').trim() : '';
  const master = explicit ? '' : getMasterSecret();
  const cacheKey = `${purpose}|${explicit}|${master}`;
  if (cache.has(cacheKey)) return cache.get(cacheKey);

  let key;
  if (explicit) {
    if (process.env.NODE_ENV === 'production' && explicit.length < 32) {
      throw new Error(`FATAL: ${envName} must be >= 32 characters in production.`);
    }
    key = explicit;
  } else {
    key = Buffer.from(crypto.hkdfSync('sha256', master, Buffer.from('hv-travel-kdf-v1'), `hv-travel:${purpose}`, 32)).toString('hex');
  }
  cache.set(cacheKey, key);
  return key;
}

// ---------------------------------------------------------------------------
// Field-level encryption (AES-256-GCM) for secrets that must be stored reversibly, e.g. TOTP seeds:
// a database dump / leaked backup alone no longer lets an attacker generate a victim's 2FA codes.
// Format: "enc:v1:<iv b64>:<auth-tag b64>:<ciphertext b64>"; plaintext legacy values are passed through.
// ---------------------------------------------------------------------------
const FIELD_PREFIX = 'enc:v1:';

function fieldKey() {
  return crypto.createHash('sha256').update(getSecret('field-encryption')).digest();
}

function encryptField(plain) {
  if (plain === null || plain === undefined || plain === '') return plain;
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', fieldKey(), iv);
  const ct = Buffer.concat([cipher.update(String(plain), 'utf8'), cipher.final()]);
  return `${FIELD_PREFIX}${iv.toString('base64')}:${cipher.getAuthTag().toString('base64')}:${ct.toString('base64')}`;
}

function decryptField(stored) {
  if (typeof stored !== 'string' || !stored.startsWith(FIELD_PREFIX)) return stored;
  const [ivB64, tagB64, ctB64] = stored.slice(FIELD_PREFIX.length).split(':');
  const decipher = crypto.createDecipheriv('aes-256-gcm', fieldKey(), Buffer.from(ivB64, 'base64'));
  decipher.setAuthTag(Buffer.from(tagB64, 'base64'));
  return Buffer.concat([decipher.update(Buffer.from(ctB64, 'base64')), decipher.final()]).toString('utf8');
}

module.exports = { getSecret, getMasterSecret, encryptField, decryptField };
