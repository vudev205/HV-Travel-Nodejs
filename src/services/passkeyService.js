// Pure-Node.js FIDO2 / WebAuthn Passkey Service (Zero external dependencies, NIST AAL3 phishing-resistant auth).
// Supports ES256 (ECDSA P-256, alg -7) and RS256 (RSASSA-PKCS1-v1_5, alg -257) authenticators
// including Windows Hello (PIN / Fingerprint / Face), Touch ID, Face ID, Android Biometrics, and YubiKey.
const crypto = require('crypto');
const { getDb } = require('../config/db');

const CRED_COLLECTION = 'WebAuthnCredentials';
const CHALLENGE_COLLECTION = 'WebAuthnChallenges';
const CHALLENGE_TTL_MS = 5 * 60 * 1000;

let indexesEnsured = false;

async function ensureIndexes(db) {
  if (indexesEnsured) return;
  indexesEnsured = true;
  db.collection(CHALLENGE_COLLECTION).createIndex({ expiresAt: 1 }, { expireAfterSeconds: 0 }).catch(() => {});
  db.collection(CRED_COLLECTION).createIndex({ kind: 1, credentialId: 1 }, { unique: true }).catch(() => {});
  db.collection(CRED_COLLECTION).createIndex({ kind: 1, userId: 1 }).catch(() => {});
}

function toBase64Url(buf) {
  return Buffer.from(buf).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function fromBase64Url(str) {
  const s = String(str || '').replace(/-/g, '+').replace(/_/g, '/');
  const pad = s.length % 4 === 0 ? '' : '='.repeat(4 - (s.length % 4));
  return Buffer.from(s + pad, 'base64');
}

// ---------------------------------------------------------------------------
// Minimal RFC 8949 CBOR decoder (handles WebAuthn attestationObject & COSE keys)
// ---------------------------------------------------------------------------
function decodeCborAt(buf, startOffset = 0) {
  let offset = startOffset;

  function readUint(addl) {
    if (addl < 24) return addl;
    if (addl === 24) {
      const v = buf.readUInt8(offset);
      offset += 1;
      return v;
    }
    if (addl === 25) {
      const v = buf.readUInt16BE(offset);
      offset += 2;
      return v;
    }
    if (addl === 26) {
      const v = buf.readUInt32BE(offset);
      offset += 4;
      return v;
    }
    if (addl === 27) {
      const hi = buf.readUInt32BE(offset);
      const lo = buf.readUInt32BE(offset + 4);
      offset += 8;
      return hi * 0x100000000 + lo;
    }
    throw new Error(`Unsupported CBOR additional info: ${addl}`);
  }

  function decodeItem() {
    if (offset >= buf.length) throw new Error('Unexpected end of CBOR input');
    const initial = buf.readUInt8(offset);
    offset += 1;
    const major = initial >> 5;
    const addl = initial & 0x1f;

    if (major === 0) return readUint(addl);
    if (major === 1) return -1 - readUint(addl);
    if (major === 2) {
      const len = readUint(addl);
      const slice = buf.subarray(offset, offset + len);
      offset += len;
      return Buffer.from(slice);
    }
    if (major === 3) {
      const len = readUint(addl);
      const str = buf.toString('utf8', offset, offset + len);
      offset += len;
      return str;
    }
    if (major === 4) {
      const len = readUint(addl);
      const arr = [];
      for (let i = 0; i < len; i += 1) arr.push(decodeItem());
      return arr;
    }
    if (major === 5) {
      const len = readUint(addl);
      const map = new Map();
      for (let i = 0; i < len; i += 1) {
        const k = decodeItem();
        const v = decodeItem();
        map.set(k, v);
      }
      return map;
    }
    if (major === 6) {
      readUint(addl); // semantic tag
      return decodeItem();
    }
    if (major === 7) {
      if (addl === 20) return false;
      if (addl === 21) return true;
      if (addl === 22) return null;
      if (addl === 23) return undefined;
      if (addl === 25) { offset += 2; return 0; }
      if (addl === 26) { const v = buf.readFloatBE(offset); offset += 4; return v; }
      if (addl === 27) { const v = buf.readDoubleBE(offset); offset += 8; return v; }
      return null;
    }
    throw new Error(`Unsupported CBOR major type: ${major}`);
  }

  const value = decodeItem();
  return { value, offset };
}

function coseMapToPublicKeyPem(coseMap) {
  if (!(coseMap instanceof Map)) throw new Error('Invalid COSE public key');
  const kty = coseMap.get(1);
  const alg = coseMap.get(3);

  // EC2 P-256 (ES256, alg -7)
  if (kty === 2) {
    const crv = coseMap.get(-1);
    const x = coseMap.get(-2);
    const y = coseMap.get(-3);
    if (crv !== 1 || !Buffer.isBuffer(x) || !Buffer.isBuffer(y)) {
      throw new Error('Only P-256 EC2 passkeys are supported');
    }
    const keyObj = crypto.createPublicKey({
      key: { kty: 'EC', crv: 'P-256', x: toBase64Url(x), y: toBase64Url(y) },
      format: 'jwk'
    });
    return { pem: keyObj.export({ type: 'spki', format: 'pem' }), alg: alg || -7 };
  }

  // RSA (RS256, alg -257)
  if (kty === 3) {
    const n = coseMap.get(-1);
    const e = coseMap.get(-2);
    if (!Buffer.isBuffer(n) || !Buffer.isBuffer(e)) {
      throw new Error('Invalid RSA COSE key');
    }
    const keyObj = crypto.createPublicKey({
      key: { kty: 'RSA', n: toBase64Url(n), e: toBase64Url(e) },
      format: 'jwk'
    });
    return { pem: keyObj.export({ type: 'spki', format: 'pem' }), alg: alg || -257 };
  }

  throw new Error(`Unsupported COSE key type: ${kty}`);
}

function getRpContext(req) {
  const explicitOrigin = String(process.env.WEBAUTHN_ORIGIN || '').trim();
  const explicitRpId = String(process.env.WEBAUTHN_RP_ID || '').trim();
  if (explicitOrigin && explicitRpId) {
    return { rpId: explicitRpId, origin: explicitOrigin.replace(/\/+$/, ''), rpName: 'HV Travel' };
  }

  const host = String(req.get('host') || 'localhost:3000').trim().toLowerCase();
  const hostname = host.split(':')[0];
  let scheme = 'http';
  const cfVisitor = String(req.get('cf-visitor') || '');
  if (cfVisitor.includes('"https"')) scheme = 'https';
  else if (String(req.get('x-forwarded-proto') || '').split(',')[0].trim().toLowerCase() === 'https') scheme = 'https';
  else if (req.secure) scheme = 'https';
  else if (process.env.NODE_ENV === 'production' && hostname !== 'localhost' && hostname !== '127.0.0.1') scheme = 'https';

  return {
    rpId: explicitRpId || hostname,
    origin: `${scheme}://${host}`,
    rpName: 'HV Travel'
  };
}

async function createChallenge({ kind, flow, userId = null, email = '' }) {
  const db = await getDb();
  await ensureIndexes(db);
  const challengeId = crypto.randomBytes(16).toString('hex');
  const challenge = toBase64Url(crypto.randomBytes(32));
  const now = new Date();
  await db.collection(CHALLENGE_COLLECTION).insertOne({
    challengeId,
    challenge,
    kind,
    flow,
    userId: userId ? String(userId) : null,
    email: String(email || '').toLowerCase(),
    createdAt: now,
    expiresAt: new Date(now.getTime() + CHALLENGE_TTL_MS)
  });
  return { challengeId, challenge };
}

async function consumeChallenge({ challengeId, kind, flow }) {
  if (!challengeId || typeof challengeId !== 'string') return null;
  const db = await getDb();
  await ensureIndexes(db);
  const res = await db.collection(CHALLENGE_COLLECTION).findOneAndDelete({
    challengeId,
    kind,
    flow,
    expiresAt: { $gt: new Date() }
  });
  return res && (res.value !== undefined ? res.value : res);
}

function timingSafeStrEq(a, b) {
  const bufA = Buffer.from(String(a || ''));
  const bufB = Buffer.from(String(b || ''));
  return bufA.length === bufB.length && crypto.timingSafeEqual(bufA, bufB);
}

/**
 * Verifies a WebAuthn registration response (navigator.credentials.create).
 */
function verifyRegistration({ expectedChallenge, expectedOrigin, expectedRpId, response }) {
  if (!response || !response.clientDataJSON || !response.attestationObject) {
    return { ok: false, reason: 'missing_fields' };
  }

  let clientData;
  const clientDataBytes = fromBase64Url(response.clientDataJSON);
  try {
    clientData = JSON.parse(clientDataBytes.toString('utf8'));
  } catch {
    return { ok: false, reason: 'invalid_client_data' };
  }

  if (clientData.type !== 'webauthn.create') return { ok: false, reason: 'wrong_type' };
  if (!timingSafeStrEq(clientData.challenge, expectedChallenge)) return { ok: false, reason: 'challenge_mismatch' };
  if (!timingSafeStrEq(clientData.origin, expectedOrigin)) return { ok: false, reason: 'origin_mismatch' };

  let attObj;
  try {
    attObj = decodeCborAt(fromBase64Url(response.attestationObject), 0).value;
  } catch {
    return { ok: false, reason: 'invalid_attestation_cbor' };
  }
  const authData = attObj instanceof Map ? attObj.get('authData') : null;
  if (!Buffer.isBuffer(authData) || authData.length < 55) {
    return { ok: false, reason: 'invalid_auth_data' };
  }

  const rpIdHash = authData.subarray(0, 32);
  const expectedRpHash = crypto.createHash('sha256').update(expectedRpId).digest();
  if (!crypto.timingSafeEqual(rpIdHash, expectedRpHash)) {
    return { ok: false, reason: 'rpid_mismatch' };
  }

  const flags = authData.readUInt8(32);
  const userPresent = Boolean(flags & 0x01);
  const attestedDataIncluded = Boolean(flags & 0x40);
  if (!userPresent || !attestedDataIncluded) {
    return { ok: false, reason: 'invalid_flags' };
  }

  const counter = authData.readUInt32BE(33);
  const credIdLen = authData.readUInt16BE(53);
  if (authData.length < 55 + credIdLen) {
    return { ok: false, reason: 'truncated_cred_id' };
  }
  const credIdBuf = authData.subarray(55, 55 + credIdLen);
  const credentialId = toBase64Url(credIdBuf);

  let publicKeyPem = null;
  let alg = -7;
  try {
    const coseDecoded = decodeCborAt(authData, 55 + credIdLen).value;
    const converted = coseMapToPublicKeyPem(coseDecoded);
    publicKeyPem = converted.pem;
    alg = converted.alg;
  } catch {
    // Fallback to WebAuthn L2 getPublicKey() SPKI DER when provided by browser
    if (response.publicKey) {
      try {
        const keyObj = crypto.createPublicKey({ key: fromBase64Url(response.publicKey), format: 'der', type: 'spki' });
        publicKeyPem = keyObj.export({ type: 'spki', format: 'pem' });
        alg = Number(response.publicKeyAlgorithm) || -7;
      } catch {
        return { ok: false, reason: 'invalid_public_key' };
      }
    } else {
      return { ok: false, reason: 'invalid_public_key' };
    }
  }

  return {
    ok: true,
    credentialId,
    publicKeyPem,
    alg,
    counter,
    userVerified: Boolean(flags & 0x04)
  };
}

/**
 * Verifies a WebAuthn authentication assertion (navigator.credentials.get).
 */
function verifyAuthentication({ expectedChallenge, expectedOrigin, expectedRpId, response, credential }) {
  if (!response || !response.clientDataJSON || !response.authenticatorData || !response.signature || !credential) {
    return { ok: false, reason: 'missing_fields' };
  }

  const clientDataBytes = fromBase64Url(response.clientDataJSON);
  let clientData;
  try {
    clientData = JSON.parse(clientDataBytes.toString('utf8'));
  } catch {
    return { ok: false, reason: 'invalid_client_data' };
  }

  if (clientData.type !== 'webauthn.get') return { ok: false, reason: 'wrong_type' };
  if (!timingSafeStrEq(clientData.challenge, expectedChallenge)) return { ok: false, reason: 'challenge_mismatch' };
  if (!timingSafeStrEq(clientData.origin, expectedOrigin)) return { ok: false, reason: 'origin_mismatch' };

  const authData = fromBase64Url(response.authenticatorData);
  if (authData.length < 37) return { ok: false, reason: 'invalid_auth_data' };

  const rpIdHash = authData.subarray(0, 32);
  const expectedRpHash = crypto.createHash('sha256').update(expectedRpId).digest();
  if (!crypto.timingSafeEqual(rpIdHash, expectedRpHash)) {
    return { ok: false, reason: 'rpid_mismatch' };
  }

  const flags = authData.readUInt8(32);
  if (!(flags & 0x01)) return { ok: false, reason: 'user_not_present' };

  const newCounter = authData.readUInt32BE(33);
  const storedCounter = Number(credential.counter || 0);
  // FIDO2 clone detection: if authenticator increments counters, a non-increasing counter signals a cloned token
  if ((storedCounter > 0 || newCounter > 0) && newCounter <= storedCounter) {
    return { ok: false, reason: 'cloned_authenticator' };
  }

  const clientDataHash = crypto.createHash('sha256').update(clientDataBytes).digest();
  const signedData = Buffer.concat([authData, clientDataHash]);
  const signatureBytes = fromBase64Url(response.signature);

  let verified = false;
  try {
    verified = crypto.verify('sha256', signedData, credential.publicKeyPem, signatureBytes);
  } catch {
    verified = false;
  }
  if (!verified) return { ok: false, reason: 'invalid_signature' };

  return {
    ok: true,
    newCounter,
    userVerified: Boolean(flags & 0x04)
  };
}

async function saveCredential({ kind, userId, email, credentialId, publicKeyPem, alg, counter, deviceName, transports = [] }) {
  const db = await getDb();
  await ensureIndexes(db);
  const now = new Date();
  const doc = {
    kind,
    userId: String(userId),
    email: String(email || '').toLowerCase(),
    credentialId,
    publicKeyPem,
    alg,
    counter: Number(counter || 0),
    deviceName: String(deviceName || 'Passkey / Windows Hello').slice(0, 80),
    transports: Array.isArray(transports) ? transports.slice(0, 6) : [],
    createdAt: now,
    lastUsedAt: null
  };
  await db.collection(CRED_COLLECTION).insertOne(doc);
  return doc;
}

async function listCredentials(kind, userId) {
  try {
    const db = await getDb();
    await ensureIndexes(db);
    return db.collection(CRED_COLLECTION)
      .find({ kind, userId: String(userId) }, { projection: { publicKeyPem: 0 } })
      .sort({ createdAt: -1 })
      .limit(10)
      .toArray();
  } catch {
    return [];
  }
}

async function findCredentialsByEmail(kind, email) {
  if (!email) return [];
  try {
    const db = await getDb();
    await ensureIndexes(db);
    return db.collection(CRED_COLLECTION)
      .find({ kind, email: String(email).trim().toLowerCase() }, { projection: { credentialId: 1, transports: 1 } })
      .limit(10)
      .toArray();
  } catch {
    return [];
  }
}

async function findCredentialById(kind, credentialId) {
  if (!credentialId) return null;
  const db = await getDb();
  await ensureIndexes(db);
  return db.collection(CRED_COLLECTION).findOne({ kind, credentialId: String(credentialId) });
}

async function updateCredentialCounter(kind, credentialId, newCounter) {
  const db = await getDb();
  await db.collection(CRED_COLLECTION).updateOne(
    { kind, credentialId: String(credentialId) },
    { $set: { counter: Number(newCounter || 0), lastUsedAt: new Date() } }
  );
}

async function deleteCredential(kind, userId, credentialId) {
  const db = await getDb();
  const res = await db.collection(CRED_COLLECTION).deleteOne({
    kind,
    userId: String(userId),
    credentialId: String(credentialId)
  });
  return res.deletedCount > 0;
}

module.exports = {
  toBase64Url,
  fromBase64Url,
  decodeCborAt,
  getRpContext,
  createChallenge,
  consumeChallenge,
  verifyRegistration,
  verifyAuthentication,
  saveCredential,
  listCredentials,
  findCredentialsByEmail,
  findCredentialById,
  updateCredentialCounter,
  deleteCredential
};
