const crypto = require('crypto');
const bcrypt = require('bcryptjs');
const { getDb } = require('../config/db');
const { getSecret } = require('./secrets');

/**
 * Brute-force throttling that cannot be weaponised to lock other people out.
 *
 *  - Per (account, client) pair: 5 failures / 15 min -> that client is locked out of that account for 15 min.
 *    An attacker hammering a victim's e-mail only locks *themselves*; the real owner on another IP is unaffected.
 *  - Per account, all clients: 25 failures / 15 min -> account-wide lock (stops distributed guessing from
 *    a proxy pool, at a cost far higher than the old 5-attempt global lockout).
 *
 * Counters are keyed by HMAC(e-mail), so unknown e-mails are throttled exactly like real ones
 * (no enumeration through lockout behaviour) and no plaintext e-mail is stored.
 */
const PAIR_MAX_FAILURES = 5;
const ACCOUNT_MAX_FAILURES = 25;
const WINDOW_MS = 15 * 60 * 1000;
const LOCK_MS = 15 * 60 * 1000;
const COLLECTION = 'LoginThrottle';

let ttlIndexEnsured = false;

// Pre-computed bcrypt hash used to burn equal CPU time when the account does not exist (timing-safe login)
const DUMMY_BCRYPT_HASH = bcrypt.hashSync('hv-travel-timing-equaliser', 11);

function hashKey(value) {
  return crypto.createHmac('sha256', getSecret('login-throttle')).update(String(value || '')).digest('hex').slice(0, 24);
}

function keysFor(kind, email, clientKey) {
  const emailHash = hashKey(String(email || '').trim().toLowerCase());
  return {
    pairId: `${kind}:${emailHash}:${hashKey(clientKey)}`,
    accountId: `${kind}:${emailHash}:*`
  };
}

async function collection() {
  const db = await getDb();
  const coll = db.collection(COLLECTION);
  if (!ttlIndexEnsured) {
    ttlIndexEnsured = true;
    coll.createIndex({ expiresAt: 1 }, { expireAfterSeconds: 0 }).catch(() => {});
  }
  return coll;
}

function isActiveLock(doc, now = Date.now()) {
  return Boolean(doc && doc.lockedUntil && new Date(doc.lockedUntil).getTime() > now);
}

/**
 * @returns {Promise<{locked:boolean, scope:'pair'|'account'|null, lockedUntil:Date|null}>}
 */
async function getLoginLockState(kind, email, clientKey) {
  try {
    const coll = await collection();
    const { pairId, accountId } = keysFor(kind, email, clientKey);
    const docs = await coll.find({ _id: { $in: [pairId, accountId] } }).toArray();
    const now = Date.now();
    const account = docs.find((d) => d._id === accountId);
    const pair = docs.find((d) => d._id === pairId);
    if (isActiveLock(account, now)) return { locked: true, scope: 'account', lockedUntil: account.lockedUntil };
    if (isActiveLock(pair, now)) return { locked: true, scope: 'pair', lockedUntil: pair.lockedUntil };
  } catch {
    // Throttle store unavailable: fail open, reCAPTCHA + rate limiter still apply
  }
  return { locked: false, scope: null, lockedUntil: null };
}

async function bumpCounter(coll, id, max, now) {
  const existing = await coll.findOne({ _id: id });
  const windowFresh = existing && now - new Date(existing.firstFailureAt).getTime() < WINDOW_MS;
  const failures = windowFresh ? Number(existing.failures || 0) + 1 : 1;
  const lockedUntil = failures >= max ? new Date(now + LOCK_MS) : (existing && isActiveLock(existing, now) ? existing.lockedUntil : null);
  await coll.updateOne(
    { _id: id },
    {
      $set: {
        failures,
        firstFailureAt: windowFresh ? existing.firstFailureAt : new Date(now),
        lastFailureAt: new Date(now),
        lockedUntil,
        expiresAt: new Date(now + WINDOW_MS + LOCK_MS)
      }
    },
    { upsert: true }
  );
  return { failures, lockedUntil };
}

/**
 * @returns {Promise<{pairLocked:boolean, accountLocked:boolean, accountLockedUntil:Date|null}>}
 */
async function recordLoginFailure(kind, email, clientKey) {
  try {
    const coll = await collection();
    const now = Date.now();
    const { pairId, accountId } = keysFor(kind, email, clientKey);
    const [pair, account] = await Promise.all([
      bumpCounter(coll, pairId, PAIR_MAX_FAILURES, now),
      bumpCounter(coll, accountId, ACCOUNT_MAX_FAILURES, now)
    ]);
    return {
      pairLocked: Boolean(pair.lockedUntil),
      accountLocked: Boolean(account.lockedUntil),
      accountLockedUntil: account.lockedUntil || null
    };
  } catch {
    return { pairLocked: false, accountLocked: false, accountLockedUntil: null };
  }
}

async function clearLoginFailures(kind, email, clientKey) {
  try {
    const coll = await collection();
    const { pairId } = keysFor(kind, email, clientKey);
    await coll.deleteOne({ _id: pairId });
  } catch {
    // Non-blocking
  }
}

// Admin "unlock account" action: wipe every pair + the account-wide counter for this e-mail
async function clearAllLoginFailures(kind, email) {
  try {
    const coll = await collection();
    const { accountId } = keysFor(kind, email, '');
    const prefix = accountId.slice(0, -1);
    await coll.deleteMany({ _id: { $regex: `^${prefix.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}` } });
  } catch {
    // Non-blocking
  }
}

/**
 * Batch-read active brute-force lock / failure states from LoginThrottle for a list of e-mails
 * in a single MongoDB query (preserves HMAC-keyed storage; no plaintext e-mails stored).
 *
 * @param {'admin'|'customer'} kind
 * @param {string[]} emails
 * @returns {Promise<Map<string, {locked:boolean, scope:'account'|'pair'|null, lockedUntil:Date|null, lockedClients:number, maxFailures:number}>>}
 */
async function getBulkLoginThrottleStates(kind, emails = []) {
  const result = new Map();
  const normalized = Array.from(new Set(
    (emails || []).map((e) => String(e || '').trim().toLowerCase()).filter(Boolean)
  ));
  if (!normalized.length) return result;

  const hashToEmails = new Map();
  for (const email of normalized) {
    const h = hashKey(email);
    const list = hashToEmails.get(h) || [];
    list.push(email);
    hashToEmails.set(h, list);
  }

  try {
    const coll = await collection();
    const now = Date.now();
    const docs = await coll.find({
      _id: { $regex: `^${String(kind).replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}:` },
      expiresAt: { $gt: new Date(now) }
    }).toArray();

    const byHash = new Map();
    for (const doc of docs) {
      const parts = String(doc._id || '').split(':');
      if (parts.length < 3) continue;
      const emailHash = parts[1];
      if (!hashToEmails.has(emailHash)) continue;

      const isAccount = parts[2] === '*';
      const activeLock = isActiveLock(doc, now);
      const windowFresh = doc.firstFailureAt && (now - new Date(doc.firstFailureAt).getTime() < WINDOW_MS);
      if (!activeLock && !windowFresh) continue;

      const cur = byHash.get(emailHash) || {
        locked: false,
        scope: null,
        lockedUntil: null,
        lockedClients: 0,
        maxFailures: 0
      };
      const failures = Number(doc.failures || 0);
      if (!isAccount && failures > cur.maxFailures) {
        cur.maxFailures = failures;
      } else if (isAccount && cur.maxFailures === 0 && failures > 0) {
        cur.maxFailures = failures;
      }
      if (activeLock) {
        cur.locked = true;
        if (isAccount) {
          cur.scope = 'account';
        } else {
          cur.lockedClients += 1;
          if (cur.scope !== 'account') cur.scope = 'pair';
        }
        const until = new Date(doc.lockedUntil);
        if (!cur.lockedUntil || until > cur.lockedUntil) cur.lockedUntil = until;
      }
      byHash.set(emailHash, cur);
    }

    for (const [emailHash, state] of byHash.entries()) {
      for (const email of (hashToEmails.get(emailHash) || [])) {
        result.set(email, state);
      }
    }
  } catch {
    // Non-blocking fallback
  }
  return result;
}

/**
 * Constant-work password check: always runs exactly one bcrypt comparison, even when the account is missing,
 * so response time does not reveal whether an e-mail is registered.
 */
async function verifyPasswordTimingSafe(password, storedHash) {
  const hash = storedHash ? String(storedHash) : DUMMY_BCRYPT_HASH;
  let ok = false;
  try {
    ok = await bcrypt.compare(String(password || ''), hash);
  } catch {
    ok = false;
  }
  return Boolean(storedHash) && ok;
}

module.exports = {
  PAIR_MAX_FAILURES,
  ACCOUNT_MAX_FAILURES,
  getLoginLockState,
  recordLoginFailure,
  clearLoginFailures,
  clearAllLoginFailures,
  getBulkLoginThrottleStates,
  verifyPasswordTimingSafe
};
