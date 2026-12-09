// Per-device Active Session Manager (stored in MongoDB `ActiveSessions` with TTL).
// Enables listing every signed-in browser/device and revoking individual sessions without signing out other devices.
const crypto = require('crypto');
const { getDb } = require('../config/db');
const { getClientIp, normalizeClientIp } = require('../middlewares/security');
const { describeUserAgent, maskIp } = require('./accountActivity');

const COLLECTION = 'ActiveSessions';
const POSITIVE_CACHE_TTL_MS = 5000;
const TOUCH_INTERVAL_MS = 60 * 1000;
const MAX_CACHE_ENTRIES = 5000;

let ttlIndexEnsured = false;
const sessionCache = new Map();

async function getCollection() {
  const db = await getDb();
  const coll = db.collection(COLLECTION);
  if (!ttlIndexEnsured) {
    ttlIndexEnsured = true;
    coll.createIndex({ expiresAt: 1 }, { expireAfterSeconds: 0 }).catch(() => {});
    coll.createIndex({ kind: 1, userId: 1, revokedAt: 1 }).catch(() => {});
    coll.createIndex({ sid: 1 }, { unique: true }).catch(() => {});
  }
  return coll;
}

function pruneCache() {
  if (sessionCache.size <= MAX_CACHE_ENTRIES) return;
  const target = Math.floor(MAX_CACHE_ENTRIES * 0.85);
  for (const k of sessionCache.keys()) {
    if (sessionCache.size <= target) break;
    sessionCache.delete(k);
  }
}

/**
 * Synchronously mints a session ID, seeds the local cache, and persists the device record to MongoDB.
 * Safe to call from synchronous cookie signers without breaking backward compatibility.
 */
function createSessionRecord({ kind, userId, email, req, ttlMs }) {
  const sid = crypto.randomBytes(12).toString('hex');
  const now = new Date();
  const ip = req ? getClientIp(req) : 'unknown';
  const ua = req && typeof req.get === 'function' ? String(req.get('user-agent') || '').slice(0, 220) : '';
  const doc = {
    sid,
    kind,
    userId: String(userId),
    email: String(email || '').toLowerCase(),
    ipAddress: normalizeClientIp(ip),
    maskedIp: maskIp(normalizeClientIp(ip)),
    userAgent: ua,
    device: describeUserAgent(ua),
    createdAt: now,
    lastSeenAt: now,
    expiresAt: new Date(now.getTime() + ttlMs),
    revokedAt: null
  };

  pruneCache();
  sessionCache.set(sid, { active: true, checkedAt: Date.now(), lastTouchAt: Date.now() });

  getCollection()
    .then((coll) => coll.insertOne(doc))
    .catch(() => {});

  return sid;
}

async function isSessionActive(sid) {
  if (!sid || typeof sid !== 'string') return false;
  const cached = sessionCache.get(sid);
  const now = Date.now();
  if (cached) {
    if (!cached.active) return false;
    if (now - cached.checkedAt < POSITIVE_CACHE_TTL_MS) return true;
  }

  try {
    const coll = await getCollection();
    const doc = await coll.findOne({ sid }, { projection: { revokedAt: 1, expiresAt: 1 } });
    const active = Boolean(doc && !doc.revokedAt && (!doc.expiresAt || new Date(doc.expiresAt).getTime() > now));
    pruneCache();
    sessionCache.set(sid, { active, checkedAt: now, lastTouchAt: cached?.lastTouchAt || now });
    return active;
  } catch {
    // Fail open only if cache already confirmed active recently; otherwise rely on JWT + tokenVersion
    return Boolean(cached?.active);
  }
}

function touchSession(sid, req) {
  if (!sid) return;
  const cached = sessionCache.get(sid);
  const now = Date.now();
  if (cached && now - cached.lastTouchAt < TOUCH_INTERVAL_MS) return;
  if (cached) cached.lastTouchAt = now;

  const ip = req ? normalizeClientIp(getClientIp(req)) : null;
  const update = { lastSeenAt: new Date(now) };
  if (ip && ip !== 'unknown') {
    update.ipAddress = ip;
    update.maskedIp = maskIp(ip);
  }
  getCollection()
    .then((coll) => coll.updateOne({ sid, revokedAt: null }, { $set: update }))
    .catch(() => {});
}

async function listUserSessions(kind, userId, currentSid = null) {
  try {
    const coll = await getCollection();
    const rows = await coll
      .find({ kind, userId: String(userId), revokedAt: null, expiresAt: { $gt: new Date() } })
      .sort({ lastSeenAt: -1 })
      .limit(20)
      .toArray();
    return rows.map((r) => ({
      sid: r.sid,
      device: r.device || describeUserAgent(r.userAgent),
      ip: r.maskedIp || maskIp(r.ipAddress),
      createdAt: r.createdAt,
      lastSeenAt: r.lastSeenAt,
      isCurrent: Boolean(currentSid && r.sid === currentSid)
    }));
  } catch {
    return [];
  }
}

async function revokeSingleSession({ kind, userId, sid }) {
  if (!sid || !/^[a-f0-9]{24}$/i.test(String(sid))) return false;
  sessionCache.set(String(sid), { active: false, checkedAt: Date.now(), lastTouchAt: 0 });
  try {
    const coll = await getCollection();
    const res = await coll.updateOne(
      { sid: String(sid), kind, userId: String(userId), revokedAt: null },
      { $set: { revokedAt: new Date() } }
    );
    return res.modifiedCount > 0;
  } catch {
    return false;
  }
}

async function revokeAllUserSessions({ kind, userId, exceptSid = null }) {
  try {
    const coll = await getCollection();
    const filter = { kind, userId: String(userId), revokedAt: null };
    if (exceptSid) filter.sid = { $ne: String(exceptSid) };
    const existing = await coll.find(filter, { projection: { sid: 1 } }).toArray();
    for (const s of existing) {
      sessionCache.set(s.sid, { active: false, checkedAt: Date.now(), lastTouchAt: 0 });
    }
    const res = await coll.updateMany(filter, { $set: { revokedAt: new Date() } });
    return res.modifiedCount;
  } catch {
    return 0;
  }
}

module.exports = {
  createSessionRecord,
  isSessionActive,
  touchSession,
  listUserSessions,
  revokeSingleSession,
  revokeAllUserSessions
};
