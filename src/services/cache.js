// Multi-layer serverless-safe in-memory TTL cache with single-flight coalescing
// and Vercel Edge CDN Cache-Control helpers.

const MAX_ENTRIES = 120;
const { COOKIE, readCookie } = require('./cookies');

if (!global._hvTravelCacheStore) {
  global._hvTravelCacheStore = new Map();
}
if (!global._hvTravelInflight) {
  global._hvTravelInflight = new Map();
}

const store = global._hvTravelCacheStore;
const inflight = global._hvTravelInflight;

function get(key) {
  const hit = store.get(key);
  if (!hit) return undefined;
  if (hit.expiresAt <= Date.now()) {
    store.delete(key);
    return undefined;
  }
  return hit.data;
}

function set(key, data, ttlMs = 30000) {
  if (store.size >= MAX_ENTRIES) {
    const oldestKey = store.keys().next().value;
    if (oldestKey) store.delete(oldestKey);
  }
  store.set(key, {
    data,
    expiresAt: Date.now() + ttlMs
  });
}

async function getOrSet(key, ttlMs, loaderFn) {
  const cached = get(key);
  if (cached !== undefined) return cached;

  if (inflight.has(key)) {
    return inflight.get(key);
  }

  const promise = Promise.resolve()
    .then(() => loaderFn())
    .then((data) => {
      set(key, data, ttlMs);
      inflight.delete(key);
      return data;
    })
    .catch((err) => {
      inflight.delete(key);
      throw err;
    });

  inflight.set(key, promise);
  return promise;
}

function invalidatePrefix(prefix) {
  for (const key of Array.from(store.keys())) {
    if (key.startsWith(prefix)) {
      store.delete(key);
    }
  }
}

function invalidateAll() {
  store.clear();
}

/**
 * Sets safe HTTP Cache-Control headers optimized for Vercel Edge CDN.
 * Never caches personalized HTML pages publicly when a user session cookie is present.
 */
function setPublicPageCache(req, res, sMaxAge = 30, swr = 120) {
  const hasSession = Boolean(
    req.customerUser ||
    req.adminUser ||
    Boolean(readCookie(req, COOKIE.CUSTOMER) || readCookie(req, COOKIE.ADMIN))
  );
  if (hasSession) {
    res.set('Cache-Control', 'private, no-cache');
    return;
  }
  res.set('Cache-Control', `public, max-age=0, s-maxage=${sMaxAge}, stale-while-revalidate=${swr}`);
  res.vary('Cookie');
}

function setPublicApiCache(res, maxAge = 15, sMaxAge = 60, swr = 300) {
  res.set('Cache-Control', `public, max-age=${maxAge}, s-maxage=${sMaxAge}, stale-while-revalidate=${swr}`);
}

function getStats() {
  let validCount = 0;
  const now = Date.now();
  for (const [k, v] of store.entries()) {
    if (v.expiresAt > now) validCount += 1;
    else store.delete(k);
  }
  return { entries: validCount, maxEntries: MAX_ENTRIES };
}

module.exports = {
  get,
  set,
  getOrSet,
  invalidatePrefix,
  invalidateAll,
  setPublicPageCache,
  setPublicApiCache,
  getStats
};
