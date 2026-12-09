/**
 * Breached-password screening (NIST SP 800-63B §5.1.1.2) via Have I Been Pwned "Pwned Passwords" range API.
 *
 * k-Anonymity: only the first 5 hex chars of SHA-1(password) leave the server; HIBP returns every suffix in that
 * bucket (~800 entries, padded) and the match is done locally. HIBP never learns the password or its full hash.
 * Fail-open with a 2.5s timeout: an outage of the third-party service never blocks sign-up or password changes.
 */
const crypto = require('crypto');

const RANGE_URL = 'https://api.pwnedpasswords.com/range/';
const CACHE_TTL_MS = 6 * 60 * 60 * 1000;
const CACHE_MAX = 500;
const rangeCache = new Map();

let rangeFetcher = async (prefix) => {
  const res = await fetch(`${RANGE_URL}${prefix}`, {
    headers: { 'Add-Padding': 'true', 'User-Agent': 'HV-Travel-Password-Screening' },
    signal: AbortSignal.timeout(2500)
  });
  if (!res.ok) throw new Error(`HIBP HTTP ${res.status}`);
  return res.text();
};

// Test hook: inject a fake range fetcher so tests never call the network
function setBreachRangeFetcher(fn) {
  rangeFetcher = fn;
  rangeCache.clear();
}

function isBreachCheckEnabled() {
  return process.env.PASSWORD_BREACH_CHECK !== 'false';
}

/**
 * @returns {Promise<{checked:boolean, breached:boolean, count:number}>}
 */
async function checkPasswordBreach(password) {
  if (!isBreachCheckEnabled() || !password) return { checked: false, breached: false, count: 0 };
  // SHA-1 is required by the HIBP k-anonymity protocol; it is used only as a lookup key, never for storage
  const sha1 = crypto.createHash('sha1').update(String(password), 'utf8').digest('hex').toUpperCase();
  const prefix = sha1.slice(0, 5);
  const suffix = sha1.slice(5);
  try {
    let body;
    const cached = rangeCache.get(prefix);
    if (cached && cached.expiresAt > Date.now()) {
      body = cached.body;
    } else {
      body = await rangeFetcher(prefix);
      if (rangeCache.size >= CACHE_MAX) rangeCache.delete(rangeCache.keys().next().value);
      rangeCache.set(prefix, { body, expiresAt: Date.now() + CACHE_TTL_MS });
    }
    for (const line of String(body).split(/\r?\n/)) {
      const [hashSuffix, countRaw] = line.trim().split(':');
      if (hashSuffix === suffix) {
        const count = parseInt(countRaw, 10) || 0;
        // Padding entries have count 0 and must not be treated as breaches
        return { checked: true, breached: count > 0, count };
      }
    }
    return { checked: true, breached: false, count: 0 };
  } catch {
    return { checked: false, breached: false, count: 0 };
  }
}

function breachMessage(count) {
  return `Mật khẩu này đã xuất hiện ${count.toLocaleString('vi-VN')} lần trong các vụ rò rỉ dữ liệu công khai (Have I Been Pwned). Kẻ gian thường thử các mật khẩu này đầu tiên — vui lòng chọn mật khẩu khác.`;
}

module.exports = { checkPasswordBreach, breachMessage, setBreachRangeFetcher, isBreachCheckEnabled };
