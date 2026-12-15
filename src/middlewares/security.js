const crypto = require('crypto');
const net = require('net');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const { getDb } = require('../config/db');
const { getSecret } = require('../services/secrets');
const { cookieName, cookieOptions, readCookie, isProduction } = require('../services/cookies');

const CSRF_COOKIE = 'hv_csrf';

let _securityAlertNotifier = null;
function setSecurityAlertNotifier(fn) {
  _securityAlertNotifier = typeof fn === 'function' ? fn : null;
}

function normalizeClientIp(rawIp) {
  let ip = String(rawIp || '').split(',')[0].trim();
  if (ip.startsWith('::ffff:')) ip = ip.slice(7);
  return ip || 'unknown';
}

function isLoopbackIp(ip) {
  const norm = normalizeClientIp(ip);
  return norm === '127.0.0.1' || norm === '::1' || norm === 'localhost';
}

// Published Cloudflare edge ranges (https://www.cloudflare.com/ips/). Only these hosts may vouch for CF-Connecting-IP.
const CLOUDFLARE_IPV4_RANGES = [
  '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22', '141.101.64.0/18',
  '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20', '197.234.240.0/22', '198.41.128.0/17',
  '162.158.0.0/15', '104.16.0.0/13', '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22'
];
const CLOUDFLARE_IPV6_RANGES = [
  '2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32',
  '2405:8100::/32', '2a06:98c0::/29', '2c0f:f248::/32'
];
const cloudflareBlockList = new net.BlockList();
for (const cidr of CLOUDFLARE_IPV4_RANGES) {
  const [addr, prefix] = cidr.split('/');
  cloudflareBlockList.addSubnet(addr, Number(prefix), 'ipv4');
}
for (const cidr of CLOUDFLARE_IPV6_RANGES) {
  const [addr, prefix] = cidr.split('/');
  cloudflareBlockList.addSubnet(addr, Number(prefix), 'ipv6');
}

function isCloudflareIp(rawIp) {
  const ip = normalizeClientIp(rawIp);
  const family = net.isIP(ip);
  if (!family) return false;
  return cloudflareBlockList.check(ip, family === 6 ? 'ipv6' : 'ipv4');
}

/**
 * Resolves the real visitor IP.
 * CF-Connecting-IP is a plain request header that any client can forge, so it is honoured ONLY when the
 * request provably arrived through Cloudflare:
 *   - via Cloudflare Tunnel: cloudflared runs on this host, so the TCP peer is loopback;
 *   - via Cloudflare proxy (TRUST_CLOUDFLARE=true): the TCP peer, or the hop Express resolved via
 *     `trust proxy`, sits inside Cloudflare's published edge ranges.
 * Anything else (e.g. someone hitting the *.vercel.app origin directly with a spoofed header) falls back to req.ip.
 */
function getClientIp(req) {
  if (!req) return 'unknown';
  const peer = normalizeClientIp(req.socket?.remoteAddress || '');
  const hop = normalizeClientIp(req.ip || peer);
  const cfIp = typeof req.get === 'function' ? normalizeClientIp(req.get('cf-connecting-ip') || '') : 'unknown';

  if (cfIp !== 'unknown' && net.isIP(cfIp)) {
    const viaTunnel = isLoopbackIp(peer);
    const viaCloudflareEdge = process.env.TRUST_CLOUDFLARE === 'true' && (isCloudflareIp(peer) || isCloudflareIp(hop));
    if (viaTunnel || viaCloudflareEdge) return cfIp;
  }
  return hop;
}

function expandIpv6(ip) {
  let addr = String(ip).split('%')[0].toLowerCase();
  // Embedded IPv4 tail (e.g. 64:ff9b::1.2.3.4) -> two hextets
  const v4Tail = addr.match(/(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (v4Tail) {
    const [a, b, c, d] = v4Tail.slice(1).map(Number);
    addr = addr.slice(0, v4Tail.index) + `${((a << 8) | b).toString(16)}:${((c << 8) | d).toString(16)}`;
  }
  const [head, tail] = addr.includes('::') ? addr.split('::') : [addr, null];
  const headParts = head ? head.split(':') : [];
  const tailParts = tail ? tail.split(':') : [];
  const fill = tail === null ? [] : new Array(8 - headParts.length - tailParts.length).fill('0');
  return [...headParts, ...fill, ...tailParts].map((h) => h.padStart(4, '0'));
}

/**
 * Rate-limit bucket key. IPv4 -> the address itself. IPv6 -> its /64 prefix, because a single home/VPS
 * customer is routinely handed a whole /64 (2^64 addresses) and could otherwise rotate past every limiter.
 */
function getRateLimitKey(req) {
  const ip = getClientIp(req);
  if (net.isIP(ip) === 6) {
    return `${expandIpv6(ip).slice(0, 4).join(':')}::/64`;
  }
  return ip;
}

/**
 * Bounded-map eviction: drop expired entries first, then the oldest insertions, until size <= max.
 * Replaces the previous `map.clear()` which let an attacker rotating many IPs wipe EVERY visitor's counters.
 */
function pruneMap(map, max, isExpired) {
  if (map.size <= max) return;
  if (typeof isExpired === 'function') {
    for (const [k, v] of map) {
      if (isExpired(v)) map.delete(k);
    }
  }
  const target = Math.floor(max * 0.9);
  for (const k of map.keys()) {
    if (map.size <= target) break;
    map.delete(k);
  }
}

function enforceHttps(req, res, next) {
  const shouldForce = process.env.FORCE_HTTPS === 'true' || (process.env.NODE_ENV === 'production' && process.env.FORCE_HTTPS !== 'false');
  if (!shouldForce) return next();

  const host = String(req.get('host') || '').trim().toLowerCase();
  if (!host || host.startsWith('localhost') || host.startsWith('127.0.0.1') || host.startsWith('[::1]')) {
    return next();
  }
  // eslint-disable-next-line security/detect-unsafe-regex -- single character class + optional port, linear time
  if (!/^[a-z0-9.-]+(?::\d+)?$/i.test(host)) {
    return res.status(400).send('Invalid Host header.');
  }

  const forwardedProto = String(req.get('x-forwarded-proto') || '').split(',')[0].trim().toLowerCase();
  let cfScheme = '';
  const cfVisitorRaw = String(req.get('cf-visitor') || '').trim();
  if (cfVisitorRaw) {
    try {
      cfScheme = String(JSON.parse(cfVisitorRaw).scheme || '').toLowerCase();
    } catch {
      // Ignore malformed cf-visitor
    }
  }
  const isHttps = req.secure || forwardedProto === 'https' || cfScheme === 'https';
  if (!isHttps) {
    return res.redirect(301, `https://${host}${req.originalUrl}`);
  }
  return next();
}

function securityHeaders() {
  const helmetMw = helmet({
    hsts: {
      maxAge: 31536000,
      includeSubDomains: true,
      preload: true
    },
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        // No 'unsafe-inline' for scripts: every legitimate <script> carries this request's random nonce,
        // so an injected <script> or javascript: payload (XSS) is refused by the browser
        scriptSrc: [
          "'self'",
          (req, res) => `'nonce-${res.locals.cspNonce}'`,
          'https://cdnjs.cloudflare.com',
          'https://www.google.com/recaptcha/',
          'https://www.gstatic.com/recaptcha/'
        ],
        // Inline event-handler attributes (onclick=, onerror=...) are banned outright; see public/js/hv-ui.js
        scriptSrcAttr: ["'none'"],
        // Styles keep 'unsafe-inline' (style="" attributes + reCAPTCHA); CSS injection cannot execute script
        styleSrc: ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'],
        fontSrc: ["'self'", 'https://fonts.gstatic.com', 'data:'],
        imgSrc: ["'self'", 'https:', 'data:', 'blob:'],
        connectSrc: [
          "'self'",
          'https://fonts.googleapis.com',
          'https://fonts.gstatic.com',
          'https://www.google.com/recaptcha/'
        ],
        frameSrc: [
          "'self'",
          'https://www.google.com',
          'https://maps.google.com',
          'https://www.google.com/recaptcha/',
          'https://recaptcha.google.com/recaptcha/'
        ],
        objectSrc: ["'none'"],
        frameAncestors: ["'self'"],
        baseUri: ["'self'"],
        // Browsers POST every blocked script/style/frame here -> logged as CSP_VIOLATION in the Security Center
        reportUri: ['/api/security/csp-report'],
        reportTo: ['csp-endpoint']
      }
    },
    referrerPolicy: { policy: 'strict-origin-when-cross-origin' },
    crossOriginEmbedderPolicy: false
  });
  return function combinedSecurityHeaders(req, res, next) {
    // Fresh 128-bit CSP nonce per response, exposed to EJS as `cspNonce`
    res.locals.cspNonce = crypto.randomBytes(16).toString('base64');
    res.set('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()');
    res.set('Reporting-Endpoints', 'csp-endpoint="/api/security/csp-report"');
    return helmetMw(req, res, next);
  };
}

// OWASP A05: Prevent browsers/proxies from caching sensitive authenticated views
function noStoreHeaders(req, res, next) {
  res.set('Cache-Control', 'no-store, no-cache, must-revalidate, private');
  res.set('Pragma', 'no-cache');
  res.set('Expires', '0');
  next();
}

// OWASP A03: Recursively strip MongoDB operator keys ($ne, $gt, $where...) and dot-injection keys
function stripUnsafeKeys(obj, depth = 0) {
  if (!obj || typeof obj !== 'object' || depth > 8) return { cleaned: obj, stripped: 0 };
  let stripped = 0;
  if (Array.isArray(obj)) {
    const arr = obj.map((item) => {
      const res = stripUnsafeKeys(item, depth + 1);
      stripped += res.stripped;
      return res.cleaned;
    });
    return { cleaned: arr, stripped };
  }
  const out = {};
  for (const [k, v] of Object.entries(obj)) {
    if (k.startsWith('$') || k.includes('.') || k === '__proto__' || k === 'constructor' || k === 'prototype') {
      stripped += 1;
      continue;
    }
    const res = stripUnsafeKeys(v, depth + 1);
    stripped += res.stripped;
    out[k] = res.cleaned;
  }
  return { cleaned: out, stripped };
}

function noSqlSanitize(req, res, next) {
  let totalStripped = 0;
  if (req.body && typeof req.body === 'object') {
    const r = stripUnsafeKeys(req.body);
    req.body = r.cleaned;
    totalStripped += r.stripped;
  }
  if (req.query && typeof req.query === 'object') {
    const r = stripUnsafeKeys(req.query);
    req.query = r.cleaned;
    totalStripped += r.stripped;
  }
  if (totalStripped > 0) {
    writeAuditLog({
      action: 'NOSQL_INJECTION_BLOCKED',
      category: 'Security',
      severity: 'Warning',
      actor: req.adminUser?.email || req.customerUser?.email || 'anonymous',
      ip: req.ip,
      details: `Stripped ${totalStripped} unsafe operator key(s) on ${req.method} ${req.originalUrl}`,
      success: false
    });
  }
  next();
}

// OWASP A10: SSRF guard rejecting non-HTTPS URLs, localhost, link-local metadata (169.254.x.x), and private RFC1918 ranges
function isSafeExternalHttpsUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== 'string') return false;
  const trimmed = rawUrl.trim();
  if (!trimmed) return false;
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return false;
  }
  if (parsed.protocol !== 'https:') return false;
  const host = parsed.hostname.toLowerCase();
  if (!host || host === 'localhost' || host === '::1' || host === '[::1]' || host.endsWith('.local') || host.endsWith('.internal')) {
    return false;
  }
  // Reject IPv4 private / loopback / metadata ranges
  const ipv4Match = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4Match) {
    const [a, b] = [Number(ipv4Match[1]), Number(ipv4Match[2])];
    if (a === 127 || a === 10 || a === 0) return false;
    if (a === 169 && b === 254) return false;
    if (a === 172 && b >= 16 && b <= 31) return false;
    if (a === 192 && b === 168) return false;
  }
  if (host.startsWith('[fc') || host.startsWith('[fd') || host.startsWith('[fe80')) return false;
  return true;
}

const CSRF_TTL_MS = 1000 * 60 * 60 * 12;

if (!global._hvConsumedCsrf) {
  global._hvConsumedCsrf = new Map();
}

function signCsrfValue(nonce) {
  const sig = crypto.createHmac('sha256', getSecret('csrf')).update(nonce).digest('hex').slice(0, 24);
  return `${nonce}.${sig}`;
}

function generateCsrfToken() {
  const nonce = crypto.randomBytes(16).toString('hex');
  return signCsrfValue(nonce);
}

function verifyCsrfValue(token) {
  if (!token || typeof token !== 'string' || !token.includes('.')) return false;
  const parts = token.split('.');
  if (parts.length !== 2) return false;
  const [nonce, sig] = parts;
  if (!nonce || !sig) return false;
  const expected = signCsrfValue(nonce);
  const a = Buffer.from(token);
  const b = Buffer.from(expected);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function isCsrfNonceConsumed(token) {
  const nonce = String(token || '').split('.')[0];
  if (!nonce) return false;
  const exp = global._hvConsumedCsrf.get(nonce);
  if (!exp) return false;
  if (exp <= Date.now()) {
    global._hvConsumedCsrf.delete(nonce);
    return false;
  }
  return true;
}

function markCsrfNonceConsumed(token) {
  const nonce = String(token || '').split('.')[0];
  if (!nonce) return;
  const now = Date.now();
  global._hvConsumedCsrf.set(nonce, now + CSRF_TTL_MS);
  pruneMap(global._hvConsumedCsrf, 20000, (exp) => exp <= now);
}

function issueFreshCsrfCookie(res) {
  const nextToken = generateCsrfToken();
  res.cookie(cookieName(CSRF_COOKIE), nextToken, cookieOptions({ httpOnly: false, sameSite: 'lax', maxAge: CSRF_TTL_MS }));
  res.set('X-CSRF-Token', nextToken);
  res.locals.csrfToken = nextToken;
  return nextToken;
}

function csrfProtection(req, res, next) {
  // Purge any legacy unprefixed hv_csrf cookie in production so browsers only hold __Host-hv_csrf
  if (isProduction() && req.cookies && Object.prototype.hasOwnProperty.call(req.cookies, CSRF_COOKIE)) {
    res.clearCookie(CSRF_COOKIE, { path: '/' });
    res.clearCookie(CSRF_COOKIE, { path: '/', secure: true });
  }

  let token = readCookie(req, CSRF_COOKIE);
  if (!verifyCsrfValue(token) || isCsrfNonceConsumed(token)) {
    token = issueFreshCsrfCookie(res);
  } else {
    res.locals.csrfToken = token;
  }

  const method = req.method.toUpperCase();
  if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') {
    return next();
  }

  // Server-to-server payment gateway IPN webhooks authenticate via HMAC signatures instead of browser CSRF cookies
  const webhookPath = String(req.originalUrl || '').split('?')[0];
  // Signed gateway webhooks and browser-generated CSP reports never carry a user's CSRF token
  if (webhookPath === '/api/payments/momo-ipn' || webhookPath === '/api/payments/zalopay-callback' || webhookPath === '/api/security/csp-report') {
    return next();
  }

  // Verify submitted token matches cookie token, has valid HMAC signature, and has never been used before (single-use)
  const rawBodyCsrf = req.body && req.body._csrf;
  const submitted = String((Array.isArray(rawBodyCsrf) ? rawBodyCsrf[0] : rawBodyCsrf) || req.get('x-csrf-token') || '');
  const matches = submitted.length === token.length && crypto.timingSafeEqual(Buffer.from(submitted), Buffer.from(token));
  if (!submitted || !matches || !verifyCsrfValue(submitted) || isCsrfNonceConsumed(submitted)) {
    issueFreshCsrfCookie(res);
    if (req.xhr || (req.get('accept') || '').includes('application/json')) {
      return res.status(403).json({ error: 'Invalid or missing CSRF token.' });
    }
    return res.status(403).send('Phiên biểu mẫu hết hạn hoặc CSRF token không hợp lệ. Vui lòng tải lại trang và thử lại.');
  }

  // Read-only background recommendation fetch validates CSRF without burning the shared browser token across open Admin/Checkout tabs
  if (webhookPath !== '/api/ml/recommend') {
    // Per-submit CSRF rotation: burn the consumed nonce and immediately issue a brand-new signed CSRF token
    markCsrfNonceConsumed(submitted);
    issueFreshCsrfCookie(res);
  }

  return next();
}

// =============================================================================
// Phase 2: Application WAF, Persistent IP Blocklist & Auto-Ban (Criteria 4, 5, 6)
// =============================================================================
if (!global._hvWafState) {
  global._hvWafState = {
    blockedMap: new Map(),
    blockedLoadedAt: 0,
    blockedIndexEnsured: false,
    rateLimitIndexEnsured: false,
    strikesByIp: new Map(),
    adminWhitelistDoc: null,
    adminWhitelistLoadedAt: 0,
    disabledWafRules: new Set(),
    wafRulesLoadedAt: 0
  };
}

async function ensureBlockedIpIndex(db) {
  if (global._hvWafState.blockedIndexEnsured) return;
  global._hvWafState.blockedIndexEnsured = true;
  try {
    await db.collection('BlockedIps').createIndex({ expiresAt: 1 }, { expireAfterSeconds: 0 });
  } catch {
    // Non-blocking
  }
}

async function refreshBlockedIpsCache(force = false) {
  const now = Date.now();
  if (!force && now - global._hvWafState.blockedLoadedAt < 15000) {
    return global._hvWafState.blockedMap;
  }
  try {
    const db = await getDb();
    ensureBlockedIpIndex(db);
    const docs = await db.collection('BlockedIps').find({
      $or: [{ expiresAt: null }, { expiresAt: { $gt: new Date(now) } }]
    }).limit(500).toArray();
    const nextMap = new Map();
    for (const d of docs) {
      if (d.ip) nextMap.set(normalizeClientIp(d.ip), d);
    }
    global._hvWafState.blockedMap = nextMap;
    global._hvWafState.blockedLoadedAt = now;
  } catch {
    // Keep existing cached map if DB temporarily unreachable
  }
  return global._hvWafState.blockedMap;
}

async function blockIpAddress({ ip, reason = 'Suspicious activity', blockedBy = 'waf-auto', durationMinutes = 60, autoBanned = false }) {
  const normIp = normalizeClientIp(ip);
  if (!normIp || normIp === 'unknown') return null;
  const now = new Date();
  const expiresAt = durationMinutes > 0 ? new Date(now.getTime() + durationMinutes * 60 * 1000) : null;
  const doc = {
    _id: normIp,
    ip: normIp,
    reason: String(reason || '').slice(0, 240),
    blockedBy: String(blockedBy || 'admin').slice(0, 120),
    autoBanned: Boolean(autoBanned),
    createdAt: now,
    updatedAt: now,
    expiresAt
  };
  global._hvWafState.blockedMap.set(normIp, doc);
  try {
    const db = await getDb();
    await ensureBlockedIpIndex(db);
    await db.collection('BlockedIps').replaceOne({ _id: normIp }, doc, { upsert: true });
  } catch {
    // In-memory block still active
  }
  return doc;
}

async function unblockIpAddress(ip) {
  const normIp = normalizeClientIp(ip);
  if (!normIp) return false;
  global._hvWafState.blockedMap.delete(normIp);
  global._hvWafState.strikesByIp.delete(normIp);
  try {
    const db = await getDb();
    await db.collection('BlockedIps').deleteOne({ _id: normIp });
  } catch {
    // Non-blocking
  }
  return true;
}

async function listBlockedIps() {
  try {
    const db = await getDb();
    await ensureBlockedIpIndex(db);
    return db.collection('BlockedIps').find({
      $or: [{ expiresAt: null }, { expiresAt: { $gt: new Date() } }]
    }).sort({ createdAt: -1 }).limit(100).toArray();
  } catch {
    return Array.from(global._hvWafState.blockedMap.values());
  }
}

async function ipBlocklistGuard(req, res, next) {
  const ip = getClientIp(req);
  const blockedMap = await refreshBlockedIpsCache(false);
  const entry = blockedMap.get(ip);
  if (entry && (!entry.expiresAt || new Date(entry.expiresAt).getTime() > Date.now())) {
    if ((req.originalUrl || '').startsWith('/api')) {
      return res.status(403).json({
        error: 'Địa chỉ IP của bạn đang bị tường lửa ứng dụng (WAF) tạm chặn do phát hiện hành vi đáng ngờ.',
        code: 'WAF_IP_BLOCKED'
      });
    }
    return res.status(403).type('text/plain; charset=utf-8').send('403 Forbidden — Địa chỉ IP của bạn đang bị tường lửa ứng dụng (WAF) tạm chặn.');
  }
  return next();
}

// =============================================================================
// Admin IP Whitelist (Zero-Trust /admin & /api/dashboard/* access control)
// =============================================================================
function parseWhitelistEntry(raw) {
  const cleaned = String(raw || '').trim();
  if (!cleaned || cleaned.length > 64) return null;
  if (cleaned.includes('/')) {
    const parts = cleaned.split('/');
    if (parts.length !== 2) return null;
    const addr = normalizeClientIp(parts[0]);
    const family = net.isIP(addr);
    if (!family || !/^\d{1,3}$/.test(parts[1])) return null;
    const prefix = Number(parts[1]);
    const maxPrefix = family === 6 ? 128 : 32;
    if (prefix < 0 || prefix > maxPrefix) return null;
    return { cidr: `${addr}/${prefix}`, addr, prefix, family: family === 6 ? 'ipv6' : 'ipv4' };
  }
  const addr = normalizeClientIp(cleaned);
  const family = net.isIP(addr);
  if (!family) return null;
  return { cidr: addr, addr, prefix: null, family: family === 6 ? 'ipv6' : 'ipv4' };
}

function buildWhitelistBlockList(entries) {
  const bl = new net.BlockList();
  for (const item of entries || []) {
    const raw = typeof item === 'string' ? item : item?.cidr;
    const parsed = parseWhitelistEntry(raw);
    if (!parsed) continue;
    try {
      if (parsed.prefix !== null) {
        bl.addSubnet(parsed.addr, parsed.prefix, parsed.family);
      } else {
        bl.addAddress(parsed.addr, parsed.family);
      }
    } catch {
      // Skip malformed entry defensively
    }
  }
  return bl;
}

function getEnvAdminWhitelistEntries() {
  const raw = String(process.env.ADMIN_IP_WHITELIST || '').trim();
  if (!raw) return [];
  const seen = new Set();
  const list = [];
  for (const token of raw.split(/[,;\r\n]+/)) {
    const parsed = parseWhitelistEntry(token);
    if (!parsed || seen.has(parsed.cidr)) continue;
    seen.add(parsed.cidr);
    list.push({ cidr: parsed.cidr, label: 'Biến môi trường (.env)', source: 'env' });
  }
  return list;
}

function invalidateAdminIpWhitelistCache() {
  if (global._hvWafState) {
    global._hvWafState.adminWhitelistLoadedAt = 0;
  }
}

async function getAdminIpWhitelistConfig(force = false) {
  const now = Date.now();
  const envDisabled = process.env.ADMIN_IP_WHITELIST_DISABLE === 'true';
  const envEntries = getEnvAdminWhitelistEntries();
  if (force || !global._hvWafState.adminWhitelistLoadedAt || now - global._hvWafState.adminWhitelistLoadedAt >= 10000) {
    try {
      const db = await getDb();
      const doc = await db.collection('siteSettings').findOne({ settingsKey: 'hv_admin_ip_whitelist' });
      global._hvWafState.adminWhitelistDoc = doc || null;
      global._hvWafState.adminWhitelistLoadedAt = now;
    } catch {
      // Keep last known cached config if DB is temporarily unreachable
    }
  }

  const doc = global._hvWafState.adminWhitelistDoc;
  const dbEnabled = Boolean(doc && doc.enabled === true);
  const allowLoopback = doc && typeof doc.allowLoopback === 'boolean' ? doc.allowLoopback : true;
  const dbEntries = Array.isArray(doc?.entries)
    ? doc.entries
      .map((e) => {
        const parsed = parseWhitelistEntry(typeof e === 'string' ? e : e?.cidr);
        if (!parsed) return null;
        return {
          cidr: parsed.cidr,
          label: String(e?.label || '').trim().slice(0, 80),
          addedBy: String(e?.addedBy || '').trim().slice(0, 120),
          addedAt: e?.addedAt || null,
          source: 'db'
        };
      })
      .filter(Boolean)
    : [];

  const seen = new Set();
  const effectiveEntries = [];
  for (const item of [...envEntries, ...dbEntries]) {
    if (seen.has(item.cidr)) continue;
    seen.add(item.cidr);
    effectiveEntries.push(item);
  }

  const effectiveEnabled = !envDisabled && (dbEnabled || envEntries.length > 0);
  return {
    dbEnabled,
    envDisabled,
    envEnforced: !envDisabled && envEntries.length > 0,
    effectiveEnabled,
    allowLoopback,
    envEntries,
    dbEntries,
    effectiveEntries,
    updatedBy: doc?.updatedBy || null,
    updatedAt: doc?.updatedAt || null,
    _blockList: buildWhitelistBlockList(effectiveEntries)
  };
}

function isIpAllowedByWhitelist(rawIp, cfg) {
  const ip = normalizeClientIp(rawIp);
  if (!ip || ip === 'unknown') return false;
  if (cfg?.allowLoopback !== false && isLoopbackIp(ip)) return true;
  const family = net.isIP(ip);
  if (!family) return false;
  const bl = cfg?._blockList || buildWhitelistBlockList(cfg?.effectiveEntries || []);
  return bl.check(ip, family === 6 ? 'ipv6' : 'ipv4');
}

async function saveAdminIpWhitelistConfig({ enabled, allowLoopback, entries, updatedBy }) {
  const db = await getDb();
  const now = new Date();
  const seen = new Set();
  const cleanEntries = [];
  for (const item of Array.isArray(entries) ? entries : []) {
    const parsed = parseWhitelistEntry(typeof item === 'string' ? item : item?.cidr);
    if (!parsed || seen.has(parsed.cidr)) continue;
    seen.add(parsed.cidr);
    cleanEntries.push({
      cidr: parsed.cidr,
      label: String(item?.label || '').trim().slice(0, 80),
      addedBy: String(item?.addedBy || updatedBy || 'admin').trim().slice(0, 120),
      addedAt: item?.addedAt ? new Date(item.addedAt) : now
    });
    if (cleanEntries.length >= 100) break;
  }

  await db.collection('siteSettings').updateOne(
    { settingsKey: 'hv_admin_ip_whitelist' },
    {
      $set: {
        settingsKey: 'hv_admin_ip_whitelist',
        enabled: Boolean(enabled),
        allowLoopback: allowLoopback !== false,
        entries: cleanEntries,
        updatedBy: String(updatedBy || 'admin').slice(0, 120),
        updatedAt: now
      },
      $setOnInsert: { createdAt: now }
    },
    { upsert: true }
  );
  invalidateAdminIpWhitelistCache();
  return getAdminIpWhitelistConfig(true);
}

async function adminIpWhitelistGuard(req, res, next) {
  const cfg = await getAdminIpWhitelistConfig(false);
  if (!cfg.effectiveEnabled) return next();

  const ip = getClientIp(req);
  if (isIpAllowedByWhitelist(ip, cfg)) return next();

  const rawPath = String(req.originalUrl || req.path || '/admin').slice(0, 180);
  await writeAuditLog({
    action: 'ADMIN_IP_WHITELIST_BLOCKED',
    category: 'Security',
    severity: 'Warning',
    actor: req.adminUser?.email || 'anonymous',
    ip,
    userAgent: req.get('user-agent'),
    details: `Blocked ${req.method} ${rawPath} — IP ${ip} not in Admin IP Whitelist`,
    success: false
  });

  if (rawPath.startsWith('/api') || (req.get('accept') || '').includes('application/json')) {
    return res.status(403).json({
      error: 'Địa chỉ IP của bạn không nằm trong danh sách trắng (Admin IP Whitelist) được phép truy cập khu vực quản trị.',
      code: 'ADMIN_IP_NOT_WHITELISTED',
      clientIp: ip
    });
  }
  return res.status(403).type('text/plain; charset=utf-8').send(
    `403 Forbidden — Địa chỉ IP của bạn (${ip}) không nằm trong danh sách trắng (Admin IP Whitelist) được phép truy cập khu vực quản trị HV Travel.`
  );
}

const WAF_PROBE_PATH_REGEX = /(?:^|\/)(?:\.env(?:\.|$)|\.git(?:\/|$)|\.htaccess|\.aws(?:\/|$)|wp-admin(?:\/|$)|wp-login\.php|xmlrpc\.php|phpmyadmin(?:\/|$)|pma(?:\/|$)|adminer(?:\.php|$)|config\.php|backup\.sql|cgi-bin(?:\/|$)|actuator\/env)/i;
const WAF_TRAVERSAL_REGEX = /(?:\.\.[/\\]|%2e%2e(?:%2f|%5c|[/\\])|%252e%252e)/i;
// WAF signatures run on strings capped at 4000 chars (collectInspectableStrings) and use bounded {1,80} gaps
// eslint-disable-next-line security/detect-unsafe-regex
const WAF_SQLI_REGEX = /(?:\bunion\b[\s/+]+(?:all[\s/+]+)?\bselect\b|\bselect\b[\s\S]{1,80}\bfrom\b[\s\S]{1,80}\bwhere\b|(?:'|")\s*(?:or|and)\s+(?:'|")?\d+(?:'|")?\s*=\s*(?:'|")?\d+|\b(?:sleep|benchmark)\s*\(\s*\d+|\bwaitfor\s+delay\b|\b(?:drop|truncate)\s+table\b|\binformation_schema\b)/i;
const WAF_XSS_REGEX = /(?:<\s*script\b[^>]*>|<\s*svg\b[^>]{0,120}\bon[a-z]+\s*=|javascript\s*:|on(?:error|load|click|mouseover|focus|submit)\s*=\s*['"]?|<\s*(?:iframe|object|embed)\b[^>]*>|\bdocument\.cookie\b)/i;
// \x00 (null byte) is matched on purpose: null-byte injection is one of the blocked payload classes
// eslint-disable-next-line no-control-regex
const WAF_CMDI_REGEX = /(?:\x00|%00|\$\([^)]{1,80}\)|(?:;|&&|\|\|)\s*(?:cat|ls|wget|curl|nc|bash|sh|powershell|whoami|id)\b)/i;
const WAF_SSTI_REGEX = /(?:\{\{\s*(?:\d+\s*[*+\-/]\s*\d+|config|self|request|__class__|__mro__|lipsum)\b|<%[=-]?[\s\S]{1,80}%>|\$\{\s*\d+\s*[*+\-/]\s*\d+\s*\})/i;
const WAF_JNDI_REGEX = /\$\{\s*(?:jndi|lower|upper)\s*:/i;
const WAF_XXE_REGEX = /(?:<!\s*DOCTYPE\b[\s\S]{1,120}<!\s*ENTITY\b|<!\s*ENTITY\b[\s\S]{1,80}\b(?:SYSTEM|PUBLIC)\b)/i;
const WAF_CRLF_REGEX = /(?:%0d%0a|%0a%0d|\r\n)\s*(?:set-cookie|location|content-type|content-length|http\/1\.)/i;
const WAF_BLOCKED_METHODS = new Set(['TRACE', 'TRACK', 'CONNECT']);

const WAF_RULES_CATALOG = [
  { id: 'WAF_PROBE_BLOCKED', name: 'Chặn quét tệp nhạy cảm', owasp: 'A05', severity: 'High', pattern: '/.env, /.git, /wp-admin, /phpmyadmin, /backup.sql, /actuator/env' },
  { id: 'WAF_PATH_TRAVERSAL_BLOCKED', name: 'Chặn leo thư mục (Path Traversal)', owasp: 'A01', severity: 'High', pattern: '../, ..\\, %2e%2e%2f, %252e%252e' },
  { id: 'WAF_SQLI_BLOCKED', name: 'Chặn SQL Injection', owasp: 'A03', severity: 'Critical', pattern: "UNION SELECT, ' OR 1=1, SLEEP(), WAITFOR DELAY, DROP TABLE, information_schema" },
  { id: 'WAF_XSS_BLOCKED', name: 'Chặn Cross-Site Scripting (XSS)', owasp: 'A03', severity: 'High', pattern: '<script>, <svg onload=>, javascript:, onerror=, <iframe>, document.cookie' },
  { id: 'WAF_CMDI_BLOCKED', name: 'Chặn Command Injection & Null-Byte', owasp: 'A03', severity: 'Critical', pattern: '; cat / && bash / $(...) / %00' },
  { id: 'WAF_SSTI_BLOCKED', name: 'Chặn Template Injection (SSTI)', owasp: 'A03', severity: 'Critical', pattern: '{{7*7}}, {{config}}, <%= ... %>, ${7*7}' },
  { id: 'WAF_LOG4J_JNDI_BLOCKED', name: 'Chặn Log4Shell / JNDI Injection', owasp: 'A06', severity: 'Critical', pattern: '${jndi:ldap://...}, ${jndi:rmi://...}, ${lower:...}' },
  { id: 'WAF_XXE_BLOCKED', name: 'Chặn XML External Entity (XXE)', owasp: 'A05', severity: 'Critical', pattern: '<!DOCTYPE ... <!ENTITY>, <!ENTITY ... SYSTEM>' },
  { id: 'WAF_CRLF_BLOCKED', name: 'Chặn CRLF / HTTP Response Splitting', owasp: 'A03', severity: 'High', pattern: '%0d%0aSet-Cookie:, %0d%0aLocation:' },
  { id: 'WAF_BAD_METHOD_BLOCKED', name: 'Chặn HTTP Method nguy hiểm', owasp: 'A05', severity: 'Medium', pattern: 'TRACE, TRACK, CONNECT' }
];
const VALID_WAF_RULE_IDS = new Set(WAF_RULES_CATALOG.map((r) => r.id));

function invalidateWafRulesCache() {
  if (global._hvWafState) global._hvWafState.wafRulesLoadedAt = 0;
}

async function refreshWafRulesCache(force = false) {
  const now = Date.now();
  if (!global._hvWafState.disabledWafRules) global._hvWafState.disabledWafRules = new Set();
  if (!force && global._hvWafState.wafRulesLoadedAt && now - global._hvWafState.wafRulesLoadedAt < 10000) {
    return global._hvWafState.disabledWafRules;
  }
  try {
    const db = await getDb();
    const doc = await db.collection('siteSettings').findOne({ settingsKey: 'hv_waf_rules_config' });
    const disabled = Array.isArray(doc?.disabledRules)
      ? doc.disabledRules.filter((id) => VALID_WAF_RULE_IDS.has(id))
      : [];
    global._hvWafState.disabledWafRules = new Set(disabled);
    global._hvWafState.wafRulesLoadedAt = now;
  } catch {
    // Keep existing cached rule set if DB temporarily unavailable
  }
  return global._hvWafState.disabledWafRules;
}

async function getWafRulesConfig(force = false) {
  const disabledSet = await refreshWafRulesCache(force);
  return WAF_RULES_CATALOG.map((r) => ({
    ...r,
    enabled: !disabledSet.has(r.id)
  }));
}

async function toggleWafRule(ruleId, enabled, updatedBy = 'admin') {
  if (!VALID_WAF_RULE_IDS.has(ruleId)) return null;
  const db = await getDb();
  const disabledSet = new Set(await refreshWafRulesCache(true));
  if (enabled) disabledSet.delete(ruleId);
  else disabledSet.add(ruleId);
  const nextDisabled = Array.from(disabledSet);
  const now = new Date();
  await db.collection('siteSettings').updateOne(
    { settingsKey: 'hv_waf_rules_config' },
    {
      $set: {
        settingsKey: 'hv_waf_rules_config',
        disabledRules: nextDisabled,
        updatedBy: String(updatedBy || 'admin').slice(0, 120),
        updatedAt: now
      },
      $setOnInsert: { createdAt: now }
    },
    { upsert: true }
  );
  invalidateWafRulesCache();
  return getWafRulesConfig(true);
}

function collectInspectableStrings(obj, opts = {}, depth = 0, out = []) {
  if (obj === null || obj === undefined || depth > 6 || out.length > 80) return out;
  if (typeof obj === 'string') {
    if (obj.length > 0 && obj.length <= 4000) out.push({ key: opts.key || '', value: obj });
    return out;
  }
  if (Array.isArray(obj)) {
    for (const item of obj.slice(0, 40)) {
      collectInspectableStrings(item, opts, depth + 1, out);
    }
    return out;
  }
  if (typeof obj === 'object') {
    for (const [k, v] of Object.entries(obj)) {
      if (opts.skipKeys && opts.skipKeys.has(k)) continue;
      collectInspectableStrings(v, { ...opts, key: k }, depth + 1, out);
    }
  }
  return out;
}

function recordWafStrikeAndMaybeBan(ip, ruleName, pathStr) {
  const normIp = normalizeClientIp(ip);
  if (!normIp || isLoopbackIp(normIp)) return false;
  const now = Date.now();
  const windowMs = 15 * 60 * 1000;
  const prev = global._hvWafState.strikesByIp.get(normIp);
  const strikes = prev && (now - prev.firstAt < windowMs)
    ? { count: prev.count + 1, firstAt: prev.firstAt }
    : { count: 1, firstAt: now };
  global._hvWafState.strikesByIp.set(normIp, strikes);
  pruneMap(global._hvWafState.strikesByIp, 5000, (s) => now - s.firstAt >= windowMs);

  if (strikes.count >= 5) {
    blockIpAddress({
      ip: normIp,
      reason: `Auto-banned after ${strikes.count} WAF violations (last: ${ruleName} on ${pathStr})`,
      blockedBy: 'waf-auto',
      durationMinutes: 60,
      autoBanned: true
    }).catch(() => {});
    writeAuditLog({
      action: 'WAF_IP_AUTOBANNED',
      category: 'Security',
      severity: 'Critical',
      actor: 'waf',
      ip: normIp,
      details: `Auto-banned IP ${normIp} for 60m after ${strikes.count} WAF blocks (${ruleName})`,
      success: false
    });
    return true;
  }
  return false;
}

async function wafGuard(req, res, next) {
  const disabledRules = await refreshWafRulesCache(false);
  const isRuleOn = (ruleId) => !disabledRules.has(ruleId);

  const rawUrl = String(req.originalUrl || req.url || '');
  let decodedUrl = rawUrl;
  try {
    decodedUrl = decodeURIComponent(rawUrl);
  } catch {
    // Keep raw URL if malformed percent-encoding
  }

  const pathname = String(req.path || decodedUrl.split('?')[0] || '');
  const ip = getClientIp(req);
  const blockWith = (action, ruleDesc) => {
    recordWafStrikeAndMaybeBan(ip, action, pathname);
    writeAuditLog({
      action,
      category: 'Security',
      severity: 'Warning',
      actor: req.adminUser?.email || req.customerUser?.email || 'anonymous',
      ip,
      details: `${ruleDesc} on ${req.method} ${rawUrl.slice(0, 180)}`,
      success: false
    });
    if (pathname.startsWith('/api')) {
      return res.status(403).json({ error: 'Yêu cầu bị từ chối bởi Tường lửa Ứng dụng Web (WAF).', rule: action });
    }
    return res.status(403).type('text/plain; charset=utf-8').send('403 Forbidden — Yêu cầu chứa mẫu độc hại và đã bị Tường lửa Ứng dụng Web (WAF) chặn.');
  };

  // 0. Dangerous HTTP methods (TRACE / TRACK / CONNECT)
  if (isRuleOn('WAF_BAD_METHOD_BLOCKED') && WAF_BLOCKED_METHODS.has(String(req.method || '').toUpperCase())) {
    return blockWith('WAF_BAD_METHOD_BLOCKED', `Blocked dangerous HTTP method ${req.method}`);
  }

  // 1. Sensitive file / scanner probe paths
  if (isRuleOn('WAF_PROBE_BLOCKED') && (WAF_PROBE_PATH_REGEX.test(pathname) || WAF_PROBE_PATH_REGEX.test(decodedUrl.split('?')[0]))) {
    return blockWith('WAF_PROBE_BLOCKED', 'Blocked sensitive path probe');
  }

  // 2. Path traversal in URL / query
  if (isRuleOn('WAF_PATH_TRAVERSAL_BLOCKED') && (WAF_TRAVERSAL_REGEX.test(rawUrl) || WAF_TRAVERSAL_REGEX.test(decodedUrl))) {
    return blockWith('WAF_PATH_TRAVERSAL_BLOCKED', 'Blocked path traversal payload');
  }

  // 3. CRLF / HTTP response splitting in URL
  if (isRuleOn('WAF_CRLF_BLOCKED') && (WAF_CRLF_REGEX.test(rawUrl) || WAF_CRLF_REGEX.test(decodedUrl))) {
    return blockWith('WAF_CRLF_BLOCKED', 'Blocked CRLF / HTTP header injection in URL');
  }

  // 4. Command injection / null byte & JNDI / SSTI in URL / query
  if (isRuleOn('WAF_CMDI_BLOCKED') && (WAF_CMDI_REGEX.test(rawUrl) || WAF_CMDI_REGEX.test(decodedUrl))) {
    return blockWith('WAF_CMDI_BLOCKED', 'Blocked command injection / null byte in URL');
  }
  if (isRuleOn('WAF_LOG4J_JNDI_BLOCKED') && (WAF_JNDI_REGEX.test(rawUrl) || WAF_JNDI_REGEX.test(decodedUrl) || WAF_JNDI_REGEX.test(String(req.get('user-agent') || '')))) {
    return blockWith('WAF_LOG4J_JNDI_BLOCKED', 'Blocked Log4Shell / JNDI lookup payload');
  }
  if (isRuleOn('WAF_SSTI_BLOCKED') && (WAF_SSTI_REGEX.test(rawUrl) || WAF_SSTI_REGEX.test(decodedUrl))) {
    return blockWith('WAF_SSTI_BLOCKED', 'Blocked Server-Side Template Injection payload in URL');
  }

  // 5. Inspect query params for SQLi / XSS / SSTI / XXE / CRLF
  const queryStrings = collectInspectableStrings(req.query);
  for (const { key, value } of queryStrings) {
    if (isRuleOn('WAF_SQLI_BLOCKED') && WAF_SQLI_REGEX.test(value)) {
      return blockWith('WAF_SQLI_BLOCKED', `SQLi signature in query.${key}`);
    }
    if (isRuleOn('WAF_XSS_BLOCKED') && WAF_XSS_REGEX.test(value)) {
      return blockWith('WAF_XSS_BLOCKED', `XSS signature in query.${key}`);
    }
    if (isRuleOn('WAF_SSTI_BLOCKED') && WAF_SSTI_REGEX.test(value)) {
      return blockWith('WAF_SSTI_BLOCKED', `SSTI signature in query.${key}`);
    }
    if (isRuleOn('WAF_LOG4J_JNDI_BLOCKED') && WAF_JNDI_REGEX.test(value)) {
      return blockWith('WAF_LOG4J_JNDI_BLOCKED', `JNDI signature in query.${key}`);
    }
    if (isRuleOn('WAF_XXE_BLOCKED') && WAF_XXE_REGEX.test(value)) {
      return blockWith('WAF_XXE_BLOCKED', `XXE signature in query.${key}`);
    }
    if (isRuleOn('WAF_CRLF_BLOCKED') && WAF_CRLF_REGEX.test(value)) {
      return blockWith('WAF_CRLF_BLOCKED', `CRLF signature in query.${key}`);
    }
  }

  // 6. Inspect request body (exempt backup JSON payloads & admin rich-HTML fields that use xss allowlist sanitizer)
  const isBackupPayloadRoute = pathname.startsWith('/admin/security/backup/');
  const isAdminRichHtmlRoute = pathname.startsWith('/admin/tours') || pathname.startsWith('/admin/cms');
  if (req.body && typeof req.body === 'object' && !isBackupPayloadRoute) {
    const skipXssKeys = isAdminRichHtmlRoute ? new Set(['description', 'body']) : new Set();
    const bodyStrings = collectInspectableStrings(req.body, { skipKeys: new Set(['_csrf']) });
    for (const { key, value } of bodyStrings) {
      if (isRuleOn('WAF_PATH_TRAVERSAL_BLOCKED') && WAF_TRAVERSAL_REGEX.test(value) && key.toLowerCase().includes('url')) {
        return blockWith('WAF_PATH_TRAVERSAL_BLOCKED', `Traversal in body.${key}`);
      }
      if (isRuleOn('WAF_SQLI_BLOCKED') && WAF_SQLI_REGEX.test(value)) {
        return blockWith('WAF_SQLI_BLOCKED', `SQLi signature in body.${key}`);
      }
      if (isRuleOn('WAF_XSS_BLOCKED') && !skipXssKeys.has(key) && WAF_XSS_REGEX.test(value)) {
        return blockWith('WAF_XSS_BLOCKED', `XSS signature in body.${key}`);
      }
      if (isRuleOn('WAF_SSTI_BLOCKED') && WAF_SSTI_REGEX.test(value)) {
        return blockWith('WAF_SSTI_BLOCKED', `SSTI signature in body.${key}`);
      }
      if (isRuleOn('WAF_LOG4J_JNDI_BLOCKED') && WAF_JNDI_REGEX.test(value)) {
        return blockWith('WAF_LOG4J_JNDI_BLOCKED', `JNDI signature in body.${key}`);
      }
      if (isRuleOn('WAF_XXE_BLOCKED') && WAF_XXE_REGEX.test(value)) {
        return blockWith('WAF_XXE_BLOCKED', `XXE signature in body.${key}`);
      }
      if (isRuleOn('WAF_CRLF_BLOCKED') && WAF_CRLF_REGEX.test(value)) {
        return blockWith('WAF_CRLF_BLOCKED', `CRLF signature in body.${key}`);
      }
    }
  }

  return next();
}

// =============================================================================
// Phase 2: Serverless Distributed MongoDB Rate-Limit Store (with RAM fallback)
// =============================================================================
class MongoRateLimitStore {
  constructor({ prefix = 'rl', windowMs = 60000, persistThreshold = 1 } = {}) {
    this.prefix = prefix;
    this.windowMs = windowMs;
    this.persistThreshold = persistThreshold;
    this.localCounts = new Map();
    this.localKeys = false;
  }

  init(options) {
    if (options && options.windowMs) {
      this.windowMs = options.windowMs;
    }
  }

  _bumpLocal(key) {
    const now = Date.now();
    const existing = this.localCounts.get(key);
    if (!existing || existing.resetMs <= now) {
      const next = { hits: 1, resetMs: now + this.windowMs };
      this.localCounts.delete(key);
      this.localCounts.set(key, next);
      pruneMap(this.localCounts, 10000, (entry) => entry.resetMs <= now);
      return { totalHits: 1, resetTime: new Date(next.resetMs) };
    }
    existing.hits += 1;
    return { totalHits: existing.hits, resetTime: new Date(existing.resetMs) };
  }

  async increment(key) {
    const local = this._bumpLocal(key);
    // For high-throughput global limiter, persist to MongoDB once local hits reach threshold (0ms overhead for normal visitors)
    if (local.totalHits < this.persistThreshold) {
      return local;
    }
    const now = Date.now();
    const bucketId = `${this.prefix}:${Math.floor(now / this.windowMs)}:${hashIpKey(key)}`;
    const resetTime = new Date((Math.floor(now / this.windowMs) + 1) * this.windowMs);
    try {
      const db = await getDb();
      if (!global._hvWafState.rateLimitIndexEnsured) {
        global._hvWafState.rateLimitIndexEnsured = true;
        db.collection('RateLimitBuckets').createIndex({ resetTime: 1 }, { expireAfterSeconds: 0 }).catch(() => {});
      }
      const doc = await db.collection('RateLimitBuckets').findOneAndUpdate(
        { _id: bucketId },
        {
          $inc: { hits: 1 },
          $setOnInsert: { prefix: this.prefix, resetTime, createdAt: new Date(now) }
        },
        { upsert: true, returnDocument: 'after' }
      );
      const totalHits = Math.max(local.totalHits, Number(doc?.hits) || local.totalHits);
      return { totalHits, resetTime: doc?.resetTime ? new Date(doc.resetTime) : resetTime };
    } catch {
      return local;
    }
  }

  async decrement(key) {
    const existing = this.localCounts.get(key);
    if (existing && existing.hits > 0) existing.hits -= 1;
  }

  async resetKey(key) {
    this.localCounts.delete(key);
  }
}

const authRateLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 25,
  standardHeaders: true,
  legacyHeaders: false,
  validate: false,
  keyGenerator: (req) => getRateLimitKey(req),
  store: new MongoRateLimitStore({ prefix: 'auth', windowMs: 15 * 60 * 1000, persistThreshold: 1 }),
  message: 'Quá nhiều yêu cầu xác thực. Vui lòng thử lại sau 15 phút.'
});

// Global site-wide anti-DDoS rate limiter (hybrid RAM + Serverless MongoDB sync on high burst)
const GLOBAL_DDOS_LIMIT_PER_MIN = parseInt(process.env.GLOBAL_DDOS_LIMIT_PER_MIN, 10) || 60;
const globalDdosLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: GLOBAL_DDOS_LIMIT_PER_MIN,
  standardHeaders: true,
  legacyHeaders: false,
  validate: false,
  keyGenerator: (req) => getRateLimitKey(req),
  store: new MongoRateLimitStore({ prefix: 'global', windowMs: 60 * 1000, persistThreshold: 20 }),
  skip: (req) => req.path === '/api/health' || req.path === '/api/ping',
  handler: (req, res) => {
    writeAuditLog({
      action: 'DDOS_RATE_LIMIT_TRIGGERED',
      category: 'Security',
      severity: 'Warning',
      actor: req.adminUser?.email || req.customerUser?.email || 'anonymous',
      ip: getClientIp(req),
      details: `Exceeded global ${GLOBAL_DDOS_LIMIT_PER_MIN} req/min limit on ${req.originalUrl}`,
      success: false
    });
    if ((req.originalUrl || '').startsWith('/api')) {
      return res.status(429).json({ error: 'Hệ thống nhận quá nhiều yêu cầu từ địa chỉ của bạn. Vui lòng thử lại sau 1 phút.' });
    }
    return res.status(429).send('Bạn đang gửi yêu cầu quá nhanh. Vui lòng chờ 1 phút rồi tải lại trang.');
  }
});

// Dedicated strict rate limiter for booking creation, payment submission, and booking lookup
const paymentRateLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 15,
  standardHeaders: true,
  legacyHeaders: false,
  validate: false,
  keyGenerator: (req) => getRateLimitKey(req),
  store: new MongoRateLimitStore({ prefix: 'pay', windowMs: 15 * 60 * 1000, persistThreshold: 1 }),
  handler: (req, res) => {
    writeAuditLog({
      action: 'PAYMENT_RATE_LIMIT_TRIGGERED',
      category: 'Payment',
      severity: 'Warning',
      actor: req.customerUser?.email || 'guest',
      ip: getClientIp(req),
      details: `Exceeded payment/booking limit on ${req.originalUrl}`,
      success: false
    });
    if ((req.originalUrl || '').startsWith('/api')) {
      return res.status(429).json({ error: 'Bạn thao tác đặt chỗ/thanh toán quá nhanh. Vui lòng thử lại sau 15 phút.' });
    }
    return res.status(429).send('Bạn đang gửi quá nhiều yêu cầu đặt chỗ/thanh toán. Vui lòng thử lại sau 15 phút.');
  }
});

function rateLimitResponder(action, { apiMessage, htmlMessage, category = 'Security' }) {
  return (req, res) => {
    writeAuditLog({
      action,
      category,
      severity: 'Warning',
      actor: req.adminUser?.email || req.customerUser?.email || 'anonymous',
      ip: getClientIp(req),
      details: `Rate limit exceeded on ${req.method} ${String(req.originalUrl || '').slice(0, 180)}`,
      success: false
    });
    if ((req.originalUrl || '').startsWith('/api') || (req.get('accept') || '').includes('application/json')) {
      return res.status(429).json({ error: apiMessage });
    }
    return res.status(429).type('text/plain; charset=utf-8').send(htmlMessage);
  };
}

// Public JSON API: persisted in MongoDB so the quota is shared by every Vercel / Node instance
const apiRateLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 100,
  standardHeaders: true,
  legacyHeaders: false,
  validate: false,
  keyGenerator: (req) => getRateLimitKey(req),
  store: new MongoRateLimitStore({ prefix: 'api', windowMs: 60 * 1000, persistThreshold: 20 }),
  handler: rateLimitResponder('API_RATE_LIMIT_TRIGGERED', {
    apiMessage: 'Bạn gọi API quá nhanh. Vui lòng thử lại sau 1 phút.',
    htmlMessage: 'Bạn gửi yêu cầu quá nhanh. Vui lòng thử lại sau 1 phút.'
  })
});

// Search / filter / catalogue enumeration (tour search page, tour JSON, recommender): anti-scraping quota
const searchRateLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: parseInt(process.env.SEARCH_RATE_LIMIT_PER_MIN, 10) || 40,
  standardHeaders: true,
  legacyHeaders: false,
  validate: false,
  keyGenerator: (req) => getRateLimitKey(req),
  store: new MongoRateLimitStore({ prefix: 'search', windowMs: 60 * 1000, persistThreshold: 10 }),
  handler: rateLimitResponder('SEARCH_RATE_LIMIT_TRIGGERED', {
    apiMessage: 'Bạn tìm kiếm / tra cứu quá nhanh. Vui lòng thử lại sau 1 phút.',
    htmlMessage: 'Bạn tìm kiếm quá nhanh. Vui lòng chờ 1 phút rồi thử lại.'
  })
});

const SEARCH_QUERY_KEYS = ['search', 'q', 'region', 'city', 'sort', 'minPrice', 'maxPrice', 'freeCancel', 'page'];

// Applies searchRateLimiter only when the listing is actually being searched / filtered / paginated,
// so ordinary first-page browsing keeps using just the global limiter
function searchRateLimitWhenQueried(req, res, next) {
  const q = req.query || {};
  if (SEARCH_QUERY_KEYS.some((k) => q[k] !== undefined && q[k] !== '')) {
    return searchRateLimiter(req, res, next);
  }
  return next();
}

// Contact form gets its own bucket so spamming it can no longer burn the login/register quota
const contactRateLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 5,
  standardHeaders: true,
  legacyHeaders: false,
  validate: false,
  keyGenerator: (req) => getRateLimitKey(req),
  store: new MongoRateLimitStore({ prefix: 'contact', windowMs: 15 * 60 * 1000, persistThreshold: 1 }),
  handler: rateLimitResponder('CONTACT_RATE_LIMIT_TRIGGERED', {
    apiMessage: 'Bạn đã gửi quá nhiều yêu cầu liên hệ. Vui lòng thử lại sau 15 phút.',
    htmlMessage: 'Bạn đã gửi quá nhiều yêu cầu liên hệ. Vui lòng thử lại sau 15 phút hoặc gọi Hotline 1900 1808.'
  })
});

// Two-tier AI bot anti-token-drain protection (burst + hourly)
const aiBurstLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: parseInt(process.env.AI_BURST_PER_MIN, 10) || 15,
  standardHeaders: true,
  legacyHeaders: false,
  validate: false,
  keyGenerator: (req) => getRateLimitKey(req),
  message: { error: 'Bạn đang gửi tin nhắn hơi nhanh (tối đa 15 câu/phút). Vui lòng đợi vài giây.' }
});

const aiRateLimiter = rateLimit({
  windowMs: 60 * 60 * 1000,
  max: parseInt(process.env.AI_RATE_PER_HOUR, 10) || 120,
  standardHeaders: true,
  legacyHeaders: false,
  validate: false,
  keyGenerator: (req) => getRateLimitKey(req),
  message: { error: 'Bạn đã dùng hết hạn mức hỏi trợ lý trong giờ này. Vui lòng thử lại sau hoặc gọi 1900 1808.' }
});

// Persistent per-IP + global AI anti-token-drain protection (works across tabs, resets & Vercel Serverless instances)
if (!global._hvAiQuota) {
  global._hvAiQuota = {
    day: new Date().toISOString().slice(0, 10),
    tokensUsed: 0,
    ipTokens: new Map(),
    ipRequests: new Map(),
    lastByIp: new Map(),
    inFlightByIp: new Map(),
    ttlIndexEnsured: false
  };
}

function hashIpKey(ip) {
  return crypto.createHmac('sha256', getSecret('ip-hash')).update(String(ip || 'unknown')).digest('hex').slice(0, 16);
}

function resetLocalAiQuotaIfNewDay(today) {
  if (global._hvAiQuota.day !== today) {
    global._hvAiQuota.day = today;
    global._hvAiQuota.tokensUsed = 0;
    global._hvAiQuota.ipTokens.clear();
    global._hvAiQuota.ipRequests.clear();
    global._hvAiQuota.lastByIp.clear();
  }
}

async function ensureAiQuotaTtlIndex(db) {
  if (global._hvAiQuota.ttlIndexEnsured) return;
  global._hvAiQuota.ttlIndexEnsured = true;
  try {
    await db.collection('AiQuotaUsage').createIndex({ expiresAt: 1 }, { expireAfterSeconds: 0 });
  } catch {
    // Non-blocking
  }
}

async function checkAiTokenGuard(req, res, next) {
  const ip = getClientIp(req);
  const ipHash = hashIpKey(ip);
  const msg = String(req.body?.message || '').trim();

  if (msg.length > 500) {
    return res.status(400).json({ error: 'Câu hỏi quá dài (tối đa 500 ký tự). Vui lòng rút gọn nội dung.' });
  }

  // Anti-history-bomb: block forged/oversized conversation histories designed to multiply input tokens
  if (Array.isArray(req.body?.history)) {
    const rawHistory = req.body.history;
    const totalHistChars = rawHistory.reduce((acc, m) => acc + String(m?.content || '').length, 0);
    if (rawHistory.length > 16 || totalHistChars > 4000) {
      return res.status(400).json({ error: 'Lịch sử hội thoại vượt quá giới hạn cho phép. Vui lòng làm mới cuộc trò chuyện.' });
    }
  }

  const today = new Date().toISOString().slice(0, 10);
  resetLocalAiQuotaIfNewDay(today);

  // 1. Concurrency lock per IP (prevents opening 10 tabs/conversations and firing parallel token-burn requests)
  const now = Date.now();
  const inFlightAt = global._hvAiQuota.inFlightByIp.get(ipHash);
  if (inFlightAt && now - inFlightAt < 25000) {
    return res.status(429).json({ error: 'Bạn đang có một câu hỏi đang được xử lý. Vui lòng chờ phản hồi xong trước khi gửi tiếp.' });
  }

  // 2. Duplicate message spam guard per IP (even if user clicks Reset or opens a new tab)
  const prev = global._hvAiQuota.lastByIp.get(ipHash);
  if (prev && prev.msg === msg.toLowerCase() && now - prev.at < 20000) {
    return res.status(429).json({ error: 'Vui lòng chờ giây lát trước khi gửi lại cùng một câu hỏi.' });
  }

  // 3. Persistent MongoDB Per-IP Daily Request & Token Quota (survives tab resets, incognito & Serverless cold starts)
  const ipDailyReqCap = parseInt(process.env.AI_IP_DAILY_REQ_CAP, 10) || 150;
  const ipDailyTokenCap = parseInt(process.env.AI_IP_DAILY_TOKEN_CAP, 10) || 120000;
  const globalDailyTokenCap = parseInt(process.env.AI_DAILY_TOKEN_CAP, 10) || 500000;

  let ipRequestsToday = (global._hvAiQuota.ipRequests.get(ipHash) || 0) + 1;
  let ipTokensToday = global._hvAiQuota.ipTokens.get(ipHash) || 0;
  let globalTokensToday = global._hvAiQuota.tokensUsed;

  try {
    const db = await getDb();
    ensureAiQuotaTtlIndex(db);
    const expiresAt = new Date(now + 48 * 60 * 60 * 1000);
    const [ipDoc, globalDoc] = await Promise.all([
      db.collection('AiQuotaUsage').findOneAndUpdate(
        { _id: `ip:${today}:${ipHash}` },
        {
          $inc: { requests: 1 },
          $setOnInsert: { kind: 'ip', day: today, tokens: 0, expiresAt },
          $set: { updatedAt: new Date() }
        },
        { upsert: true, returnDocument: 'after' }
      ),
      db.collection('AiQuotaUsage').findOne({ _id: `global:${today}` })
    ]);
    if (ipDoc) {
      ipRequestsToday = Math.max(ipRequestsToday, Number(ipDoc.requests) || 0);
      ipTokensToday = Math.max(ipTokensToday, Number(ipDoc.tokens) || 0);
    }
    if (globalDoc) {
      globalTokensToday = Math.max(globalTokensToday, Number(globalDoc.tokens) || 0);
    }
  } catch {
    // Fall back to in-memory counters if MongoDB temporarily unavailable
  }

  global._hvAiQuota.ipRequests.set(ipHash, ipRequestsToday);
  if (global._hvAiQuota.ipRequests.size > 500) global._hvAiQuota.ipRequests.clear();

  if (ipRequestsToday > ipDailyReqCap || ipTokensToday >= ipDailyTokenCap) {
    writeAuditLog({
      action: 'AI_IP_QUOTA_EXCEEDED',
      category: 'Security',
      severity: 'Warning',
      actor: req.customerUser?.email || 'guest',
      ip,
      details: `Blocked IP token abuse (reqs=${ipRequestsToday}/${ipDailyReqCap}, tokens=${ipTokensToday}/${ipDailyTokenCap})`,
      success: false
    });
    return res.status(429).json({
      error: 'Bạn đã dùng hết hạn mức hỏi trợ lý trong ngày hôm nay. Bạn vẫn có thể đặt tour trực tiếp trên trang tour hoặc gọi Hotline 1900 1808.'
    });
  }

  global._hvAiQuota.lastByIp.set(ipHash, { msg: msg.toLowerCase(), at: now });
  if (global._hvAiQuota.lastByIp.size > 500) global._hvAiQuota.lastByIp.clear();

  // Acquire per-IP concurrency lock and always release when response finishes/closes
  global._hvAiQuota.inFlightByIp.set(ipHash, now);
  const releaseLock = () => {
    if (global._hvAiQuota.inFlightByIp.get(ipHash) === now) {
      global._hvAiQuota.inFlightByIp.delete(ipHash);
    }
  };
  res.once('finish', releaseLock);
  res.once('close', releaseLock);

  req.aiBudgetExceeded = globalTokensToday >= globalDailyTokenCap;
  return next();
}

async function recordAiTokens(tokens = 600, ip = '') {
  const safeTokens = Math.max(0, Math.round(Number(tokens) || 0));
  if (!safeTokens) return;
  const today = new Date().toISOString().slice(0, 10);
  resetLocalAiQuotaIfNewDay(today);

  global._hvAiQuota.tokensUsed += safeTokens;
  const ipHash = ip ? hashIpKey(ip) : '';
  if (ipHash) {
    global._hvAiQuota.ipTokens.set(ipHash, (global._hvAiQuota.ipTokens.get(ipHash) || 0) + safeTokens);
    if (global._hvAiQuota.ipTokens.size > 500) global._hvAiQuota.ipTokens.clear();
  }

  try {
    const db = await getDb();
    const expiresAt = new Date(Date.now() + 48 * 60 * 60 * 1000);
    const ops = [
      db.collection('AiQuotaUsage').updateOne(
        { _id: `global:${today}` },
        {
          $inc: { tokens: safeTokens, requests: 1 },
          $setOnInsert: { kind: 'global', day: today, expiresAt },
          $set: { updatedAt: new Date() }
        },
        { upsert: true }
      )
    ];
    if (ipHash) {
      ops.push(
        db.collection('AiQuotaUsage').updateOne(
          { _id: `ip:${today}:${ipHash}` },
          {
            $inc: { tokens: safeTokens },
            $setOnInsert: { kind: 'ip', day: today, requests: 0, expiresAt },
            $set: { updatedAt: new Date() }
          },
          { upsert: true }
        )
      );
    }
    await Promise.all(ops);
  } catch {
    // Non-blocking quota persistence
  }
}

// Anti-AI-Scraper & Automated Bot Guard
const BLOCKED_BOT_REGEX = /(GPTBot|ChatGPT-User|OAI-SearchBot|CCBot|ClaudeBot|anthropic-ai|Bytespider|Google-Extended|PerplexityBot|Meta-ExternalAgent|Diffbot|Amazonbot|Applebot-Extended|Scrapy|AhrefsBot|SemrushBot|MJ12bot|DotBot|DataForSeoBot|PetalBot|HTTrack|sqlmap|nikto|nmap|masscan)/i;

function antiAiScraperGuard(req, res, next) {
  res.set('X-Robots-Tag', 'noai, noimageai');
  const ua = String(req.get('user-agent') || '');
  if (ua && BLOCKED_BOT_REGEX.test(ua)) {
    writeAuditLog({
      action: 'AI_SCRAPER_BLOCKED',
      category: 'Security',
      severity: 'Warning',
      actor: 'bot',
      ip: getClientIp(req),
      details: `Blocked crawler UA: ${ua.slice(0, 100)} on ${req.originalUrl}`,
      success: false
    });
    return res.status(403).type('text/plain; charset=utf-8').send('Automated scraping and AI crawling are not permitted on HV Travel.');
  }
  return next();
}

// =============================================================================
// Anti-scraping: signed short-lived API client token
// =============================================================================
// Pages embed <meta name="hv-api-token">; catalogue JSON endpoints require it in the X-HV-Client header.
// The token is bound to the client's rate-limit key (IPv4 / IPv6 /64) and expires after 30 minutes, so a
// scraper cannot mint one token and replay it from a whole proxy pool, and must render a page per IP.
const API_TOKEN_TTL_MS = 30 * 60 * 1000;

function apiTokenSignature(expSec, clientKey) {
  return crypto.createHmac('sha256', getSecret('api-token')).update(`${expSec}|${clientKey}`).digest('hex').slice(0, 32);
}

function issueApiClientToken(req) {
  const expSec = Math.floor((Date.now() + API_TOKEN_TTL_MS) / 1000);
  return `${expSec}.${apiTokenSignature(expSec, getRateLimitKey(req))}`;
}

function verifyApiClientToken(req, token) {
  if (!token || typeof token !== 'string') return false;
  const [expRaw, sig] = token.split('.');
  const expSec = Number(expRaw);
  if (!Number.isInteger(expSec) || !sig || expSec * 1000 < Date.now()) return false;
  const expected = Buffer.from(apiTokenSignature(expSec, getRateLimitKey(req)));
  const given = Buffer.from(sig);
  return expected.length === given.length && crypto.timingSafeEqual(expected, given);
}

function requireApiClientToken(req, res, next) {
  if (req.adminUser) return next();
  if (verifyApiClientToken(req, String(req.get('x-hv-client') || ''))) return next();
  writeAuditLog({
    action: 'API_CLIENT_TOKEN_REJECTED',
    category: 'Security',
    severity: 'Info',
    actor: req.customerUser?.email || 'anonymous',
    ip: getClientIp(req),
    details: `Missing/invalid X-HV-Client on ${req.method} ${String(req.originalUrl || '').slice(0, 120)}`,
    success: false
  });
  return res.status(401).json({
    error: 'Thiếu hoặc sai mã truy cập API. Vui lòng tải lại trang.',
    code: 'API_CLIENT_TOKEN_REQUIRED'
  });
}

// =============================================================================
// Honeypots: invisible trap link (crawler) + invisible form field (form-filling bot)
// =============================================================================
const HONEYPOT_TRAP_PATH = '/hv-internal/catalog-export';

// Only reachable through a link hidden from humans and disallowed in robots.txt -> visitor is a scraper
async function honeypotTrap(req, res) {
  const ip = getClientIp(req);
  const exempt = isLoopbackIp(ip) || Boolean(req.adminUser);
  writeAuditLog({
    action: 'HONEYPOT_TRAP_HIT',
    category: 'Security',
    severity: 'Critical',
    actor: 'bot',
    ip,
    details: `Scraper followed hidden trap link (UA: ${String(req.get('user-agent') || '').slice(0, 100)})${exempt ? ' [exempt: not banned]' : ' -> IP banned 6h'}`,
    success: false
  });
  if (!exempt) {
    await blockIpAddress({ ip, reason: 'Honeypot: followed hidden anti-scraping trap link', blockedBy: 'honeypot', durationMinutes: 360, autoBanned: true }).catch(() => {});
  }
  return res.status(404).type('text/plain; charset=utf-8').send('404 - Không tìm thấy trang');
}

function isFormHoneypotTripped(req) {
  return Boolean(String((req.body && req.body.website) || '').trim());
}

function isSafeLocalUrl(url) {
  if (!url || typeof url !== 'string') return false;
  return url.startsWith('/') && !url.startsWith('//') && !url.startsWith('/\\');
}

// ---------------------------------------------------------------------------
// Tamper-evident audit trail: every entry carries:
//   1. `integrity`: HMAC-SHA256 over canonical fields (detects editing a row in MongoDB), AND
//   2. Blockchain-style Hash Chain (`chainSeq`, `prevHash`, `chainHash`): links each entry to its
//      predecessor so deleting or inserting rows in the middle of MongoDB breaks the chain immediately.
// ---------------------------------------------------------------------------
const AUDIT_SIGNED_FIELDS = ['action', 'category', 'severity', 'actorEmail', 'ipAddress', 'userAgent', 'details', 'success', 'source', 'timestamp'];
const AUDIT_CHAIN_GENESIS = 'GENESIS';

function computeAuditIntegrity(entry) {
  const canonical = AUDIT_SIGNED_FIELDS.map((k) => {
    const v = entry[k];
    return `${k}=${v instanceof Date ? v.toISOString() : String(v ?? '')}`;
  }).join('\n');
  return crypto.createHmac('sha256', getSecret('audit-log')).update(canonical).digest('hex');
}

function computeAuditChainHash(entry) {
  const payload = `${entry.chainSeq}|${entry.prevHash || AUDIT_CHAIN_GENESIS}|${entry.integrity || ''}`;
  return crypto.createHmac('sha256', getSecret('audit-log')).update(payload).digest('hex');
}

/** @returns {'valid'|'tampered'|'unsigned'} */
function verifyAuditEntry(entry) {
  if (!entry || !entry.integrity) return 'unsigned';
  const normalized = { ...entry, timestamp: entry.timestamp ? new Date(entry.timestamp) : entry.timestamp };
  const expected = Buffer.from(computeAuditIntegrity(normalized));
  const given = Buffer.from(String(entry.integrity));
  if (expected.length !== given.length || !crypto.timingSafeEqual(expected, given)) return 'tampered';
  if (entry.chainHash) {
    const expectedChain = Buffer.from(computeAuditChainHash({ ...normalized, integrity: String(entry.integrity) }));
    const givenChain = Buffer.from(String(entry.chainHash));
    if (expectedChain.length !== givenChain.length || !crypto.timingSafeEqual(expectedChain, givenChain)) return 'tampered';
  }
  return 'valid';
}

/**
 * Verifies a collection of audit entries for BOTH in-place edits (HMAC) AND deleted/inserted rows (Hash Chain).
 * Expects entries in any order; chained entries are sorted by `chainSeq` ascending.
 */
function verifyAuditChain(rows = []) {
  const counts = { valid: 0, tampered: 0, unsigned: 0, chained: 0, brokenLinks: 0, deletedRows: 0 };
  const tamperedIds = [];
  const brokenSeqs = [];
  const chainedRows = [];

  for (const row of rows) {
    const verdict = verifyAuditEntry(row);
    counts[verdict] += 1;
    if (verdict === 'tampered' && tamperedIds.length < 5) tamperedIds.push(String(row._id || 'unknown'));
    if (Number.isInteger(row.chainSeq) && row.chainHash) {
      chainedRows.push(row);
    }
  }

  chainedRows.sort((a, b) => a.chainSeq - b.chainSeq);
  counts.chained = chainedRows.length;

  for (let i = 1; i < chainedRows.length; i += 1) {
    const prev = chainedRows[i - 1];
    const curr = chainedRows[i];
    const seqGap = curr.chainSeq - prev.chainSeq;
    if (seqGap > 1) {
      counts.deletedRows += (seqGap - 1);
      counts.brokenLinks += 1;
      if (brokenSeqs.length < 5) brokenSeqs.push(`#${prev.chainSeq}->#${curr.chainSeq}`);
    } else if (seqGap <= 0 || String(curr.prevHash || '') !== String(prev.chainHash || '')) {
      counts.brokenLinks += 1;
      if (brokenSeqs.length < 5) brokenSeqs.push(`#${curr.chainSeq}`);
    }
  }

  return {
    ...counts,
    scanned: rows.length,
    tamperedIds,
    brokenSeqs,
    ok: counts.tampered === 0 && counts.brokenLinks === 0 && counts.deletedRows === 0
  };
}

let _auditChainQueue = Promise.resolve();

async function writeAuditLog({ action, category = 'Security', severity = 'Info', actor = 'system', ip = '', details = '', success = true, userAgent = '' }) {
  const now = new Date();
  const entry = {
    action,
    category,
    severity,
    actorEmail: actor,
    ipAddress: normalizeClientIp(ip),
    userAgent: String(userAgent || '').slice(0, 200),
    details,
    success,
    source: 'NodeJS-Web',
    timestamp: now,
    createdAt: now
  };
  entry.integrity = computeAuditIntegrity(entry);

  const persistTask = _auditChainQueue.then(async () => {
    try {
      const db = await getDb();
      const headColl = db.collection('AuditChainHead');
      const head = await headColl.findOne({ _id: 'main' });
      const prevSeq = Number.isInteger(head?.seq) ? head.seq : 0;
      const prevHash = typeof head?.hash === 'string' && head.hash ? head.hash : AUDIT_CHAIN_GENESIS;
      entry.chainSeq = prevSeq + 1;
      entry.prevHash = prevHash;
      entry.chainHash = computeAuditChainHash(entry);
      await db.collection('AuditLogs').insertOne(entry);
      await headColl.updateOne(
        { _id: 'main' },
        { $set: { seq: entry.chainSeq, hash: entry.chainHash, updatedAt: now } },
        { upsert: true }
      );
    } catch {
      // Non-blocking audit logging
    }
  });
  _auditChainQueue = persistTask.catch(() => {});
  await persistTask;

  if (_securityAlertNotifier) {
    Promise.resolve(_securityAlertNotifier(entry)).catch(() => {});
  }
}

module.exports = {
  enforceHttps,
  securityHeaders,
  noStoreHeaders,
  noSqlSanitize,
  stripUnsafeKeys,
  isSafeExternalHttpsUrl,
  ipBlocklistGuard,
  blockIpAddress,
  unblockIpAddress,
  listBlockedIps,
  refreshBlockedIpsCache,
  parseWhitelistEntry,
  isIpAllowedByWhitelist,
  getAdminIpWhitelistConfig,
  saveAdminIpWhitelistConfig,
  invalidateAdminIpWhitelistCache,
  adminIpWhitelistGuard,
  WAF_RULES_CATALOG,
  getWafRulesConfig,
  toggleWafRule,
  invalidateWafRulesCache,
  wafGuard,
  getClientIp,
  getRateLimitKey,
  issueApiClientToken,
  verifyApiClientToken,
  requireApiClientToken,
  HONEYPOT_TRAP_PATH,
  honeypotTrap,
  isFormHoneypotTripped,
  isCloudflareIp,
  pruneMap,
  normalizeClientIp,
  searchRateLimiter,
  searchRateLimitWhenQueried,
  contactRateLimiter,
  antiAiScraperGuard,
  csrfProtection,
  globalDdosLimiter,
  paymentRateLimiter,
  authRateLimiter,
  apiRateLimiter,
  aiBurstLimiter,
  aiRateLimiter,
  checkAiTokenGuard,
  recordAiTokens,
  hashIpKey,
  isSafeLocalUrl,
  setSecurityAlertNotifier,
  writeAuditLog,
  computeAuditIntegrity,
  computeAuditChainHash,
  verifyAuditEntry,
  verifyAuditChain
};
