const crypto = require('crypto');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const { getDb } = require('../config/db');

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

function enforceHttps(req, res, next) {
  const shouldForce = process.env.FORCE_HTTPS === 'true' || (process.env.NODE_ENV === 'production' && process.env.FORCE_HTTPS !== 'false');
  if (!shouldForce) return next();

  const host = String(req.get('host') || '').toLowerCase();
  if (!host || host.startsWith('localhost') || host.startsWith('127.0.0.1') || host.startsWith('[::1]')) {
    return next();
  }

  const forwardedProto = String(req.get('x-forwarded-proto') || '').split(',')[0].trim().toLowerCase();
  const isHttps = req.secure || forwardedProto === 'https';
  if (!isHttps) {
    return res.redirect(301, `https://${host}${req.originalUrl}`);
  }
  return next();
}

function securityHeaders() {
  return helmet({
    hsts: {
      maxAge: 31536000,
      includeSubDomains: true,
      preload: true
    },
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'", "'unsafe-inline'", 'https://cdn.tailwindcss.com', 'https://cdnjs.cloudflare.com'],
        scriptSrcAttr: ["'unsafe-inline'"],
        styleSrc: ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com', 'https://cdn.tailwindcss.com'],
        fontSrc: ["'self'", 'https://fonts.gstatic.com', 'data:'],
        imgSrc: ["'self'", 'https:', 'data:', 'blob:'],
        connectSrc: ["'self'", 'https://fonts.googleapis.com', 'https://fonts.gstatic.com'],
        frameSrc: ["'self'", 'https://www.google.com', 'https://maps.google.com'],
        objectSrc: ["'none'"],
        frameAncestors: ["'self'"],
        baseUri: ["'self'"]
      }
    },
    referrerPolicy: { policy: 'strict-origin-when-cross-origin' },
    crossOriginEmbedderPolicy: false
  });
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

function signCsrfValue(nonce) {
  const secret = process.env.CSRF_SECRET || process.env.JWT_SECRET || 'hv-travel-csrf-dev';
  const sig = crypto.createHmac('sha256', secret).update(nonce).digest('hex').slice(0, 24);
  return `${nonce}.${sig}`;
}

function verifyCsrfValue(token) {
  if (!token || typeof token !== 'string' || !token.includes('.')) return false;
  const [nonce, sig] = token.split('.');
  if (!nonce || !sig) return false;
  const expected = signCsrfValue(nonce);
  const a = Buffer.from(token);
  const b = Buffer.from(expected);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function csrfProtection(req, res, next) {
  let token = req.cookies && req.cookies[CSRF_COOKIE];
  if (!verifyCsrfValue(token)) {
    const nonce = crypto.randomBytes(16).toString('hex');
    token = signCsrfValue(nonce);
    res.cookie(CSRF_COOKIE, token, {
      httpOnly: false,
      sameSite: 'lax',
      secure: process.env.NODE_ENV === 'production',
      maxAge: 1000 * 60 * 60 * 12
    });
  }

  res.locals.csrfToken = token;

  const method = req.method.toUpperCase();
  if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') {
    return next();
  }

  // Server-to-server payment gateway IPN webhooks authenticate via HMAC signatures instead of browser CSRF cookies
  if ((req.originalUrl || '').startsWith('/api/payments/momo-ipn')) {
    return next();
  }

  // Allow stateless read-only JSON APIs if any; enforce CSRF on all form/state-changing routes
  const submitted = (req.body && req.body._csrf) || req.get('x-csrf-token') || '';
  if (!submitted || submitted !== token || !verifyCsrfValue(submitted)) {
    if (req.xhr || (req.get('accept') || '').includes('application/json')) {
      return res.status(403).json({ error: 'Invalid or missing CSRF token.' });
    }
    return res.status(403).send('Phiên biểu mẫu hết hạn hoặc CSRF token không hợp lệ. Vui lòng tải lại trang và thử lại.');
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
    strikesByIp: new Map()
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
  const ip = normalizeClientIp(req.ip);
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

const WAF_PROBE_PATH_REGEX = /(?:^|\/)(?:\.env(?:\.|$)|\.git(?:\/|$)|\.htaccess|\.aws(?:\/|$)|wp-admin(?:\/|$)|wp-login\.php|xmlrpc\.php|phpmyadmin(?:\/|$)|pma(?:\/|$)|adminer(?:\.php|$)|config\.php|backup\.sql|cgi-bin(?:\/|$)|actuator\/env)/i;
const WAF_TRAVERSAL_REGEX = /(?:\.\.[/\\]|%2e%2e(?:%2f|%5c|[/\\])|%252e%252e)/i;
const WAF_SQLI_REGEX = /(?:\bunion\b[\s/+]+(?:all[\s/+]+)?\bselect\b|\bselect\b[\s\S]{1,80}\bfrom\b[\s\S]{1,80}\bwhere\b|(?:'|")\s*(?:or|and)\s+(?:'|")?\d+(?:'|")?\s*=\s*(?:'|")?\d+|\b(?:sleep|benchmark)\s*\(\s*\d+|\bwaitfor\s+delay\b|\b(?:drop|truncate)\s+table\b|\binformation_schema\b)/i;
const WAF_XSS_REGEX = /(?:<\s*script\b[^>]*>|javascript\s*:|on(?:error|load|click|mouseover|focus|submit)\s*=\s*['"]?|<\s*(?:iframe|object|embed)\b[^>]*>|\bdocument\.cookie\b)/i;
const WAF_CMDI_REGEX = /(?:\x00|%00|\$\([^)]{1,80}\)|(?:;|&&|\|\|)\s*(?:cat|ls|wget|curl|nc|bash|sh|powershell|whoami|id)\b)/i;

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
  if (global._hvWafState.strikesByIp.size > 1000) global._hvWafState.strikesByIp.clear();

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

function wafGuard(req, res, next) {
  const rawUrl = String(req.originalUrl || req.url || '');
  let decodedUrl = rawUrl;
  try {
    decodedUrl = decodeURIComponent(rawUrl);
  } catch {
    // Keep raw URL if malformed percent-encoding
  }

  const pathname = String(req.path || decodedUrl.split('?')[0] || '');
  const ip = normalizeClientIp(req.ip);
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

  // 1. Sensitive file / scanner probe paths
  if (WAF_PROBE_PATH_REGEX.test(pathname) || WAF_PROBE_PATH_REGEX.test(decodedUrl.split('?')[0])) {
    return blockWith('WAF_PROBE_BLOCKED', 'Blocked sensitive path probe');
  }

  // 2. Path traversal in URL / query
  if (WAF_TRAVERSAL_REGEX.test(rawUrl) || WAF_TRAVERSAL_REGEX.test(decodedUrl)) {
    return blockWith('WAF_PATH_TRAVERSAL_BLOCKED', 'Blocked path traversal payload');
  }

  // 3. Command injection / null byte in URL / query
  if (WAF_CMDI_REGEX.test(rawUrl) || WAF_CMDI_REGEX.test(decodedUrl)) {
    return blockWith('WAF_CMDI_BLOCKED', 'Blocked command injection / null byte in URL');
  }

  // 4. Inspect query params for SQLi / XSS
  const queryStrings = collectInspectableStrings(req.query);
  for (const { key, value } of queryStrings) {
    if (WAF_SQLI_REGEX.test(value)) {
      return blockWith('WAF_SQLI_BLOCKED', `SQLi signature in query.${key}`);
    }
    if (WAF_XSS_REGEX.test(value)) {
      return blockWith('WAF_XSS_BLOCKED', `XSS signature in query.${key}`);
    }
  }

  // 5. Inspect request body (exempt backup JSON payloads & admin rich-HTML fields that use xss allowlist sanitizer)
  const isBackupPayloadRoute = pathname.startsWith('/admin/security/backup/');
  const isAdminRichHtmlRoute = pathname.startsWith('/admin/tours') || pathname.startsWith('/admin/cms');
  if (req.body && typeof req.body === 'object' && !isBackupPayloadRoute) {
    const skipXssKeys = isAdminRichHtmlRoute ? new Set(['description', 'body']) : new Set();
    const bodyStrings = collectInspectableStrings(req.body, { skipKeys: new Set(['_csrf']) });
    for (const { key, value } of bodyStrings) {
      if (WAF_TRAVERSAL_REGEX.test(value) && key.toLowerCase().includes('url')) {
        return blockWith('WAF_PATH_TRAVERSAL_BLOCKED', `Traversal in body.${key}`);
      }
      if (WAF_SQLI_REGEX.test(value)) {
        return blockWith('WAF_SQLI_BLOCKED', `SQLi signature in body.${key}`);
      }
      if (!skipXssKeys.has(key) && WAF_XSS_REGEX.test(value)) {
        return blockWith('WAF_XSS_BLOCKED', `XSS signature in body.${key}`);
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
      this.localCounts.set(key, next);
      if (this.localCounts.size > 1500) this.localCounts.clear();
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
  store: new MongoRateLimitStore({ prefix: 'auth', windowMs: 15 * 60 * 1000, persistThreshold: 1 }),
  message: 'Quá nhiều yêu cầu xác thực. Vui lòng thử lại sau 15 phút.'
});

// Global site-wide anti-DDoS rate limiter (hybrid RAM + Serverless MongoDB sync on high burst)
const globalDdosLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 180,
  standardHeaders: true,
  legacyHeaders: false,
  validate: false,
  store: new MongoRateLimitStore({ prefix: 'global', windowMs: 60 * 1000, persistThreshold: 40 }),
  skip: (req) => req.path === '/api/health' || req.path === '/api/ping',
  handler: (req, res) => {
    writeAuditLog({
      action: 'DDOS_RATE_LIMIT_TRIGGERED',
      category: 'Security',
      severity: 'Warning',
      actor: req.adminUser?.email || req.customerUser?.email || 'anonymous',
      ip: req.ip,
      details: `Exceeded global 180 req/min limit on ${req.originalUrl}`,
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
  store: new MongoRateLimitStore({ prefix: 'pay', windowMs: 15 * 60 * 1000, persistThreshold: 1 }),
  handler: (req, res) => {
    writeAuditLog({
      action: 'PAYMENT_RATE_LIMIT_TRIGGERED',
      category: 'Payment',
      severity: 'Warning',
      actor: req.customerUser?.email || 'guest',
      ip: req.ip,
      details: `Exceeded payment/booking limit on ${req.originalUrl}`,
      success: false
    });
    if ((req.originalUrl || '').startsWith('/api')) {
      return res.status(429).json({ error: 'Bạn thao tác đặt chỗ/thanh toán quá nhanh. Vui lòng thử lại sau 15 phút.' });
    }
    return res.status(429).send('Bạn đang gửi quá nhiều yêu cầu đặt chỗ/thanh toán. Vui lòng thử lại sau 15 phút.');
  }
});

const apiRateLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 100,
  standardHeaders: true,
  legacyHeaders: false,
  validate: false
});

// Two-tier AI bot anti-token-drain protection (burst + hourly)
const aiBurstLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 6,
  standardHeaders: true,
  legacyHeaders: false,
  validate: false,
  message: { error: 'Bạn đang gửi tin nhắn hơi nhanh (tối đa 6 câu/phút). Vui lòng đợi vài giây.' }
});

const aiRateLimiter = rateLimit({
  windowMs: 60 * 60 * 1000,
  max: 35,
  standardHeaders: true,
  legacyHeaders: false,
  validate: false,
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
  const secret = process.env.JWT_SECRET || 'hv-travel-ip-salt';
  return crypto.createHmac('sha256', secret).update(String(ip || 'unknown')).digest('hex').slice(0, 16);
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
  const ip = req.ip || 'unknown';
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
  const ipDailyReqCap = parseInt(process.env.AI_IP_DAILY_REQ_CAP, 10) || 45;
  const ipDailyTokenCap = parseInt(process.env.AI_IP_DAILY_TOKEN_CAP, 10) || 18000;
  const globalDailyTokenCap = parseInt(process.env.AI_DAILY_TOKEN_CAP, 10) || 120000;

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
      ip: req.ip,
      details: `Blocked crawler UA: ${ua.slice(0, 100)} on ${req.originalUrl}`,
      success: false
    });
    return res.status(403).type('text/plain; charset=utf-8').send('Automated scraping and AI crawling are not permitted on HV Travel.');
  }
  return next();
}

function isSafeLocalUrl(url) {
  if (!url || typeof url !== 'string') return false;
  return url.startsWith('/') && !url.startsWith('//') && !url.startsWith('/\\');
}

async function writeAuditLog({ action, category = 'Security', severity = 'Info', actor = 'system', ip = '', details = '', success = true }) {
  const entry = {
    action,
    category,
    severity,
    actorEmail: actor,
    ipAddress: normalizeClientIp(ip),
    details,
    success,
    source: 'NodeJS-Web',
    timestamp: new Date(),
    createdAt: new Date()
  };
  try {
    const db = await getDb();
    await db.collection('AuditLogs').insertOne(entry);
  } catch {
    // Non-blocking audit logging
  }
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
  wafGuard,
  normalizeClientIp,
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
  writeAuditLog
};
