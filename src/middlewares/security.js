const crypto = require('crypto');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const { getDb } = require('../config/db');

const CSRF_COOKIE = 'hv_csrf';

function securityHeaders() {
  return helmet({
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

const authRateLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 25,
  standardHeaders: true,
  legacyHeaders: false,
  validate: false,
  message: 'Quá nhiều yêu cầu xác thực. Vui lòng thử lại sau 15 phút.'
});

const apiRateLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 120,
  standardHeaders: true,
  legacyHeaders: false,
  validate: false
});

const aiRateLimiter = rateLimit({
  windowMs: 5 * 60 * 1000,
  max: 25,
  standardHeaders: true,
  legacyHeaders: false,
  validate: false,
  message: { error: 'Bạn đang gửi câu hỏi hơi nhanh. Vui lòng chờ ít phút rồi thử lại.' }
});

function isSafeLocalUrl(url) {
  if (!url || typeof url !== 'string') return false;
  return url.startsWith('/') && !url.startsWith('//') && !url.startsWith('/\\');
}

async function writeAuditLog({ action, category = 'Security', severity = 'Info', actor = 'system', ip = '', details = '', success = true }) {
  try {
    const db = await getDb();
    await db.collection('AuditLogs').insertOne({
      action,
      category,
      severity,
      actorEmail: actor,
      ipAddress: ip,
      details,
      success,
      source: 'NodeJS-Web',
      timestamp: new Date(),
      createdAt: new Date()
    });
  } catch {
    // Non-blocking audit logging
  }
}

module.exports = {
  securityHeaders,
  noStoreHeaders,
  noSqlSanitize,
  stripUnsafeKeys,
  isSafeExternalHttpsUrl,
  csrfProtection,
  authRateLimiter,
  apiRateLimiter,
  aiRateLimiter,
  isSafeLocalUrl,
  writeAuditLog
};
