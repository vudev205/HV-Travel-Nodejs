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
    crossOriginEmbedderPolicy: false
  });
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
  csrfProtection,
  authRateLimiter,
  apiRateLimiter,
  aiRateLimiter,
  isSafeLocalUrl,
  writeAuditLog
};
