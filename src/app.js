const fs = require('fs');
const path = require('path');
if (!process.env.VERCEL) {
  require('dotenv').config({ path: path.join(__dirname, '..', '.env') });
}

const express = require('express');
const ejs = require('ejs');
const cookieParser = require('cookie-parser');

const {
  enforceHttps,
  securityHeaders,
  ipBlocklistGuard,
  antiAiScraperGuard,
  globalDdosLimiter,
  wafGuard,
  noSqlSanitize,
  csrfProtection,
  setSecurityAlertNotifier,
  issueApiClientToken,
  HONEYPOT_TRAP_PATH,
  honeypotTrap
} = require('./middlewares/security');
const { dispatchSecurityAlert } = require('./services/securityAlertService');
setSecurityAlertNotifier(dispatchSecurityAlert);
const { i18nMiddleware } = require('./middlewares/i18n');
const { attachAuthUsers } = require('./middlewares/auth');
const { attachCmsLocals, DEFAULT_SITE_CONFIG, makeCmsSectionAccessor } = require('./services/cmsService');
const { getRecaptchaConfig, isRecaptchaActiveForRequest } = require('./services/recaptchaService');
const helpers = require('./services/dataHelpers');

const publicRoutes = require('./routes/public.routes');
const bookingRoutes = require('./routes/booking.routes');
const customerRoutes = require('./routes/customer.routes');
const customer2faRoutes = require('./routes/customer-2fa.routes');
const customerPrivacyRoutes = require('./routes/customer-privacy.routes');
const { customerPasskeyRouter } = require('./routes/passkey.routes');
const adminRoutes = require('./routes/admin.routes');
const apiRoutes = require('./routes/api.routes');

const app = express();

// Resolve views directory reliably on both local Node and Vercel Serverless (/var/task)
const candidateViewsDirs = [
  path.join(__dirname, 'views'),
  path.join(process.cwd(), 'src', 'views')
];
const viewsDir = candidateViewsDirs.find((dir) => fs.existsSync(dir)) || candidateViewsDirs[0];

app.set('trust proxy', 1);
app.engine('ejs', ejs.__express);
app.set('view engine', 'ejs');
app.set('views', viewsDir);
const isWatchMode = process.env.HV_WATCH_RELOAD === 'true'
  || (Array.isArray(process.execArgv) && process.execArgv.some((a) => a === '--watch' || a.startsWith('--watch-path')));
if (isWatchMode) {
  app.set('view cache', false);
}

app.use(enforceHttps);
app.use(securityHeaders());
app.use(ipBlocklistGuard);
app.use(antiAiScraperGuard);
app.use(globalDdosLimiter);
// Body size limits: 100kb for every public form / JSON call; only the authenticated back-office
// (rich-HTML tour & CMS editors, backup restore payloads) may send up to 2mb
const smallBodyParsers = [express.urlencoded({ extended: true, limit: '100kb' }), express.json({ limit: '100kb' })];
const largeBodyParsers = [express.urlencoded({ extended: true, limit: '2mb' }), express.json({ limit: '2mb' })];
app.use((req, res, next) => {
  const [urlencoded, json] = (req.path === '/admin' || req.path.startsWith('/admin/')) ? largeBodyParsers : smallBodyParsers;
  urlencoded(req, res, (err) => (err ? next(err) : json(req, res, next)));
});
app.use(cookieParser());
app.use(noSqlSanitize);
app.use(wafGuard);

// Serve RFC 9116 security.txt for responsible vulnerability disclosure
app.get('/.well-known/security.txt', (req, res) => {
  const email = (process.env.SECURITY_ALERT_EMAIL || 'security@hvtravel.vn').trim();
  const expires = new Date(Date.now() + 365 * 24 * 60 * 60 * 1000).toISOString();
  const host = req.get('host') || 'hvtravel.vn';
  const body = [
    `Contact: mailto:${email}`,
    `Expires: ${expires}`,
    `Preferred-Languages: vi, en`,
    `Policy: https://${host}/privacy-security`,
    `Canonical: https://${host}/.well-known/security.txt`,
    ''
  ].join('\n');
  return res.type('text/plain; charset=utf-8').send(body);
});

// Serve robots.txt cleanly on both local Node and Vercel Serverless
app.get('/robots.txt', (req, res) => {
  const robotsPath = path.join(__dirname, '..', 'public', 'robots.txt');
  if (fs.existsSync(robotsPath)) {
    return res.type('text/plain; charset=utf-8').sendFile(robotsPath);
  }
  return res.type('text/plain; charset=utf-8').send('User-agent: GPTBot\nDisallow: /\nUser-agent: CCBot\nDisallow: /\nUser-agent: ClaudeBot\nDisallow: /\nUser-agent: *\nAllow: /\nDisallow: /admin/\nDisallow: /portal/\n');
});

const publicDir = path.join(__dirname, '..', 'public');

// Cache-busting version for the compiled CSS / shared JS (static files are cached for 1 day)
const ASSET_VERSION = (() => {
  try {
    const hash = require('crypto').createHash('sha256');
    for (const rel of ['css/hv-public.css', 'css/hv-admin.css', 'js/hv-ui.js', 'js/hv-passkey.js']) {
      const p = path.join(publicDir, rel);
      if (fs.existsSync(p)) hash.update(fs.readFileSync(p));
    }
    return hash.digest('hex').slice(0, 10);
  } catch {
    return String(Date.now());
  }
})();
app.locals.assetVersion = ASSET_VERSION;
if (fs.existsSync(publicDir)) {
  app.use(express.static(publicDir, { maxAge: '1d' }));
}

app.use(i18nMiddleware);
app.use(attachAuthUsers);

// Anti-scraping trap: only reachable via a link hidden from humans and disallowed in robots.txt
app.get(HONEYPOT_TRAP_PATH, honeypotTrap);

app.use(attachCmsLocals);
app.use(csrfProtection);

// Expose formatting/sanitization helpers, reCAPTCHA config & the per-client API token to every EJS template
app.use((req, res, next) => {
  res.locals.h = helpers;
  const rc = getRecaptchaConfig();
  res.locals.recaptcha = { enabled: isRecaptchaActiveForRequest(req), siteKey: rc.siteKey };
  res.locals.apiClientToken = issueApiClientToken(req);
  res.locals.honeypotTrapPath = HONEYPOT_TRAP_PATH;
  next();
});

app.use('/api', apiRoutes);
app.use('/admin', adminRoutes);
app.use('/booking', bookingRoutes);
app.use('/', customer2faRoutes);
app.use('/', customerPrivacyRoutes);
app.use('/', customerPasskeyRouter);
app.use('/', customerRoutes);
app.use('/', publicRoutes);

app.use((req, res) => {
  res.status(404).render('public/not-found', {
    title: 'Không tìm thấy trang',
    activePage: ''
  }, (renderErr, html) => {
    if (renderErr) {
      console.error('[HV-Travel 404 Render Error]', renderErr);
      return res.status(404).type('text/plain; charset=utf-8').send('404 - Không tìm thấy trang');
    }
    return res.send(html);
  });
});

app.use((err, req, res, next) => {
  // Oversized or malformed bodies are client errors, not server faults
  if (err && (err.type === 'entity.too.large' || err.type === 'entity.parse.failed')) {
    const status = err.type === 'entity.too.large' ? 413 : 400;
    const msg = status === 413 ? 'Dữ liệu gửi lên quá lớn.' : 'Dữ liệu gửi lên không hợp lệ.';
    if ((req.originalUrl || '').startsWith('/api')) return res.status(status).json({ error: msg });
    return res.status(status).type('text/plain; charset=utf-8').send(msg);
  }
  console.error('[HV-Travel NodeJS Error]', err);
  if (req.originalUrl && req.originalUrl.startsWith('/api')) {
    return res.status(500).json({ error: 'Internal Server Error' });
  }

  // Ensure template locals exist even if error occurred before middleware ran
  if (!res.locals.t) res.locals.t = (vi) => vi;
  if (!res.locals.h) res.locals.h = helpers;
  if (!res.locals.cspNonce) res.locals.cspNonce = '';
  if (!res.locals.lang) res.locals.lang = 'vi';
  if (typeof res.locals.isEn === 'undefined') res.locals.isEn = false;
  if (!res.locals.csrfToken) res.locals.csrfToken = '';
  if (!res.locals.currentUrl) res.locals.currentUrl = req.originalUrl || '/';
  if (typeof res.locals.customerUser === 'undefined') res.locals.customerUser = null;
  if (!res.locals.siteConfig) res.locals.siteConfig = { ...DEFAULT_SITE_CONFIG };
  if (!res.locals.cmsSection) res.locals.cmsSection = makeCmsSectionAccessor(null, false);

  const displayMsg = process.env.NODE_ENV === 'production'
    ? 'Hệ thống đang tạm thời gián đoạn. Vui lòng thử lại sau ít phút hoặc liên hệ Hotline 1900 1808.'
    : (err && err.message) || 'Unknown error';

  return res.status(500).render('public/error', {
    title: 'Sự cố hệ thống',
    activePage: '',
    message: displayMsg
  }, (renderErr, html) => {
    if (renderErr) {
      console.error('[HV-Travel 500 Fallback Render Error]', renderErr);
      return res.status(500).type('text/html; charset=utf-8').send(
        `<!DOCTYPE html><html lang="vi"><head><meta charset="utf-8"><title>Sự cố hệ thống — HV Travel</title></head><body style="font-family:Inter,sans-serif;padding:40px;color:#0A2540;max-width:640px;margin:0 auto;"><h1>HV Travel — Sự cố hệ thống (500)</h1><p>${displayMsg}</p><p><a href="/api/health">Kiểm tra trạng thái kết nối (/api/health)</a></p></body></html>`
      );
    }
    return res.send(html);
  });
});

module.exports = app;
