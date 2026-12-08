if (!process.env.VERCEL) {
  require('dotenv').config();
}

const fs = require('fs');
const path = require('path');
const express = require('express');
const ejs = require('ejs');
const cookieParser = require('cookie-parser');

const {
  securityHeaders,
  antiAiScraperGuard,
  globalDdosLimiter,
  noSqlSanitize,
  csrfProtection
} = require('./middlewares/security');
const { i18nMiddleware } = require('./middlewares/i18n');
const { attachAuthUsers } = require('./middlewares/auth');
const { attachCmsLocals, DEFAULT_SITE_CONFIG, makeCmsSectionAccessor } = require('./services/cmsService');
const helpers = require('./services/dataHelpers');

const publicRoutes = require('./routes/public.routes');
const bookingRoutes = require('./routes/booking.routes');
const customerRoutes = require('./routes/customer.routes');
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

app.use(securityHeaders());
app.use(antiAiScraperGuard);
app.use(globalDdosLimiter);
app.use(express.urlencoded({ extended: true, limit: '2mb' }));
app.use(express.json({ limit: '2mb' }));
app.use(cookieParser());
app.use(noSqlSanitize);

// Serve robots.txt cleanly on both local Node and Vercel Serverless
app.get('/robots.txt', (req, res) => {
  const robotsPath = path.join(__dirname, '..', 'public', 'robots.txt');
  if (fs.existsSync(robotsPath)) {
    return res.type('text/plain; charset=utf-8').sendFile(robotsPath);
  }
  return res.type('text/plain; charset=utf-8').send('User-agent: GPTBot\nDisallow: /\nUser-agent: CCBot\nDisallow: /\nUser-agent: ClaudeBot\nDisallow: /\nUser-agent: *\nAllow: /\nDisallow: /admin/\nDisallow: /portal/\n');
});

const publicDir = path.join(__dirname, '..', 'public');
if (fs.existsSync(publicDir)) {
  app.use(express.static(publicDir, { maxAge: '1d' }));
}

app.use(i18nMiddleware);
app.use(attachAuthUsers);
app.use(attachCmsLocals);
app.use(csrfProtection);

// Expose formatting/sanitization helpers to every EJS template
app.use((req, res, next) => {
  res.locals.h = helpers;
  next();
});

app.use('/api', apiRoutes);
app.use('/admin', adminRoutes);
app.use('/booking', bookingRoutes);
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
  console.error('[HV-Travel NodeJS Error]', err);
  if (req.originalUrl && req.originalUrl.startsWith('/api')) {
    return res.status(500).json({ error: 'Internal Server Error' });
  }

  // Ensure template locals exist even if error occurred before middleware ran
  if (!res.locals.t) res.locals.t = (vi) => vi;
  if (!res.locals.h) res.locals.h = helpers;
  if (!res.locals.lang) res.locals.lang = 'vi';
  if (typeof res.locals.isEn === 'undefined') res.locals.isEn = false;
  if (!res.locals.csrfToken) res.locals.csrfToken = '';
  if (!res.locals.currentUrl) res.locals.currentUrl = req.originalUrl || '/';
  if (typeof res.locals.customerUser === 'undefined') res.locals.customerUser = null;
  if (!res.locals.siteConfig) res.locals.siteConfig = { ...DEFAULT_SITE_CONFIG };
  if (!res.locals.cmsSection) res.locals.cmsSection = makeCmsSectionAccessor(null, false);

  const displayMsg = process.env.NODE_ENV === 'production'
    ? 'Hệ thống tạm thời gặp sự cố kết nối cơ sở dữ liệu. Vui lòng kiểm tra biến môi trường MONGODB_URI và Network Access (0.0.0.0/0) trên MongoDB Atlas.'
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
