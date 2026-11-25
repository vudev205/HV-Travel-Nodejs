require('dotenv').config();

const path = require('path');
const express = require('express');
const cookieParser = require('cookie-parser');

const { securityHeaders, csrfProtection } = require('./middlewares/security');
const { i18nMiddleware } = require('./middlewares/i18n');
const { attachAuthUsers } = require('./middlewares/auth');
const helpers = require('./services/dataHelpers');

const publicRoutes = require('./routes/public.routes');
const bookingRoutes = require('./routes/booking.routes');
const customerRoutes = require('./routes/customer.routes');
const adminRoutes = require('./routes/admin.routes');
const apiRoutes = require('./routes/api.routes');

const app = express();

app.set('trust proxy', 1);
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));

app.use(securityHeaders());
app.use(express.urlencoded({ extended: true, limit: '1mb' }));
app.use(express.json({ limit: '1mb' }));
app.use(cookieParser());
app.use(express.static(path.join(__dirname, '..', 'public'), { maxAge: '1d' }));

app.use(i18nMiddleware);
app.use(attachAuthUsers);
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
  });
});

app.use((err, req, res, next) => {
  console.error('[HV-Travel NodeJS Error]', err);
  if (req.originalUrl && req.originalUrl.startsWith('/api')) {
    return res.status(500).json({ error: 'Internal Server Error' });
  }
  return res.status(500).render('public/error', {
    title: 'Sự cố hệ thống',
    activePage: '',
    message: process.env.NODE_ENV === 'production'
      ? 'Hệ thống tạm thời gặp sự cố kết nối. Vui lòng thử lại sau ít phút.'
      : err.message
  });
});

module.exports = app;
