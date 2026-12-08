const express = require('express');
const bcrypt = require('bcryptjs');
const { getDb, tryObjectId } = require('../config/db');
const { signCustomerSession, clearCustomerSession, requireCustomer } = require('../middlewares/auth');
const { authRateLimiter, isSafeLocalUrl, writeAuditLog } = require('../middlewares/security');
const cache = require('../services/cache');

const router = express.Router();

router.get('/auth/login', (req, res) => {
  if (req.customerUser) return res.redirect('/portal');
  res.render('public/customer-login', {
    title: res.locals.t('Đăng nhập khách hàng', 'Customer Sign In'),
    activePage: 'login',
    error: null,
    success: req.query.registered === '1' ? 'Đăng ký thành công. Bạn có thể đăng nhập ngay.' : null,
    returnUrl: req.query.returnUrl || '/portal'
  });
});

router.post('/auth/login', authRateLimiter, async (req, res, next) => {
  try {
    const db = await getDb();
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');
    const returnUrl = isSafeLocalUrl(req.body.returnUrl) ? req.body.returnUrl : '/portal';

    const customer = await db.collection('Customers').findOne({
      email: { $regex: `^${email.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`, $options: 'i' }
    });

    const hash = customer && (customer.passwordHash || customer.password);
    const valid = customer && hash && bcrypt.compareSync(password, String(hash));

    if (!valid || String(customer.status || 'Active').toLowerCase() === 'inactive') {
      await writeAuditLog({ action: 'CUSTOMER_LOGIN_FAILED', category: 'Auth', severity: 'Warning', actor: email, ip: req.ip, success: false });
      return res.render('public/customer-login', {
        title: 'Đăng nhập khách hàng',
        activePage: 'login',
        error: 'Email hoặc mật khẩu không chính xác.',
        success: null,
        returnUrl
      });
    }

    signCustomerSession(res, customer);
    await writeAuditLog({ action: 'CUSTOMER_LOGIN_SUCCESS', category: 'Auth', actor: customer.email, ip: req.ip });
    return res.redirect(returnUrl);
  } catch (err) {
    next(err);
  }
});

router.get('/auth/register', (req, res) => {
  if (req.customerUser) return res.redirect('/portal');
  res.render('public/customer-register', {
    title: res.locals.t('Đăng ký tài khoản', 'Create Account'),
    activePage: 'register',
    error: null
  });
});

router.post('/auth/register', authRateLimiter, async (req, res, next) => {
  try {
    const db = await getDb();
    const fullName = String(req.body.fullName || '').trim();
    const email = String(req.body.email || '').trim().toLowerCase();
    const phoneNumber = String(req.body.phoneNumber || '').trim();
    const password = String(req.body.password || '');

    if (!fullName || !email || password.length < 6) {
      return res.render('public/customer-register', {
        title: 'Đăng ký tài khoản',
        activePage: 'register',
        error: 'Vui lòng nhập đầy đủ Họ tên, Email và Mật khẩu (tối thiểu 6 ký tự).'
      });
    }

    const exists = await db.collection('Customers').findOne({
      email: { $regex: `^${email.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`, $options: 'i' }
    });
    if (exists) {
      return res.render('public/customer-register', {
        title: 'Đăng ký tài khoản',
        activePage: 'register',
        error: 'Email này đã được đăng ký tài khoản HV Travel.'
      });
    }

    const hash = bcrypt.hashSync(password, 11);
    const now = new Date();
    const customerCode = `CUS-${Math.floor(1000 + Math.random() * 9000)}`;
    const insertRes = await db.collection('Customers').insertOne({
      customerCode,
      fullName,
      email,
      password: hash,
      passwordHash: hash,
      phoneNumber,
      segment: 'Standard',
      status: 'Active',
      emailVerified: true,
      stats: { lifetimeSpend: 0, tripCount: 0, loyaltyPoints: 100, tier: 'Member' },
      tags: ['NodeJS-Web'],
      createdAt: now,
      updatedAt: now
    });

    signCustomerSession(res, { _id: insertRes.insertedId, email, fullName, customerCode });
    return res.redirect('/portal');
  } catch (err) {
    next(err);
  }
});

router.post('/auth/logout', (req, res) => {
  clearCustomerSession(res);
  res.redirect('/');
});

router.get('/portal', requireCustomer, async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.customerUser.sub);
    const [customer, bookings] = await Promise.all([
      oid ? db.collection('Customers').findOne({ _id: oid }) : null,
      db.collection('Bookings').find({
        $or: [
          { customerId: String(req.customerUser.sub) },
          { 'contactInfo.email': req.customerUser.email }
        ],
        isDeleted: { $ne: true }
      }).sort({ createdAt: -1 }).limit(30).toArray()
    ]);

    res.render('public/customer-portal', {
      title: res.locals.t('Tài khoản của tôi', 'My Account'),
      activePage: 'portal',
      customer: customer || req.customerUser,
      bookings,
      message: req.query.msg || null
    });
  } catch (err) {
    next(err);
  }
});

router.post('/portal/profile', requireCustomer, async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.customerUser.sub);
    if (!oid) return res.redirect('/portal');
    const fullName = String(req.body.fullName || '').trim();
    const phoneNumber = String(req.body.phoneNumber || '').trim();
    if (fullName) {
      await db.collection('Customers').updateOne(
        { _id: oid },
        { $set: { fullName, phoneNumber, updatedAt: new Date() } }
      );
    }
    return res.redirect('/portal?msg=updated');
  } catch (err) {
    next(err);
  }
});

router.post('/portal/cancel/:id', requireCustomer, async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.params.id);
    const booking = oid ? await db.collection('Bookings').findOne({ _id: oid }) : null;
    if (!booking) return res.redirect('/portal');
    const owns = String(booking.customerId || '') === String(req.customerUser.sub)
      || String(booking.contactInfo?.email || '').toLowerCase() === String(req.customerUser.email || '').toLowerCase();
    if (!owns) return res.status(403).send('Không có quyền hủy đơn hàng này.');

    const reason = String(req.body.reason || 'Khách hàng yêu cầu hủy từ cổng thành viên').trim().slice(0, 300);
    await db.collection('Bookings').updateOne(
      { _id: booking._id },
      {
        $set: {
          cancellationRequest: { status: 'Pending', reason, requestedAt: new Date(), requestedBy: req.customerUser.email },
          updatedAt: new Date()
        }
      }
    );
    return res.redirect('/portal?msg=cancel_requested');
  } catch (err) {
    next(err);
  }
});

router.post('/portal/review', requireCustomer, async (req, res, next) => {
  try {
    const db = await getDb();
    const bookingOid = tryObjectId(req.body.bookingId);
    const rating = Math.max(1, Math.min(5, parseInt(req.body.rating, 10) || 5));
    const comment = String(req.body.comment || '').trim().slice(0, 1000);
    const booking = bookingOid ? await db.collection('Bookings').findOne({ _id: bookingOid }) : null;

    // Anti-spoofing: verify customer actually owns this booking and derive tourId server-side
    const owns = booking && (
      String(booking.customerId || '') === String(req.customerUser.sub) ||
      String(booking.contactInfo?.email || '').toLowerCase() === String(req.customerUser.email || '').toLowerCase()
    );
    if (!owns || !comment) {
      return res.redirect('/portal?msg=review_invalid');
    }

    await db.collection('Reviews').insertOne({
      reviewCode: `REV-${Date.now().toString().slice(-6)}`,
      tourId: String(booking.tourId),
      customerId: String(req.customerUser.sub),
      bookingId: String(booking._id),
      rating,
      comment,
      displayName: req.customerUser.fullName || req.customerUser.email,
      isApproved: false,
      isVerifiedBooking: true,
      moderationStatus: 'Pending',
      createdAt: new Date()
    });
    cache.invalidatePrefix('admin:');

    return res.redirect('/portal?msg=review_submitted');
  } catch (err) {
    next(err);
  }
});

module.exports = router;
