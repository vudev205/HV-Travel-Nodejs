const express = require('express');
const bcrypt = require('bcryptjs');
const { getDb, tryObjectId } = require('../config/db');
const { signCustomerSession, clearCustomerSession, invalidateAuthTokenCache, requireCustomer } = require('../middlewares/auth');
const { authRateLimiter, noStoreHeaders, isSafeLocalUrl, writeAuditLog } = require('../middlewares/security');
const cache = require('../services/cache');
const {
  isSmtpConfigured,
  generateOtpCode,
  hashOtp,
  verifyOtpHash,
  sendPasswordResetOtp
} = require('../services/emailService');

const router = express.Router();

router.get('/auth/login', (req, res) => {
  if (req.customerUser) return res.redirect('/portal');
  let success = null;
  if (req.query.registered === '1') success = 'Đăng ký thành công. Bạn có thể đăng nhập ngay.';
  if (req.query.reset === '1') success = 'Đặt lại mật khẩu thành công. Vui lòng đăng nhập bằng mật khẩu mới.';
  res.render('public/customer-login', {
    title: res.locals.t('Đăng nhập khách hàng', 'Customer Sign In'),
    activePage: 'login',
    error: null,
    success,
    returnUrl: req.query.returnUrl || '/portal'
  });
});

router.get('/auth/forgot-password', (req, res) => {
  if (req.customerUser) return res.redirect('/portal');
  res.render('public/customer-forgot-password', {
    title: res.locals.t('Quên mật khẩu', 'Forgot Password'),
    activePage: 'login',
    error: null,
    email: req.query.email || '',
    smtpReady: isSmtpConfigured()
  });
});

router.post('/auth/forgot-password', authRateLimiter, async (req, res, next) => {
  try {
    const email = String(req.body.email || '').trim().toLowerCase();
    if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return res.render('public/customer-forgot-password', {
        title: res.locals.t('Quên mật khẩu', 'Forgot Password'),
        activePage: 'login',
        error: 'Vui lòng nhập địa chỉ email hợp lệ.',
        email: req.body.email || '',
        smtpReady: isSmtpConfigured()
      });
    }

    if (!isSmtpConfigured()) {
      return res.render('public/customer-forgot-password', {
        title: res.locals.t('Quên mật khẩu', 'Forgot Password'),
        activePage: 'login',
        error: 'Hệ thống gửi email tạm thời gián đoạn. Vui lòng thử lại sau hoặc liên hệ hotline 1900 1808.',
        email,
        smtpReady: false
      });
    }

    const db = await getDb();
    const escaped = email.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const customer = await db.collection('Customers').findOne({
      email: { $regex: `^${escaped}$`, $options: 'i' }
    });

    // OWASP anti-enumeration: only send email if account exists, always redirect to same confirmation step
    if (customer && String(customer.status || 'Active').toLowerCase() !== 'inactive') {
      const now = new Date();
      const otp = generateOtpCode();
      const otpHash = hashOtp(email, otp);

      await db.collection('otp_verifications').updateMany(
        { email, type: 'forgot_password', isUsed: false },
        { $set: { isUsed: true } }
      );

      await db.collection('otp_verifications').insertOne({
        email,
        otp: otpHash,
        type: 'forgot_password',
        expiresAt: new Date(now.getTime() + 5 * 60 * 1000),
        isUsed: false,
        attempts: 0,
        resetTokenHash: otpHash,
        resetTokenExpiresAt: new Date(now.getTime() + 5 * 60 * 1000),
        resetTokenUsedAt: null,
        createdAt: now
      });

      try {
        await sendPasswordResetOtp({ email: customer.email || email, fullName: customer.fullName, otp });
        await writeAuditLog({
          action: 'PASSWORD_RESET_OTP_SENT',
          category: 'Auth',
          actor: email,
          ip: req.ip,
          details: 'Sent 6-digit OTP via SMTP'
        });
      } catch (mailErr) {
        console.error('[HV-Travel SMTP Error]', mailErr);
        return res.render('public/customer-forgot-password', {
          title: res.locals.t('Quên mật khẩu', 'Forgot Password'),
          activePage: 'login',
          error: 'Không thể gửi email xác nhận lúc này. Vui lòng thử lại sau ít phút hoặc liên hệ hotline 1900 1808.',
          email,
          smtpReady: true
        });
      }
    }

    return res.redirect(`/auth/reset-password?email=${encodeURIComponent(email)}&sent=1`);
  } catch (err) {
    next(err);
  }
});

router.get('/auth/reset-password', (req, res) => {
  if (req.customerUser) return res.redirect('/portal');
  res.render('public/customer-reset-password', {
    title: res.locals.t('Đặt lại mật khẩu', 'Reset Password'),
    activePage: 'login',
    email: String(req.query.email || '').trim().toLowerCase(),
    sent: req.query.sent === '1',
    error: null
  });
});

router.post('/auth/reset-password', authRateLimiter, async (req, res, next) => {
  try {
    const email = String(req.body.email || '').trim().toLowerCase();
    const otp = String(req.body.otp || '').trim();
    const newPassword = String(req.body.newPassword || '');
    const confirmPassword = String(req.body.confirmPassword || '');

    const renderErr = (error) => res.render('public/customer-reset-password', {
      title: res.locals.t('Đặt lại mật khẩu', 'Reset Password'),
      activePage: 'login',
      email,
      sent: false,
      error
    });

    if (!email || !/^\d{6}$/.test(otp)) {
      return renderErr('Vui lòng nhập đúng Email và mã OTP gồm 6 chữ số.');
    }
    if (newPassword.length < 6) {
      return renderErr('Mật khẩu mới phải có tối thiểu 6 ký tự.');
    }
    if (newPassword !== confirmPassword) {
      return renderErr('Mật khẩu xác nhận không khớp với mật khẩu mới.');
    }

    const db = await getDb();
    const record = await db.collection('otp_verifications').findOne(
      { email, type: 'forgot_password', isUsed: false },
      { sort: { createdAt: -1 } }
    );

    if (!record || new Date(record.expiresAt) < new Date()) {
      return renderErr('Mã OTP không hợp lệ hoặc đã hết hạn (5 phút). Vui lòng gửi yêu cầu mã mới.');
    }

    const attempts = Number(record.attempts || 0);
    if (attempts >= 5) {
      await db.collection('otp_verifications').updateOne({ _id: record._id }, { $set: { isUsed: true } });
      return renderErr('Bạn đã nhập sai mã OTP quá 5 lần. Vui lòng yêu cầu gửi lại mã mới.');
    }

    const validOtp = verifyOtpHash(email, otp, record.otp) || String(record.otp) === otp;
    if (!validOtp) {
      await db.collection('otp_verifications').updateOne({ _id: record._id }, { $inc: { attempts: 1 } });
      await writeAuditLog({ action: 'PASSWORD_RESET_OTP_FAILED', category: 'Auth', severity: 'Warning', actor: email, ip: req.ip, success: false });
      return renderErr(`Mã OTP không chính xác (còn ${Math.max(0, 4 - attempts)} lần thử).`);
    }

    const escaped = email.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const hash = bcrypt.hashSync(newPassword, 11);
    const now = new Date();

    const updateRes = await db.collection('Customers').updateOne(
      { email: { $regex: `^${escaped}$`, $options: 'i' } },
      { $set: { password: hash, passwordHash: hash, updatedAt: now }, $inc: { tokenVersion: 1 } }
    );

    if (updateRes.matchedCount === 0) {
      return renderErr('Không tìm thấy tài khoản tương ứng với email này.');
    }

    const updatedCustomer = await db.collection('Customers').findOne(
      { email: { $regex: `^${escaped}$`, $options: 'i' } },
      { projection: { _id: 1 } }
    );
    if (updatedCustomer) invalidateAuthTokenCache('Customers', String(updatedCustomer._id));

    await db.collection('otp_verifications').updateOne(
      { _id: record._id },
      { $set: { isUsed: true, resetTokenUsedAt: now } }
    );

    await writeAuditLog({
      action: 'PASSWORD_RESET_SUCCESS',
      category: 'Auth',
      actor: email,
      ip: req.ip,
      details: 'Customer password reset via SMTP OTP'
    });

    return res.redirect('/auth/login?reset=1');
  } catch (err) {
    next(err);
  }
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

router.use('/portal', noStoreHeaders);

router.get('/portal', requireCustomer, async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.customerUser.sub);
    const tab = ['trips', 'reviews', 'profile'].includes(req.query.tab) ? req.query.tab : 'trips';
    const filter = ['all', 'upcoming', 'completed', 'cancelled'].includes(req.query.filter) ? req.query.filter : 'all';

    const [customer, bookings, tours] = await Promise.all([
      oid ? db.collection('Customers').findOne({ _id: oid }) : null,
      db.collection('Bookings').find({
        $or: [
          { customerId: String(req.customerUser.sub) },
          { 'contactInfo.email': req.customerUser.email }
        ],
        isDeleted: { $ne: true }
      }).sort({ createdAt: -1 }).limit(30).toArray(),
      db.collection('Tours').find({ status: { $ne: 'Deleted' } }, { projection: { _id: 1, slug: 1, code: 1 } }).toArray()
    ]);

    const tourLinkMap = {};
    for (const t of tours) {
      tourLinkMap[String(t._id)] = `/tours/${encodeURIComponent(t.slug || String(t._id))}`;
      if (t.code) tourLinkMap[String(t.code).toUpperCase()] = `/tours/${encodeURIComponent(t.slug || String(t._id))}`;
    }

    const enrichedBookings = bookings.map((b) => {
      const st = String(b.status || '').toLowerCase();
      const pay = String(b.paymentStatus || '').toLowerCase();
      const isCancelled = st === 'cancelled' || st === 'refunded';
      const isCompleted = st === 'completed';
      const isPaid = pay === 'full' || pay === 'paid' || st === 'paid' || st === 'completed';
      const isConfirmed = st === 'confirmed' || st === 'paid' || st === 'completed';
      const step = isCancelled ? 0 : (isCompleted ? 4 : (isConfirmed ? 3 : (isPaid ? 2 : 1)));

      const startDt = b.tourSnapshot?.startDate ? new Date(b.tourSnapshot.startDate) : null;
      const daysUntil = startDt && !Number.isNaN(startDt.getTime())
        ? Math.ceil((startDt.getTime() - Date.now()) / 86400000)
        : null;

      let nextStepNote = 'Vui lòng hoàn tất thanh toán để hệ thống giữ chỗ và phát hành vé điện tử.';
      if (isCancelled) {
        nextStepNote = 'Đơn đặt tour này đã được hủy. Nếu cần hỗ trợ hoàn tiền hoặc đặt lại lịch mới, vui lòng gọi 1900 1808.';
      } else if (isCompleted) {
        nextStepNote = 'Chuyến đi đã hoàn tất. Cảm ơn bạn đã đồng hành cùng HV Travel — hãy chia sẻ đánh giá cho hành trình này.';
      } else if (isConfirmed && isPaid) {
        nextStepNote = 'Chỗ của bạn đã được xác nhận chắc chắn. Hướng dẫn viên sẽ liên hệ trước giờ khởi hành 24 giờ để thông báo điểm đón và biển số xe.';
      } else if (isPaid) {
        nextStepNote = 'Đã nhận thanh toán đầy đủ. Bộ phận điều hành đang chốt danh sách đoàn và sẽ gửi thông tin trưởng đoàn trước ngày khởi hành 24 giờ.';
      } else if (isConfirmed) {
        nextStepNote = 'Lịch khởi hành đã được xác nhận. Vui lòng hoàn tất thanh toán trước ngày khởi hành để nhận vé điện tử chính thức.';
      }

      const tourUrl = tourLinkMap[String(b.tourId || '')]
        || tourLinkMap[String(b.tourSnapshot?.code || '').toUpperCase()]
        || '/tours';

      return {
        ...b,
        _ui: { step, isCancelled, isCompleted, isPaid, isConfirmed, daysUntil, nextStepNote, tourUrl }
      };
    });

    const upcomingList = enrichedBookings.filter((b) => !b._ui.isCancelled && !b._ui.isCompleted);
    const completedList = enrichedBookings.filter((b) => b._ui.isCompleted);
    const cancelledList = enrichedBookings.filter((b) => b._ui.isCancelled);
    const nextTrip = upcomingList[0] || null;

    let filteredBookings = enrichedBookings;
    if (filter === 'upcoming') filteredBookings = upcomingList;
    if (filter === 'completed') filteredBookings = completedList;
    if (filter === 'cancelled') filteredBookings = cancelledList;

    res.render('public/customer-portal', {
      title: res.locals.t('Tài khoản của tôi', 'My Account'),
      activePage: 'portal',
      customer: customer || req.customerUser,
      bookings: enrichedBookings,
      filteredBookings,
      nextTrip,
      counts: {
        all: enrichedBookings.length,
        upcoming: upcomingList.length,
        completed: completedList.length,
        cancelled: cancelledList.length
      },
      tab,
      filter,
      message: req.query.msg || null
    });
  } catch (err) {
    next(err);
  }
});

router.post('/portal/password', requireCustomer, async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.customerUser.sub);
    if (!oid) return res.redirect('/portal?tab=profile');

    const currentPassword = String(req.body.currentPassword || '');
    const newPassword = String(req.body.newPassword || '');
    const confirmPassword = String(req.body.confirmPassword || '');

    if (newPassword.length < 6 || newPassword !== confirmPassword) {
      return res.redirect('/portal?tab=profile&msg=password_invalid');
    }

    const customer = await db.collection('Customers').findOne({ _id: oid });
    const storedHash = customer && (customer.passwordHash || customer.password);
    if (!storedHash || !bcrypt.compareSync(currentPassword, String(storedHash))) {
      return res.redirect('/portal?tab=profile&msg=password_wrong');
    }

    const nextHash = bcrypt.hashSync(newPassword, 11);
    const nextTv = Number(customer.tokenVersion || 0) + 1;
    await db.collection('Customers').updateOne(
      { _id: oid },
      { $set: { password: nextHash, passwordHash: nextHash, tokenVersion: nextTv, updatedAt: new Date() } }
    );
    invalidateAuthTokenCache('Customers', String(oid));
    // Re-sign current active session with the new tokenVersion so other older sessions are immediately revoked
    signCustomerSession(res, { ...customer, tokenVersion: nextTv });
    await writeAuditLog({ action: 'CUSTOMER_PASSWORD_CHANGED', category: 'Auth', actor: req.customerUser.email, ip: req.ip });
    return res.redirect('/portal?tab=profile&msg=password_updated');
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
    return res.redirect('/portal?tab=profile&msg=updated');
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

    return res.redirect('/portal?tab=reviews&msg=review_submitted');
  } catch (err) {
    next(err);
  }
});

module.exports = router;
