const express = require('express');
const bcrypt = require('bcryptjs');
const QRCode = require('qrcode');
const { getDb, tryObjectId } = require('../config/db');
const {
  signAdminSession,
  clearAdminSession,
  signPending2faSession,
  readPending2faSession,
  clearPending2faSession,
  invalidateAuthTokenCache,
  requireAdmin,
  requireRole
} = require('../middlewares/auth');
const { authRateLimiter, noStoreHeaders, isSafeLocalUrl, isSafeExternalHttpsUrl, writeAuditLog } = require('../middlewares/security');
const { toNumber, slugify, FALLBACK_IMAGES } = require('../services/dataHelpers');
const cache = require('../services/cache');
const { getOrTrainModel, trainSvdModel, foldInNewTourIncremental, getLatentSimilarTours } = require('../services/svdRecommender');
const { exportBackupSnapshot, verifyBackupSnapshot } = require('../services/backupService');
const {
  generateTotpSecret,
  verifyTotpCode,
  buildOtpAuthUri,
  generateRecoveryCodes,
  hashRecoveryCode
} = require('../services/totpService');
const {
  CMS_PAGE_OPTIONS,
  DEFAULT_PAGE_SECTIONS,
  getSiteConfig
} = require('../services/cmsService');

const router = express.Router();

function getCached(key) {
  return cache.get(`admin:${key}`);
}
function setCached(key, data, ttlMs = 20000) {
  cache.set(`admin:${key}`, data, ttlMs);
}
function clearAllCaches() {
  cache.invalidateAll();
}

function paginateList(list, rawPage, pageSize = 15) {
  const totalItems = list.length;
  const totalPages = Math.max(1, Math.ceil(totalItems / pageSize));
  const page = Math.min(Math.max(1, parseInt(rawPage, 10) || 1), totalPages);
  const items = list.slice((page - 1) * pageSize, page * pageSize);
  return { items, page, pageSize, totalItems, totalPages };
}

router.get('/login', (req, res) => {
  if (req.adminUser) return res.redirect('/admin');
  res.render('admin/login', {
    title: 'Đăng nhập Quản trị',
    error: null,
    returnUrl: req.query.returnUrl || '/admin'
  });
});

router.post('/login', authRateLimiter, async (req, res, next) => {
  try {
    const db = await getDb();
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');
    const returnUrl = isSafeLocalUrl(req.body.returnUrl) ? req.body.returnUrl : '/admin';

    const user = await db.collection('Users').findOne({
      email: { $regex: `^${email.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`, $options: 'i' }
    });

    if (user && user.lockoutEnd && new Date(user.lockoutEnd) > new Date()) {
      return res.render('admin/login', {
        title: 'Đăng nhập Quản trị',
        error: 'Tài khoản đang bị tạm khóa do nhập sai nhiều lần. Vui lòng thử lại sau 15 phút.',
        returnUrl
      });
    }

    const valid = user && user.passwordHash && bcrypt.compareSync(password, String(user.passwordHash));
    if (!valid || String(user.status || '').toLowerCase() !== 'active') {
      if (user) {
        const attempts = toNumber(user.failedLoginAttempts, 0) + 1;
        const update = { failedLoginAttempts: attempts, lastFailedLoginAt: new Date() };
        if (attempts >= 5) update.lockoutEnd = new Date(Date.now() + 15 * 60 * 1000);
        await db.collection('Users').updateOne({ _id: user._id }, { $set: update });
      }
      await writeAuditLog({ action: 'ADMIN_LOGIN_FAILED', category: 'Auth', severity: 'Warning', actor: email, ip: req.ip, success: false });
      return res.render('admin/login', {
        title: 'Đăng nhập Quản trị',
        error: 'Email hoặc mật khẩu không chính xác.',
        returnUrl
      });
    }

    await db.collection('Users').updateOne(
      { _id: user._id },
      { $set: { failedLoginAttempts: 0, lockoutEnd: null, lastLogin: new Date(), lastLoginIp: req.ip } }
    );

    // If 2FA TOTP is enabled on this admin account, require second factor before issuing full session
    if (user.twoFactorEnabled && user.twoFactorSecret) {
      signPending2faSession(res, user, returnUrl);
      await writeAuditLog({ action: 'ADMIN_2FA_CHALLENGE', category: 'Auth', actor: user.email, ip: req.ip });
      return res.redirect('/admin/login/2fa');
    }

    signAdminSession(res, user);
    await writeAuditLog({ action: 'ADMIN_LOGIN_SUCCESS', category: 'Auth', actor: user.email, ip: req.ip });
    return res.redirect(returnUrl);
  } catch (err) {
    next(err);
  }
});

router.get('/login/2fa', (req, res) => {
  if (req.adminUser) return res.redirect('/admin');
  const pending = readPending2faSession(req);
  if (!pending) return res.redirect('/admin/login');
  res.render('admin/login-2fa', {
    title: 'Xác thực 2 lớp (2FA)',
    email: pending.email,
    error: null
  });
});

router.post('/login/2fa', authRateLimiter, async (req, res, next) => {
  try {
    const pending = readPending2faSession(req);
    if (!pending) return res.redirect('/admin/login');

    const code = String(req.body.code || '').trim();
    const db = await getDb();
    const oid = tryObjectId(pending.sub);
    const user = oid ? await db.collection('Users').findOne({ _id: oid }) : null;
    if (!user || !user.twoFactorEnabled || !user.twoFactorSecret) {
      clearPending2faSession(res);
      return res.redirect('/admin/login');
    }

    let ok = verifyTotpCode(user.twoFactorSecret, code, 1);
    let usedRecoveryHash = null;
    if (!ok && Array.isArray(user.twoFactorRecoveryHashes) && user.twoFactorRecoveryHashes.length > 0) {
      const candidateHash = hashRecoveryCode(code);
      if (user.twoFactorRecoveryHashes.includes(candidateHash)) {
        ok = true;
        usedRecoveryHash = candidateHash;
      }
    }

    if (!ok) {
      await writeAuditLog({ action: 'ADMIN_2FA_FAILED', category: 'Auth', severity: 'Warning', actor: user.email, ip: req.ip, success: false });
      return res.render('admin/login-2fa', {
        title: 'Xác thực 2 lớp (2FA)',
        email: pending.email,
        error: 'Mã xác thực 6 số hoặc mã dự phòng không đúng / đã hết hạn.'
      });
    }

    if (usedRecoveryHash) {
      await db.collection('Users').updateOne(
        { _id: user._id },
        { $pull: { twoFactorRecoveryHashes: usedRecoveryHash } }
      );
    }

    clearPending2faSession(res);
    signAdminSession(res, user);
    await writeAuditLog({
      action: 'ADMIN_2FA_VERIFIED',
      category: 'Auth',
      actor: user.email,
      ip: req.ip,
      details: usedRecoveryHash ? 'Verified with one-time recovery code' : 'Verified with TOTP'
    });
    return res.redirect(isSafeLocalUrl(pending.returnUrl) ? pending.returnUrl : '/admin');
  } catch (err) {
    next(err);
  }
});

router.post('/logout', (req, res) => {
  clearPending2faSession(res);
  clearAdminSession(res);
  res.redirect('/admin/login');
});

// Prevent browser caching on all Admin routes & require authenticated Admin/Manager/Staff
router.use(noStoreHeaders);
router.use(requireAdmin);

router.get('/', async (req, res, next) => {
  try {
    let vm = getCached('dashboard');
    if (!vm) {
      const db = await getDb();
      const [bookings, tours, customerCount] = await Promise.all([
        db.collection('Bookings').find({ isDeleted: { $ne: true } }, {
          projection: { bookingCode: 1, contactInfo: 1, tourSnapshot: 1, participantsCount: 1, totalAmount: 1, status: 1, paymentStatus: 1, bookingDate: 1, createdAt: 1 }
        }).toArray(),
        db.collection('Tours').find({ status: { $ne: 'Deleted' } }, {
          projection: { name: 1, slug: 1, destination: 1, duration: 1, price: 1, status: 1, rating: 1 }
        }).toArray(),
        db.collection('Customers').countDocuments()
      ]);

      const realized = bookings.filter((b) =>
        ['paid', 'completed', 'confirmed'].includes(String(b.status || '').toLowerCase()) ||
        ['full', 'paid'].includes(String(b.paymentStatus || '').toLowerCase())
      );

      const totalRevenue = realized.reduce((acc, b) => acc + toNumber(b.totalAmount, 0), 0);
      const totalTickets = bookings.reduce((acc, b) => acc + toNumber(b.participantsCount, 0), 0);
      const recentBookings = [...bookings]
        .sort((a, b) => new Date(b.bookingDate || b.createdAt || 0) - new Date(a.bookingDate || a.createdAt || 0))
        .slice(0, 10);

      vm = {
        totalRevenue,
        totalBookings: bookings.length,
        totalTickets,
        totalCustomers: customerCount,
        totalTours: tours.length,
        popularTours: tours.slice(0, 6),
        recentBookings
      };
      setCached('dashboard', vm, 20000);
    }

    res.render('admin/dashboard', {
      title: 'Bảng điều khiển',
      adminSection: 'dashboard',
      ...vm
    });
  } catch (err) {
    next(err);
  }
});

// Tours Management (List + Create + Edit + Soft Delete)
router.get('/tours', async (req, res, next) => {
  try {
    const search = String(req.query.search || '').trim().toLowerCase();
    const status = String(req.query.status || '').trim();
    const tours = await cache.getOrSet('admin:tours_all', 20000, async () => {
      const db = await getDb();
      return db.collection('Tours').find({ status: { $ne: 'Deleted' } }).sort({ updatedAt: -1 }).toArray();
    });
    const filtered = tours.filter((t) => {
      if (status && String(t.status || '').toLowerCase() !== status.toLowerCase()) return false;
      if (search) {
        const hay = `${t.name || ''} ${t.code || ''} ${t.destination?.city || ''} ${t.destination?.region || ''}`.toLowerCase();
        if (!hay.includes(search)) return false;
      }
      return true;
    });

    const pg = paginateList(filtered, req.query.page, 10);
    const qs = new URLSearchParams();
    if (req.query.search) qs.set('search', req.query.search);
    if (status) qs.set('status', status);

    res.render('admin/tours', {
      title: 'Sản phẩm tour',
      adminSection: 'tours',
      tours: pg.items,
      page: pg.page,
      pageSize: pg.pageSize,
      totalItems: pg.totalItems,
      totalPages: pg.totalPages,
      queryString: qs.toString(),
      search: req.query.search || '',
      status
    });
  } catch (err) {
    next(err);
  }
});

router.get('/tours/create', (req, res) => {
  res.render('admin/tour-form', {
    title: 'Tạo tour mới',
    adminSection: 'tours',
    tour: null,
    error: null
  });
});

router.post('/tours/create', async (req, res, next) => {
  try {
    const db = await getDb();
    const name = String(req.body.name || '').trim();
    const city = String(req.body.city || '').trim();
    const region = String(req.body.region || 'Miền Trung').trim();
    const adultPrice = Math.max(0, toNumber(req.body.adultPrice, 0));
    const days = Math.max(1, parseInt(req.body.days, 10) || 3);
    const nights = Math.max(0, parseInt(req.body.nights, 10) || Math.max(0, days - 1));
    const maxParticipants = Math.max(1, parseInt(req.body.maxParticipants, 10) || 20);
    const status = ['Active', 'ComingSoon', 'Draft', 'Hidden', 'SoldOut'].includes(req.body.status) ? req.body.status : 'Active';
    const rawImageUrl = String(req.body.imageUrl || '').trim();
    const imageUrl = (rawImageUrl && isSafeExternalHttpsUrl(rawImageUrl)) ? rawImageUrl : FALLBACK_IMAGES[0];
    const shortDescription = String(req.body.shortDescription || '').trim();
    const description = String(req.body.description || '').trim();

    if (!name || !city || adultPrice <= 0) {
      return res.render('admin/tour-form', {
        title: 'Tạo tour mới',
        adminSection: 'tours',
        tour: req.body,
        error: 'Vui lòng nhập Tên tour, Thành phố và Giá người lớn hợp lệ.'
      });
    }

    const now = new Date();
    const code = `TOUR-${Date.now().toString().slice(-5)}`;
    const newTourDoc = {
      code,
      slug: `${slugify(name)}-${Date.now().toString().slice(-4)}`,
      name,
      shortDescription: shortDescription || `Hành trình khám phá ${city} ${days}N${nights}Đ trọn gói.`,
      description: description || `<p>Hành trình khám phá <strong>${city}</strong> ${days} ngày ${nights} đêm cùng HV Travel.</p>`,
      destination: { city, region, country: 'Việt Nam' },
      price: { adult: adultPrice, child: Math.round(adultPrice * 0.7), infant: Math.round(adultPrice * 0.2), currency: 'VND', discount: toNumber(req.body.discount, 0) },
      duration: { days, nights, text: `${days}N${nights}Đ` },
      images: [imageUrl],
      maxParticipants,
      currentParticipants: 0,
      rating: 4.8,
      reviewCount: 0,
      confirmationType: 'Instant',
      cancellationPolicy: { summary: 'Miễn phí hủy hoặc đổi ngày trước 48 giờ so với giờ khởi hành.', isFreeCancellation: true, freeCancellationBeforeHours: 48 },
      highlights: [`Khám phá các điểm đến biểu tượng tại ${city}`, 'Khách sạn tiêu chuẩn 4 sao trung tâm', 'Hướng dẫn viên tiếng Việt nhiệt tình'],
      schedule: [{ day: 1, title: `Đón đoàn tại ${city}`, description: '<p>Đón khách, nhận phòng và bắt đầu hành trình tham quan.</p>', activities: [] }],
      generatedInclusions: ['Xe du lịch đời mới máy lạnh', 'Khách sạn 4 sao & bữa ăn theo chương trình', 'Vé tham quan và bảo hiểm du lịch'],
      generatedExclusions: ['Chi phí cá nhân ngoài chương trình', 'Thuế VAT theo yêu cầu'],
      status,
      createdAt: now,
      updatedAt: now
    };
    const insertRes = await db.collection('Tours').insertOne(newTourDoc);
    newTourDoc._id = insertRes.insertedId;

    // Instant Content-Guided Latent Fold-In (< 5 ms) — new tour enters SVD space immediately with zero retrain wait
    const foldInfo = await foldInNewTourIncremental(newTourDoc).catch(() => null);

    clearAllCaches();
    await writeAuditLog({
      action: 'TOUR_CREATED',
      category: 'Tours',
      actor: req.adminUser.email,
      ip: req.ip,
      details: `${code} - ${name}${foldInfo ? ` | SVD Fold-In: ${foldInfo.durationMs}ms` : ''}`
    });
    return res.redirect('/admin/tours');
  } catch (err) {
    next(err);
  }
});

router.get('/tours/:id/edit', async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.params.id);
    const tour = oid ? await db.collection('Tours').findOne({ _id: oid }) : null;
    if (!tour) return res.redirect('/admin/tours');
    res.render('admin/tour-form', {
      title: `Chỉnh sửa — ${tour.name}`,
      adminSection: 'tours',
      tour,
      error: null
    });
  } catch (err) {
    next(err);
  }
});

router.post('/tours/:id/edit', async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.params.id);
    if (!oid) return res.redirect('/admin/tours');

    const name = String(req.body.name || '').trim();
    const city = String(req.body.city || '').trim();
    const region = String(req.body.region || 'Miền Trung').trim();
    const adultPrice = Math.max(0, toNumber(req.body.adultPrice, 0));
    const days = Math.max(1, parseInt(req.body.days, 10) || 3);
    const nights = Math.max(0, parseInt(req.body.nights, 10) || Math.max(0, days - 1));
    const maxParticipants = Math.max(1, parseInt(req.body.maxParticipants, 10) || 20);
    const status = ['Active', 'ComingSoon', 'Draft', 'Hidden', 'SoldOut'].includes(req.body.status) ? req.body.status : 'Active';
    const rawImageUrl = String(req.body.imageUrl || '').trim();
    const imageUrl = (rawImageUrl && isSafeExternalHttpsUrl(rawImageUrl)) ? rawImageUrl : '';

    const updateFields = {
      name,
      shortDescription: String(req.body.shortDescription || '').trim(),
      description: String(req.body.description || '').trim(),
      'destination.city': city,
      'destination.region': region,
      'price.adult': adultPrice,
      'price.child': Math.round(adultPrice * 0.7),
      'price.discount': toNumber(req.body.discount, 0),
      'duration.days': days,
      'duration.nights': nights,
      'duration.text': `${days}N${nights}Đ`,
      maxParticipants,
      status,
      updatedAt: new Date()
    };
    if (imageUrl) updateFields.images = [imageUrl];

    await db.collection('Tours').updateOne({ _id: oid }, { $set: updateFields });
    clearAllCaches();
    await writeAuditLog({ action: 'TOUR_UPDATED', category: 'Tours', actor: req.adminUser.email, ip: req.ip, details: name });
    return res.redirect('/admin/tours');
  } catch (err) {
    next(err);
  }
});

router.post('/tours/:id/delete', requireRole('admin'), async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.params.id);
    if (oid) {
      await db.collection('Tours').updateOne({ _id: oid }, { $set: { status: 'Deleted', updatedAt: new Date() } });
      clearAllCaches();
      await writeAuditLog({ action: 'TOUR_SOFT_DELETED', category: 'Tours', severity: 'Warning', actor: req.adminUser.email, ip: req.ip, details: String(oid) });
    }
    return res.redirect('/admin/tours');
  } catch (err) {
    next(err);
  }
});

// Bookings Management
router.get('/bookings', async (req, res, next) => {
  try {
    const db = await getDb();
    const search = String(req.query.search || '').trim().toLowerCase();
    const status = String(req.query.status || '').trim();
    const page = Math.max(1, parseInt(req.query.page, 10) || 1);
    const pageSize = 15;

    let allBookings = getCached('bookings_all');
    if (!allBookings) {
      allBookings = await db.collection('Bookings').find({ isDeleted: { $ne: true } }).sort({ createdAt: -1 }).toArray();
      setCached('bookings_all', allBookings, 15000);
    }

    const filtered = allBookings.filter((b) => {
      if (status && String(b.status || '').toLowerCase() !== status.toLowerCase()) return false;
      if (search) {
        const hay = `${b.bookingCode || ''} ${b.contactInfo?.name || ''} ${b.contactInfo?.email || ''} ${b.tourSnapshot?.name || ''}`.toLowerCase();
        if (!hay.includes(search)) return false;
      }
      return true;
    });

    const pg = paginateList(filtered, req.query.page, 15);
    const qs = new URLSearchParams();
    if (req.query.search) qs.set('search', req.query.search);
    if (status) qs.set('status', status);

    const pendingCount = allBookings.filter((b) => String(b.status || '').toLowerCase() === 'pending').length;
    const confirmedCount = allBookings.filter((b) => ['confirmed', 'paid', 'completed'].includes(String(b.status || '').toLowerCase())).length;
    const cancelledCount = allBookings.filter((b) => ['cancelled', 'refunded'].includes(String(b.status || '').toLowerCase())).length;

    res.render('admin/bookings', {
      title: 'Đơn đặt tour',
      adminSection: 'bookings',
      bookings: pg.items,
      totalCount: pg.totalItems,
      totalItems: pg.totalItems,
      pageSize: pg.pageSize,
      pendingCount,
      confirmedCount,
      cancelledCount,
      page: pg.page,
      totalPages: pg.totalPages,
      queryString: qs.toString(),
      search: req.query.search || '',
      status
    });
  } catch (err) {
    next(err);
  }
});

router.get('/bookings/:id', async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.params.id);
    const booking = oid ? await db.collection('Bookings').findOne({ _id: oid }) : null;
    if (!booking) return res.redirect('/admin/bookings');
    res.render('admin/booking-detail', {
      title: `Chi tiết đơn #${booking.bookingCode}`,
      adminSection: 'bookings',
      booking
    });
  } catch (err) {
    next(err);
  }
});

router.post('/bookings/:id/status', async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.params.id);
    const allowed = ['Pending', 'Confirmed', 'Paid', 'Completed', 'Cancelled', 'Refunded'];
    const nextStatus = allowed.includes(req.body.status) ? req.body.status : null;
    if (!oid || !nextStatus) return res.redirect('/admin/bookings');

    const update = { status: nextStatus, updatedAt: new Date() };
    if (nextStatus === 'Paid' || nextStatus === 'Completed') update.paymentStatus = 'Full';
    if (nextStatus === 'Refunded') update.paymentStatus = 'Refunded';

    await db.collection('Bookings').updateOne(
      { _id: oid },
      {
        $set: update,
        $push: {
          historyLog: {
            action: `Status -> ${nextStatus}`,
            timestamp: new Date(),
            user: req.adminUser.email,
            note: String(req.body.note || '').trim()
          }
        }
      }
    );

    clearAllCaches();
    await writeAuditLog({ action: 'BOOKING_STATUS_UPDATED', category: 'Booking', actor: req.adminUser.email, ip: req.ip, details: `${oid} -> ${nextStatus}` });
    return res.redirect(`/admin/bookings/${oid}`);
  } catch (err) {
    next(err);
  }
});

router.get('/customers', async (req, res, next) => {
  try {
    const search = String(req.query.search || '').trim().toLowerCase();
    const customers = await cache.getOrSet('admin:customers_all', 20000, async () => {
      const db = await getDb();
      return db.collection('Customers').find({}, {
        projection: { password: 0, passwordHash: 0, tokenVersion: 0 }
      }).sort({ createdAt: -1 }).toArray();
    });

    const filtered = search
      ? customers.filter((c) => `${c.fullName || ''} ${c.email || ''} ${c.customerCode || ''} ${c.phoneNumber || ''}`.toLowerCase().includes(search))
      : customers;

    const pg = paginateList(filtered, req.query.page, 15);
    const qs = req.query.search ? `search=${encodeURIComponent(req.query.search)}` : '';

    res.render('admin/customers', {
      title: 'Khách hàng',
      adminSection: 'customers',
      customers: pg.items,
      page: pg.page,
      pageSize: pg.pageSize,
      totalItems: pg.totalItems,
      totalPages: pg.totalPages,
      queryString: qs,
      search: req.query.search || ''
    });
  } catch (err) {
    next(err);
  }
});

router.get('/payments', async (req, res, next) => {
  try {
    const status = String(req.query.status || '').trim();
    const allPayments = await cache.getOrSet('admin:payments_recent', 20000, async () => {
      const db = await getDb();
      return db.collection('Payments').find({}).sort({ paymentDate: -1 }).toArray();
    });
    const successTotal = allPayments
      .filter((p) => String(p.status || '').toLowerCase() === 'success')
      .reduce((acc, p) => acc + toNumber(p.amount, 0), 0);

    const filtered = status
      ? allPayments.filter((p) => String(p.status || '').toLowerCase() === status.toLowerCase())
      : allPayments;
    const pg = paginateList(filtered, req.query.page, 15);
    const qs = status ? `status=${encodeURIComponent(status)}` : '';

    res.render('admin/payments', {
      title: 'Đối soát thanh toán',
      adminSection: 'payments',
      payments: pg.items,
      page: pg.page,
      pageSize: pg.pageSize,
      totalItems: pg.totalItems,
      totalPages: pg.totalPages,
      queryString: qs,
      status,
      successTotal
    });
  } catch (err) {
    next(err);
  }
});

router.get('/promotions', async (req, res, next) => {
  try {
    const search = String(req.query.search || '').trim().toLowerCase();
    const allPromos = await cache.getOrSet('admin:promotions_all', 30000, async () => {
      const db = await getDb();
      return db.collection('Promotions').find({}).sort({ priority: 1, validTo: -1 }).toArray();
    });
    const filtered = search
      ? allPromos.filter((p) => `${p.code || ''} ${p.title || ''} ${p.name || ''}`.toLowerCase().includes(search))
      : allPromos;
    const pg = paginateList(filtered, req.query.page, 15);
    const qs = req.query.search ? `search=${encodeURIComponent(req.query.search)}` : '';

    res.render('admin/promotions', {
      title: 'Khuyến mãi',
      adminSection: 'promotions',
      promos: pg.items,
      page: pg.page,
      pageSize: pg.pageSize,
      totalItems: pg.totalItems,
      totalPages: pg.totalPages,
      queryString: qs,
      search: req.query.search || ''
    });
  } catch (err) {
    next(err);
  }
});

router.get('/reviews', async (req, res, next) => {
  try {
    const modFilter = String(req.query.status || '').trim().toLowerCase();
    const allReviews = await cache.getOrSet('admin:reviews_recent', 20000, async () => {
      const db = await getDb();
      return db.collection('Reviews').find({}).sort({ createdAt: -1 }).toArray();
    });
    const filtered = modFilter
      ? allReviews.filter((r) => String(r.moderationStatus || (r.isApproved ? 'Approved' : 'Pending')).toLowerCase() === modFilter)
      : allReviews;
    const pg = paginateList(filtered, req.query.page, 15);
    const qs = modFilter ? `status=${encodeURIComponent(modFilter)}` : '';

    res.render('admin/reviews', {
      title: 'Kiểm duyệt đánh giá',
      adminSection: 'reviews',
      reviews: pg.items,
      page: pg.page,
      pageSize: pg.pageSize,
      totalItems: pg.totalItems,
      totalPages: pg.totalPages,
      queryString: qs,
      status: modFilter
    });
  } catch (err) {
    next(err);
  }
});

router.post('/reviews/:id/moderate', async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.params.id);
    const decision = req.body.decision === 'approve' ? 'Approved' : 'Rejected';
    if (oid) {
      await db.collection('Reviews').updateOne(
        { _id: oid },
        {
          $set: {
            moderationStatus: decision,
            isApproved: decision === 'Approved',
            moderatedAt: new Date(),
            moderatorName: req.adminUser.fullName || req.adminUser.email
          }
        }
      );
      clearAllCaches();
      await writeAuditLog({ action: `REVIEW_${decision.toUpperCase()}`, category: 'Moderation', actor: req.adminUser.email, ip: req.ip, details: String(oid) });
    }
    return res.redirect('/admin/reviews');
  } catch (err) {
    next(err);
  }
});

router.get('/security', requireRole('admin'), async (req, res, next) => {
  try {
    const db = await getDb();
    const filter = ['all', 'warnings', 'auth', 'backup'].includes(req.query.filter) ? req.query.filter : 'all';
    const search = String(req.query.search || '').trim().toLowerCase();

    const [allLogs, adminUsers, currentAdminDoc, usersCount, toursCount, bookingsCount, customersCount] = await Promise.all([
      db.collection('AuditLogs').find({}).sort({ timestamp: -1, createdAt: -1 }).limit(300).toArray(),
      db.collection('Users').find({}, { projection: { passwordHash: 0, password: 0, twoFactorSecret: 0, twoFactorPendingSecret: 0, twoFactorRecoveryHashes: 0 } }).sort({ role: 1, email: 1 }).toArray(),
      db.collection('Users').findOne({ _id: tryObjectId(req.adminUser.sub) }, { projection: { email: 1, twoFactorEnabled: 1, twoFactorPendingSecret: 1, twoFactorRecoveryHashes: 1 } }),
      db.collection('Users').countDocuments(),
      db.collection('Tours').countDocuments(),
      db.collection('Bookings').countDocuments(),
      db.collection('Customers').countDocuments()
    ]);

    let twoFaQrSvg = null;
    const pendingSecret = currentAdminDoc?.twoFactorPendingSecret || null;
    if (pendingSecret && !currentAdminDoc?.twoFactorEnabled) {
      const otpUri = buildOtpAuthUri({ secret: pendingSecret, accountName: req.adminUser.email });
      twoFaQrSvg = await QRCode.toString(otpUri, { type: 'svg', margin: 1, width: 170 });
    }

    const dayAgo = Date.now() - 24 * 60 * 60 * 1000;
    const failedLogins24h = allLogs.filter((l) => {
      const ts = new Date(l.timestamp || l.createdAt || 0).getTime();
      return ts >= dayAgo && (l.success === false || /FAILED|BLOCKED/i.test(String(l.action || '')));
    }).length;
    const lockedUsersCount = adminUsers.filter((u) => u.lockoutEnd && new Date(u.lockoutEnd) > new Date()).length;
    const lastBackupLog = allLogs.find((l) => String(l.action || '') === 'DATABASE_BACKUP_EXPORTED') || null;

    const filteredLogs = allLogs.filter((l) => {
      if (filter === 'warnings' && !(String(l.severity || '').toLowerCase() === 'warning' || l.success === false)) return false;
      if (filter === 'auth' && String(l.category || '').toLowerCase() !== 'auth') return false;
      if (filter === 'backup' && !/BACKUP/i.test(String(l.action || ''))) return false;
      if (search) {
        const hay = `${l.action || ''} ${l.category || ''} ${l.actorEmail || l.actor || ''} ${l.details || ''}`.toLowerCase();
        if (!hay.includes(search)) return false;
      }
      return true;
    });

    const pg = paginateList(filteredLogs, req.query.page, 20);
    const qs = new URLSearchParams();
    if (filter !== 'all') qs.set('filter', filter);
    if (req.query.search) qs.set('search', req.query.search);

    res.render('admin/security', {
      title: 'Bảo mật, Sao lưu & Kiểm toán',
      adminSection: 'security',
      logs: pg.items,
      adminUsers,
      twoFa: {
        enabled: Boolean(currentAdminDoc?.twoFactorEnabled),
        pendingSecret,
        qrSvg: twoFaQrSvg,
        remainingRecoveryCount: Array.isArray(currentAdminDoc?.twoFactorRecoveryHashes) ? currentAdminDoc.twoFactorRecoveryHashes.length : 0,
        newRecoveryCodes: null
      },
      failedLogins24h,
      lockedUsersCount,
      lastBackupLog,
      verifyResult: null,
      notice: req.query.msg || null,
      error: req.query.err || null,
      filter,
      search: req.query.search || '',
      page: pg.page,
      pageSize: pg.pageSize,
      totalItems: pg.totalItems,
      totalPages: pg.totalPages,
      queryString: qs.toString(),
      stats: { usersCount, toursCount, bookingsCount, customersCount }
    });
  } catch (err) {
    next(err);
  }
});

router.post('/security/backup/download', requireRole('admin'), async (req, res, next) => {
  try {
    const snapshot = await exportBackupSnapshot({ actorEmail: req.adminUser.email });
    const stamp = new Date().toISOString().slice(0, 19).replace(/[-:T]/g, '');
    const fileName = `hv-travel-backup-${stamp}.json`;

    await writeAuditLog({
      action: 'DATABASE_BACKUP_EXPORTED',
      category: 'Backup',
      actor: req.adminUser.email,
      ip: req.ip,
      details: `${snapshot.metadata.totalDocuments} docs | SHA-256: ${snapshot.metadata.checksum.slice(0, 16)}...`
    });

    res.set('Content-Type', 'application/json; charset=utf-8');
    res.set('Content-Disposition', `attachment; filename="${fileName}"`);
    res.set('X-Backup-Checksum', snapshot.metadata.checksum);
    return res.send(JSON.stringify(snapshot, null, 2));
  } catch (err) {
    next(err);
  }
});

router.post('/security/backup/verify', requireRole('admin'), async (req, res, next) => {
  try {
    const rawJson = String(req.body.backupJson || '').trim();
    const verifyResult = verifyBackupSnapshot(rawJson);

    await writeAuditLog({
      action: verifyResult.valid ? 'DATABASE_BACKUP_VERIFIED' : 'DATABASE_BACKUP_TAMPERED',
      category: 'Backup',
      severity: verifyResult.valid ? 'Info' : 'Warning',
      actor: req.adminUser.email,
      ip: req.ip,
      details: verifyResult.valid
        ? `Valid SHA-256 (${verifyResult.totalDocuments} docs)`
        : verifyResult.reason,
      success: verifyResult.valid
    });

    const db = await getDb();
    const [allLogs, adminUsers, currentAdminDoc, usersCount, toursCount, bookingsCount, customersCount] = await Promise.all([
      db.collection('AuditLogs').find({}).sort({ timestamp: -1, createdAt: -1 }).limit(300).toArray(),
      db.collection('Users').find({}, { projection: { passwordHash: 0, password: 0, twoFactorSecret: 0, twoFactorPendingSecret: 0, twoFactorRecoveryHashes: 0 } }).sort({ role: 1, email: 1 }).toArray(),
      db.collection('Users').findOne({ _id: tryObjectId(req.adminUser.sub) }, { projection: { email: 1, twoFactorEnabled: 1, twoFactorPendingSecret: 1, twoFactorRecoveryHashes: 1 } }),
      db.collection('Users').countDocuments(),
      db.collection('Tours').countDocuments(),
      db.collection('Bookings').countDocuments(),
      db.collection('Customers').countDocuments()
    ]);

    let twoFaQrSvg = null;
    const pendingSecret = currentAdminDoc?.twoFactorPendingSecret || null;
    if (pendingSecret && !currentAdminDoc?.twoFactorEnabled) {
      const otpUri = buildOtpAuthUri({ secret: pendingSecret, accountName: req.adminUser.email });
      twoFaQrSvg = await QRCode.toString(otpUri, { type: 'svg', margin: 1, width: 170 });
    }

    const dayAgo = Date.now() - 24 * 60 * 60 * 1000;
    const failedLogins24h = allLogs.filter((l) => {
      const ts = new Date(l.timestamp || l.createdAt || 0).getTime();
      return ts >= dayAgo && (l.success === false || /FAILED|BLOCKED/i.test(String(l.action || '')));
    }).length;
    const lockedUsersCount = adminUsers.filter((u) => u.lockoutEnd && new Date(u.lockoutEnd) > new Date()).length;
    const lastBackupLog = allLogs.find((l) => String(l.action || '') === 'DATABASE_BACKUP_EXPORTED') || null;
    const pg = paginateList(allLogs, 1, 20);

    return res.render('admin/security', {
      title: 'Bảo mật, Sao lưu & Kiểm toán',
      adminSection: 'security',
      logs: pg.items,
      adminUsers,
      twoFa: {
        enabled: Boolean(currentAdminDoc?.twoFactorEnabled),
        pendingSecret,
        qrSvg: twoFaQrSvg,
        remainingRecoveryCount: Array.isArray(currentAdminDoc?.twoFactorRecoveryHashes) ? currentAdminDoc.twoFactorRecoveryHashes.length : 0,
        newRecoveryCodes: null
      },
      failedLogins24h,
      lockedUsersCount,
      lastBackupLog,
      verifyResult,
      notice: null,
      error: null,
      filter: 'all',
      search: '',
      page: pg.page,
      pageSize: pg.pageSize,
      totalItems: pg.totalItems,
      totalPages: pg.totalPages,
      queryString: '',
      stats: { usersCount, toursCount, bookingsCount, customersCount }
    });
  } catch (err) {
    next(err);
  }
});

router.post('/security/2fa/start', requireRole('admin'), async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.adminUser.sub);
    if (!oid) return res.redirect('/admin/security');
    const secret = generateTotpSecret();
    await db.collection('Users').updateOne(
      { _id: oid },
      { $set: { twoFactorPendingSecret: secret, updatedAt: new Date() } }
    );
    return res.redirect('/admin/security?msg=2fa_started');
  } catch (err) {
    next(err);
  }
});

router.post('/security/2fa/cancel', requireRole('admin'), async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.adminUser.sub);
    if (oid) {
      await db.collection('Users').updateOne({ _id: oid }, { $set: { twoFactorPendingSecret: null } });
    }
    return res.redirect('/admin/security');
  } catch (err) {
    next(err);
  }
});

router.post('/security/2fa/enable', requireRole('admin'), async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.adminUser.sub);
    const code = String(req.body.totpCode || '').trim();
    const user = oid ? await db.collection('Users').findOne({ _id: oid }) : null;
    if (!user || !user.twoFactorPendingSecret) {
      return res.redirect('/admin/security?err=2fa_not_started');
    }
    if (!verifyTotpCode(user.twoFactorPendingSecret, code, 1)) {
      return res.redirect('/admin/security?err=2fa_invalid_code');
    }

    const recoveryCodes = generateRecoveryCodes(6);
    const recoveryHashes = recoveryCodes.map((c) => hashRecoveryCode(c));

    await db.collection('Users').updateOne(
      { _id: oid },
      {
        $set: {
          twoFactorEnabled: true,
          twoFactorSecret: user.twoFactorPendingSecret,
          twoFactorPendingSecret: null,
          twoFactorRecoveryHashes: recoveryHashes,
          updatedAt: new Date()
        }
      }
    );

    await writeAuditLog({ action: 'ADMIN_2FA_ENABLED', category: 'Auth', actor: req.adminUser.email, ip: req.ip, details: 'Enabled TOTP 2FA with 6 recovery codes' });

    const [allLogs, adminUsers, usersCount, toursCount, bookingsCount, customersCount] = await Promise.all([
      db.collection('AuditLogs').find({}).sort({ timestamp: -1, createdAt: -1 }).limit(300).toArray(),
      db.collection('Users').find({}, { projection: { passwordHash: 0, password: 0, twoFactorSecret: 0, twoFactorPendingSecret: 0, twoFactorRecoveryHashes: 0 } }).sort({ role: 1, email: 1 }).toArray(),
      db.collection('Users').countDocuments(),
      db.collection('Tours').countDocuments(),
      db.collection('Bookings').countDocuments(),
      db.collection('Customers').countDocuments()
    ]);
    const pg = paginateList(allLogs, 1, 20);
    return res.render('admin/security', {
      title: 'Bảo mật, Sao lưu & Kiểm toán',
      adminSection: 'security',
      logs: pg.items,
      adminUsers,
      twoFa: { enabled: true, pendingSecret: null, qrSvg: null, remainingRecoveryCount: 6, newRecoveryCodes: recoveryCodes },
      failedLogins24h: 0,
      lockedUsersCount: 0,
      lastBackupLog: null,
      verifyResult: null,
      notice: '2fa_enabled',
      error: null,
      filter: 'all',
      search: '',
      page: pg.page,
      pageSize: pg.pageSize,
      totalItems: pg.totalItems,
      totalPages: pg.totalPages,
      queryString: '',
      stats: { usersCount, toursCount, bookingsCount, customersCount }
    });
  } catch (err) {
    next(err);
  }
});

router.post('/security/2fa/disable', requireRole('admin'), async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.adminUser.sub);
    const adminPassword = String(req.body.adminPassword || '');
    const user = oid ? await db.collection('Users').findOne({ _id: oid }) : null;
    if (!user || !user.passwordHash || !bcrypt.compareSync(adminPassword, String(user.passwordHash))) {
      return res.redirect('/admin/security?err=2fa_wrong_password');
    }

    await db.collection('Users').updateOne(
      { _id: oid },
      {
        $set: {
          twoFactorEnabled: false,
          twoFactorSecret: null,
          twoFactorPendingSecret: null,
          twoFactorRecoveryHashes: [],
          updatedAt: new Date()
        }
      }
    );
    await writeAuditLog({ action: 'ADMIN_2FA_DISABLED', category: 'Auth', severity: 'Warning', actor: req.adminUser.email, ip: req.ip });
    return res.redirect('/admin/security?msg=2fa_disabled');
  } catch (err) {
    next(err);
  }
});

router.post('/security/users/:id/unlock', requireRole('admin'), async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.params.id);
    if (oid) {
      await db.collection('Users').updateOne(
        { _id: oid },
        { $set: { failedLoginAttempts: 0, lockoutEnd: null, updatedAt: new Date() } }
      );
      invalidateAuthTokenCache('Users', String(oid));
      await writeAuditLog({
        action: 'ADMIN_ACCOUNT_UNLOCKED',
        category: 'Auth',
        actor: req.adminUser.email,
        ip: req.ip,
        details: `Unlocked user ${oid}`
      });
    }
    return res.redirect('/admin/security?msg=unlocked');
  } catch (err) {
    next(err);
  }
});

// CMS Management (TravelArticles + contentSections + siteSettings + ContactMessages)
router.get('/cms', async (req, res, next) => {
  try {
    const tab = ['articles', 'sections', 'settings', 'contacts'].includes(req.query.tab) ? req.query.tab : 'articles';
    const search = String(req.query.search || '').trim().toLowerCase();
    const pageFilter = String(req.query.pageKey || '').trim().toLowerCase();

    const [articles, sections, contacts, siteSettings] = await Promise.all([
      cache.getOrSet('admin:cms_articles', 20000, async () => {
        const db = await getDb();
        return db.collection('TravelArticles').find({}).sort({ publishedAt: -1, createdAt: -1 }).toArray();
      }),
      cache.getOrSet('admin:cms_sections', 20000, async () => {
        const db = await getDb();
        return db.collection('contentSections').find({}).sort({ pageKey: 1, displayOrder: 1 }).toArray();
      }),
      cache.getOrSet('admin:cms_contacts', 20000, async () => {
        const db = await getDb();
        return db.collection('ContactMessages').find({}).sort({ createdAt: -1 }).toArray();
      }),
      getSiteConfig()
    ]);

    let sourceList = articles;
    if (tab === 'sections') {
      sourceList = pageFilter
        ? sections.filter((s) => String(s.pageKey || '').toLowerCase() === pageFilter)
        : sections;
    }
    if (tab === 'contacts') sourceList = contacts;
    if (tab === 'settings') sourceList = [];

    const filtered = search && tab !== 'settings'
      ? sourceList.filter((item) => {
        const hay = `${item.title || ''} ${item.category || ''} ${item.pageKey || ''} ${item.sectionKey || ''} ${item.eyecatch || ''} ${item.fullName || ''} ${item.email || ''} ${item.subject || ''}`.toLowerCase();
        return hay.includes(search);
      })
      : sourceList;

    const pg = paginateList(filtered, req.query.page, 12);
    const qs = new URLSearchParams({ tab });
    if (req.query.search) qs.set('search', req.query.search);
    if (pageFilter && tab === 'sections') qs.set('pageKey', pageFilter);

    res.render('admin/cms', {
      title: 'Quản trị nội dung (CMS)',
      adminSection: 'cms',
      tab,
      items: pg.items,
      siteSettings,
      pageOptions: CMS_PAGE_OPTIONS,
      pageFilter,
      counts: {
        articles: articles.length,
        sections: sections.length,
        contacts: contacts.length
      },
      page: pg.page,
      pageSize: pg.pageSize,
      totalItems: pg.totalItems,
      totalPages: pg.totalPages,
      queryString: qs.toString(),
      search: req.query.search || '',
      notice: req.query.msg || null
    });
  } catch (err) {
    next(err);
  }
});

router.get('/cms/articles/create', (req, res) => {
  res.render('admin/cms-article-form', {
    title: 'Tạo bài viết Cẩm nang mới',
    adminSection: 'cms',
    article: null,
    error: null
  });
});

router.post('/cms/articles/create', async (req, res, next) => {
  try {
    const db = await getDb();
    const title = String(req.body.title || '').trim();
    const category = String(req.body.category || 'Kinh nghiệm').trim();
    const destination = String(req.body.destination || 'Việt Nam').trim();
    const summary = String(req.body.summary || '').trim();
    const body = String(req.body.body || '').trim();
    const rawHero = String(req.body.heroImageUrl || '').trim();
    const heroImageUrl = (rawHero && isSafeExternalHttpsUrl(rawHero)) ? rawHero : FALLBACK_IMAGES[2];
    const isPublished = req.body.isPublished === 'on' || req.body.isPublished === 'true';
    const featured = req.body.featured === 'on' || req.body.featured === 'true';

    if (!title || !body) {
      return res.render('admin/cms-article-form', {
        title: 'Tạo bài viết Cẩm nang mới',
        adminSection: 'cms',
        article: req.body,
        error: 'Vui lòng nhập đầy đủ Tiêu đề và Nội dung bài viết.'
      });
    }

    const now = new Date();
    const slug = `${slugify(title)}-${Date.now().toString().slice(-4)}`;
    await db.collection('TravelArticles').insertOne({
      slug,
      title,
      summary: summary || title,
      body,
      category,
      destination,
      heroImageUrl,
      tags: [category, destination].filter(Boolean),
      featured,
      isPublished,
      publishedAt: now,
      createdAt: now,
      updatedAt: now
    });

    clearAllCaches();
    await writeAuditLog({ action: 'CMS_ARTICLE_CREATED', category: 'CMS', actor: req.adminUser.email, ip: req.ip, details: title });
    return res.redirect('/admin/cms?tab=articles&msg=created');
  } catch (err) {
    next(err);
  }
});

router.get('/cms/articles/:id/edit', async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.params.id);
    const article = oid ? await db.collection('TravelArticles').findOne({ _id: oid }) : null;
    if (!article) return res.redirect('/admin/cms?tab=articles');
    res.render('admin/cms-article-form', {
      title: `Chỉnh sửa bài viết — ${article.title}`,
      adminSection: 'cms',
      article,
      error: null
    });
  } catch (err) {
    next(err);
  }
});

router.post('/cms/articles/:id/edit', async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.params.id);
    if (!oid) return res.redirect('/admin/cms?tab=articles');

    const title = String(req.body.title || '').trim();
    const category = String(req.body.category || 'Kinh nghiệm').trim();
    const destination = String(req.body.destination || 'Việt Nam').trim();
    const summary = String(req.body.summary || '').trim();
    const body = String(req.body.body || '').trim();
    const rawHero = String(req.body.heroImageUrl || '').trim();
    const heroImageUrl = (rawHero && isSafeExternalHttpsUrl(rawHero)) ? rawHero : '';
    const isPublished = req.body.isPublished === 'on' || req.body.isPublished === 'true';
    const featured = req.body.featured === 'on' || req.body.featured === 'true';

    const update = {
      title,
      category,
      destination,
      summary,
      body,
      isPublished,
      featured,
      updatedAt: new Date()
    };
    if (heroImageUrl) update.heroImageUrl = heroImageUrl;

    await db.collection('TravelArticles').updateOne({ _id: oid }, { $set: update });
    clearAllCaches();
    await writeAuditLog({ action: 'CMS_ARTICLE_UPDATED', category: 'CMS', actor: req.adminUser.email, ip: req.ip, details: title });
    return res.redirect('/admin/cms?tab=articles&msg=updated');
  } catch (err) {
    next(err);
  }
});

router.post('/cms/articles/:id/toggle', async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.params.id);
    const art = oid ? await db.collection('TravelArticles').findOne({ _id: oid }) : null;
    if (art) {
      const nextPub = art.isPublished === false;
      await db.collection('TravelArticles').updateOne({ _id: oid }, { $set: { isPublished: nextPub, updatedAt: new Date() } });
      clearAllCaches();
      await writeAuditLog({ action: 'CMS_ARTICLE_TOGGLED', category: 'CMS', actor: req.adminUser.email, ip: req.ip, details: `${art.title} -> ${nextPub ? 'Published' : 'Hidden'}` });
    }
    return res.redirect('/admin/cms?tab=articles&msg=updated');
  } catch (err) {
    next(err);
  }
});

router.post('/cms/articles/:id/delete', requireRole('admin'), async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.params.id);
    if (oid) {
      await db.collection('TravelArticles').deleteOne({ _id: oid });
      clearAllCaches();
      await writeAuditLog({ action: 'CMS_ARTICLE_DELETED', category: 'CMS', severity: 'Warning', actor: req.adminUser.email, ip: req.ip, details: String(oid) });
    }
    return res.redirect('/admin/cms?tab=articles&msg=deleted');
  } catch (err) {
    next(err);
  }
});

router.post('/cms/sections/seed-defaults', async (req, res, next) => {
  try {
    const db = await getDb();
    const now = new Date();
    let createdCount = 0;
    for (const def of DEFAULT_PAGE_SECTIONS) {
      const existing = await db.collection('contentSections').findOne({
        pageKey: def.pageKey,
        sectionKey: def.sectionKey
      });
      if (!existing) {
        await db.collection('contentSections').insertOne({
          ...def,
          isPublished: true,
          isEnabled: true,
          createdAt: now,
          updatedAt: now
        });
        createdCount += 1;
      }
    }
    clearAllCaches();
    await writeAuditLog({ action: 'CMS_SECTIONS_SEEDED', category: 'CMS', actor: req.adminUser.email, ip: req.ip, details: `Seeded ${createdCount} default page section(s)` });
    return res.redirect('/admin/cms?tab=sections&msg=seeded');
  } catch (err) {
    next(err);
  }
});

router.post('/cms/sections/create', async (req, res, next) => {
  try {
    const db = await getDb();
    const pageKey = String(req.body.pageKey || 'home').trim().toLowerCase().replace(/[^a-z0-9_-]/g, '') || 'home';
    const sectionKey = String(req.body.sectionKey || 'hero').trim().toLowerCase().replace(/[^a-z0-9_-]/g, '') || 'hero';
    const eyecatch = String(req.body.eyecatch || '').trim().slice(0, 120);
    const title = String(req.body.title || '').trim().slice(0, 220);
    const description = String(req.body.description || '').trim().slice(0, 600);
    const ctaLabel = String(req.body.ctaLabel || '').trim().slice(0, 80);
    const rawCtaUrl = String(req.body.ctaUrl || '').trim();
    const ctaUrl = isSafeLocalUrl(rawCtaUrl) ? rawCtaUrl : '';
    const rawHero = String(req.body.heroImageUrl || '').trim();
    const heroImageUrl = (rawHero && isSafeExternalHttpsUrl(rawHero)) ? rawHero : '';
    const isPublished = req.body.isPublished === 'true' || req.body.isPublished === 'on';
    const now = new Date();

    await db.collection('contentSections').updateOne(
      { pageKey, sectionKey },
      {
        $set: {
          pageKey,
          sectionKey,
          eyecatch,
          title,
          description,
          ctaLabel,
          ctaUrl,
          heroImageUrl,
          isPublished,
          isEnabled: isPublished,
          updatedAt: now
        },
        $setOnInsert: { displayOrder: 1, createdAt: now }
      },
      { upsert: true }
    );
    clearAllCaches();
    await writeAuditLog({ action: 'CMS_SECTION_SAVED', category: 'CMS', actor: req.adminUser.email, ip: req.ip, details: `${pageKey}:${sectionKey} (${title})` });
    return res.redirect(`/admin/cms?tab=sections&pageKey=${encodeURIComponent(pageKey)}&msg=updated`);
  } catch (err) {
    next(err);
  }
});

router.post('/cms/sections/:id/edit', async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.params.id);
    if (oid) {
      const eyecatch = String(req.body.eyecatch || '').trim().slice(0, 120);
      const title = String(req.body.title || '').trim().slice(0, 220);
      const description = String(req.body.description || '').trim().slice(0, 600);
      const ctaLabel = String(req.body.ctaLabel || '').trim().slice(0, 80);
      const rawCtaUrl = String(req.body.ctaUrl || '').trim();
      const ctaUrl = isSafeLocalUrl(rawCtaUrl) ? rawCtaUrl : '';
      const rawHero = String(req.body.heroImageUrl || '').trim();
      const heroImageUrl = (rawHero && isSafeExternalHttpsUrl(rawHero)) ? rawHero : '';
      const isPublished = req.body.isPublished === 'true' || req.body.isPublished === 'on';
      await db.collection('contentSections').updateOne(
        { _id: oid },
        {
          $set: {
            eyecatch,
            title,
            description,
            ctaLabel,
            ctaUrl,
            heroImageUrl,
            isPublished,
            isEnabled: isPublished,
            updatedAt: new Date()
          }
        }
      );
      clearAllCaches();
      await writeAuditLog({ action: 'CMS_SECTION_UPDATED', category: 'CMS', actor: req.adminUser.email, ip: req.ip, details: `${oid} (${title})` });
    }
    const pageKey = String(req.body.returnPageKey || '').trim();
    return res.redirect(`/admin/cms?tab=sections${pageKey ? '&pageKey=' + encodeURIComponent(pageKey) : ''}&msg=updated`);
  } catch (err) {
    next(err);
  }
});

router.post('/cms/sections/:id/delete', requireRole('admin'), async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.params.id);
    if (oid) {
      await db.collection('contentSections').deleteOne({ _id: oid });
      clearAllCaches();
      await writeAuditLog({ action: 'CMS_SECTION_DELETED', category: 'CMS', severity: 'Warning', actor: req.adminUser.email, ip: req.ip, details: String(oid) });
    }
    return res.redirect('/admin/cms?tab=sections&msg=deleted');
  } catch (err) {
    next(err);
  }
});

router.post('/cms/settings', async (req, res, next) => {
  try {
    const db = await getDb();
    const rawAnnUrl = String(req.body.announcementUrl || '').trim();
    const payload = {
      settingsKey: 'hv_node_global',
      brandName: String(req.body.brandName || 'HV Travel').trim().slice(0, 60),
      brandTagline: String(req.body.brandTagline || '').trim().slice(0, 80),
      hotline: String(req.body.hotline || '').trim().slice(0, 40),
      secondaryPhone: String(req.body.secondaryPhone || '').trim().slice(0, 40),
      supportEmail: String(req.body.supportEmail || '').trim().slice(0, 120),
      officeAddress: String(req.body.officeAddress || '').trim().slice(0, 240),
      businessHours: String(req.body.businessHours || '').trim().slice(0, 120),
      announcementBar: String(req.body.announcementBar || '').trim().slice(0, 240),
      announcementUrl: isSafeLocalUrl(rawAnnUrl) ? rawAnnUrl : '/promotions',
      footerAbout: String(req.body.footerAbout || '').trim().slice(0, 500),
      updatedAt: new Date()
    };

    await db.collection('siteSettings').updateOne(
      { settingsKey: 'hv_node_global' },
      { $set: payload, $setOnInsert: { createdAt: new Date() } },
      { upsert: true }
    );
    clearAllCaches();
    await writeAuditLog({ action: 'CMS_SITE_SETTINGS_UPDATED', category: 'CMS', actor: req.adminUser.email, ip: req.ip, details: `Hotline=${payload.hotline}, Announcement=${payload.announcementBar ? 'ON' : 'OFF'}` });
    return res.redirect('/admin/cms?tab=settings&msg=settings_saved');
  } catch (err) {
    next(err);
  }
});

router.get('/ml', async (req, res, next) => {
  try {
    const [model, tours] = await Promise.all([
      getOrTrainModel(),
      cache.getOrSet('admin:tours_all', 20000, async () => {
        const db = await getDb();
        return db.collection('Tours').find({ status: { $ne: 'Deleted' } }).sort({ updatedAt: -1 }).toArray();
      })
    ]);

    const toursById = new Map(tours.map((t) => [String(t._id), t]));
    const latentNeighbors = tours.slice(0, 8).map((t) => ({
      tour: t,
      neighbors: getLatentSimilarTours(model, String(t._id), toursById, 3)
    }));

    res.render('admin/ml', {
      title: 'Mô hình Gợi ý (Biased SVD ML)',
      adminSection: 'ml',
      model,
      latentNeighbors,
      retrained: req.query.retrained === '1'
    });
  } catch (err) {
    next(err);
  }
});

router.post('/ml/train', async (req, res, next) => {
  try {
    const factors = parseInt(req.body.factors, 10) || 8;
    const epochs = parseInt(req.body.epochs, 10) || 60;
    const lr = parseFloat(req.body.lr) || 0.018;
    const reg = parseFloat(req.body.reg) || 0.08;

    const model = await trainSvdModel({ factors, epochs, lr, reg });
    await writeAuditLog({
      action: 'ML_SVD_RETRAINED',
      category: 'ML',
      actor: req.adminUser.email,
      ip: req.ip,
      details: `${model.version} | valRMSE=${model.metrics.valRmse} | hitRate@4=${model.metrics.hitRateAt4Pct}% (${model.trainDurationMs}ms)`
    });

    return res.redirect('/admin/ml?retrained=1');
  } catch (err) {
    next(err);
  }
});

module.exports = router;
