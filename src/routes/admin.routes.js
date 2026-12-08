const express = require('express');
const bcrypt = require('bcryptjs');
const { getDb, tryObjectId } = require('../config/db');
const { signAdminSession, clearAdminSession, requireAdmin } = require('../middlewares/auth');
const { authRateLimiter, isSafeLocalUrl, writeAuditLog } = require('../middlewares/security');
const { toNumber, slugify, FALLBACK_IMAGES } = require('../services/dataHelpers');
const cache = require('../services/cache');
const { getOrTrainModel, trainSvdModel, getLatentSimilarTours } = require('../services/svdRecommender');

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

    signAdminSession(res, user);
    await writeAuditLog({ action: 'ADMIN_LOGIN_SUCCESS', category: 'Auth', actor: user.email, ip: req.ip });
    return res.redirect(returnUrl);
  } catch (err) {
    next(err);
  }
});

router.post('/logout', (req, res) => {
  clearAdminSession(res);
  res.redirect('/admin/login');
});

// All routes below require authenticated Admin/Manager/Staff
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

    res.render('admin/tours', {
      title: 'Sản phẩm tour',
      adminSection: 'tours',
      tours: filtered,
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
    const imageUrl = String(req.body.imageUrl || '').trim() || FALLBACK_IMAGES[0];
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
    await db.collection('Tours').insertOne({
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
    });

    clearAllCaches();
    await writeAuditLog({ action: 'TOUR_CREATED', category: 'Tours', actor: req.adminUser.email, ip: req.ip, details: `${code} - ${name}` });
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
    const imageUrl = String(req.body.imageUrl || '').trim();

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

router.post('/tours/:id/delete', async (req, res, next) => {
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

    const totalCount = filtered.length;
    const totalPages = Math.max(1, Math.ceil(totalCount / pageSize));
    const safePage = Math.min(page, totalPages);
    const items = filtered.slice((safePage - 1) * pageSize, safePage * pageSize);

    const pendingCount = allBookings.filter((b) => String(b.status || '').toLowerCase() === 'pending').length;
    const confirmedCount = allBookings.filter((b) => ['confirmed', 'paid', 'completed'].includes(String(b.status || '').toLowerCase())).length;
    const cancelledCount = allBookings.filter((b) => ['cancelled', 'refunded'].includes(String(b.status || '').toLowerCase())).length;

    res.render('admin/bookings', {
      title: 'Đơn đặt tour',
      adminSection: 'bookings',
      bookings: items,
      totalCount,
      pendingCount,
      confirmedCount,
      cancelledCount,
      page: safePage,
      totalPages,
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
      }).sort({ createdAt: -1 }).limit(100).toArray();
    });

    const filtered = search
      ? customers.filter((c) => `${c.fullName || ''} ${c.email || ''} ${c.customerCode || ''} ${c.phoneNumber || ''}`.toLowerCase().includes(search))
      : customers;

    res.render('admin/customers', {
      title: 'Khách hàng',
      adminSection: 'customers',
      customers: filtered,
      search: req.query.search || ''
    });
  } catch (err) {
    next(err);
  }
});

router.get('/payments', async (req, res, next) => {
  try {
    const payments = await cache.getOrSet('admin:payments_recent', 20000, async () => {
      const db = await getDb();
      return db.collection('Payments').find({}).sort({ paymentDate: -1 }).limit(80).toArray();
    });
    const successTotal = payments
      .filter((p) => String(p.status || '').toLowerCase() === 'success')
      .reduce((acc, p) => acc + toNumber(p.amount, 0), 0);

    res.render('admin/payments', {
      title: 'Đối soát thanh toán',
      adminSection: 'payments',
      payments,
      successTotal
    });
  } catch (err) {
    next(err);
  }
});

router.get('/promotions', async (req, res, next) => {
  try {
    const promos = await cache.getOrSet('admin:promotions_all', 30000, async () => {
      const db = await getDb();
      return db.collection('Promotions').find({}).sort({ priority: 1, validTo: -1 }).limit(50).toArray();
    });
    res.render('admin/promotions', {
      title: 'Khuyến mãi',
      adminSection: 'promotions',
      promos
    });
  } catch (err) {
    next(err);
  }
});

router.get('/reviews', async (req, res, next) => {
  try {
    const reviews = await cache.getOrSet('admin:reviews_recent', 20000, async () => {
      const db = await getDb();
      return db.collection('Reviews').find({}).sort({ createdAt: -1 }).limit(80).toArray();
    });
    res.render('admin/reviews', {
      title: 'Kiểm duyệt đánh giá',
      adminSection: 'reviews',
      reviews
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

router.get('/security', async (req, res, next) => {
  try {
    const db = await getDb();
    const [logs, usersCount, toursCount, bookingsCount, customersCount] = await Promise.all([
      db.collection('AuditLogs').find({}).sort({ timestamp: -1, createdAt: -1 }).limit(50).toArray(),
      db.collection('Users').countDocuments(),
      db.collection('Tours').countDocuments(),
      db.collection('Bookings').countDocuments(),
      db.collection('Customers').countDocuments()
    ]);

    res.render('admin/security', {
      title: 'Bảo mật & Nhật ký kiểm toán',
      adminSection: 'security',
      logs,
      stats: { usersCount, toursCount, bookingsCount, customersCount }
    });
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
