// Daily operations: dashboard, tours, bookings, customers, payments, promotions, review moderation.
const {
  getDb,
  tryObjectId
} = require('../../config/db');
const {
  requireRole
} = require('../../middlewares/auth');
const {
  isSafeExternalHttpsUrl,
  writeAuditLog
} = require('../../middlewares/security');
const {
  toNumber,
  slugify,
  FALLBACK_IMAGES
} = require('../../services/dataHelpers');
const {
  foldInNewTourIncremental
} = require('../../services/svdRecommender');
const express = require('express');
const cache = require('../../services/cache');
const { getCached, setCached, clearAllCaches, paginateList } = require('./helpers');

const router = express.Router();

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

// Tours Management (List for Admin/Manager/Staff; Create/Edit for Admin/Manager; Soft Delete for Admin only)
router.get('/tours', requireRole('admin', 'manager', 'staff'), async (req, res, next) => {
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

router.get('/tours/create', requireRole('admin', 'manager'), (req, res) => {
  res.render('admin/tour-form', {
    title: 'Tạo tour mới',
    adminSection: 'tours',
    tour: null,
    error: null
  });
});

router.post('/tours/create', requireRole('admin', 'manager'), async (req, res, next) => {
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

router.get('/tours/:id/edit', requireRole('admin', 'manager'), async (req, res, next) => {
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

router.post('/tours/:id/edit', requireRole('admin', 'manager'), async (req, res, next) => {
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

// Bookings Management (Admin/Manager/Staff; Paid/Refunded restricted to Admin/Manager)
router.get('/bookings', requireRole('admin', 'manager', 'staff'), async (req, res, next) => {
  try {
    const db = await getDb();
    const search = String(req.query.search || '').trim().toLowerCase();
    const status = String(req.query.status || '').trim();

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

router.get('/bookings/:id', requireRole('admin', 'manager', 'staff'), async (req, res, next) => {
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

router.post('/bookings/:id/status', requireRole('admin', 'manager', 'staff'), async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.params.id);
    const allowed = ['Pending', 'Confirmed', 'Paid', 'Completed', 'Cancelled', 'Refunded'];
    const nextStatus = allowed.includes(req.body.status) ? req.body.status : null;
    if (!oid || !nextStatus) return res.redirect('/admin/bookings');

    // Least Privilege: financial state transitions (Paid / Refunded) require Admin or Manager
    const userRole = String(req.adminUser.role || '').toLowerCase();
    if (['Paid', 'Refunded'].includes(nextStatus) && !['admin', 'manager'].includes(userRole)) {
      await writeAuditLog({
        action: 'RBAC_ACCESS_DENIED',
        category: 'Security',
        severity: 'Warning',
        actor: req.adminUser.email,
        ip: req.ip,
        details: `Role '${req.adminUser.role}' attempted financial status transition -> ${nextStatus} on booking ${oid}`,
        success: false
      });
      return res.status(403).send('Vai trò Staff không được phép chuyển trạng thái tài chính (Paid / Refunded). Vui lòng liên hệ Manager hoặc Admin.');
    }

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

router.get('/customers', requireRole('admin', 'manager'), async (req, res, next) => {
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

router.get('/payments', requireRole('admin', 'manager'), async (req, res, next) => {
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

router.get('/promotions', requireRole('admin', 'manager', 'staff'), async (req, res, next) => {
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

router.get('/reviews', requireRole('admin', 'manager', 'editor', 'staff'), async (req, res, next) => {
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

router.post('/reviews/:id/moderate', requireRole('admin', 'manager', 'editor', 'staff'), async (req, res, next) => {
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

module.exports = router;
