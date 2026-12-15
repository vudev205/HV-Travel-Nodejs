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
  normalizeSearchText,
  FALLBACK_IMAGES
} = require('../../services/dataHelpers');
const {
  recalculateTourRating,
  releasePromoUsageIfApplied,
  syncBookingPaidWithPayments
} = require('../../services/bookingLifecycle');
const {
  confirmDepartureReservation,
  releaseDepartureSeatsForBooking
} = require('../../services/departureService');
const { deliverBookingEmail } = require('../../services/emailService');
const { validateBookingEmail, validateBookingPhone } = require('../../services/emailValidator');
const { getAppBaseUrl } = require('../../services/paymentGateway');
const {
  foldInNewTourIncremental,
  triggerAutoRetrain,
  updateInteractionOnline
} = require('../../services/svdRecommender');
const express = require('express');
const cache = require('../../services/cache');
const { getCached, setCached, clearAllCaches, paginateList } = require('./helpers');

function parseLines(raw, maxItems = 20, maxLen = 300) {
  return String(raw || '')
    .split(/\r?\n/)
    .map((line) => line.trim().slice(0, maxLen))
    .filter(Boolean)
    .slice(0, maxItems);
}

function parseSafeImageUrls(body) {
  const urls = [];
  const rawSingle = String(body.imageUrl || '').trim();
  if (rawSingle && isSafeExternalHttpsUrl(rawSingle)) urls.push(rawSingle);
  for (const line of parseLines(body.galleryUrls, 12, 500)) {
    if (isSafeExternalHttpsUrl(line) && !urls.includes(line)) urls.push(line);
  }
  return urls;
}

function parseTourSchedule(body, fallbackCity) {
  const toArr = (v) => (Array.isArray(v) ? v : (v !== undefined && v !== null && v !== '' ? [v] : []));
  const titles = toArr(body.scheduleTitle);
  const descs = toArr(body.scheduleDescription);
  const out = [];
  for (let i = 0; i < Math.min(Math.max(titles.length, descs.length), 30); i++) {
    const title = String(titles[i] || '').trim().slice(0, 200);
    const description = String(descs[i] || '').trim().slice(0, 4000);
    if (!title && !description) continue;
    out.push({
      day: out.length + 1,
      title: title || `Ngày ${out.length + 1}: Khám phá ${fallbackCity}`,
      description: description || `<p>Chương trình tham quan ngày ${out.length + 1} tại ${fallbackCity}.</p>`,
      activities: []
    });
  }
  return out;
}

function parseTourDepartures(body, { adultPrice, childPrice, infantPrice, singleSupplement, maxParticipants, minGroupSize, tourCode }) {
  const toArr = (v) => (Array.isArray(v) ? v : (v !== undefined && v !== null && v !== '' ? [v] : []));
  const dates = toArr(body.depStartDate);
  const prices = toArr(body.depAdultPrice);
  const seats = toArr(body.depMaxSeats);
  const mins = toArr(body.depMinGroupSize);
  const guides = toArr(body.depGuideName);
  const seen = new Set();
  const list = [];

  for (let i = 0; i < Math.min(dates.length, 24); i++) {
    const iso = String(dates[i] || '').trim();
    if (!/^\d{4}-\d{2}-\d{2}$/.test(iso) || seen.has(iso)) continue;
    const dt = new Date(`${iso}T00:00:00Z`);
    if (Number.isNaN(dt.getTime())) continue;
    seen.add(iso);
    const depAdult = Math.max(100000, toNumber(prices[i], 0) || adultPrice);
    const depMax = Math.max(4, Math.min(200, parseInt(seats[i], 10) || maxParticipants));
    const depMin = Math.max(2, Math.min(depMax, parseInt(mins[i], 10) || minGroupSize));
    const guideName = String(guides[i] || '').trim().slice(0, 80);
    list.push({
      startDate: dt,
      departureCode: `${tourCode || 'HVT'}-${iso.replace(/-/g, '').slice(2)}`,
      guideName,
      adultPrice: depAdult,
      childPrice: Math.round(depAdult * (adultPrice > 0 ? childPrice / adultPrice : 0.7)),
      infantPrice: Math.round(depAdult * (adultPrice > 0 ? infantPrice / adultPrice : 0.2)),
      singleSupplement,
      maxSeats: depMax,
      minGroupSize: depMin,
      enrolledCount: 0,
      status: 'Open'
    });
  }
  return list.sort((a, b) => a.startDate.getTime() - b.startDate.getTime());
}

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
    const normSearch = normalizeSearchText(search);
    const filtered = tours.filter((t) => {
      if (status && String(t.status || '').toLowerCase() !== status.toLowerCase()) return false;
      if (normSearch) {
        const hay = normalizeSearchText(`${t.name || ''} ${t.code || ''} ${t.destination?.city || ''} ${t.destination?.region || ''}`);
        if (!hay.includes(normSearch)) return false;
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
    const childPrice = Math.max(0, toNumber(req.body.childPrice, 0)) || Math.round(adultPrice * 0.7);
    const infantPrice = Math.max(0, toNumber(req.body.infantPrice, 0)) || Math.round(adultPrice * 0.2);
    const singleSupplement = Math.max(0, toNumber(req.body.singleSupplement, 0)) || Math.round(adultPrice * 0.25);
    const days = Math.max(1, parseInt(req.body.days, 10) || 3);
    const nights = Math.max(0, parseInt(req.body.nights, 10) || Math.max(0, days - 1));
    const maxParticipants = Math.max(1, parseInt(req.body.maxParticipants, 10) || 20);
    const minGroupSize = Math.max(2, Math.min(maxParticipants, parseInt(req.body.minGroupSize, 10) || 6));
    const status = ['Active', 'ComingSoon', 'Draft', 'Hidden', 'SoldOut'].includes(req.body.status) ? req.body.status : 'Active';
    const parsedImages = parseSafeImageUrls(req.body);
    const images = parsedImages.length > 0 ? parsedImages : [FALLBACK_IMAGES[0]];
    const shortDescription = String(req.body.shortDescription || '').trim();
    const description = String(req.body.description || '').trim();
    const highlights = parseLines(req.body.highlights, 12, 240);
    const inclusions = parseLines(req.body.inclusions, 20, 240);
    const exclusions = parseLines(req.body.exclusions, 20, 240);
    const cancellationSummary = String(req.body.cancellationSummary || '').trim().slice(0, 400);
    const isFreeCancellation = req.body.isFreeCancellation === 'on' || req.body.isFreeCancellation === 'true';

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
    const schedule = parseTourSchedule(req.body, city);
    const departures = parseTourDepartures(req.body, {
      adultPrice,
      childPrice,
      infantPrice,
      singleSupplement,
      maxParticipants,
      minGroupSize,
      tourCode: code
    });
    const newTourDoc = {
      code,
      slug: `${slugify(name)}-${Date.now().toString().slice(-4)}`,
      name,
      shortDescription: shortDescription || `Hành trình khám phá ${city} ${days}N${nights}Đ trọn gói.`,
      description: description || `<p>Hành trình khám phá <strong>${city}</strong> ${days} ngày ${nights} đêm cùng HV Travel.</p>`,
      destination: { city, region, country: 'Việt Nam' },
      price: {
        adult: adultPrice,
        child: childPrice,
        infant: infantPrice,
        singleSupplement,
        currency: 'VND',
        discount: toNumber(req.body.discount, 0)
      },
      duration: { days, nights, text: `${days}N${nights}Đ` },
      images,
      maxParticipants,
      minGroupSize,
      currentParticipants: 0,
      rating: 4.8,
      reviewCount: 0,
      confirmationType: 'Instant',
      cancellationPolicy: {
        summary: cancellationSummary || 'Miễn phí hủy hoặc đổi ngày trước 48 giờ so với giờ khởi hành.',
        isFreeCancellation: req.body.cancellationSummary !== undefined ? isFreeCancellation : true,
        freeCancellationBeforeHours: 48
      },
      highlights: highlights.length > 0 ? highlights : [`Khám phá các điểm đến biểu tượng tại ${city}`, 'Khách sạn tiêu chuẩn 4 sao trung tâm', 'Hướng dẫn viên tiếng Việt nhiệt tình'],
      schedule: schedule.length > 0 ? schedule : [{ day: 1, title: `Đón đoàn tại ${city}`, description: '<p>Đón khách, nhận phòng và bắt đầu hành trình tham quan.</p>', activities: [] }],
      generatedInclusions: inclusions.length > 0 ? inclusions : ['Xe du lịch đời mới máy lạnh', 'Khách sạn 4 sao & bữa ăn theo chương trình', 'Vé tham quan và bảo hiểm du lịch'],
      generatedExclusions: exclusions.length > 0 ? exclusions : ['Chi phí cá nhân ngoài chương trình', 'Phụ thu phòng đơn (nếu đi lẻ 1 khách)'],
      ...(departures.length > 0 ? { departures } : {}),
      status,
      createdAt: now,
      updatedAt: now
    };
    const insertRes = await db.collection('Tours').insertOne(newTourDoc);
    newTourDoc._id = insertRes.insertedId;

    // Instant Fold-In + Automatic Full SVD Retrain (~50ms, Vercel-safe) so metrics & Q stay 100% in sync
    const foldInfo = await foldInNewTourIncremental(newTourDoc).catch(() => null);
    const retrainInfo = await triggerAutoRetrain('tour_created', `${code} - ${name}`).catch(() => null);

    clearAllCaches();
    await writeAuditLog({
      action: 'TOUR_CREATED',
      category: 'Tours',
      actor: req.adminUser.email,
      ip: req.ip,
      details: `${code} - ${name}${foldInfo ? ` | Fold-In: ${foldInfo.durationMs}ms` : ''}${retrainInfo ? ` | Auto-Retrain: ${retrainInfo.trainDurationMs}ms` : ''}`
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

    const existingTour = await db.collection('Tours').findOne({ _id: oid });
    if (!existingTour) return res.redirect('/admin/tours');

    const name = String(req.body.name || '').trim();
    const city = String(req.body.city || '').trim();
    const region = String(req.body.region || 'Miền Trung').trim();
    const adultPrice = Math.max(0, toNumber(req.body.adultPrice, 0));
    const childPrice = Math.max(0, toNumber(req.body.childPrice, 0)) || Math.round(adultPrice * 0.7);
    const infantPrice = Math.max(0, toNumber(req.body.infantPrice, 0)) || Math.round(adultPrice * 0.2);
    const singleSupplement = Math.max(0, toNumber(req.body.singleSupplement, 0)) || Math.round(adultPrice * 0.25);
    const days = Math.max(1, parseInt(req.body.days, 10) || 3);
    const nights = Math.max(0, parseInt(req.body.nights, 10) || Math.max(0, days - 1));
    const maxParticipants = Math.max(1, parseInt(req.body.maxParticipants, 10) || 20);
    const minGroupSize = Math.max(2, Math.min(maxParticipants, parseInt(req.body.minGroupSize, 10) || toNumber(existingTour.minGroupSize, 6)));
    const status = ['Active', 'ComingSoon', 'Draft', 'Hidden', 'SoldOut'].includes(req.body.status) ? req.body.status : 'Active';
    const parsedImages = parseSafeImageUrls(req.body);

    const updateFields = {
      name,
      shortDescription: String(req.body.shortDescription || '').trim(),
      description: String(req.body.description || '').trim(),
      'destination.city': city,
      'destination.region': region,
      'price.adult': adultPrice,
      'price.child': childPrice,
      'price.infant': infantPrice,
      'price.singleSupplement': singleSupplement,
      'price.discount': toNumber(req.body.discount, 0),
      'duration.days': days,
      'duration.nights': nights,
      'duration.text': `${days}N${nights}Đ`,
      maxParticipants,
      minGroupSize,
      status,
      updatedAt: new Date()
    };
    if (parsedImages.length > 0) {
      updateFields.images = parsedImages;
    }

    if (req.body.highlights !== undefined) {
      const highlights = parseLines(req.body.highlights, 12, 240);
      if (highlights.length > 0) updateFields.highlights = highlights;
    }
    if (req.body.inclusions !== undefined) {
      const inclusions = parseLines(req.body.inclusions, 20, 240);
      if (inclusions.length > 0) updateFields.generatedInclusions = inclusions;
    }
    if (req.body.exclusions !== undefined) {
      const exclusions = parseLines(req.body.exclusions, 20, 240);
      if (exclusions.length > 0) updateFields.generatedExclusions = exclusions;
    }
    if (req.body.cancellationSummary !== undefined) {
      updateFields['cancellationPolicy.summary'] = String(req.body.cancellationSummary || '').trim().slice(0, 400);
      updateFields['cancellationPolicy.isFreeCancellation'] = req.body.isFreeCancellation === 'on' || req.body.isFreeCancellation === 'true';
    }
    if (req.body.scheduleTitle !== undefined || req.body.scheduleDescription !== undefined) {
      const schedule = parseTourSchedule(req.body, city);
      if (schedule.length > 0) updateFields.schedule = schedule;
    }
    if (req.body.departuresSubmitted === '1') {
      const parsedDeps = parseTourDepartures(req.body, {
        adultPrice,
        childPrice,
        infantPrice,
        singleSupplement,
        maxParticipants,
        minGroupSize,
        tourCode: existingTour.code || 'HVT'
      });
      // Preserve enrolledCount on matching existing departure dates
      const prevByIso = new Map(
        (Array.isArray(existingTour.departures) ? existingTour.departures : [])
          .filter((d) => d && d.startDate)
          .map((d) => [new Date(d.startDate).toISOString().slice(0, 10), d])
      );
      updateFields.departures = parsedDeps.map((d) => {
        const iso = d.startDate.toISOString().slice(0, 10);
        const prev = prevByIso.get(iso);
        return prev ? { ...d, enrolledCount: toNumber(prev.enrolledCount, 0), departureCode: prev.departureCode || d.departureCode } : d;
      });
    }

    await db.collection('Tours').updateOne({ _id: oid }, { $set: updateFields });
    await triggerAutoRetrain('tour_updated', name).catch(() => null);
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
      await triggerAutoRetrain('tour_deleted', String(oid)).catch(() => null);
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

    const normSearch = normalizeSearchText(search);
    const isCancelReq = (b) => String(b.cancellationRequest?.status || '').toLowerCase() === 'pending'
      && !['cancelled', 'refunded'].includes(String(b.status || '').toLowerCase());

    const filtered = allBookings.filter((b) => {
      if (status === 'CancelRequested') {
        if (!isCancelReq(b)) return false;
      } else if (status && String(b.status || '').toLowerCase() !== status.toLowerCase()) {
        return false;
      }
      if (normSearch) {
        const hay = normalizeSearchText(`${b.bookingCode || ''} ${b.contactInfo?.name || ''} ${b.contactInfo?.email || ''} ${b.contactInfo?.phone || ''} ${b.tourSnapshot?.name || ''}`);
        if (!hay.includes(normSearch)) return false;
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
    const cancelRequestedCount = allBookings.filter(isCancelReq).length;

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
      cancelRequestedCount,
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
    const payments = await db.collection('Payments')
      .find({ bookingId: String(booking._id) })
      .sort({ paymentDate: -1 })
      .toArray();
    res.render('admin/booking-detail', {
      title: `Chi tiết đơn #${booking.bookingCode}`,
      adminSection: 'bookings',
      booking,
      payments,
      notice: req.query.msg || null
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

    const booking = await db.collection('Bookings').findOne({ _id: oid });
    if (!booking) return res.redirect('/admin/bookings');

    const note = String(req.body.note || '').trim().slice(0, 400);
    const now = new Date();

    if (nextStatus === 'Paid' || nextStatus === 'Completed') {
      await syncBookingPaidWithPayments(db, booking, {
        actorEmail: req.adminUser.email,
        note,
        nextStatus
      });
      await confirmDepartureReservation(db, booking).catch(() => {});
      await updateInteractionOnline({
        userKey: booking.customerId || booking.contactInfo?.email,
        tourId: booking.tourId,
        score: 4.8
      }).catch(() => null);
      const refreshed = await db.collection('Bookings').findOne({ _id: oid });
      await deliverBookingEmail(db, { booking: refreshed || booking, stage: 'paid', baseUrl: getAppBaseUrl(req) });
    } else if (nextStatus === 'Cancelled' || nextStatus === 'Refunded') {
      const update = { status: nextStatus, updatedAt: now };
      if (nextStatus === 'Refunded') update.paymentStatus = 'Refunded';
      if (booking.cancellationRequest && String(booking.cancellationRequest.status || '').toLowerCase() === 'pending') {
        update['cancellationRequest.status'] = 'Approved';
        update['cancellationRequest.resolvedBy'] = req.adminUser.email;
        update['cancellationRequest.resolvedAt'] = now;
        update['cancellationRequest.adminNote'] = note;
      }
      await db.collection('Bookings').updateOne(
        { _id: oid },
        {
          $set: update,
          $push: {
            historyLog: { action: `Status -> ${nextStatus}`, timestamp: now, user: req.adminUser.email, note },
            events: {
              type: nextStatus === 'Refunded' ? 'BookingRefunded' : 'BookingCancelled',
              title: nextStatus === 'Refunded' ? 'Đơn hàng đã được xác nhận hoàn tiền' : 'Đơn hàng đã được hủy',
              description: note || `Cập nhật bởi ${req.adminUser.email}`,
              occurredAt: now,
              actor: req.adminUser.email,
              visibleToCustomer: true
            }
          }
        }
      );
      if (nextStatus === 'Refunded') {
        await db.collection('Payments').updateMany(
          { bookingId: String(oid), status: 'Pending' },
          { $set: { status: 'Failed' } }
        );
      }
      await releasePromoUsageIfApplied(db, booking);
      await releaseDepartureSeatsForBooking(db, booking).catch(() => {});
      await updateInteractionOnline({
        userKey: booking.customerId || booking.contactInfo?.email,
        tourId: booking.tourId,
        score: 1.6
      }).catch(() => null);
      await deliverBookingEmail(db, { booking, stage: 'cancelled', baseUrl: getAppBaseUrl(req) });
    } else {
      await db.collection('Bookings').updateOne(
        { _id: oid },
        {
          $set: { status: nextStatus, updatedAt: now },
          $push: {
            historyLog: { action: `Status -> ${nextStatus}`, timestamp: now, user: req.adminUser.email, note }
          }
        }
      );
    }

    clearAllCaches();
    await writeAuditLog({ action: 'BOOKING_STATUS_UPDATED', category: 'Booking', actor: req.adminUser.email, ip: req.ip, details: `${booking.bookingCode || oid} -> ${nextStatus}` });
    return res.redirect(`/admin/bookings/${oid}?msg=status_updated`);
  } catch (err) {
    next(err);
  }
});

router.post('/bookings/:id/cancel-decision', requireRole('admin', 'manager', 'staff'), async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.params.id);
    const booking = oid ? await db.collection('Bookings').findOne({ _id: oid }) : null;
    if (!booking) return res.redirect('/admin/bookings');

    const decision = req.body.decision === 'approve' ? 'approve' : 'reject';
    const adminNote = String(req.body.adminNote || '').trim().slice(0, 400);
    const now = new Date();

    if (decision === 'approve') {
      await db.collection('Bookings').updateOne(
        { _id: oid },
        {
          $set: {
            status: 'Cancelled',
            'cancellationRequest.status': 'Approved',
            'cancellationRequest.resolvedBy': req.adminUser.email,
            'cancellationRequest.resolvedAt': now,
            'cancellationRequest.adminNote': adminNote,
            updatedAt: now
          },
          $push: {
            historyLog: {
              action: 'CancellationApproved',
              timestamp: now,
              user: req.adminUser.email,
              note: adminNote || 'Chấp thuận yêu cầu hủy tour của khách hàng'
            },
            events: {
              type: 'BookingCancelled',
              title: 'Yêu cầu hủy tour đã được chấp thuận',
              description: adminNote || 'Đơn hàng đã chuyển sang trạng thái Đã hủy.',
              occurredAt: now,
              actor: req.adminUser.email,
              visibleToCustomer: true
            }
          }
        }
      );
      await releasePromoUsageIfApplied(db, booking);
      await releaseDepartureSeatsForBooking(db, booking).catch(() => {});
      await updateInteractionOnline({
        userKey: booking.customerId || booking.contactInfo?.email,
        tourId: booking.tourId,
        score: 1.6
      }).catch(() => null);
      await deliverBookingEmail(db, { booking, stage: 'cancelled', baseUrl: getAppBaseUrl(req) });
    } else {
      await db.collection('Bookings').updateOne(
        { _id: oid },
        {
          $set: {
            'cancellationRequest.status': 'Rejected',
            'cancellationRequest.resolvedBy': req.adminUser.email,
            'cancellationRequest.resolvedAt': now,
            'cancellationRequest.adminNote': adminNote,
            updatedAt: now
          },
          $push: {
            historyLog: {
              action: 'CancellationRejected',
              timestamp: now,
              user: req.adminUser.email,
              note: adminNote || 'Từ chối yêu cầu hủy tour'
            },
            events: {
              type: 'CancellationRejected',
              title: 'Yêu cầu hủy tour chưa được chấp thuận',
              description: adminNote || 'Vui lòng liên hệ Hotline 1900 1808 để được hỗ trợ đổi lịch.',
              occurredAt: now,
              actor: req.adminUser.email,
              visibleToCustomer: true
            }
          }
        }
      );
    }

    clearAllCaches();
    await writeAuditLog({
      action: decision === 'approve' ? 'BOOKING_CANCEL_APPROVED' : 'BOOKING_CANCEL_REJECTED',
      category: 'Booking',
      actor: req.adminUser.email,
      ip: req.ip,
      details: `${booking.bookingCode || oid}${adminNote ? `: ${adminNote}` : ''}`
    });
    return res.redirect(`/admin/bookings/${oid}?msg=${decision === 'approve' ? 'cancel_approved' : 'cancel_rejected'}`);
  } catch (err) {
    next(err);
  }
});

// Admin CSKH: fix customer typo email/phone and immediately resend E-Ticket
router.post('/bookings/:id/contact-email', requireRole('admin', 'manager', 'staff'), async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.params.id);
    const booking = oid ? await db.collection('Bookings').findOne({ _id: oid }) : null;
    if (!booking) return res.redirect('/admin/bookings');

    const mode = req.body.mode === 'update_and_send' ? 'update_and_send' : 'resend';
    let targetBooking = booking;

    if (mode === 'update_and_send') {
      const emailCheck = await validateBookingEmail(req.body.contactEmail);
      if (!emailCheck.ok) {
        return res.redirect(`/admin/bookings/${oid}?msg=invalid_contact`);
      }
      const phoneCheck = validateBookingPhone(req.body.contactPhone || booking.contactInfo?.phone);
      if (!phoneCheck.ok) {
        return res.redirect(`/admin/bookings/${oid}?msg=invalid_contact`);
      }
      const now = new Date();
      await db.collection('Bookings').updateOne(
        { _id: oid },
        {
          $set: {
            'contactInfo.email': emailCheck.email,
            'contactInfo.phone': phoneCheck.phone,
            updatedAt: now
          },
          $push: {
            historyLog: {
              action: 'AdminContactUpdated',
              timestamp: now,
              user: req.adminUser.email,
              note: `CSKH sửa liên hệ: ${booking.contactInfo?.email || ''} → ${emailCheck.email} | ${booking.contactInfo?.phone || ''} → ${phoneCheck.phone}`
            }
          }
        }
      );
      targetBooking = await db.collection('Bookings').findOne({ _id: oid }) || booking;
    }

    const stLower = String(targetBooking.status || '').toLowerCase();
    const payLower = String(targetBooking.paymentStatus || '').toLowerCase();
    const hasPaid = stLower !== 'cancelled' && stLower !== 'refunded'
      && (payLower === 'full' || payLower === 'paid' || payLower === 'partial' || toNumber(targetBooking.paidAmount, 0) > 0);
    const stage = (stLower === 'cancelled' || stLower === 'refunded') ? 'cancelled' : (hasPaid ? 'eticket' : 'created');
    const mailRes = await deliverBookingEmail(db, {
      booking: targetBooking,
      stage,
      baseUrl: getAppBaseUrl(req)
    });

    clearAllCaches();
    await writeAuditLog({
      action: mode === 'update_and_send' ? 'ADMIN_BOOKING_CONTACT_RESENT' : 'ADMIN_BOOKING_EMAIL_RESENT',
      category: 'Booking',
      actor: req.adminUser.email,
      ip: req.ip,
      details: `${targetBooking.bookingCode || oid} status=${mailRes.status} to=${mailRes.to}${mailRes.error ? ` err=${mailRes.error}` : ''}`,
      success: mailRes.status !== 'failed'
    });

    return res.redirect(`/admin/bookings/${oid}?msg=${mailRes.status === 'failed' ? 'email_failed' : 'email_sent'}`);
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

    const normSearch = normalizeSearchText(search);
    const filtered = normSearch
      ? customers.filter((c) => normalizeSearchText(`${c.fullName || ''} ${c.email || ''} ${c.customerCode || ''} ${c.phoneNumber || ''}`).includes(normSearch))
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
    const search = String(req.query.search || '').trim();
    const normSearch = normalizeSearchText(search);
    const [allPromos, toursList] = await Promise.all([
      cache.getOrSet('admin:promotions_all', 30000, async () => {
        const db = await getDb();
        return db.collection('Promotions').find({}).sort({ priority: 1, validTo: -1 }).toArray();
      }),
      cache.getOrSet('admin:tours_brief', 30000, async () => {
        const db = await getDb();
        return db.collection('Tours')
          .find({ status: { $ne: 'Deleted' } }, { projection: { code: 1, name: 1, 'destination.city': 1 } })
          .sort({ name: 1 })
          .toArray();
      })
    ]);
    const filtered = normSearch
      ? allPromos.filter((p) => normalizeSearchText(`${p.code || ''} ${p.title || ''} ${p.name || ''}`).includes(normSearch))
      : allPromos;
    const pg = paginateList(filtered, req.query.page, 15);
    const qs = req.query.search ? `search=${encodeURIComponent(req.query.search)}` : '';
    const canManagePromos = ['admin', 'manager'].includes(String(req.adminUser.role || '').toLowerCase());
    const canDeletePromos = String(req.adminUser.role || '').toLowerCase() === 'admin';

    res.render('admin/promotions', {
      title: 'Khuyến mãi',
      adminSection: 'promotions',
      promos: pg.items,
      toursList,
      canManagePromos,
      canDeletePromos,
      notice: req.query.msg || null,
      error: req.query.err || null,
      page: pg.page,
      pageSize: pg.pageSize,
      totalItems: pg.totalItems,
      totalPages: pg.totalPages,
      queryString: qs,
      search
    });
  } catch (err) {
    next(err);
  }
});

function parsePromoRulesFromBody(body = {}) {
  const rawTours = Array.isArray(body.applicableTourIds)
    ? body.applicableTourIds
    : (body.applicableTourIds ? [body.applicableTourIds] : []);
  const applicableTourIds = rawTours
    .map((id) => String(id || '').trim())
    .filter((id) => /^[0-9a-f]{24}$/i.test(id))
    .slice(0, 50);
  const applicableDestinations = String(body.applicableDestinations || '')
    .split(',')
    .map((d) => d.trim().slice(0, 60))
    .filter(Boolean)
    .slice(0, 20);
  const minGuests = Math.max(0, Math.min(50, parseInt(body.minGuests, 10) || 0));
  const maxUsesPerUser = Math.max(0, Math.min(100, parseInt(body.maxUsesPerUser, 10) || 0));
  const firstBookingOnly = body.firstBookingOnly === 'on' || body.firstBookingOnly === 'true';
  return {
    applicableTourIds,
    applicableDestinations,
    minGuests,
    maxUsesPerUser,
    firstBookingOnly
  };
}

router.post('/promotions/create', requireRole('admin', 'manager'), async (req, res, next) => {
  try {
    const db = await getDb();
    const code = String(req.body.code || '').trim().toUpperCase().replace(/[^A-Z0-9_-]/g, '').slice(0, 32);
    const title = String(req.body.title || '').trim().slice(0, 140);
    const description = String(req.body.description || '').trim().slice(0, 300);
    const discountPercentage = Math.max(0, Math.min(80, toNumber(req.body.discountPercentage, 0)));
    const discountValue = Math.max(0, Math.round(toNumber(req.body.discountValue, 0)));
    const minimumSpend = Math.max(0, Math.round(toNumber(req.body.minimumSpend, 0)));
    const usageLimit = Math.max(1, Math.min(100000, parseInt(req.body.usageLimit, 10) || 100));
    const validFrom = req.body.validFrom ? new Date(req.body.validFrom) : new Date();
    const validTo = req.body.validTo ? new Date(req.body.validTo) : new Date(Date.now() + 90 * 86400000);
    const isActive = req.body.isActive === 'on' || req.body.isActive === 'true';
    const rules = parsePromoRulesFromBody(req.body);

    if (!code || code.length < 3 || !title || (discountPercentage <= 0 && discountValue <= 0)) {
      return res.redirect('/admin/promotions?err=invalid_promo');
    }

    const dup = await db.collection('Promotions').findOne({ code });
    if (dup) {
      return res.redirect('/admin/promotions?err=duplicate_code');
    }

    const now = new Date();
    await db.collection('Promotions').insertOne({
      code,
      title,
      name: title,
      description,
      discountPercentage,
      discountValue,
      minimumSpend,
      usageLimit,
      usageCount: 0,
      ...rules,
      validFrom: Number.isNaN(validFrom.getTime()) ? now : validFrom,
      validTo: Number.isNaN(validTo.getTime()) ? new Date(now.getTime() + 90 * 86400000) : validTo,
      isActive,
      priority: 10,
      createdAt: now,
      updatedAt: now
    });
    clearAllCaches();
    await writeAuditLog({ action: 'PROMOTION_CREATED', category: 'Marketing', actor: req.adminUser.email, ip: req.ip, details: `${code} (${discountPercentage ? `${discountPercentage}%` : `${discountValue} VND`})` });
    return res.redirect('/admin/promotions?msg=created');
  } catch (err) {
    next(err);
  }
});

router.post('/promotions/:id/edit', requireRole('admin', 'manager'), async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.params.id);
    if (!oid) return res.redirect('/admin/promotions');

    const title = String(req.body.title || '').trim().slice(0, 140);
    const description = String(req.body.description || '').trim().slice(0, 300);
    const discountPercentage = Math.max(0, Math.min(80, toNumber(req.body.discountPercentage, 0)));
    const discountValue = Math.max(0, Math.round(toNumber(req.body.discountValue, 0)));
    const minimumSpend = Math.max(0, Math.round(toNumber(req.body.minimumSpend, 0)));
    const usageLimit = Math.max(1, Math.min(100000, parseInt(req.body.usageLimit, 10) || 100));
    const validTo = req.body.validTo ? new Date(req.body.validTo) : null;
    const isActive = req.body.isActive === 'on' || req.body.isActive === 'true';
    const rules = parsePromoRulesFromBody(req.body);

    if (!title || (discountPercentage <= 0 && discountValue <= 0)) {
      return res.redirect('/admin/promotions?err=invalid_promo');
    }

    const update = {
      title,
      name: title,
      description,
      discountPercentage,
      discountValue,
      minimumSpend,
      usageLimit,
      ...rules,
      isActive,
      updatedAt: new Date()
    };
    if (validTo && !Number.isNaN(validTo.getTime())) update.validTo = validTo;

    await db.collection('Promotions').updateOne({ _id: oid }, { $set: update });
    clearAllCaches();
    await writeAuditLog({ action: 'PROMOTION_UPDATED', category: 'Marketing', actor: req.adminUser.email, ip: req.ip, details: `${oid} (${title})` });
    return res.redirect('/admin/promotions?msg=updated');
  } catch (err) {
    next(err);
  }
});

router.post('/promotions/:id/toggle', requireRole('admin', 'manager'), async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.params.id);
    const promo = oid ? await db.collection('Promotions').findOne({ _id: oid }) : null;
    if (promo) {
      const nextActive = !promo.isActive;
      await db.collection('Promotions').updateOne({ _id: oid }, { $set: { isActive: nextActive, updatedAt: new Date() } });
      clearAllCaches();
      await writeAuditLog({ action: 'PROMOTION_TOGGLED', category: 'Marketing', actor: req.adminUser.email, ip: req.ip, details: `${promo.code} -> ${nextActive ? 'Active' : 'Inactive'}` });
    }
    return res.redirect('/admin/promotions?msg=updated');
  } catch (err) {
    next(err);
  }
});

router.post('/promotions/:id/delete', requireRole('admin'), async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.params.id);
    if (oid) {
      await db.collection('Promotions').deleteOne({ _id: oid });
      clearAllCaches();
      await writeAuditLog({ action: 'PROMOTION_DELETED', category: 'Marketing', severity: 'Warning', actor: req.adminUser.email, ip: req.ip, details: String(oid) });
    }
    return res.redirect('/admin/promotions?msg=deleted');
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
      const review = await db.collection('Reviews').findOne({ _id: oid }, { projection: { tourId: 1 } });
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
      if (review?.tourId) {
        await recalculateTourRating(db, review.tourId).catch(() => {});
      }
      await triggerAutoRetrain('review_moderated', `${decision} #${oid}`).catch(() => null);
      clearAllCaches();
      await writeAuditLog({ action: `REVIEW_${decision.toUpperCase()}`, category: 'Moderation', actor: req.adminUser.email, ip: req.ip, details: String(oid) });
    }
    return res.redirect('/admin/reviews');
  } catch (err) {
    next(err);
  }
});

module.exports = router;
