const fs = require('fs');
const path = require('path');
const express = require('express');
const { getDb, tryObjectId } = require('../config/db');
const { requireAdmin } = require('../middlewares/auth');
const {
  apiRateLimiter,
  aiBurstLimiter,
  aiRateLimiter,
  checkAiTokenGuard,
  paymentRateLimiter,
  writeAuditLog
} = require('../middlewares/security');
const {
  toNumber,
  getTourStartingPrice,
  getTourCover,
  getTourDurationText,
  generateBookingCode,
  signBookingAccessToken
} = require('../services/dataHelpers');
const cache = require('../services/cache');
const { askGroqAssistant } = require('../services/groqAi');
const { recommendTours, getOrTrainModel, updateInteractionOnline } = require('../services/svdRecommender');
const { isSmtpConfigured } = require('../services/emailService');
const {
  verifyVnpayCallback,
  verifyMomoCallback,
  settleGatewayTransaction
} = require('../services/paymentGateway');
const {
  getTourDepartures,
  calculateBookingPricing,
  validatePromoCode
} = require('../services/departureService');

const router = express.Router();
router.use(apiRateLimiter);

router.get('/ping', (req, res) => {
  const viewsDir = req.app.get('views');
  res.json({
    ok: true,
    runtime: 'nodejs-express',
    nodeVersion: process.version,
    isVercel: Boolean(process.env.VERCEL),
    hasMongoUri: Boolean((process.env.MONGODB_URI || '').trim()),
    hasGroqKey: Boolean((process.env.GROQ_API_KEY || '').trim()),
    hasSmtpConfig: isSmtpConfigured(),
    dbName: (process.env.MONGODB_DB || 'HV-Travel').trim(),
    cache: cache.getStats(),
    viewsDirExists: Boolean(viewsDir && fs.existsSync(viewsDir)),
    homeViewExists: Boolean(viewsDir && fs.existsSync(path.join(viewsDir, 'public', 'home.ejs')))
  });
});

router.post('/ai/chat', aiBurstLimiter, aiRateLimiter, checkAiTokenGuard, async (req, res) => {
  try {
    const message = String(req.body?.message || '').trim();
    if (!message) {
      return res.status(400).json({ error: 'Vui lòng nhập nội dung câu hỏi.' });
    }
    const result = await askGroqAssistant({
      message,
      history: req.body?.history,
      currentPath: req.body?.currentPath,
      lang: req.lang || 'vi',
      budgetExceeded: Boolean(req.aiBudgetExceeded),
      customerUser: req.customerUser || null,
      clientIp: req.ip || ''
    });
    return res.json(result);
  } catch (err) {
    console.error('[HV-Travel /api/ai/chat Error]', err);
    return res.status(500).json({ error: 'Trợ lý tư vấn tạm thời bận. Vui lòng thử lại sau ít phút hoặc gọi 1900 1808.' });
  }
});

// Direct Tour Booking via Virtual Assistant (server-side authoritative pricing + anti-IDOR HMAC cookie + payment rate limit)
router.post('/ai/book', paymentRateLimiter, async (req, res) => {
  try {
    const db = await getDb();
    const tourOid = tryObjectId(req.body?.tourId);
    const tour = tourOid ? await db.collection('Tours').findOne({ _id: tourOid, status: { $ne: 'Deleted' } }) : null;
    if (!tour) {
      return res.status(404).json({ error: 'Không tìm thấy tour phù hợp để tạo đơn.' });
    }

    const contactName = String(req.body?.contactName || '').trim().slice(0, 100);
    const contactEmail = String(req.body?.contactEmail || '').trim().toLowerCase().slice(0, 140);
    const contactPhone = String(req.body?.contactPhone || '').trim().slice(0, 24);
    const adults = Math.max(1, Math.min(30, parseInt(req.body?.adults, 10) || 1));
    const children = Math.max(0, Math.min(20, parseInt(req.body?.children, 10) || 0));
    const infants = Math.max(0, Math.min(10, parseInt(req.body?.infants, 10) || 0));
    const couponCode = String(req.body?.couponCode || '').trim().toUpperCase().slice(0, 32);
    const joinMode = ['GroupJoin', 'JoinGuaranteed', 'PrivateRequest'].includes(req.body?.joinMode)
      ? req.body.joinMode
      : 'GroupJoin';
    const paymentPlan = req.body?.paymentPlan === 'Deposit30' ? 'Deposit30' : 'Full100';
    const startDateRaw = String(req.body?.startDate || '').trim();
    const notes = String(req.body?.notes || '').trim().slice(0, 400);

    if (!contactName || contactName.length < 2) {
      return res.status(400).json({ error: 'Vui lòng nhập họ và tên người liên hệ.' });
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(contactEmail)) {
      return res.status(400).json({ error: 'Địa chỉ email liên hệ không hợp lệ.' });
    }
    if (contactPhone.replace(/\D/g, '').length < 8) {
      return res.status(400).json({ error: 'Vui lòng nhập số điện thoại liên hệ hợp lệ (tối thiểu 8 chữ số).' });
    }

    const departures = await getTourDepartures(tour).catch(() => []);
    const matchedDep = departures.find((d) => d.dateIso === startDateRaw) || null;
    const prePricing = calculateBookingPricing({
      tour,
      departure: matchedDep,
      adults,
      children,
      infants,
      singleRooms: 0,
      joinMode,
      discountAmount: 0
    });

    let discountAmount = 0;
    let appliedCode = null;
    if (couponCode) {
      const promoCheck = await validatePromoCode(db, couponCode, prePricing.subtotal);
      if (promoCheck.valid && promoCheck.promo) {
        discountAmount = promoCheck.discountAmount;
        appliedCode = promoCheck.code;
        await db.collection('Promotions').updateOne({ _id: promoCheck.promo._id }, { $inc: { usageCount: 1 } });
      }
    }

    const pricing = calculateBookingPricing({
      tour,
      departure: matchedDep,
      adults,
      children,
      infants,
      singleRooms: 0,
      joinMode,
      discountAmount
    });
    const subtotal = pricing.subtotal;
    const totalAmount = pricing.totalAmount;
    const bookingCode = generateBookingCode();
    const parsedDate = startDateRaw ? new Date(startDateRaw) : null;
    const startDate = parsedDate && !Number.isNaN(parsedDate.getTime())
      ? parsedDate
      : (tour.departures?.[0]?.startDate || new Date(Date.now() + 7 * 86400000));
    const now = new Date();
    const joinModeLabel = joinMode === 'PrivateRequest'
      ? 'Đoàn riêng theo yêu cầu'
      : (joinMode === 'JoinGuaranteed' ? 'Ghép đoàn đã đủ khách khởi hành' : 'Ghép đoàn linh hoạt');

    const doc = {
      bookingCode,
      tourId: String(tour._id),
      tourSnapshot: {
        code: tour.code || '',
        name: tour.name || '',
        startDate,
        duration: getTourDurationText(tour)
      },
      customerId: req.customerUser ? String(req.customerUser.sub) : null,
      bookingDate: now,
      totalAmount,
      subtotalAmount: subtotal,
      discountAmount,
      couponCode: appliedCode,
      paidAmount: 0,
      balanceDue: totalAmount,
      paymentPlan,
      joinMode,
      status: 'Pending',
      paymentStatus: 'Unpaid',
      participantsCount: adults + children + infants,
      paxBreakdown: { adults, children, infants },
      singleRoomCount: 0,
      singleSupplementTotal: 0,
      privateSurchargePct: pricing.privateSurchargePct,
      privateSurchargeTotal: pricing.privateSurchargeTotal,
      passengers: [
        { fullName: contactName, type: 'Adult', gender: 'Other', passportNumber: '' }
      ],
      contactInfo: {
        name: contactName,
        email: contactEmail,
        phone: contactPhone
      },
      notes: notes || `Đặt nhanh qua Trợ lý tư vấn (${joinModeLabel})`,
      receiptNumber: `HVT-${bookingCode}`,
      publicLookupEnabled: true,
      historyLog: [
        { action: 'Created', timestamp: now, user: contactEmail, note: `Đặt tour qua Trợ lý tư vấn HV Travel (${joinModeLabel})` }
      ],
      events: [
        { type: 'BookingCreated', title: 'Tạo đơn đặt chỗ qua trợ lý tư vấn', description: `Mã đơn ${bookingCode} — ${joinModeLabel}.`, occurredAt: now, actor: contactEmail, visibleToCustomer: true }
      ],
      paymentTransactions: [],
      isDeleted: false,
      createdAt: now,
      updatedAt: now
    };

    const result = await db.collection('Bookings').insertOne(doc);
    updateInteractionOnline({
      userKey: doc.customerId || contactEmail,
      tourId: String(tour._id),
      score: 4.2
    }).catch(() => {});
    cache.invalidatePrefix('admin:');
    cache.invalidatePrefix('departures:');
    const insertedId = String(result.insertedId);

    const token = signBookingAccessToken(insertedId);
    res.cookie(`hv_bk_${insertedId}`, token, {
      httpOnly: true,
      sameSite: 'lax',
      secure: process.env.NODE_ENV === 'production',
      maxAge: 1000 * 60 * 60 * 6
    });

    await writeAuditLog({
      action: 'AI_BOOKING_CREATED',
      category: 'Booking',
      actor: contactEmail,
      ip: req.ip,
      details: `Assistant created ${bookingCode} (${totalAmount} VND, ${joinMode})`
    });

    return res.status(201).json({
      ok: true,
      bookingId: insertedId,
      bookingCode,
      totalAmount,
      discountAmount,
      appliedCode,
      paymentPlan,
      paymentUrl: `/booking/payment/${insertedId}${paymentPlan === 'Deposit30' ? '?plan=Deposit30' : ''}`
    });
  } catch (err) {
    console.error('[HV-Travel /api/ai/book Error]', err);
    return res.status(500).json({ error: 'Không thể tạo đơn lúc này. Vui lòng thử lại hoặc đặt trực tiếp trên trang tour.' });
  }
});

router.get('/ml/status', async (req, res, next) => {
  try {
    const model = await getOrTrainModel();
    cache.setPublicApiCache(res, 15, 60, 180);
    res.json({
      version: model.version,
      algorithm: model.algorithm,
      trainedAt: model.trainedAt,
      trainDurationMs: model.trainDurationMs,
      hyperparameters: model.hyperparameters,
      datasetStats: model.datasetStats,
      metrics: model.metrics
    });
  } catch (err) {
    next(err);
  }
});

router.post('/ml/recommend', async (req, res, next) => {
  try {
    const viewedTourIds = Array.isArray(req.body?.viewedTourIds) ? req.body.viewedTourIds.slice(0, 12) : [];
    const excludeTourId = req.body?.excludeTourId ? String(req.body.excludeTourId) : null;
    const limit = Math.min(8, Math.max(1, parseInt(req.body?.limit, 10) || 4));
    const result = await recommendTours({
      customerId: req.customerUser ? req.customerUser.sub : null,
      customerEmail: req.customerUser ? req.customerUser.email : null,
      viewedTourIds,
      excludeTourId,
      limit
    });
    res.json(result);
  } catch (err) {
    next(err);
  }
});

router.get('/health', async (req, res) => {
  try {
    const db = await getDb();
    await db.command({ ping: 1 });
    return res.json({ status: 'ok', runtime: 'nodejs-express', database: db.databaseName, timestamp: new Date().toISOString() });
  } catch (err) {
    return res.status(503).json({ status: 'error', message: err.message });
  }
});

// Official VNPAY Sandbox/Production IPN Callback (HMAC-SHA512 verified)
router.get('/payments/vnpay-ipn', async (req, res) => {
  try {
    const verified = verifyVnpayCallback(req.query || {});
    if (!verified.validSignature) {
      return res.json({ RspCode: '97', Message: 'Invalid Checksum' });
    }
    const db = await getDb();
    const outcome = await settleGatewayTransaction(db, {
      txnRef: verified.txnRef,
      provider: 'VNPay',
      amountVnd: verified.amountVnd,
      gatewayTxNo: verified.gatewayTxNo,
      bankCode: verified.bankCode,
      isSuccess: verified.isSuccess,
      failureReason: `VNPAY code ${verified.responseCode}`,
      actorIp: req.ip
    });
    if (outcome.status === 'NOT_FOUND') return res.json({ RspCode: '01', Message: 'Order not found' });
    if (outcome.status === 'AMOUNT_MISMATCH') return res.json({ RspCode: '04', Message: 'Invalid amount' });
    if (outcome.status === 'ALREADY_CONFIRMED') return res.json({ RspCode: '02', Message: 'Order already confirmed' });
    return res.json({ RspCode: '00', Message: 'Confirm Success' });
  } catch (err) {
    console.error('[HV-Travel VNPAY IPN Error]', err);
    return res.json({ RspCode: '99', Message: 'Unknown error' });
  }
});

// Official MoMo v2 Sandbox/Production IPN Webhook (HMAC-SHA256 verified)
router.post('/payments/momo-ipn', async (req, res) => {
  try {
    const verified = verifyMomoCallback(req.body || {});
    if (!verified.validSignature) {
      return res.status(400).json({ resultCode: 97, message: 'Invalid signature' });
    }
    const db = await getDb();
    const outcome = await settleGatewayTransaction(db, {
      txnRef: verified.txnRef,
      provider: 'MoMo',
      amountVnd: verified.amountVnd,
      gatewayTxNo: verified.gatewayTxNo,
      bankCode: 'MOMO',
      isSuccess: verified.isSuccess,
      failureReason: verified.message || `MoMo code ${verified.resultCode}`,
      actorIp: req.ip
    });
    if (outcome.status === 'NOT_FOUND') return res.status(404).json({ resultCode: 1, message: 'Order not found' });
    if (outcome.status === 'AMOUNT_MISMATCH') return res.status(400).json({ resultCode: 4, message: 'Amount mismatch' });
    return res.status(200).json({ resultCode: 0, message: 'Confirmed' });
  } catch (err) {
    console.error('[HV-Travel MoMo IPN Error]', err);
    return res.status(500).json({ resultCode: 99, message: 'Internal error' });
  }
});

router.get('/tours', async (req, res, next) => {
  try {
    const limit = Math.min(50, Math.max(1, parseInt(req.query.limit, 10) || 20));
    const items = await cache.getOrSet(`api:tours:${limit}`, 45000, async () => {
      const db = await getDb();
      const tours = await db.collection('Tours').find({ status: { $nin: ['Deleted', 'Hidden', 'Draft'] } }).sort({ rating: -1 }).limit(limit).toArray();
      return tours.map((t, idx) => ({
        id: String(t._id),
        code: t.code,
        slug: t.slug,
        name: t.name,
        city: t.destination?.city,
        region: t.destination?.region,
        duration: getTourDurationText(t),
        price: getTourStartingPrice(t),
        rating: toNumber(t.rating, 0),
        reviewCount: toNumber(t.reviewCount, 0),
        status: t.status,
        image: getTourCover(t, idx)
      }));
    });
    cache.setPublicApiCache(res, 15, 60, 300);
    res.json({ count: items.length, items });
  } catch (err) {
    next(err);
  }
});

router.get('/tours/:idOrSlug', async (req, res, next) => {
  try {
    const db = await getDb();
    const raw = String(req.params.idOrSlug || '').trim();
    const oid = tryObjectId(raw);
    const tour = (oid && await db.collection('Tours').findOne({ _id: oid }))
      || await db.collection('Tours').findOne({ slug: raw });

    if (!tour) return res.status(404).json({ error: 'Tour not found' });
    res.json(tour);
  } catch (err) {
    next(err);
  }
});

router.get('/dashboard/revenue', requireAdmin, async (req, res, next) => {
  try {
    const range = ['week', 'month', 'year'].includes(req.query.range) ? req.query.range : 'year';
    const payload = await cache.getOrSet(`admin:revenue:${range}`, 20000, async () => {
      const db = await getDb();
      const bookings = await db.collection('Bookings').find(
        {
          isDeleted: { $ne: true },
          $or: [
            { status: { $in: ['Paid', 'Completed', 'Confirmed'] } },
            { paymentStatus: { $in: ['Full', 'Paid'] } }
          ]
        },
        { projection: { totalAmount: 1, bookingDate: 1, createdAt: 1 } }
      ).toArray();

      const now = new Date();
      const year = now.getFullYear();
      const points = [];
      let totalRevenue = 0;
      let previousPeriodRevenue = 0;
      let periodLabel = '';
      let previousPeriodLabel = '';

      if (range === 'year') {
        periodLabel = `Năm ${year}`;
        previousPeriodLabel = `Năm ${year - 1}`;
        for (let m = 0; m < 12; m++) {
          points.push({ label: `Th${m + 1}`, value: 0 });
        }
        for (const b of bookings) {
          const d = new Date(b.bookingDate || b.createdAt);
          const amt = toNumber(b.totalAmount, 0);
          if (d.getFullYear() === year) {
            points[d.getMonth()].value += amt;
            totalRevenue += amt;
          } else if (d.getFullYear() === year - 1) {
            previousPeriodRevenue += amt;
          }
        }
      } else if (range === 'month') {
        const month = now.getMonth();
        periodLabel = `Tháng ${month + 1}/${year}`;
        previousPeriodLabel = `Tháng ${month === 0 ? 12 : month}/${month === 0 ? year - 1 : year}`;
        const daysInMonth = new Date(year, month + 1, 0).getDate();
        for (let d = 1; d <= daysInMonth; d++) points.push({ label: `${d}`, value: 0 });
        const prevMonth = month === 0 ? 11 : month - 1;
        const prevYear = month === 0 ? year - 1 : year;
        for (const b of bookings) {
          const dt = new Date(b.bookingDate || b.createdAt);
          const amt = toNumber(b.totalAmount, 0);
          if (dt.getFullYear() === year && dt.getMonth() === month) {
            points[dt.getDate() - 1].value += amt;
            totalRevenue += amt;
          } else if (dt.getFullYear() === prevYear && dt.getMonth() === prevMonth) {
            previousPeriodRevenue += amt;
          }
        }
      } else {
        const day = now.getDay();
        const diffToMonday = day === 0 ? -6 : 1 - day;
        const monday = new Date(now.getFullYear(), now.getMonth(), now.getDate() + diffToMonday);
        const prevMonday = new Date(monday.getTime() - 7 * 86400000);
        const labels = ['T2', 'T3', 'T4', 'T5', 'T6', 'T7', 'CN'];
        for (let i = 0; i < 7; i++) points.push({ label: labels[i], value: 0 });
        periodLabel = 'Tuần hiện tại';
        previousPeriodLabel = 'Tuần trước';

        for (const b of bookings) {
          const dt = new Date(b.bookingDate || b.createdAt);
          const amt = toNumber(b.totalAmount, 0);
          const diff = Math.floor((dt.getTime() - monday.getTime()) / 86400000);
          if (diff >= 0 && diff < 7) {
            points[diff].value += amt;
            totalRevenue += amt;
          } else {
            const prevDiff = Math.floor((dt.getTime() - prevMonday.getTime()) / 86400000);
            if (prevDiff >= 0 && prevDiff < 7) previousPeriodRevenue += amt;
          }
        }
      }

      const growthPercentage = previousPeriodRevenue > 0
        ? Math.round(((totalRevenue - previousPeriodRevenue) / previousPeriodRevenue) * 1000) / 10
        : (totalRevenue > 0 ? 100 : 0);

      return {
        rangeKey: range,
        periodLabel,
        previousPeriodLabel,
        totalRevenue,
        previousPeriodRevenue,
        growthPercentage,
        labels: points.map((p) => p.label),
        values: points.map((p) => p.value),
        points
      };
    });

    res.set('Cache-Control', 'private, max-age=15');
    res.json(payload);
  } catch (err) {
    next(err);
  }
});

module.exports = router;
