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
  searchRateLimiter,
  requireApiClientToken,
  adminIpWhitelistGuard,
  writeAuditLog
} = require('../middlewares/security');
const {
  toNumber,
  getTourStartingPrice,
  getTourCover,
  getTourDurationText,
  generateBookingCode,
  issueBookingAccessCookie,
  sanitizeRichHtml
} = require('../services/dataHelpers');
const cache = require('../services/cache');
const { askGroqAssistant } = require('../services/groqAi');
const { recommendTours, getOrTrainModel, updateInteractionOnline } = require('../services/svdRecommender');
const { isSmtpConfigured } = require('../services/emailService');
const {
  exportBackupSnapshot,
  verifyBackupSnapshot,
  restoreBackupSnapshot,
  recordBackupRunMetadata
} = require('../services/backupService');
const { getCloudBackupStatus, uploadBackupToCloud } = require('../services/cloudBackupStorage');
const { isSafeExternalHttpsUrl } = require('../middlewares/security');
const crypto = require('crypto');
const {
  verifyVnpayCallback,
  verifyMomoCallback,
  settleGatewayTransaction
} = require('../services/paymentGateway');
const { verifyZalopayCallback } = require('../services/qrPayments');
const {
  getTourDepartures,
  calculateBookingPricing,
  reserveDepartureSeatsAtomic,
  releaseDepartureReservation,
  validatePromoCode,
  claimPromoCodeAtomic
} = require('../services/departureService');
const { deliverBookingEmail } = require('../services/emailService');
const { validateBookingEmail, validateBookingPhone } = require('../services/emailValidator');
const { getAppBaseUrl } = require('../services/paymentGateway');

const router = express.Router();
router.use(apiRateLimiter);

// Token-gated responses differ per client, so shared/CDN caches must never store or replay them
function setClientBoundCache(res, maxAgeSec) {
  res.set('Cache-Control', `private, max-age=${maxAgeSec}`);
  res.vary('X-HV-Client');
}

router.get('/ping', (req, res) => {
  if (process.env.NODE_ENV === 'production') {
    return res.json({ ok: true, status: 'healthy', timestamp: new Date().toISOString() });
  }
  const viewsDir = req.app.get('views');
  return res.json({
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
    const aiEmailCheck = await validateBookingEmail(contactEmail, { checkMx: false });
    if (!aiEmailCheck.ok) {
      return res.status(400).json({ error: aiEmailCheck.message });
    }
    const aiPhoneCheck = validateBookingPhone(contactPhone);
    if (!aiPhoneCheck.ok) {
      return res.status(400).json({ error: aiPhoneCheck.message });
    }

    const departures = await getTourDepartures(tour).catch(() => []);
    const matchedDep = departures.find((d) => d.dateIso === startDateRaw) || null;
    const requestedSeats = adults + children;
    const parsedDate = startDateRaw ? new Date(startDateRaw) : null;
    const startDate = parsedDate && !Number.isNaN(parsedDate.getTime())
      ? parsedDate
      : (tour.departures?.[0]?.startDate ? new Date(tour.departures[0].startDate) : new Date(Date.now() + 7 * 86400000));
    const targetDateIso = startDate.toISOString().slice(0, 10);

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

    let promoCheck = null;
    if (couponCode) {
      promoCheck = await validatePromoCode(db, couponCode, prePricing.subtotal, {
        tour,
        participantsCount: prePricing.participantsCount,
        customerId: req.customerUser ? String(req.customerUser.sub) : null,
        contactEmail: aiEmailCheck.email
      });
      if (!promoCheck.valid) {
        return res.status(400).json({ error: promoCheck.message });
      }
    }

    let seatLock = null;
    if (joinMode !== 'PrivateRequest') {
      seatLock = await reserveDepartureSeatsAtomic(db, {
        tour,
        departure: matchedDep,
        dateIso: matchedDep?.dateIso || targetDateIso,
        requestedSeats
      });
      if (!seatLock.ok) {
        cache.invalidatePrefix('departures:');
        const disp = matchedDep ? matchedDep.dateDisplay : targetDateIso;
        return res.status(409).json({
          error: `Ngày ${disp} chỉ còn ${seatLock.remainingSeats} chỗ trống (bạn đang chọn ${requestedSeats} khách). Vui lòng chọn ngày khác hoặc chuyển sang đoàn riêng.`
        });
      }
    }

    let discountAmount = 0;
    let appliedCode = null;
    let claimedPromoId = null;
    if (promoCheck?.valid && promoCheck.promo) {
      const claimed = await claimPromoCodeAtomic(db, promoCheck.promo._id);
      if (!claimed) {
        if (seatLock?.key && seatLock?.token) {
          await releaseDepartureReservation(db, seatLock).catch(() => {});
        }
        return res.status(409).json({ error: `Rất tiếc, mã ưu đãi "${promoCheck.code}" vừa hết lượt cuối cùng.` });
      }
      discountAmount = promoCheck.discountAmount;
      appliedCode = promoCheck.code;
      claimedPromoId = promoCheck.promo._id;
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
      seatReservation: seatLock?.key && seatLock?.token
        ? { key: seatLock.key, token: seatLock.token, seats: seatLock.seats }
        : null,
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
        email: aiEmailCheck.email,
        phone: aiPhoneCheck.phone
      },
      notes: notes || `Đặt nhanh qua Trợ lý tư vấn (${joinModeLabel})`,
      receiptNumber: `HVT-${bookingCode}`,
      publicLookupEnabled: true,
      historyLog: [
        { action: 'Created', timestamp: now, user: aiEmailCheck.email, note: `Đặt tour qua Trợ lý tư vấn HV Travel (${joinModeLabel})` }
      ],
      events: [
        { type: 'BookingCreated', title: 'Tạo đơn đặt chỗ qua trợ lý tư vấn', description: `Mã đơn ${bookingCode} — ${joinModeLabel}.`, occurredAt: now, actor: aiEmailCheck.email, visibleToCustomer: true }
      ],
      paymentTransactions: [],
      isDeleted: false,
      createdAt: now,
      updatedAt: now
    };

    let result;
    try {
      result = await db.collection('Bookings').insertOne(doc);
    } catch (insertErr) {
      if (seatLock?.key && seatLock?.token) {
        await releaseDepartureReservation(db, seatLock).catch(() => {});
      }
      if (claimedPromoId) {
        await db.collection('Promotions').updateOne({ _id: claimedPromoId, usageCount: { $gt: 0 } }, { $inc: { usageCount: -1 } }).catch(() => {});
      }
      throw insertErr;
    }
    await updateInteractionOnline({
      userKey: doc.customerId || aiEmailCheck.email,
      tourId: String(tour._id),
      score: 4.2
    }).catch(() => null);
    cache.invalidatePrefix('admin:');
    cache.invalidatePrefix('departures:');
    const insertedId = String(result.insertedId);

    issueBookingAccessCookie(res, insertedId, 1000 * 60 * 60 * 6);

    await writeAuditLog({
      action: 'AI_BOOKING_CREATED',
      category: 'Booking',
      actor: contactEmail,
      ip: req.ip,
      details: `Assistant created ${bookingCode} (${totalAmount} VND, ${joinMode})`
    });

    await deliverBookingEmail(db, {
      booking: { ...doc, _id: result.insertedId },
      stage: 'created',
      baseUrl: getAppBaseUrl(req)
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

router.get('/ml/status', requireApiClientToken, async (req, res, next) => {
  try {
    const model = await getOrTrainModel();
    setClientBoundCache(res, 30);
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

router.post('/ml/recommend', requireApiClientToken, searchRateLimiter, async (req, res, next) => {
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
    return res.json({
      status: 'ok',
      runtime: 'nodejs-express',
      ...(process.env.NODE_ENV === 'production' ? {} : { database: db.databaseName }),
      timestamp: new Date().toISOString()
    });
  } catch (err) {
    return res.status(503).json({
      status: 'error',
      message: process.env.NODE_ENV === 'production' ? 'Database unavailable' : err.message
    });
  }
});

// Automated Scheduled Backup Endpoint (Vercel Cron / External Scheduler authenticated by CRON_SECRET)
router.get('/cron/backup', async (req, res) => {
  const configuredSecret = String(process.env.CRON_SECRET || '').trim();
  const authHeader = String(req.get('authorization') || '').trim();
  const bearer = authHeader.toLowerCase().startsWith('bearer ') ? authHeader.slice(7).trim() : '';
  const provided = bearer || String(req.get('x-cron-secret') || '').trim();

  if (!configuredSecret || !provided) {
    return res.status(401).json({ error: 'Unauthorized cron invocation (missing CRON_SECRET).' });
  }
  const a = Buffer.from(configuredSecret);
  const b = Buffer.from(provided);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return res.status(401).json({ error: 'Invalid CRON_SECRET.' });
  }

  try {
    const now = new Date();
    const tier = now.getUTCDate() === 1 ? 'monthly' : (now.getUTCDay() === 0 ? 'weekly' : 'daily');
    const snapshot = await exportBackupSnapshot({ actorEmail: `vercel-cron-${tier}`, tier });
    const rawJson = JSON.stringify(snapshot);
    const verified = verifyBackupSnapshot(rawJson);
    const dryRun = await restoreBackupSnapshot(rawJson, { dryRun: true });
    const storageTargets = ['mongodb-manifest'];
    let cloudRes = null;
    if (getCloudBackupStatus().configured) {
      const fileName = `hv-travel-backup-${tier}-${now.toISOString().replace(/[:.]/g, '-')}.json`;
      cloudRes = await uploadBackupToCloud({ rawJson, fileName, checksum: snapshot.metadata.checksum, tier });
      if (cloudRes.ok) storageTargets.push(`cloud-s3:${cloudRes.bucket}/${cloudRes.key}`);
    }

    const offsiteUrl = String(process.env.BACKUP_OFFSITE_WEBHOOK_URL || '').trim();
    if (offsiteUrl && isSafeExternalHttpsUrl(offsiteUrl)) {
      try {
        const headers = { 'content-type': 'application/json', 'x-backup-checksum': snapshot.metadata.checksum };
        if (process.env.BACKUP_OFFSITE_TOKEN) headers.authorization = `Bearer ${process.env.BACKUP_OFFSITE_TOKEN}`;
        const up = await fetch(offsiteUrl, { method: 'POST', headers, body: rawJson, signal: AbortSignal.timeout(8000) });
        if (up.ok) storageTargets.push('offsite-https');
      } catch {
        // Non-blocking off-site push error recorded in manifest
      }
    }

    await recordBackupRunMetadata({
      snapshot,
      dryRunResult: dryRun,
      tier,
      storageTargets,
      cloudKey: cloudRes && cloudRes.ok ? cloudRes.key : null,
      cloudBucket: cloudRes && cloudRes.ok ? cloudRes.bucket : null,
      cloudProvider: cloudRes && cloudRes.ok ? cloudRes.provider : null
    });
    await writeAuditLog({
      action: 'AUTOMATED_BACKUP_COMPLETED',
      category: 'Backup',
      actor: `cron:${tier}`,
      ip: req.ip,
      details: `${snapshot.metadata.totalDocuments} docs | SHA-256: ${snapshot.metadata.checksum.slice(0, 16)}... | dryRun=${dryRun.ok}`
    });

    return res.json({
      ok: verified.valid && dryRun.ok,
      tier,
      checksum: snapshot.metadata.checksum,
      totalDocuments: snapshot.metadata.totalDocuments,
      dryRunVerified: dryRun.ok,
      storageTargets,
      exportedAt: snapshot.metadata.exportedAt
    });
  } catch (err) {
    console.error('[HV-Travel /api/cron/backup Error]', err);
    return res.status(500).json({ ok: false, error: 'Automated backup failed.' });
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
      actorIp: req.ip,
      baseUrl: getAppBaseUrl(req)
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
      actorIp: req.ip,
      baseUrl: getAppBaseUrl(req)
    });
    if (outcome.status === 'NOT_FOUND') return res.status(404).json({ resultCode: 1, message: 'Order not found' });
    if (outcome.status === 'AMOUNT_MISMATCH') return res.status(400).json({ resultCode: 4, message: 'Amount mismatch' });
    return res.status(200).json({ resultCode: 0, message: 'Confirmed' });
  } catch (err) {
    console.error('[HV-Travel MoMo IPN Error]', err);
    return res.status(500).json({ resultCode: 99, message: 'Internal error' });
  }
});

// CSP violation reports (legacy "report-uri" application/csp-report and Reporting API application/reports+json).
// Turns every blocked XSS attempt / injected third-party script into an audit event visible in the Security Center.
const cspReportParser = express.json({ type: ['application/csp-report', 'application/reports+json', 'application/json'], limit: '16kb' });
const cspReportBudget = new Map(); // ip -> { count, resetAt }: max 20 logged reports per IP per minute

router.post('/security/csp-report', cspReportParser, async (req, res) => {
  const ip = req.ip;
  const now = Date.now();
  const bucket = cspReportBudget.get(ip);
  if (!bucket || bucket.resetAt < now) cspReportBudget.set(ip, { count: 1, resetAt: now + 60000 });
  else bucket.count += 1;
  if (cspReportBudget.size > 5000) cspReportBudget.clear();
  if ((cspReportBudget.get(ip)?.count || 0) > 20) return res.status(204).end();

  const raw = Array.isArray(req.body) ? req.body[0]?.body : (req.body?.['csp-report'] || req.body?.body || req.body);
  const r = raw && typeof raw === 'object' ? raw : {};
  const pick = (...keys) => String(keys.map((k) => r[k]).find((v) => v) || '').slice(0, 200);
  await writeAuditLog({
    action: 'CSP_VIOLATION',
    category: 'Security',
    severity: 'Warning',
    actor: 'browser',
    ip,
    userAgent: req.get('user-agent'),
    details: `Blocked ${pick('blocked-uri', 'blockedURL') || 'inline'} | directive=${pick('violated-directive', 'effectiveDirective', 'effective-directive')} | page=${pick('document-uri', 'documentURL')}`,
    success: false
  });
  return res.status(204).end();
});

// ZaloPay v2 server-to-server callback (HMAC-SHA256 with key2). Must answer {return_code, return_message}.
router.post('/payments/zalopay-callback', async (req, res) => {
  try {
    const verified = verifyZalopayCallback(req.body || {});
    if (!verified.validSignature) {
      await writeAuditLog({ action: 'PAYMENT_SIGNATURE_INVALID', category: 'Payment', severity: 'Warning', actor: 'zalopay-callback', ip: req.ip, details: 'Rejected ZaloPay callback with invalid MAC', success: false });
      return res.json({ return_code: -1, return_message: 'mac not equal' });
    }
    const db = await getDb();
    const outcome = await settleGatewayTransaction(db, {
      txnRef: verified.txnRef,
      provider: 'ZaloPay',
      amountVnd: verified.amountVnd,
      gatewayTxNo: verified.gatewayTxNo,
      bankCode: 'ZALOPAY',
      isSuccess: true, // ZaloPay only calls back for successful payments
      actorIp: req.ip,
      baseUrl: getAppBaseUrl(req)
    });
    if (outcome.status === 'NOT_FOUND') return res.json({ return_code: 0, return_message: 'order not found' });
    if (outcome.status === 'AMOUNT_MISMATCH') return res.json({ return_code: 0, return_message: 'amount mismatch' });
    return res.json({ return_code: 1, return_message: 'success' });
  } catch (err) {
    console.error('[HV-Travel ZaloPay Callback Error]', err);
    // return_code 0 asks ZaloPay to retry later (max 3 times)
    return res.json({ return_code: 0, return_message: 'internal error' });
  }
});

router.get('/tours', requireApiClientToken, searchRateLimiter, async (req, res, next) => {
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
    setClientBoundCache(res, 15);
    res.json({ count: items.length, items });
  } catch (err) {
    next(err);
  }
});

const PUBLIC_TOUR_STATUS_FILTER = { $nin: ['Deleted', 'Hidden', 'Draft'] };

/**
 * Explicit allow-list projection of a tour for the public API (OWASP API3: Excessive Data Exposure).
 * Internal fields — live departure pools / seat counts (competitive intel), audit timestamps, admin notes,
 * pricing internals — never leave the server, and unpublished (Hidden / Draft / Deleted) tours 404.
 */
function toPublicTourDto(t) {
  const images = Array.isArray(t.images)
    ? t.images.map((img) => (typeof img === 'string' ? img : img?.url)).filter((u) => typeof u === 'string' && /^https?:\/\//i.test(u)).slice(0, 12)
    : [];
  return {
    id: String(t._id),
    code: t.code || null,
    slug: t.slug || null,
    name: t.name || '',
    shortDescription: t.shortDescription || '',
    description: sanitizeRichHtml(t.description || ''),
    city: t.destination?.city || null,
    region: t.destination?.region || null,
    duration: getTourDurationText(t),
    price: getTourStartingPrice(t),
    rating: toNumber(t.rating, 0),
    reviewCount: toNumber(t.reviewCount, 0),
    image: getTourCover(t, 0),
    images,
    highlights: Array.isArray(t.highlights) ? t.highlights.filter((h) => typeof h === 'string').slice(0, 20) : [],
    schedule: Array.isArray(t.schedule)
      ? t.schedule.slice(0, 30).map((d) => ({ day: d?.day ?? null, title: d?.title || '', description: sanitizeRichHtml(d?.description || '') }))
      : [],
    inclusions: Array.isArray(t.generatedInclusions) ? t.generatedInclusions.filter((x) => typeof x === 'string') : [],
    exclusions: Array.isArray(t.generatedExclusions) ? t.generatedExclusions.filter((x) => typeof x === 'string') : [],
    freeCancellation: Boolean(t.cancellationPolicy?.isFreeCancellation),
    confirmationType: t.confirmationType || null
  };
}

router.get('/tours/:idOrSlug', requireApiClientToken, searchRateLimiter, async (req, res, next) => {
  try {
    const db = await getDb();
    const raw = String(req.params.idOrSlug || '').trim().slice(0, 160);
    const oid = tryObjectId(raw);
    const tour = (oid && await db.collection('Tours').findOne({ _id: oid, status: PUBLIC_TOUR_STATUS_FILTER }))
      || await db.collection('Tours').findOne({ slug: raw, status: PUBLIC_TOUR_STATUS_FILTER });

    if (!tour) return res.status(404).json({ error: 'Tour not found' });
    setClientBoundCache(res, 15);
    res.json(toPublicTourDto(tour));
  } catch (err) {
    next(err);
  }
});

router.get('/dashboard/revenue', adminIpWhitelistGuard, requireAdmin, async (req, res, next) => {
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
