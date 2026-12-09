const express = require('express');
const QRCode = require('qrcode');
const { getDb, tryObjectId } = require('../config/db');
const { signEticketPayload } = require('../services/eticketService');
const { paymentRateLimiter, writeAuditLog } = require('../middlewares/security');
const { COOKIE, readCookie } = require('../services/cookies');
const cache = require('../services/cache');
const {
  toNumber,
  getTourDurationText,
  generateBookingCode,
  issueBookingAccessCookie,
  verifyBookingAccessToken,
  joinModeVi
} = require('../services/dataHelpers');
const {
  getTourDepartures,
  findNearestGuaranteedDeparture,
  calculateBookingPricing,
  validatePromoCode
} = require('../services/departureService');
const { updateInteractionOnline } = require('../services/svdRecommender');
const {
  getAppBaseUrl,
  isVnpayLiveSandboxConfigured,
  buildVnpayPaymentUrl,
  buildSignedVnpayReturnQuery,
  verifyVnpayCallback,
  createMomoSandboxPayment,
  verifyMomoCallback,
  settleGatewayTransaction
} = require('../services/paymentGateway');
const {
  isTrustedCheckoutUrl,
  zalopayAppTransId,
  createZalopayOrder,
  queryZalopayOrder,
  verifyZalopayRedirect,
  queryMomoOrder,
  buildVietQrPayload
} = require('../services/qrPayments');

const QR_PAYMENT_TTL_MS = 15 * 60 * 1000;

const router = express.Router();

function canAccessBooking(req, booking) {
  if (!booking) return false;
  if (req.adminUser) return true;
  if (req.customerUser && booking.customerId && String(booking.customerId) === String(req.customerUser.sub)) {
    return true;
  }
  const cookieToken = readCookie(req, COOKIE.bookingAccess(booking._id));
  return verifyBookingAccessToken(booking._id, cookieToken);
}

function parsePassengersFromBody(body, fallbackContactName) {
  const names = Array.isArray(body.passengerName) ? body.passengerName : (body.passengerName ? [body.passengerName] : []);
  const types = Array.isArray(body.passengerType) ? body.passengerType : (body.passengerType ? [body.passengerType] : []);
  const genders = Array.isArray(body.passengerGender) ? body.passengerGender : (body.passengerGender ? [body.passengerGender] : []);
  const idNumbers = Array.isArray(body.passengerId) ? body.passengerId : (body.passengerId ? [body.passengerId] : []);

  const list = [];
  for (let i = 0; i < Math.min(names.length, 40); i++) {
    const fullName = String(names[i] || '').trim().slice(0, 100);
    if (!fullName) continue;
    const rawType = String(types[i] || 'Adult');
    const type = ['Adult', 'Child', 'Infant'].includes(rawType) ? rawType : 'Adult';
    const rawGender = String(genders[i] || 'Other');
    const gender = ['Male', 'Female', 'Other'].includes(rawGender) ? rawGender : 'Other';
    const passportNumber = String(idNumbers[i] || '').trim().slice(0, 32);
    list.push({ fullName, type, gender, passportNumber });
  }

  if (list.length === 0) {
    list.push({ fullName: fallbackContactName, type: 'Adult', gender: 'Other', passportNumber: '' });
  }
  return list;
}

// Live Coupon / Voucher Validation Endpoint (protected by CSRF + paymentRateLimiter)
router.post('/validate-coupon', paymentRateLimiter, async (req, res) => {
  try {
    const db = await getDb();
    const code = String(req.body?.code || '').trim();
    const subtotal = Math.max(0, toNumber(req.body?.subtotal, 0));
    const check = await validatePromoCode(db, code, subtotal);
    return res.json({
      valid: check.valid,
      code: check.code,
      discountAmount: check.discountAmount,
      message: check.message
    });
  } catch (err) {
    console.error('[HV-Travel /booking/validate-coupon Error]', err);
    return res.status(500).json({ valid: false, discountAmount: 0, message: 'Không thể kiểm tra mã giảm giá lúc này.' });
  }
});

router.get('/create/:tourId', async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.params.tourId);
    const tour = oid
      ? await db.collection('Tours').findOne({ _id: oid })
      : await db.collection('Tours').findOne({ slug: req.params.tourId });

    if (!tour) {
      return res.status(404).render('public/not-found', { title: 'Không tìm thấy tour', activePage: 'tours' });
    }

    const departures = await getTourDepartures(tour);
    const requestedDate = String(req.query.date || '').trim();
    const matchedDep = departures.find((d) => d.dateIso === requestedDate && d.poolStatus !== 'SoldOut')
      || departures.find((d) => d.poolStatus !== 'SoldOut')
      || departures[0]
      || null;
    const nearestGuaranteed = findNearestGuaranteedDeparture(departures, matchedDep?.dateIso || '');

    res.render('public/booking-create', {
      title: `Đặt tour — ${tour.name}`,
      activePage: 'tours',
      tour,
      departures,
      selectedDate: matchedDep?.dateIso || '',
      nearestGuaranteed,
      error: null
    });
  } catch (err) {
    next(err);
  }
});

router.post('/create', paymentRateLimiter, async (req, res, next) => {
  try {
    const db = await getDb();
    const tourOid = tryObjectId(req.body.tourId);
    const tour = tourOid ? await db.collection('Tours').findOne({ _id: tourOid }) : null;
    if (!tour) {
      return res.status(404).render('public/not-found', { title: 'Không tìm thấy tour', activePage: 'tours' });
    }

    const departures = await getTourDepartures(tour);
    const contactName = String(req.body.contactName || '').trim().slice(0, 100);
    const contactEmail = String(req.body.contactEmail || '').trim().toLowerCase().slice(0, 140);
    const contactPhone = String(req.body.contactPhone || '').trim().slice(0, 24);
    const adults = Math.max(1, Math.min(30, parseInt(req.body.adults, 10) || 1));
    const children = Math.max(0, Math.min(20, parseInt(req.body.children, 10) || 0));
    const infants = Math.max(0, Math.min(10, parseInt(req.body.infants, 10) || 0));
    const singleRooms = Math.max(0, Math.min(adults, parseInt(req.body.singleRooms, 10) || 0));
    const couponCode = String(req.body.couponCode || '').trim().toUpperCase().slice(0, 32);
    const notes = String(req.body.notes || '').trim().slice(0, 500);
    const startDateRaw = String(req.body.startDate || '').trim();
    const joinMode = ['JoinGuaranteed', 'GroupJoin', 'PrivateRequest'].includes(req.body.joinMode)
      ? req.body.joinMode
      : 'GroupJoin';

    const matchedDep = departures.find((d) => d.dateIso === startDateRaw) || departures[0] || null;
    const nearestGuaranteed = findNearestGuaranteedDeparture(departures, matchedDep?.dateIso || startDateRaw);

    if (!contactName || !contactEmail || !contactPhone) {
      return res.render('public/booking-create', {
        title: `Đặt tour — ${tour.name}`,
        activePage: 'tours',
        tour,
        departures,
        selectedDate: startDateRaw || matchedDep?.dateIso || '',
        nearestGuaranteed,
        error: 'Vui lòng nhập đầy đủ thông tin người liên hệ (Họ tên, Email, Số điện thoại).'
      });
    }

    const requestedSeats = adults + children;
    if (joinMode !== 'PrivateRequest' && matchedDep && requestedSeats > matchedDep.remainingSeats) {
      return res.render('public/booking-create', {
        title: `Đặt tour — ${tour.name}`,
        activePage: 'tours',
        tour,
        departures,
        selectedDate: matchedDep.dateIso,
        nearestGuaranteed,
        error: `Ngày ${matchedDep.dateDisplay} chỉ còn ${matchedDep.remainingSeats} chỗ trống. Vui lòng chọn ngày khởi hành khác hoặc chuyển sang hình thức đoàn riêng.`
      });
    }

    // Server-side authoritative pricing (adults + children + infants + single rooms + private surcharge - verified promo)
    const prePricing = calculateBookingPricing({
      tour,
      departure: matchedDep,
      adults,
      children,
      infants,
      singleRooms,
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
        await db.collection('Promotions').updateOne(
          { _id: promoCheck.promo._id },
          { $inc: { usageCount: 1 } }
        );
      }
    }

    const pricing = calculateBookingPricing({
      tour,
      departure: matchedDep,
      adults,
      children,
      infants,
      singleRooms,
      joinMode,
      discountAmount
    });

    const bookingCode = generateBookingCode();
    const parsedDate = startDateRaw ? new Date(startDateRaw) : null;
    const startDate = parsedDate && !Number.isNaN(parsedDate.getTime())
      ? parsedDate
      : (matchedDep ? new Date(matchedDep.dateIso) : new Date(Date.now() + 7 * 86400000));
    const now = new Date();
    const passengers = parsePassengersFromBody(req.body, contactName);
    const joinLabel = joinModeVi(joinMode);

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
      totalAmount: pricing.totalAmount,
      subtotalAmount: pricing.subtotal,
      discountAmount: pricing.discountAmount,
      couponCode: appliedCode,
      paidAmount: 0,
      balanceDue: pricing.totalAmount,
      paymentPlan: 'Full100',
      joinMode,
      status: 'Pending',
      paymentStatus: 'Unpaid',
      participantsCount: pricing.participantsCount,
      paxBreakdown: {
        adults: pricing.adults,
        children: pricing.children,
        infants: pricing.infants
      },
      singleRoomCount: pricing.singleRooms,
      singleSupplementTotal: pricing.singleSupplementTotal,
      privateSurchargePct: pricing.privateSurchargePct,
      privateSurchargeTotal: pricing.privateSurchargeTotal,
      passengers,
      contactInfo: {
        name: contactName,
        email: contactEmail,
        phone: contactPhone
      },
      notes,
      receiptNumber: `HVT-${bookingCode}`,
      publicLookupEnabled: true,
      historyLog: [
        { action: 'Created', timestamp: now, user: contactEmail, note: `Đặt tour trực tuyến HV Travel (${joinLabel})` }
      ],
      events: [
        { type: 'BookingCreated', title: 'Tạo đơn đặt chỗ thành công', description: `Mã đơn ${bookingCode} — ${joinLabel}.`, occurredAt: now, actor: contactEmail, visibleToCustomer: true }
      ],
      paymentTransactions: [],
      isDeleted: false,
      createdAt: now,
      updatedAt: now
    };

    const result = await db.collection('Bookings').insertOne(doc);
    // Online O(k) SGD update (< 1 ms) — no full retrain needed on each booking
    updateInteractionOnline({
      userKey: doc.customerId || contactEmail,
      tourId: String(tour._id),
      score: 4.2
    }).catch(() => {});
    cache.invalidatePrefix('admin:');
    cache.invalidatePrefix('departures:');
    const insertedId = String(result.insertedId);

    // Issue HMAC proof cookie for guest ownership (anti-IDOR)
    issueBookingAccessCookie(res, insertedId, 1000 * 60 * 60 * 6);

    await writeAuditLog({
      action: 'BOOKING_CREATED',
      category: 'Booking',
      actor: contactEmail,
      ip: req.ip,
      details: `Created ${bookingCode} (${pricing.totalAmount} VND, ${joinMode}, pax=${pricing.participantsCount})`
    });

    return res.redirect(`/booking/payment/${insertedId}`);
  } catch (err) {
    next(err);
  }
});

router.get('/payment/:id', async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.params.id);
    const booking = oid ? await db.collection('Bookings').findOne({ _id: oid }) : null;
    if (!booking || !canAccessBooking(req, booking)) {
      return res.status(403).render('public/not-found', { title: 'Không có quyền xem đơn hàng', activePage: 'lookup' });
    }

    const total = toNumber(booking.totalAmount, 0);
    const deposit30Amount = Math.round((total * 0.3) / 1000) * 1000;
    const defaultPlan = req.query.plan === 'Deposit30' || booking.paymentPlan === 'Deposit30'
      ? 'Deposit30'
      : 'Full100';
    const errMap = {
      payment_cancelled: 'Giao dịch chưa hoàn tất hoặc bạn đã hủy tại cổng thanh toán. Bạn có thể chọn phương thức khác để tiếp tục giữ chỗ.',
      invalid_signature: 'Chữ ký xác thực từ cổng thanh toán không hợp lệ. Giao dịch đã bị từ chối để bảo vệ đơn hàng.',
      amount_mismatch: 'Số tiền đối soát không khớp với đơn hàng. Vui lòng thử lại hoặc liên hệ Hotline 1900 1808.'
    };

    res.render('public/booking-payment', {
      title: `Thanh toán #${booking.bookingCode}`,
      activePage: 'tours',
      booking,
      deposit30Amount,
      balanceAfterDeposit: Math.max(0, total - deposit30Amount),
      defaultPlan,
      vnpayLiveConfigured: isVnpayLiveSandboxConfigured(),
      paymentError: errMap[String(req.query.err || '')] || null
    });
  } catch (err) {
    next(err);
  }
});

router.post('/pay/:id', paymentRateLimiter, async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.params.id);
    const booking = oid ? await db.collection('Bookings').findOne({ _id: oid }) : null;
    if (!booking || !canAccessBooking(req, booking)) {
      return res.status(403).send('Không có quyền thao tác trên đơn đặt chỗ này.');
    }

    const method = ['VNPay', 'MoMo', 'ZaloPay', 'BankTransfer', 'CreditCard', 'Cash'].includes(req.body.paymentMethod)
      ? req.body.paymentMethod
      : 'BankTransfer';
    const paymentPlan = req.body.paymentPlan === 'Deposit30' ? 'Deposit30' : 'Full100';
    const totalAmount = toNumber(booking.totalAmount, 0);
    const chargeAmount = paymentPlan === 'Deposit30'
      ? Math.round((totalAmount * 0.3) / 1000) * 1000
      : totalAmount;

    const now = new Date();
    const txRef = `${booking.bookingCode}-${Date.now().toString().slice(-6)}`;
    const planLabel = paymentPlan === 'Deposit30' ? 'Đặt cọc giữ chỗ 30%' : 'Thanh toán toàn bộ 100%';
    const baseUrl = getAppBaseUrl(req);

    // 1. Corporate Bank Transfer (24h seat hold)
    if (method === 'BankTransfer' || method === 'Cash') {
      const holdExpiresAt = new Date(now.getTime() + 24 * 60 * 60 * 1000);
      await db.collection('Bookings').updateOne(
        { _id: booking._id },
        {
          $set: {
            status: 'Pending',
            paymentStatus: 'Unpaid',
            paymentPlan,
            paidAmount: 0,
            balanceDue: totalAmount,
            holdExpiresAt,
            updatedAt: now
          },
          $push: {
            paymentTransactions: {
              provider: method,
              method,
              paymentPlan,
              transactionId: txRef,
              reference: booking.bookingCode,
              amount: chargeAmount,
              status: 'Pending',
              createdAt: now,
              processedAt: null
            },
            events: {
              type: 'PaymentSubmitted',
              title: `Đã chọn ${planLabel.toLowerCase()} bằng chuyển khoản (giữ chỗ 24 giờ)`,
              description: `Mã tham chiếu ${txRef}`,
              occurredAt: now,
              actor: booking.contactInfo?.email || 'customer',
              visibleToCustomer: true
            }
          }
        }
      );

      await db.collection('Payments').insertOne({
        bookingId: String(booking._id),
        amount: chargeAmount,
        paymentPlan,
        paymentMethod: method,
        transactionId: txRef,
        paymentDate: now,
        status: 'Pending'
      });
      cache.invalidatePrefix('admin:');
      return res.redirect(`/booking/success/${booking._id}`);
    }

    // 2. Online Sandbox Gateways (MoMo / VNPAY / CreditCard): record Pending attempt first, then redirect to Gateway
    await db.collection('Bookings').updateOne(
      { _id: booking._id },
      {
        $set: { paymentPlan, updatedAt: now },
        $push: {
          paymentTransactions: {
            provider: method,
            method,
            paymentPlan,
            transactionId: txRef,
            reference: booking.bookingCode,
            amount: chargeAmount,
            status: 'Pending',
            createdAt: now,
            processedAt: null
          }
        }
      }
    );

    // E-wallet QR rails: create the gateway order server-side, then show the QR on our own checkout page
    if (method === 'MoMo' || method === 'ZaloPay') {
      const orderInfo = `HV Travel ${booking.bookingCode} - ${paymentPlan === 'Deposit30' ? 'Coc 30%' : 'Thanh toan 100%'}`;
      const gw = method === 'MoMo'
        ? await createMomoSandboxPayment({
          orderId: txRef,
          amountVnd: chargeAmount,
          orderInfo,
          redirectUrl: `${baseUrl}/booking/momo-return`,
          ipnUrl: `${baseUrl}/api/payments/momo-ipn`
        })
        : await createZalopayOrder({
          txRef,
          amountVnd: chargeAmount,
          description: orderInfo,
          redirectUrl: `${baseUrl}/booking/zalopay-return`,
          callbackUrl: `${baseUrl}/api/payments/zalopay-callback`,
          appUser: String(booking.customerId || 'guest')
        });
      if (gw.ok && gw.qrPayload) {
        await db.collection('Bookings').updateOne(
          { _id: booking._id, 'paymentTransactions.transactionId': txRef },
          {
            $set: {
              'paymentTransactions.$.gatewayOrderId': gw.appTransId || txRef,
              'paymentTransactions.$.qrPayload': gw.qrPayload,
              'paymentTransactions.$.checkoutUrl': isTrustedCheckoutUrl(gw.payUrl) ? gw.payUrl : '',
              'paymentTransactions.$.expiresAt': new Date(now.getTime() + QR_PAYMENT_TTL_MS)
            }
          }
        );
        await writeAuditLog({ action: 'PAYMENT_QR_CREATED', category: 'Payment', actor: booking.contactInfo?.email || 'guest', ip: req.ip, details: `${booking.bookingCode} ${method} QR ${txRef} (${chargeAmount} VND)` });
        return res.redirect(`/booking/qr/${booking._id}?tx=${encodeURIComponent(txRef)}`);
      }
      // Graceful fallback to the built-in signed sandbox gateway if the provider rejects the amount or is unreachable
      return res.redirect(`/booking/sandbox-gateway/${booking._id}?tx=${encodeURIComponent(txRef)}&provider=${method}`);
    }

    if (method === 'VNPay' && isVnpayLiveSandboxConfigured()) {
      const vnp = buildVnpayPaymentUrl({
        txnRef: txRef,
        amountVnd: chargeAmount,
        orderInfo: `Thanh toan tour HV Travel ${booking.bookingCode}`,
        ipAddr: req.ip,
        returnUrl: `${baseUrl}/booking/vnpay-return`
      });
      return res.redirect(vnp.payUrl);
    }

    // VNPAY / CreditCard built-in interactive Sandbox Gateway (submits real HMAC-SHA512 signed callback to /booking/vnpay-return)
    return res.redirect(`/booking/sandbox-gateway/${booking._id}?tx=${encodeURIComponent(txRef)}&provider=${encodeURIComponent(method)}`);
  } catch (err) {
    next(err);
  }
});

// Interactive Test-Card Sandbox Gateway Screen (when VNPAY merchant key is not yet pasted or testing cards locally)
router.get('/sandbox-gateway/:id', async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.params.id);
    const booking = oid ? await db.collection('Bookings').findOne({ _id: oid }) : null;
    if (!booking || !canAccessBooking(req, booking)) {
      return res.status(403).render('public/not-found', { title: 'Không có quyền truy cập', activePage: 'lookup' });
    }

    const txRef = String(req.query.tx || '').trim();
    const tx = (booking.paymentTransactions || []).find((t) => t.transactionId === txRef)
      || (booking.paymentTransactions || []).slice(-1)[0];
    if (!tx) return res.redirect(`/booking/payment/${booking._id}`);

    const provider = String(req.query.provider || tx.provider || 'VNPay');
    return res.render('public/booking-sandbox-gateway', {
      title: `Cổng thanh toán thử nghiệm ${provider} — #${booking.bookingCode}`,
      activePage: 'tours',
      booking,
      tx,
      provider
    });
  } catch (err) {
    next(err);
  }
});

router.post('/sandbox-gateway/:id/complete', paymentRateLimiter, async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.params.id);
    const booking = oid ? await db.collection('Bookings').findOne({ _id: oid }) : null;
    if (!booking || !canAccessBooking(req, booking)) {
      return res.status(403).send('Không có quyền thao tác trên giao dịch này.');
    }

    const txRef = String(req.body.txRef || '').trim();
    const tx = (booking.paymentTransactions || []).find((t) => t.transactionId === txRef);
    if (!tx) return res.redirect(`/booking/payment/${booking._id}`);

    const action = req.body.action === 'cancel' ? 'cancel' : 'approve';
    const responseCode = action === 'approve' ? '00' : '24'; // 00 = Success, 24 = Customer cancelled (official VNPAY code)
    const bankCode = String(req.body.bankCode || 'NCB').trim().slice(0, 20) || 'NCB';
    const signedQuery = buildSignedVnpayReturnQuery({
      txnRef: tx.transactionId,
      amountVnd: toNumber(tx.amount, booking.totalAmount),
      responseCode,
      bankCode
    });
    return res.redirect(`/booking/vnpay-return?${signedQuery}`);
  } catch (err) {
    next(err);
  }
});

// Official VNPAY ReturnURL (verifies HMAC-SHA512 signature & settles booking atomically)
router.get('/vnpay-return', async (req, res, next) => {
  try {
    const verified = verifyVnpayCallback(req.query || {});
    const db = await getDb();
    const booking = verified.txnRef
      ? await db.collection('Bookings').findOne({ 'paymentTransactions.transactionId': verified.txnRef })
      : null;

    if (!booking) {
      return res.status(404).render('public/not-found', { title: 'Không tìm thấy giao dịch', activePage: 'lookup' });
    }

    // Re-issue guest anti-IDOR ownership cookie safely after cross-domain gateway redirect
    const bkId = String(booking._id);
    issueBookingAccessCookie(res, bkId, 1000 * 60 * 60 * 6);

    if (!verified.validSignature) {
      return res.redirect(`/booking/payment/${bkId}?err=invalid_signature`);
    }

    const outcome = await settleGatewayTransaction(db, {
      txnRef: verified.txnRef,
      provider: 'VNPay',
      amountVnd: verified.amountVnd,
      gatewayTxNo: verified.gatewayTxNo,
      bankCode: verified.bankCode,
      isSuccess: verified.isSuccess,
      failureReason: `Mã phản hồi cổng: ${verified.responseCode}`,
      actorIp: req.ip
    });

    if (outcome.status === 'AMOUNT_MISMATCH') {
      return res.redirect(`/booking/payment/${bkId}?err=amount_mismatch`);
    }
    if (outcome.status === 'CONFIRMED' || outcome.status === 'ALREADY_CONFIRMED') {
      return res.redirect(`/booking/success/${bkId}`);
    }
    return res.redirect(`/booking/payment/${bkId}?err=payment_cancelled`);
  } catch (err) {
    next(err);
  }
});

// Official MoMo v2 ReturnURL (verifies HMAC-SHA256 signature & settles booking atomically)
router.get('/momo-return', async (req, res, next) => {
  try {
    const verified = verifyMomoCallback(req.query || {});
    const db = await getDb();
    const booking = verified.txnRef
      ? await db.collection('Bookings').findOne({ 'paymentTransactions.transactionId': verified.txnRef })
      : null;

    if (!booking) {
      return res.status(404).render('public/not-found', { title: 'Không tìm thấy giao dịch', activePage: 'lookup' });
    }

    const bkId = String(booking._id);
    issueBookingAccessCookie(res, bkId, 1000 * 60 * 60 * 6);

    if (!verified.validSignature) {
      return res.redirect(`/booking/payment/${bkId}?err=invalid_signature`);
    }

    const outcome = await settleGatewayTransaction(db, {
      txnRef: verified.txnRef,
      provider: 'MoMo',
      amountVnd: verified.amountVnd,
      gatewayTxNo: verified.gatewayTxNo,
      bankCode: 'MOMO',
      isSuccess: verified.isSuccess,
      failureReason: verified.message || `Mã phản hồi MoMo: ${verified.resultCode}`,
      actorIp: req.ip
    });

    if (outcome.status === 'AMOUNT_MISMATCH') {
      return res.redirect(`/booking/payment/${bkId}?err=amount_mismatch`);
    }
    if (outcome.status === 'CONFIRMED' || outcome.status === 'ALREADY_CONFIRMED') {
      return res.redirect(`/booking/success/${bkId}`);
    }
    return res.redirect(`/booking/payment/${bkId}?err=payment_cancelled`);
  } catch (err) {
    next(err);
  }
});

// ---------------------------------------------------------------------------
// On-site QR checkout (MoMo / ZaloPay sandbox)
// ---------------------------------------------------------------------------
async function loadQrTransaction(req) {
  const db = await getDb();
  const oid = tryObjectId(req.params.id);
  const booking = oid ? await db.collection('Bookings').findOne({ _id: oid }) : null;
  if (!booking || !canAccessBooking(req, booking)) return { db, booking: null, tx: null };
  const txRef = String(req.query.tx || '').slice(0, 80);
  const tx = (booking.paymentTransactions || []).find((t) => t.transactionId === txRef && t.qrPayload);
  return { db, booking, tx };
}

router.get('/qr/:id', async (req, res, next) => {
  try {
    const { booking, tx } = await loadQrTransaction(req);
    if (!booking) return res.status(403).render('public/not-found', { title: 'Không có quyền xem đơn hàng', activePage: 'lookup' });
    if (!tx) return res.redirect(`/booking/payment/${booking._id}`);
    if (tx.status === 'Success') return res.redirect(`/booking/success/${booking._id}`);

    const qrSvg = await QRCode.toString(tx.qrPayload, { type: 'svg', margin: 1, width: 232, errorCorrectionLevel: 'M' });
    res.set('Cache-Control', 'no-store, private');
    return res.render('public/booking-qr', {
      title: `Quét mã ${tx.provider} #${booking.bookingCode}`,
      activePage: 'tours',
      booking,
      tx,
      qrSvg,
      checkoutUrl: isTrustedCheckoutUrl(tx.checkoutUrl) ? tx.checkoutUrl : '',
      expiresAtMs: new Date(tx.expiresAt || Date.now() + QR_PAYMENT_TTL_MS).getTime()
    });
  } catch (err) {
    next(err);
  }
});

/**
 * Polled by the QR page every few seconds. The browser is never trusted with the result: the server asks the
 * gateway directly (signed, server-to-server) and settles only through the amount-checked, idempotent ledger.
 */
router.get('/qr/:id/status', async (req, res, next) => {
  try {
    const { db, booking, tx } = await loadQrTransaction(req);
    if (!booking || !tx) return res.status(404).json({ status: 'unknown' });
    res.set('Cache-Control', 'no-store');
    if (tx.status === 'Success') return res.json({ status: 'paid', redirect: `/booking/success/${booking._id}` });
    if (tx.status === 'Failed') return res.json({ status: 'failed' });
    if (tx.expiresAt && new Date(tx.expiresAt).getTime() < Date.now()) return res.json({ status: 'expired' });

    const result = tx.provider === 'ZaloPay'
      ? await queryZalopayOrder(tx.gatewayOrderId || zalopayAppTransId(tx.transactionId))
      : await queryMomoOrder(tx.transactionId);
    if (result.status === 'pending') return res.json({ status: 'pending' });

    const outcome = await settleGatewayTransaction(db, {
      txnRef: tx.transactionId,
      provider: tx.provider,
      amountVnd: result.amountVnd,
      gatewayTxNo: result.gatewayTxNo,
      bankCode: tx.provider === 'ZaloPay' ? 'ZALOPAY' : 'MOMO',
      isSuccess: result.status === 'paid',
      failureReason: result.message,
      actorIp: req.ip
    });
    if (outcome.status === 'CONFIRMED' || outcome.status === 'ALREADY_CONFIRMED') {
      return res.json({ status: 'paid', redirect: `/booking/success/${booking._id}` });
    }
    return res.json({ status: outcome.status === 'AMOUNT_MISMATCH' ? 'amount_mismatch' : 'failed' });
  } catch (err) {
    next(err);
  }
});

// ZaloPay browser redirect after hosted checkout: verify checksum, then confirm with a server-side query
router.get('/zalopay-return', async (req, res, next) => {
  try {
    const verified = verifyZalopayRedirect(req.query || {});
    const db = await getDb();
    const booking = verified.txnRef
      ? await db.collection('Bookings').findOne({ 'paymentTransactions.transactionId': verified.txnRef })
      : null;
    if (!booking) return res.status(404).render('public/not-found', { title: 'Không tìm thấy giao dịch', activePage: 'lookup' });

    const bkId = String(booking._id);
    issueBookingAccessCookie(res, bkId, 1000 * 60 * 60 * 6);
    if (!verified.validSignature) {
      await writeAuditLog({ action: 'PAYMENT_SIGNATURE_INVALID', category: 'Payment', severity: 'Warning', actor: 'zalopay-redirect', ip: req.ip, details: `Bad ZaloPay checksum for ${verified.txnRef}`, success: false });
      return res.redirect(`/booking/payment/${bkId}?err=invalid_signature`);
    }

    const status = await queryZalopayOrder(verified.appTransId);
    if (status.status === 'pending') return res.redirect(`/booking/qr/${bkId}?tx=${encodeURIComponent(verified.txnRef)}`);
    const outcome = await settleGatewayTransaction(db, {
      txnRef: verified.txnRef,
      provider: 'ZaloPay',
      amountVnd: status.amountVnd,
      gatewayTxNo: status.gatewayTxNo,
      bankCode: 'ZALOPAY',
      isSuccess: status.status === 'paid',
      failureReason: status.message,
      actorIp: req.ip
    });
    if (outcome.status === 'AMOUNT_MISMATCH') return res.redirect(`/booking/payment/${bkId}?err=amount_mismatch`);
    if (outcome.status === 'CONFIRMED' || outcome.status === 'ALREADY_CONFIRMED') return res.redirect(`/booking/success/${bkId}`);
    return res.redirect(`/booking/payment/${bkId}?err=payment_cancelled`);
  } catch (err) {
    next(err);
  }
});

router.get('/success/:id', async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.params.id);
    const booking = oid ? await db.collection('Bookings').findOne({ _id: oid }) : null;
    if (!booking || !canAccessBooking(req, booking)) {
      return res.status(403).render('public/not-found', { title: 'Không có quyền truy cập', activePage: 'lookup' });
    }
    // Pending bank transfer: dynamic VietQR with the exact amount + booking code pre-filled
    let vietQr = null;
    const pendingTransfer = [...(booking.paymentTransactions || [])].reverse()
      .find((t) => t.status === 'Pending' && (t.provider === 'BankTransfer' || t.method === 'BankTransfer'));
    if (booking.holdExpiresAt && pendingTransfer) {
      const amount = toNumber(pendingTransfer.amount, booking.totalAmount);
      const qr = buildVietQrPayload({ amountVnd: amount, note: booking.bookingCode });
      vietQr = { ...qr, amount, svg: await QRCode.toString(qr.payload, { type: 'svg', margin: 1, width: 176 }) };
    }
    res.render('public/booking-success', {
      title: `Hoàn tất đặt tour #${booking.bookingCode}`,
      activePage: 'tours',
      booking,
      vietQr
    });
  } catch (err) {
    next(err);
  }
});

router.get('/eticket/:id', async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.params.id);
    const booking = oid ? await db.collection('Bookings').findOne({ _id: oid }) : null;
    if (!booking || !canAccessBooking(req, booking)) {
      return res.status(403).render('public/not-found', { title: 'Không có quyền xem vé', activePage: 'lookup' });
    }
    const signedTicket = signEticketPayload(booking);
    const qrSvg = await QRCode.toString(signedTicket.payload, { type: 'svg', margin: 1, width: 150 });
    res.render('public/booking-eticket', {
      title: `Vé điện tử #${booking.bookingCode}`,
      booking,
      qrSvg,
      signedTicket
    });
  } catch (err) {
    next(err);
  }
});

router.get('/invoice/:id', async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.params.id);
    const booking = oid ? await db.collection('Bookings').findOne({ _id: oid }) : null;
    if (!booking || !canAccessBooking(req, booking)) {
      return res.status(403).render('public/not-found', { title: 'Không có quyền xem hóa đơn', activePage: 'lookup' });
    }
    res.render('public/booking-invoice', {
      title: `Hóa đơn điện tử #${booking.bookingCode}`,
      booking
    });
  } catch (err) {
    next(err);
  }
});

module.exports = router;
