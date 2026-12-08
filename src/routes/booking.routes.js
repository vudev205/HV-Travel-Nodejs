const express = require('express');
const QRCode = require('qrcode');
const { getDb, tryObjectId } = require('../config/db');
const { paymentRateLimiter, writeAuditLog } = require('../middlewares/security');
const cache = require('../services/cache');
const {
  toNumber,
  getTourDurationText,
  generateBookingCode,
  signBookingAccessToken,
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

const router = express.Router();

function canAccessBooking(req, booking) {
  if (!booking) return false;
  if (req.adminUser) return true;
  if (req.customerUser && booking.customerId && String(booking.customerId) === String(req.customerUser.sub)) {
    return true;
  }
  const cookieToken = req.cookies && req.cookies[`hv_bk_${booking._id}`];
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

    // Server-side authoritative pricing (adults + children + infants + single rooms - verified promo)
    const prePricing = calculateBookingPricing({
      tour,
      departure: matchedDep,
      adults,
      children,
      infants,
      singleRooms,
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
    const token = signBookingAccessToken(insertedId);
    res.cookie(`hv_bk_${insertedId}`, token, {
      httpOnly: true,
      sameSite: 'lax',
      secure: process.env.NODE_ENV === 'production',
      maxAge: 1000 * 60 * 60 * 6
    });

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

    res.render('public/booking-payment', {
      title: `Thanh toán #${booking.bookingCode}`,
      activePage: 'tours',
      booking,
      deposit30Amount,
      balanceAfterDeposit: Math.max(0, total - deposit30Amount),
      defaultPlan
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

    const method = ['VNPay', 'MoMo', 'BankTransfer', 'CreditCard', 'Cash'].includes(req.body.paymentMethod)
      ? req.body.paymentMethod
      : 'BankTransfer';
    const paymentPlan = req.body.paymentPlan === 'Deposit30' ? 'Deposit30' : 'Full100';
    const totalAmount = toNumber(booking.totalAmount, 0);
    const chargeAmount = paymentPlan === 'Deposit30'
      ? Math.round((totalAmount * 0.3) / 1000) * 1000
      : totalAmount;

    const now = new Date();
    const isInstantOnline = method === 'VNPay' || method === 'MoMo' || method === 'CreditCard';
    const nextStatus = isInstantOnline ? 'Confirmed' : 'Pending';
    const nextPaymentStatus = isInstantOnline
      ? (paymentPlan === 'Deposit30' ? 'Partial' : 'Full')
      : 'Unpaid';
    const paidAmount = isInstantOnline ? chargeAmount : 0;
    const balanceDue = Math.max(0, totalAmount - paidAmount);
    const holdExpiresAt = isInstantOnline ? null : new Date(now.getTime() + 24 * 60 * 60 * 1000);
    const txId = `PAY-${Date.now().toString().slice(-8)}`;
    const planLabel = paymentPlan === 'Deposit30' ? 'Đặt cọc giữ chỗ 30%' : 'Thanh toán toàn bộ 100%';

    await db.collection('Bookings').updateOne(
      { _id: booking._id },
      {
        $set: {
          status: nextStatus,
          paymentStatus: nextPaymentStatus,
          paymentPlan,
          paidAmount,
          balanceDue,
          holdExpiresAt,
          confirmedAt: isInstantOnline ? now : booking.confirmedAt || null,
          updatedAt: now
        },
        $push: {
          paymentTransactions: {
            provider: method,
            method,
            paymentPlan,
            transactionId: txId,
            reference: booking.bookingCode,
            amount: chargeAmount,
            status: isInstantOnline ? 'Success' : 'Pending',
            createdAt: now,
            processedAt: isInstantOnline ? now : null
          },
          events: {
            type: isInstantOnline ? 'PaymentConfirmed' : 'PaymentSubmitted',
            title: isInstantOnline
              ? `${planLabel} qua ${method} thành công`
              : `Đã chọn ${planLabel.toLowerCase()} bằng ${method} (giữ chỗ 24 giờ)`,
            description: `Mã giao dịch ${txId}`,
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
      transactionId: txId,
      paymentDate: now,
      status: isInstantOnline ? 'Success' : 'Pending'
    });
    cache.invalidatePrefix('admin:');

    await writeAuditLog({
      action: 'BOOKING_PAYMENT_PROCESSED',
      category: 'Payment',
      actor: booking.contactInfo?.email || 'guest',
      ip: req.ip,
      details: `${booking.bookingCode} via ${method} | plan=${paymentPlan} | amount=${chargeAmount} (${nextPaymentStatus})`
    });

    return res.redirect(`/booking/success/${booking._id}`);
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
    res.render('public/booking-success', {
      title: `Hoàn tất đặt tour #${booking.bookingCode}`,
      activePage: 'tours',
      booking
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
    const qrPayload = `HVTRAVEL|${booking.bookingCode}|${booking.receiptNumber || booking.bookingCode}|${booking.participantsCount || 1}`;
    const qrSvg = await QRCode.toString(qrPayload, { type: 'svg', margin: 1, width: 150 });
    res.render('public/booking-eticket', {
      title: `Vé điện tử #${booking.bookingCode}`,
      booking,
      qrSvg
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
