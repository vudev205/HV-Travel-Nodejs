const express = require('express');
const { getDb, tryObjectId } = require('../config/db');
const { writeAuditLog } = require('../middlewares/security');
const cache = require('../services/cache');
const {
  toNumber,
  getTourStartingPrice,
  getTourDurationText,
  generateBookingCode,
  signBookingAccessToken,
  verifyBookingAccessToken
} = require('../services/dataHelpers');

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

    res.render('public/booking-create', {
      title: `Đặt tour — ${tour.name}`,
      activePage: 'tours',
      tour,
      error: null
    });
  } catch (err) {
    next(err);
  }
});

router.post('/create', async (req, res, next) => {
  try {
    const db = await getDb();
    const tourOid = tryObjectId(req.body.tourId);
    const tour = tourOid ? await db.collection('Tours').findOne({ _id: tourOid }) : null;
    if (!tour) {
      return res.status(404).render('public/not-found', { title: 'Không tìm thấy tour', activePage: 'tours' });
    }

    const contactName = String(req.body.contactName || '').trim();
    const contactEmail = String(req.body.contactEmail || '').trim();
    const contactPhone = String(req.body.contactPhone || '').trim();
    const adults = Math.max(1, Math.min(30, parseInt(req.body.adults, 10) || 1));
    const children = Math.max(0, Math.min(20, parseInt(req.body.children, 10) || 0));
    const couponCode = String(req.body.couponCode || '').trim().toUpperCase();
    const notes = String(req.body.notes || '').trim().slice(0, 500);
    const startDateRaw = String(req.body.startDate || '').trim();

    if (!contactName || !contactEmail || !contactPhone) {
      return res.render('public/booking-create', {
        title: `Đặt tour — ${tour.name}`,
        activePage: 'tours',
        tour,
        error: 'Vui lòng nhập đầy đủ thông tin người liên hệ (Họ tên, Email, Số điện thoại).'
      });
    }

    // Server-side authoritative pricing (OWASP A04: never trust client-submitted totals)
    const adultPrice = getTourStartingPrice(tour);
    const childPrice = toNumber(tour.price?.child, Math.round(adultPrice * 0.7));
    const subtotal = adults * adultPrice + children * childPrice;
    let discountAmount = 0;
    let appliedCode = null;

    if (couponCode) {
      const now = new Date();
      const promo = await db.collection('Promotions').findOne({
        code: couponCode,
        isActive: true,
        validFrom: { $lte: now },
        validTo: { $gte: now }
      });

      if (promo && subtotal >= toNumber(promo.minimumSpend, 0) && toNumber(promo.usageCount, 0) < toNumber(promo.usageLimit, 999999)) {
        const pct = toNumber(promo.discountPercentage, 0);
        const flat = toNumber(promo.discountValue, 0);
        if (pct > 0) {
          discountAmount = Math.round((subtotal * pct) / 100);
          if (flat > 0) discountAmount = Math.min(discountAmount, flat);
        } else if (flat > 0) {
          discountAmount = flat;
        }
        appliedCode = promo.code;
        await db.collection('Promotions').updateOne(
          { _id: promo._id },
          { $inc: { usageCount: 1 } }
        );
      }
    }

    const totalAmount = Math.max(0, subtotal - discountAmount);
    const bookingCode = generateBookingCode();
    const startDate = startDateRaw ? new Date(startDateRaw) : (tour.departures?.[0]?.startDate || new Date(Date.now() + 7 * 86400000));
    const now = new Date();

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
      status: 'Pending',
      paymentStatus: 'Unpaid',
      participantsCount: adults + children,
      passengers: [
        { fullName: contactName, type: 'Adult', gender: 'Other', passportNumber: '' }
      ],
      contactInfo: {
        name: contactName,
        email: contactEmail,
        phone: contactPhone
      },
      notes,
      receiptNumber: `HVT-${bookingCode}`,
      publicLookupEnabled: true,
      historyLog: [
        { action: 'Created', timestamp: now, user: contactEmail, note: 'Đặt tour trực tuyến qua HV Travel Node.js' }
      ],
      events: [
        { type: 'BookingCreated', title: 'Tạo đơn đặt chỗ', description: `Mã đơn ${bookingCode} đã được ghi nhận.`, occurredAt: now, actor: contactEmail, visibleToCustomer: true }
      ],
      paymentTransactions: [],
      isDeleted: false,
      createdAt: now,
      updatedAt: now
    };

    const result = await db.collection('Bookings').insertOne(doc);
    cache.invalidatePrefix('admin:');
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
      details: `Created ${bookingCode} (${totalAmount} VND)`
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

    res.render('public/booking-payment', {
      title: `Thanh toán #${booking.bookingCode}`,
      activePage: 'tours',
      booking
    });
  } catch (err) {
    next(err);
  }
});

router.post('/pay/:id', async (req, res, next) => {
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
    const now = new Date();
    const isInstantOnline = method === 'VNPay' || method === 'MoMo' || method === 'CreditCard';
    const nextStatus = isInstantOnline ? 'Confirmed' : 'Pending';
    const nextPaymentStatus = isInstantOnline ? 'Full' : 'Unpaid';
    const txId = `PAY-NODE-${Date.now().toString().slice(-6)}`;

    await db.collection('Bookings').updateOne(
      { _id: booking._id },
      {
        $set: {
          status: nextStatus,
          paymentStatus: nextPaymentStatus,
          confirmedAt: isInstantOnline ? now : booking.confirmedAt || null,
          updatedAt: now
        },
        $push: {
          paymentTransactions: {
            provider: method,
            method,
            transactionId: txId,
            reference: booking.bookingCode,
            amount: toNumber(booking.totalAmount, 0),
            status: isInstantOnline ? 'Success' : 'Pending',
            createdAt: now,
            processedAt: isInstantOnline ? now : null
          },
          events: {
            type: isInstantOnline ? 'PaymentConfirmed' : 'PaymentSubmitted',
            title: isInstantOnline ? `Thanh toán qua ${method} thành công` : `Đã chọn thanh toán ${method}`,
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
      amount: toNumber(booking.totalAmount, 0),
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
      details: `${booking.bookingCode} via ${method} (${nextPaymentStatus})`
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
    res.render('public/booking-eticket', {
      title: `Vé điện tử #${booking.bookingCode}`,
      booking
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
