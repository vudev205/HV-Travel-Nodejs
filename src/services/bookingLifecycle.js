// Shared booking lifecycle utilities:
// - 24h unpaid hold expiration check (auto-releases seats from abandoned / expired bookings)
// - Customer loyalty points, lifetime spend, trip count & tier upgrades on real payments
// - Tour rating & reviewCount recalculation after review moderation
// - Atomic promo usage release when bookings are cancelled/refunded
// - Bookings <-> Payments ledger synchronization when Admin confirms offline payment
// - Shared passenger manifest parser (supports fullName, type, gender, dob, passportNumber)
const { tryObjectId } = require('../config/db');
const { toNumber, computeCustomerTier } = require('./dataHelpers');

const UNPAID_HOLD_TTL_MS = 24 * 60 * 60 * 1000;

function isBookingHoldExpired(booking, now = new Date()) {
  if (!booking) return false;
  const st = String(booking.status || '').toLowerCase();
  const paySt = String(booking.paymentStatus || '').toLowerCase();
  if (st !== 'pending' || paySt !== 'unpaid') return false;

  const nowMs = now instanceof Date ? now.getTime() : Date.now();
  if (booking.holdExpiresAt) {
    const expMs = new Date(booking.holdExpiresAt).getTime();
    return Number.isFinite(expMs) && expMs < nowMs;
  }
  const createdMs = new Date(booking.createdAt || booking.bookingDate || 0).getTime();
  if (!Number.isFinite(createdMs) || createdMs <= 0) return false;
  return (nowMs - createdMs) > UNPAID_HOLD_TTL_MS;
}

function parsePassengersFromBody(body = {}, fallbackContactName = '') {
  const toArr = (v) => (Array.isArray(v) ? v : (v !== undefined && v !== null && v !== '' ? [v] : []));
  const names = toArr(body.passengerName);
  const types = toArr(body.passengerType);
  const genders = toArr(body.passengerGender);
  const idNumbers = toArr(body.passengerId);
  const dobs = toArr(body.passengerDob);

  const list = [];
  for (let i = 0; i < Math.min(names.length, 40); i++) {
    const fullName = String(names[i] || '').trim().slice(0, 100);
    if (!fullName) continue;
    const rawType = String(types[i] || 'Adult');
    const type = ['Adult', 'Child', 'Infant'].includes(rawType) ? rawType : 'Adult';
    const rawGender = String(genders[i] || 'Other');
    const gender = ['Male', 'Female', 'Other'].includes(rawGender) ? rawGender : 'Other';
    const passportNumber = String(idNumbers[i] || '').trim().slice(0, 32);
    const rawDob = String(dobs[i] || '').trim();
    const dob = /^\d{4}-\d{2}-\d{2}$/.test(rawDob) ? rawDob : '';
    list.push({ fullName, type, gender, dob, passportNumber });
  }

  if (list.length === 0 && fallbackContactName) {
    list.push({ fullName: fallbackContactName, type: 'Adult', gender: 'Other', dob: '', passportNumber: '' });
  }
  return list;
}

async function resolveCustomerForBooking(db, booking) {
  if (!booking) return null;
  if (booking.customerId) {
    const oid = tryObjectId(booking.customerId);
    if (oid) {
      const found = await db.collection('Customers').findOne({ _id: oid });
      if (found) return found;
    }
  }
  const email = String(booking.contactInfo?.email || '').trim().toLowerCase();
  if (!email) return null;
  const escaped = email.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  // eslint-disable-next-line security/detect-non-literal-regexp
  const rx = new RegExp(`^${escaped}$`, 'i');
  return db.collection('Customers').findOne({
    $or: [{ email: rx }, { emailCanonical: email }]
  });
}

/**
 * Credits lifetimeSpend, loyaltyPoints (1 pt / 100,000 VND) and tripCount (at most once per booking)
 * whenever a payment installment is confirmed, and automatically promotes the customer tier.
 */
async function creditCustomerStatsOnPayment(db, booking, deltaPaidVnd) {
  const delta = Math.max(0, Math.round(toNumber(deltaPaidVnd, 0)));
  if (!booking || delta <= 0) return null;

  const customer = await resolveCustomerForBooking(db, booking);
  if (!customer) return null;

  const earnedPoints = Math.floor(delta / 100000);
  let tripInc = 0;

  if (booking._id) {
    const claimTrip = await db.collection('Bookings').updateOne(
      { _id: booking._id, loyaltyTripCredited: { $ne: true } },
      { $set: { loyaltyTripCredited: true } }
    );
    if (claimTrip.modifiedCount === 1) tripInc = 1;
  }

  const prevSpend = toNumber(customer.stats?.lifetimeSpend, 0);
  const prevTrips = toNumber(customer.stats?.tripCount, 0);
  const prevPoints = toNumber(customer.stats?.loyaltyPoints, 100);
  const nextSpend = prevSpend + delta;
  const nextTrips = prevTrips + tripInc;
  const nextPoints = prevPoints + earnedPoints;
  const { tier, segment } = computeCustomerTier(nextSpend);

  await db.collection('Customers').updateOne(
    { _id: customer._id },
    {
      $set: {
        'stats.lifetimeSpend': nextSpend,
        'stats.tripCount': nextTrips,
        'stats.loyaltyPoints': nextPoints,
        'stats.tier': tier,
        segment,
        updatedAt: new Date()
      }
    }
  );

  return { customerId: String(customer._id), nextSpend, nextTrips, nextPoints, tier };
}

/**
 * Recalculates Tours.rating and Tours.reviewCount from all Approved reviews.
 */
async function recalculateTourRating(db, tourId) {
  if (!tourId) return null;
  const idStr = String(tourId);
  const oid = tryObjectId(idStr);
  const tourMatch = oid ? [{ tourId: idStr }, { tourId: oid }] : [{ tourId: idStr }];

  const approved = await db.collection('Reviews').find(
    {
      $and: [
        { $or: tourMatch },
        {
          $or: [
            { moderationStatus: 'Approved' },
            { isApproved: true, moderationStatus: { $ne: 'Rejected' } }
          ]
        }
      ]
    },
    { projection: { rating: 1 } }
  ).toArray();

  const count = approved.length;
  const avg = count > 0
    ? Math.round((approved.reduce((sum, r) => sum + Math.max(1, Math.min(5, toNumber(r.rating, 5))), 0) / count) * 10) / 10
    : 0;

  const filter = oid ? { _id: oid } : { _id: idStr };
  await db.collection('Tours').updateOne(
    filter,
    {
      $set: {
        reviewCount: count,
        ...(count > 0 ? { rating: avg } : {}),
        updatedAt: new Date()
      }
    }
  );

  return { tourId: idStr, rating: avg, reviewCount: count };
}

/**
 * Releases one Promotions.usageCount slot when a booking using a voucher is cancelled/refunded (idempotent).
 */
async function releasePromoUsageIfApplied(db, booking) {
  if (!booking || !booking._id || !booking.couponCode || booking.promoUsageReleased) return false;
  const claim = await db.collection('Bookings').updateOne(
    { _id: booking._id, promoUsageReleased: { $ne: true } },
    { $set: { promoUsageReleased: true } }
  );
  if (claim.modifiedCount !== 1) return false;

  const code = String(booking.couponCode).trim().toUpperCase();
  await db.collection('Promotions').updateOne(
    { code, usageCount: { $gt: 0 } },
    { $inc: { usageCount: -1 } }
  );
  return true;
}

/**
 * Synchronizes Bookings (paidAmount, balanceDue, paymentStatus, paymentTransactions) with the
 * Payments collection whenever an Admin/Manager confirms offline payment (Paid / Completed).
 */
async function syncBookingPaidWithPayments(db, booking, { actorEmail = 'admin', note = '', nextStatus = 'Paid' } = {}) {
  if (!booking || !booking._id) return { deltaPaid: 0 };
  const now = new Date();
  const totalAmount = Math.max(0, toNumber(booking.totalAmount, 0));
  const prevPaid = Math.max(0, toNumber(booking.paidAmount, 0));
  const deltaPaid = Math.max(0, totalAmount - prevPaid);

  const txList = Array.isArray(booking.paymentTransactions) ? booking.paymentTransactions : [];
  let updatedPendingTx = false;
  const nextTransactions = txList.map((tx) => {
    if (String(tx.status || '').toLowerCase() === 'pending') {
      updatedPendingTx = true;
      return {
        ...tx,
        status: 'Success',
        processedAt: now,
        confirmedBy: actorEmail
      };
    }
    return tx;
  });

  if (!updatedPendingTx && deltaPaid > 0) {
    nextTransactions.push({
      provider: 'BankTransfer',
      method: 'BankTransfer',
      paymentPlan: prevPaid > 0 ? 'Balance' : 'Full100',
      transactionId: `${booking.bookingCode || String(booking._id).slice(-6)}-ADM${Date.now().toString().slice(-4)}`,
      reference: booking.bookingCode || '',
      amount: deltaPaid,
      status: 'Success',
      createdAt: now,
      processedAt: now,
      confirmedBy: actorEmail
    });
  }

  await db.collection('Bookings').updateOne(
    { _id: booking._id },
    {
      $set: {
        status: nextStatus,
        paymentStatus: 'Full',
        paidAmount: totalAmount,
        balanceDue: 0,
        holdExpiresAt: null,
        confirmedAt: booking.confirmedAt || now,
        paymentTransactions: nextTransactions,
        updatedAt: now
      },
      $push: {
        historyLog: {
          action: `Status -> ${nextStatus}`,
          timestamp: now,
          user: actorEmail,
          note: note || (deltaPaid > 0 ? `Xác nhận thu đủ ${deltaPaid.toLocaleString('vi-VN')} ₫` : '')
        },
        events: {
          type: 'PaymentConfirmed',
          title: `Quản trị viên xác nhận thanh toán đầy đủ (${nextStatus})`,
          description: note || `Đã đồng bộ thanh toán đủ ${totalAmount.toLocaleString('vi-VN')} ₫`,
          occurredAt: now,
          actor: actorEmail,
          visibleToCustomer: true
        }
      }
    }
  );

  // Synchronize Payments ledger so /admin/payments matches /admin/bookings
  const bkIdStr = String(booking._id);
  const pendingRes = await db.collection('Payments').updateMany(
    { bookingId: bkIdStr, status: 'Pending' },
    { $set: { status: 'Success', paymentDate: now, confirmedBy: actorEmail } }
  );

  if ((pendingRes.modifiedCount || 0) === 0 && deltaPaid > 0) {
    const lastTx = nextTransactions[nextTransactions.length - 1];
    await db.collection('Payments').updateOne(
      { transactionId: lastTx.transactionId },
      {
        $set: {
          bookingId: bkIdStr,
          amount: deltaPaid,
          paymentPlan: lastTx.paymentPlan || 'Full100',
          paymentMethod: lastTx.method || 'BankTransfer',
          paymentDate: now,
          status: 'Success',
          confirmedBy: actorEmail
        }
      },
      { upsert: true }
    );
  }

  if (deltaPaid > 0) {
    await creditCustomerStatsOnPayment(db, booking, deltaPaid).catch(() => {});
  }

  return { deltaPaid, totalAmount };
}

function computeBalanceDueDate(startDateVal, now = new Date()) {
  const startDt = startDateVal ? new Date(startDateVal) : null;
  if (!startDt || Number.isNaN(startDt.getTime())) {
    return new Date(now.getTime() + 3 * 24 * 60 * 60 * 1000);
  }
  const threeDaysBefore = new Date(startDt.getTime() - 3 * 24 * 60 * 60 * 1000);
  const minDue = new Date(now.getTime() + 24 * 60 * 60 * 1000);
  return threeDaysBefore > minDue ? threeDaysBefore : minDue;
}

module.exports = {
  UNPAID_HOLD_TTL_MS,
  isBookingHoldExpired,
  parsePassengersFromBody,
  creditCustomerStatsOnPayment,
  recalculateTourRating,
  releasePromoUsageIfApplied,
  syncBookingPaidWithPayments,
  computeBalanceDueDate
};
