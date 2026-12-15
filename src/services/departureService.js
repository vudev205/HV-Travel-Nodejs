const crypto = require('crypto');
const { getDb } = require('../config/db');
const cache = require('./cache');
const { toNumber, formatDate, getTourStartingPrice, normalizeSearchText } = require('./dataHelpers');
const { isBookingHoldExpired, UNPAID_HOLD_TTL_MS } = require('./bookingLifecycle');

const WEEKDAYS_VI = ['Chủ nhật', 'Thứ 2', 'Thứ 3', 'Thứ 4', 'Thứ 5', 'Thứ 6', 'Thứ 7'];

function toIsoDay(dateVal) {
  const d = dateVal instanceof Date ? dateVal : new Date(dateVal);
  if (Number.isNaN(d.getTime())) return '';
  return d.toISOString().slice(0, 10);
}

function deterministicSeedEnrollment(tourIdStr, dateIso, idx, minGroupSize, maxSeats) {
  // Fallback ONLY for brand-new tours that have zero stored departures and zero bookings
  let hash = 0;
  const seed = `${tourIdStr}:${dateIso}`;
  for (let i = 0; i < seed.length; i++) {
    hash = ((hash << 5) - hash + seed.charCodeAt(i)) | 0;
  }
  const abs = Math.abs(hash);
  if (idx % 2 === 0) {
    return Math.min(maxSeats - 3, Math.max(minGroupSize, minGroupSize + (abs % 5)));
  }
  return Math.max(2, Math.min(minGroupSize - 1, 2 + (abs % Math.max(1, minGroupSize - 2))));
}

function buildCandidateDates(tour) {
  const now = new Date();
  const todayIso = toIsoDay(now);
  const baseAdult = getTourStartingPrice(tour);
  const baseChild = toNumber(tour.price?.child, Math.round(baseAdult * 0.7));
  const baseInfant = toNumber(tour.price?.infant, Math.round(baseAdult * 0.2));
  const singleSupplement = toNumber(tour.price?.singleSupplement, Math.round(baseAdult * 0.25));
  const maxSeats = Math.max(8, toNumber(tour.maxParticipants, 20));
  const minGroupSize = Math.max(4, Math.min(maxSeats, toNumber(tour.minGroupSize, 6)));

  const byIso = new Map();
  if (Array.isArray(tour.departures)) {
    for (const dep of tour.departures) {
      if (!dep || !dep.startDate) continue;
      if (String(dep.status || '').toLowerCase() === 'inprogress') continue;
      const dt = new Date(dep.startDate);
      if (Number.isNaN(dt.getTime())) continue;
      const iso = toIsoDay(dt);
      if (!iso || iso <= todayIso || byIso.has(iso)) continue;
      const depAdult = toNumber(dep.adultPrice, 0) || baseAdult;
      byIso.set(iso, {
        dateIso: iso,
        startDate: dt,
        departureCode: dep.departureCode || '',
        guideName: dep.guideName || '',
        adultPrice: depAdult,
        childPrice: toNumber(dep.childPrice, 0) || Math.round(depAdult * 0.7),
        infantPrice: toNumber(dep.infantPrice, 0) || Math.round(depAdult * 0.2),
        singleSupplement: toNumber(dep.singleSupplement, 0) || singleSupplement,
        maxSeats: Math.max(6, toNumber(dep.maxSeats || dep.capacity, maxSeats)),
        minGroupSize: Math.max(4, toNumber(dep.minGroupSize, minGroupSize)),
        storedEnrolled: Math.max(0, toNumber(dep.enrolledCount || dep.bookedSeats, 0)),
        isStoredReal: true
      });
    }
  }

  // Only synthesize fallback dates if the tour has fewer than 4 future stored departures (e.g. brand-new admin tour)
  if (byIso.size < 4) {
    let cursor = new Date(now.getTime() + 3 * 86400000);
    while (byIso.size < 4) {
      const dow = cursor.getDay();
      if (dow === 4 || dow === 6) {
        const iso = toIsoDay(cursor);
        if (!byIso.has(iso)) {
          byIso.set(iso, {
            dateIso: iso,
            startDate: new Date(cursor),
            departureCode: '',
            guideName: '',
            adultPrice: baseAdult,
            childPrice: baseChild,
            infantPrice: baseInfant,
            singleSupplement,
            maxSeats,
            minGroupSize,
            storedEnrolled: 0,
            isStoredReal: false
          });
        }
      }
      cursor = new Date(cursor.getTime() + 86400000);
    }
  }

  return Array.from(byIso.values())
    .sort((a, b) => a.dateIso.localeCompare(b.dateIso))
    .slice(0, 6);
}

async function getTourDepartures(tour) {
  if (!tour || !tour._id) return [];
  const tourIdStr = String(tour._id);

  return cache.getOrSet(`departures:${tourIdStr}`, 20000, async () => {
    const candidates = buildCandidateDates(tour);
    const liveBookedByDate = new Map();

    try {
      const db = await getDb();
      const now = new Date();
      const bookings = await db.collection('Bookings').find(
        {
          tourId: tourIdStr,
          isDeleted: { $ne: true },
          status: { $nin: ['Cancelled', 'Refunded'] }
        },
        { projection: { participantsCount: 1, paxBreakdown: 1, status: 1, paymentStatus: 1, holdExpiresAt: 1, createdAt: 1, bookingDate: 1, 'tourSnapshot.startDate': 1 } }
      ).toArray();

      for (const b of bookings) {
        if (isBookingHoldExpired(b, now)) continue;
        const iso = toIsoDay(b.tourSnapshot?.startDate);
        if (!iso) continue;
        const pax = getBookingSeatCount(b);
        liveBookedByDate.set(iso, (liveBookedByDate.get(iso) || 0) + pax);
      }
    } catch {
      // Non-blocking fallback
    }

    return candidates.map((item, idx) => {
      const livePax = liveBookedByDate.get(item.dateIso) || 0;
      // Authoritative count: prefer exact live MongoDB Bookings count (zero double-counting!)
      let baseEnrolled;
      if (livePax > 0) {
        baseEnrolled = livePax;
      } else if (item.isStoredReal) {
        baseEnrolled = item.storedEnrolled;
      } else {
        baseEnrolled = deterministicSeedEnrollment(tourIdStr, item.dateIso, idx, item.minGroupSize, item.maxSeats);
      }

      const enrolledCount = Math.min(item.maxSeats, baseEnrolled);
      const remainingSeats = Math.max(0, item.maxSeats - enrolledCount);
      const neededForGuarantee = Math.max(0, item.minGroupSize - enrolledCount);
      let poolStatus = 'Pooling';
      if (remainingSeats <= 0) poolStatus = 'SoldOut';
      else if (enrolledCount >= item.minGroupSize) poolStatus = 'Guaranteed';

      const dt = item.startDate;
      return {
        dateIso: item.dateIso,
        dateDisplay: formatDate(dt),
        weekdayVi: WEEKDAYS_VI[dt.getDay()] || '',
        departureCode: item.departureCode || '',
        guideName: item.guideName || '',
        adultPrice: item.adultPrice,
        childPrice: item.childPrice,
        infantPrice: item.infantPrice,
        singleSupplement: item.singleSupplement,
        minGroupSize: item.minGroupSize,
        maxSeats: item.maxSeats,
        enrolledCount,
        remainingSeats,
        neededForGuarantee,
        poolStatus
      };
    });
  });
}

/**
 * Aggregates REAL live operations metrics across the entire company from MongoDB Tours + Bookings:
 * - Ongoing groups currently running TODAY (InProgress)
 * - Upcoming departures (Guaranteed vs Pooling) & real booked guests
 */
async function getLiveOperationsSummary() {
  return cache.getOrSet('departures:live_ops_summary', 30000, async () => {
    const db = await getDb();
    const now = new Date();
    const todayIso = toIsoDay(now);

    const [tours, activeBookings] = await Promise.all([
      db.collection('Tours')
        .find({ status: { $nin: ['Deleted', 'Hidden', 'Draft'] } }, {
          projection: { name: 1, slug: 1, code: 1, destination: 1, duration: 1, departures: 1, maxParticipants: 1, minGroupSize: 1, price: 1 }
        })
        .toArray(),
      db.collection('Bookings')
        .find(
          { isDeleted: { $ne: true }, status: { $nin: ['Cancelled', 'Refunded'] } },
          { projection: { tourId: 1, participantsCount: 1, status: 1, paymentStatus: 1, holdExpiresAt: 1, createdAt: 1, bookingDate: 1, 'tourSnapshot.startDate': 1 } }
        )
        .toArray()
    ]);

    const paxByTourDate = new Map();
    for (const b of activeBookings) {
      if (isBookingHoldExpired(b, now)) continue;
      const iso = toIsoDay(b.tourSnapshot?.startDate);
      if (!iso || !b.tourId) continue;
      const key = `${String(b.tourId)}::${iso}`;
      paxByTourDate.set(key, (paxByTourDate.get(key) || 0) + Math.max(1, toNumber(b.participantsCount, 1)));
    }

    const ongoingGroups = [];
    let upcomingTotal = 0;
    let guaranteedCount = 0;
    let poolingCount = 0;
    let soldOutCount = 0;
    let upcomingBookedGuests = 0;
    let upcomingOpenSeats = 0;

    for (const tour of tours) {
      const tid = String(tour._id);
      const totalDays = Math.max(1, toNumber(tour.duration?.days, 3));
      const deps = Array.isArray(tour.departures) ? tour.departures : [];

      for (const dep of deps) {
        if (!dep || !dep.startDate) continue;
        const startDt = new Date(dep.startDate);
        if (Number.isNaN(startDt.getTime())) continue;
        const endDt = dep.endDate ? new Date(dep.endDate) : new Date(startDt.getTime() + (totalDays - 1) * 86400000);
        const startIso = toIsoDay(startDt);
        const endIso = toIsoDay(endDt);
        const livePax = paxByTourDate.get(`${tid}::${startIso}`) || toNumber(dep.enrolledCount, 0);
        const maxSeats = Math.max(6, toNumber(dep.maxSeats, toNumber(tour.maxParticipants, 20)));
        const minGroup = Math.max(4, toNumber(dep.minGroupSize, toNumber(tour.minGroupSize, 6)));

        if (startIso <= todayIso && endIso >= todayIso) {
          const dayNum = Math.min(totalDays, Math.max(1, Math.floor((now.getTime() - startDt.getTime()) / 86400000) + 1));
          ongoingGroups.push({
            tourId: tid,
            tourName: tour.name,
            tourSlug: tour.slug || tid,
            city: tour.destination?.city || 'Việt Nam',
            departureCode: dep.departureCode || '',
            guideName: dep.guideName || 'HDV HV Travel',
            startDateDisplay: formatDate(startDt),
            endDateDisplay: formatDate(endDt),
            currentDay: dayNum,
            totalDays,
            enrolledCount: livePax
          });
        } else if (startIso > todayIso) {
          upcomingTotal += 1;
          upcomingBookedGuests += livePax;
          const open = Math.max(0, maxSeats - livePax);
          upcomingOpenSeats += open;
          if (open <= 0) soldOutCount += 1;
          else if (livePax >= minGroup) guaranteedCount += 1;
          else poolingCount += 1;
        }
      }
    }

    return {
      asOfDate: formatDate(now),
      activeTourCount: tours.length,
      ongoingGroups,
      ongoingGroupCount: ongoingGroups.length,
      ongoingGuestCount: ongoingGroups.reduce((acc, g) => acc + g.enrolledCount, 0),
      upcomingSummary: {
        totalDepartures: upcomingTotal,
        guaranteedCount,
        poolingCount,
        soldOutCount,
        bookedGuests: upcomingBookedGuests,
        openSeats: upcomingOpenSeats
      }
    };
  });
}

function findNearestGuaranteedDeparture(departures, selectedDateIso) {
  if (!Array.isArray(departures) || departures.length === 0) return null;
  const guaranteed = departures.filter((d) => d.poolStatus === 'Guaranteed' && d.dateIso !== selectedDateIso);
  if (guaranteed.length === 0) return null;
  if (!selectedDateIso) return guaranteed[0];

  const targetMs = new Date(selectedDateIso).getTime();
  return guaranteed.sort((a, b) => {
    const da = Math.abs(new Date(a.dateIso).getTime() - targetMs);
    const db = Math.abs(new Date(b.dateIso).getTime() - targetMs);
    return da - db;
  })[0];
}

/**
 * Real travel-operator unit economics for Private / No-Group departures:
 * Fixed vehicle + guide + dispatch costs are amortized across >= 6 guests in a shared group.
 * When a small party books PrivateRequest (or locks a custom date with 0 shared guests),
 * apply a transparent per-guest surcharge tiered by billable party size (adults + children).
 */
function getPrivateSurchargeRate(billablePax, minGroupSize = 6) {
  const pax = Math.max(1, parseInt(billablePax, 10) || 1);
  if (pax >= minGroupSize) return 0; // Own group already meets minimum group size -> base price!
  if (pax <= 2) return 0.35;         // +35% for 1–2 guests private charter
  if (pax <= 4) return 0.20;         // +20% for 3–4 guests private charter
  return 0.10;                       // +10% for 5 guests
}

function calculateBookingPricing({
  tour,
  departure = null,
  adults = 1,
  children = 0,
  infants = 0,
  singleRooms = 0,
  joinMode = 'GroupJoin',
  discountAmount = 0
}) {
  const safeAdults = Math.max(1, Math.min(30, parseInt(adults, 10) || 1));
  const safeChildren = Math.max(0, Math.min(20, parseInt(children, 10) || 0));
  const safeInfants = Math.max(0, Math.min(10, parseInt(infants, 10) || 0));
  const safeSingleRooms = Math.max(0, Math.min(safeAdults, parseInt(singleRooms, 10) || 0));
  const minGroupSize = departure?.minGroupSize || toNumber(tour?.minGroupSize, 6);

  const adultPrice = departure?.adultPrice || getTourStartingPrice(tour);
  const childPrice = departure?.childPrice || toNumber(tour?.price?.child, Math.round(adultPrice * 0.7));
  const infantPrice = departure?.infantPrice || toNumber(tour?.price?.infant, Math.round(adultPrice * 0.2));
  const singleSupplementUnit = departure?.singleSupplement || toNumber(tour?.price?.singleSupplement, Math.round(adultPrice * 0.25));

  const adultsTotal = safeAdults * adultPrice;
  const childrenTotal = safeChildren * childPrice;
  const infantsTotal = safeInfants * infantPrice;
  const singleSupplementTotal = safeSingleRooms * singleSupplementUnit;

  const isPrivate = joinMode === 'PrivateRequest';
  const billablePax = safeAdults + safeChildren;
  const privateSurchargeRate = isPrivate ? getPrivateSurchargeRate(billablePax, minGroupSize) : 0;
  const privateSurchargeTotal = privateSurchargeRate > 0
    ? Math.round(((adultsTotal + childrenTotal) * privateSurchargeRate) / 1000) * 1000
    : 0;

  const subtotal = adultsTotal + childrenTotal + infantsTotal + singleSupplementTotal + privateSurchargeTotal;
  const safeDiscount = Math.max(0, Math.min(subtotal, Math.round(toNumber(discountAmount, 0))));
  const totalAmount = Math.max(0, subtotal - safeDiscount);
  const deposit30Amount = Math.round((totalAmount * 0.3) / 1000) * 1000;

  return {
    adults: safeAdults,
    children: safeChildren,
    infants: safeInfants,
    singleRooms: safeSingleRooms,
    participantsCount: safeAdults + safeChildren + safeInfants,
    adultPrice,
    childPrice,
    infantPrice,
    singleSupplementUnit,
    adultsTotal,
    childrenTotal,
    infantsTotal,
    singleSupplementTotal,
    privateSurchargeRate,
    privateSurchargePct: Math.round(privateSurchargeRate * 100),
    privateSurchargeTotal,
    subtotal,
    discountAmount: safeDiscount,
    totalAmount,
    deposit30Amount,
    balanceAfterDeposit: Math.max(0, totalAmount - deposit30Amount)
  };
}

function getBookingSeatCount(b) {
  if (b?.paxBreakdown && (b.paxBreakdown.adults !== undefined || b.paxBreakdown.children !== undefined)) {
    return Math.max(1, toNumber(b.paxBreakdown.adults, 0) + toNumber(b.paxBreakdown.children, 0));
  }
  return Math.max(1, toNumber(b?.participantsCount, 1));
}

/**
 * Atomic single-document seat reservation in MongoDB (`DepartureInventory`) to eliminate TOCTOU race conditions
 * when multiple guests concurrently book the last remaining seats on the same tour departure.
 */
async function reserveDepartureSeatsAtomic(db, {
  tour,
  departure = null,
  dateIso,
  requestedSeats,
  holdTtlMs = UNPAID_HOLD_TTL_MS
}) {
  const tourId = String(tour?._id || '').trim();
  const iso = String(dateIso || departure?.dateIso || '').trim();
  const seats = Math.max(1, parseInt(requestedSeats, 10) || 1);
  if (!tourId || !iso) {
    return { ok: true, key: '', token: '', seats, remainingSeats: null, maxSeats: null };
  }

  const maxSeats = Math.max(6, toNumber(departure?.maxSeats, toNumber(tour?.maxParticipants, 20)));
  const key = `${tourId}::${iso}`;
  const now = new Date();
  const col = db.collection('DepartureInventory');

  // 1. Ensure inventory lock doc exists (bootstrapped from authoritative live Bookings; E11000-safe under concurrency)
  const existing = await col.findOne({ _id: key }, { projection: { _id: 1, maxSeats: 1 } });
  if (!existing) {
    const activeBookings = await db.collection('Bookings').find(
      {
        tourId,
        isDeleted: { $ne: true },
        status: { $nin: ['Cancelled', 'Refunded'] }
      },
      { projection: { participantsCount: 1, paxBreakdown: 1, status: 1, paymentStatus: 1, holdExpiresAt: 1, createdAt: 1, bookingDate: 1, 'tourSnapshot.startDate': 1 } }
    ).toArray();

    let livePax = 0;
    for (const b of activeBookings) {
      if (isBookingHoldExpired(b, now)) continue;
      if (toIsoDay(b.tourSnapshot?.startDate) !== iso) continue;
      livePax += getBookingSeatCount(b);
    }

    const baseEnrolled = livePax > 0
      ? livePax
      : (departure?.isStoredReal ? Math.max(0, toNumber(departure.storedEnrolled, 0)) : 0);

    try {
      await col.insertOne({
        _id: key,
        tourId,
        dateIso: iso,
        maxSeats,
        baseEnrolled,
        reservations: [],
        reservedSeats: baseEnrolled,
        updatedAt: now
      });
    } catch (err) {
      if (!err || err.code !== 11000) throw err;
    }
  } else if (existing.maxSeats !== maxSeats) {
    await col.updateOne({ _id: key }, { $set: { maxSeats, updatedAt: now } });
  }

  // 2. Atomic conditional reservation: prunes expired unconfirmed holds AND checks capacity inside one write-locked op
  const token = crypto.randomBytes(12).toString('hex');
  const holdExpiresAt = new Date(now.getTime() + holdTtlMs);
  const activeFilterExpr = {
    $filter: {
      input: { $ifNull: ['$reservations', []] },
      as: 'r',
      cond: {
        $or: [
          { $eq: ['$$r.confirmed', true] },
          { $gt: ['$$r.expiresAt', now] }
        ]
      }
    }
  };

  const updated = await col.findOneAndUpdate(
    {
      _id: key,
      $expr: {
        $lte: [
          {
            $add: [
              { $ifNull: ['$baseEnrolled', 0] },
              {
                $sum: {
                  $map: {
                    input: activeFilterExpr,
                    as: 'active',
                    in: '$$active.seats'
                  }
                }
              },
              seats
            ]
          },
          '$maxSeats'
        ]
      }
    },
    [
      {
        $set: {
          reservations: {
            $concatArrays: [
              activeFilterExpr,
              [
                {
                  token,
                  seats,
                  confirmed: false,
                  expiresAt: holdExpiresAt,
                  createdAt: now
                }
              ]
            ]
          },
          updatedAt: now
        }
      },
      {
        $set: {
          reservedSeats: {
            $add: [
              { $ifNull: ['$baseEnrolled', 0] },
              { $sum: '$reservations.seats' }
            ]
          }
        }
      }
    ],
    { returnDocument: 'after' }
  );

  if (!updated) {
    const snapshot = await col.findOne({ _id: key });
    const activeCount = snapshot
      ? toNumber(snapshot.baseEnrolled, 0) + (snapshot.reservations || [])
        .filter((r) => r.confirmed === true || (r.expiresAt && new Date(r.expiresAt) > now))
        .reduce((acc, r) => acc + toNumber(r.seats, 0), 0)
      : maxSeats;
    return {
      ok: false,
      key,
      token: '',
      seats,
      maxSeats: snapshot?.maxSeats || maxSeats,
      remainingSeats: Math.max(0, (snapshot?.maxSeats || maxSeats) - activeCount)
    };
  }

  return {
    ok: true,
    key,
    token,
    seats,
    maxSeats: updated.maxSeats,
    remainingSeats: Math.max(0, updated.maxSeats - updated.reservedSeats)
  };
}

async function releaseDepartureReservation(db, { key, token }) {
  if (!key || !token) return false;
  const now = new Date();
  const res = await db.collection('DepartureInventory').updateOne(
    { _id: key },
    [
      {
        $set: {
          reservations: {
            $filter: {
              input: { $ifNull: ['$reservations', []] },
              as: 'r',
              cond: { $ne: ['$$r.token', token] }
            }
          },
          updatedAt: now
        }
      },
      {
        $set: {
          reservedSeats: {
            $add: [
              { $ifNull: ['$baseEnrolled', 0] },
              { $sum: '$reservations.seats' }
            ]
          }
        }
      }
    ]
  );
  return res.modifiedCount > 0;
}

async function confirmDepartureReservation(db, booking) {
  const key = booking?.seatReservation?.key;
  const token = booking?.seatReservation?.token;
  if (!key || !token) return false;
  const res = await db.collection('DepartureInventory').updateOne(
    { _id: key, 'reservations.token': token },
    {
      $set: {
        'reservations.$.confirmed': true,
        'reservations.$.expiresAt': null,
        updatedAt: new Date()
      }
    }
  );
  return res.modifiedCount > 0;
}

async function releaseDepartureSeatsForBooking(db, booking) {
  if (!booking || !booking._id || booking.seatReservationReleased) return false;
  const claim = await db.collection('Bookings').updateOne(
    { _id: booking._id, seatReservationReleased: { $ne: true } },
    { $set: { seatReservationReleased: true } }
  );
  if (claim.modifiedCount !== 1) return false;

  if (booking.seatReservation?.key && booking.seatReservation?.token) {
    return releaseDepartureReservation(db, booking.seatReservation);
  }
  const iso = toIsoDay(booking.tourSnapshot?.startDate);
  if (!booking.tourId || !iso) return false;
  const key = `${String(booking.tourId)}::${iso}`;
  const seats = getBookingSeatCount(booking);
  const now = new Date();
  const res = await db.collection('DepartureInventory').updateOne(
    { _id: key },
    [
      {
        $set: {
          baseEnrolled: { $max: [0, { $subtract: [{ $ifNull: ['$baseEnrolled', 0] }, seats] }] },
          updatedAt: now
        }
      },
      {
        $set: {
          reservedSeats: {
            $add: [
              '$baseEnrolled',
              { $sum: { $ifNull: ['$reservations.seats', 0] } }
            ]
          }
        }
      }
    ]
  );
  return res.modifiedCount > 0;
}

async function validatePromoCode(db, rawCode, subtotal, context = {}) {
  const code = String(rawCode || '').trim().toUpperCase();
  if (!code) {
    return { valid: false, code: '', discountAmount: 0, promo: null, message: 'Vui lòng nhập mã giảm giá.' };
  }

  const now = new Date();
  const promo = await db.collection('Promotions').findOne({
    code,
    isActive: true
  });

  if (!promo) {
    return { valid: false, code, discountAmount: 0, promo: null, message: `Mã "${code}" không tồn tại hoặc đã ngừng áp dụng.` };
  }
  if (promo.validFrom && new Date(promo.validFrom) > now) {
    return { valid: false, code, discountAmount: 0, promo: null, message: `Mã "${code}" chưa đến thời gian áp dụng.` };
  }
  if (promo.validTo && new Date(promo.validTo) < now) {
    return { valid: false, code, discountAmount: 0, promo: null, message: `Mã "${code}" đã hết hạn sử dụng.` };
  }

  const minSpend = toNumber(promo.minimumSpend, 0);
  if (subtotal < minSpend) {
    return {
      valid: false,
      code,
      discountAmount: 0,
      promo: null,
      message: `Mã "${code}" yêu cầu đơn tối thiểu ${new Intl.NumberFormat('vi-VN').format(minSpend)} ₫.`
    };
  }
  if (toNumber(promo.usageCount, 0) >= toNumber(promo.usageLimit, 999999)) {
    return { valid: false, code, discountAmount: 0, promo: null, message: `Mã "${code}" đã hết lượt sử dụng.` };
  }

  // Optional Tour-specific restriction (applicableTourIds / applicableTourCodes)
  const tour = context?.tour || null;
  const allowedTourIds = Array.isArray(promo.applicableTourIds)
    ? promo.applicableTourIds.map((id) => String(id || '').trim()).filter(Boolean)
    : [];
  const allowedTourCodes = Array.isArray(promo.applicableTourCodes)
    ? promo.applicableTourCodes.map((c) => String(c || '').trim().toUpperCase()).filter(Boolean)
    : [];
  if (allowedTourIds.length > 0 || allowedTourCodes.length > 0) {
    const curId = tour?._id ? String(tour._id) : '';
    const curCode = String(tour?.code || '').trim().toUpperCase();
    const matchedTour = (curId && allowedTourIds.includes(curId)) || (curCode && allowedTourCodes.includes(curCode));
    if (!matchedTour) {
      return {
        valid: false,
        code,
        discountAmount: 0,
        promo: null,
        message: `Mã "${code}" chỉ áp dụng cho danh sách tour chọn lọc, không áp dụng cho chuyến này.`
      };
    }
  }

  // Optional Destination / Region restriction (applicableDestinations, diacritic-insensitive)
  const allowedDests = Array.isArray(promo.applicableDestinations)
    ? promo.applicableDestinations.map((d) => String(d || '').trim()).filter(Boolean)
    : [];
  if (allowedDests.length > 0 && tour) {
    const tourHay = normalizeSearchText(`${tour.destination?.city || ''} ${tour.destination?.region || ''} ${tour.name || ''}`);
    const matchedDest = allowedDests.some((d) => {
      const needle = normalizeSearchText(d);
      return needle && tourHay.includes(needle);
    });
    if (!matchedDest) {
      return {
        valid: false,
        code,
        discountAmount: 0,
        promo: null,
        message: `Mã "${code}" chỉ áp dụng cho các tuyến điểm: ${allowedDests.join(', ')}.`
      };
    }
  }

  // Optional Minimum Guests restriction (minGuests)
  const minGuests = Math.max(0, parseInt(promo.minGuests, 10) || 0);
  const paxCount = context?.participantsCount !== undefined && context?.participantsCount !== null
    ? Math.max(1, parseInt(context.participantsCount, 10) || 1)
    : null;
  if (minGuests > 0 && paxCount !== null && paxCount < minGuests) {
    return {
      valid: false,
      code,
      discountAmount: 0,
      promo: null,
      message: `Mã "${code}" chỉ áp dụng cho đoàn từ ${minGuests} hành khách trở lên.`
    };
  }

  // Optional Customer-level rules: firstBookingOnly & maxUsesPerUser
  const customerId = context?.customerId ? String(context.customerId).trim() : '';
  const contactEmail = String(context?.contactEmail || '').trim().toLowerCase();
  const identityOr = [];
  if (customerId) identityOr.push({ customerId });
  if (contactEmail) {
    const esc = contactEmail.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    // eslint-disable-next-line security/detect-non-literal-regexp
    identityOr.push({ 'contactInfo.email': new RegExp(`^${esc}$`, 'i') });
  }

  if (promo.firstBookingOnly && identityOr.length > 0) {
    const priorCount = await db.collection('Bookings').countDocuments({
      isDeleted: { $ne: true },
      status: { $nin: ['Cancelled', 'Refunded'] },
      $or: identityOr
    });
    if (priorCount > 0) {
      return {
        valid: false,
        code,
        discountAmount: 0,
        promo: null,
        message: `Mã "${code}" chỉ áp dụng cho đơn đặt tour đầu tiên của khách hàng mới.`
      };
    }
  }

  const maxUsesPerUser = Math.max(0, parseInt(promo.maxUsesPerUser, 10) || 0);
  if (maxUsesPerUser > 0 && identityOr.length > 0) {
    const usedByUser = await db.collection('Bookings').countDocuments({
      isDeleted: { $ne: true },
      status: { $nin: ['Cancelled', 'Refunded'] },
      couponCode: promo.code,
      $or: identityOr
    });
    if (usedByUser >= maxUsesPerUser) {
      return {
        valid: false,
        code,
        discountAmount: 0,
        promo: null,
        message: `Bạn đã sử dụng mã "${code}" đạt giới hạn tối đa ${maxUsesPerUser} lần/khách hàng.`
      };
    }
  }

  const pct = toNumber(promo.discountPercentage, 0);
  const flat = toNumber(promo.discountValue, 0);
  let discountAmount = 0;
  if (pct > 0) {
    discountAmount = Math.round((subtotal * pct) / 100);
    if (flat > 0) discountAmount = Math.min(discountAmount, flat);
  } else if (flat > 0) {
    discountAmount = flat;
  }
  discountAmount = Math.max(0, Math.min(subtotal, discountAmount));

  return {
    valid: discountAmount > 0,
    code: promo.code,
    discountAmount,
    promo,
    message: discountAmount > 0
      ? `Áp dụng thành công mã ${promo.code} — Giảm ${new Intl.NumberFormat('vi-VN').format(discountAmount)} ₫.`
      : 'Mã không có giá trị giảm cho đơn này.'
  };
}

async function claimPromoCodeAtomic(db, promoId) {
  if (!promoId) return false;
  const res = await db.collection('Promotions').updateOne(
    {
      _id: promoId,
      isActive: true,
      $expr: {
        $lt: [
          { $ifNull: ['$usageCount', 0] },
          { $ifNull: ['$usageLimit', 999999] }
        ]
      }
    },
    { $inc: { usageCount: 1 } }
  );
  return res.modifiedCount === 1;
}

module.exports = {
  getBookingSeatCount,
  getTourDepartures,
  getLiveOperationsSummary,
  findNearestGuaranteedDeparture,
  getPrivateSurchargeRate,
  calculateBookingPricing,
  reserveDepartureSeatsAtomic,
  releaseDepartureReservation,
  confirmDepartureReservation,
  releaseDepartureSeatsForBooking,
  validatePromoCode,
  claimPromoCodeAtomic
};
