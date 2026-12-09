import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const app = require('../src/app');
const { getDb, closeDb } = require('../src/config/db');
const { hashIpKey } = require('../src/middlewares/security');
const {
  getPrivateSurchargeRate,
  calculateBookingPricing,
  getTourDepartures
} = require('../src/services/departureService');
const { askGroqAssistant } = require('../src/services/groqAi');

let server;
let baseUrl;

test.before(async () => {
  try {
    const db = await getDb();
    const hashes = [hashIpKey('127.0.0.1'), hashIpKey('::ffff:127.0.0.1'), hashIpKey('::1')];
    await Promise.all([
      db.collection('RateLimitBuckets').deleteMany({ _id: { $regex: new RegExp(`:(?:${hashes.join('|')})$`) } }),
      db.collection('AiQuotaUsage').deleteMany({ _id: { $regex: new RegExp(`:(?:${hashes.join('|')})$`) } })
    ]);
  } catch {}
  server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  baseUrl = `http://127.0.0.1:${server.address().port}`;
});

test.after(async () => {
  if (server) {
    await new Promise((resolve) => server.close(resolve));
  }
  await closeDb();
});

test('Private departure surcharge tiers match travel-operator unit economics', () => {
  assert.equal(getPrivateSurchargeRate(1, 6), 0.35);
  assert.equal(getPrivateSurchargeRate(2, 6), 0.35);
  assert.equal(getPrivateSurchargeRate(3, 6), 0.20);
  assert.equal(getPrivateSurchargeRate(4, 6), 0.20);
  assert.equal(getPrivateSurchargeRate(5, 6), 0.10);
  assert.equal(getPrivateSurchargeRate(6, 6), 0);
  assert.equal(getPrivateSurchargeRate(8, 6), 0);

  const mockTour = {
    name: 'Ninh Bình Di Sản 2N1Đ',
    minGroupSize: 6,
    price: { adult: 2890000, child: 2023000, infant: 578000, singleSupplement: 722000 }
  };

  const shared2 = calculateBookingPricing({ tour: mockTour, adults: 2, joinMode: 'GroupJoin' });
  const guaranteed2 = calculateBookingPricing({ tour: mockTour, adults: 2, joinMode: 'JoinGuaranteed' });
  const private2 = calculateBookingPricing({ tour: mockTour, adults: 2, joinMode: 'PrivateRequest' });
  const private4 = calculateBookingPricing({ tour: mockTour, adults: 4, joinMode: 'PrivateRequest' });
  const private6 = calculateBookingPricing({ tour: mockTour, adults: 6, joinMode: 'PrivateRequest' });

  assert.equal(shared2.privateSurchargePct, 0);
  assert.equal(shared2.privateSurchargeTotal, 0);
  assert.equal(guaranteed2.totalAmount, shared2.totalAmount);

  assert.equal(private2.privateSurchargePct, 35);
  assert.equal(private2.privateSurchargeTotal, Math.round((shared2.adultsTotal * 0.35) / 1000) * 1000);
  assert.equal(private2.totalAmount, shared2.totalAmount + private2.privateSurchargeTotal);
  assert.ok(private2.totalAmount > shared2.totalAmount, 'Private charter for 2 guests must cost more than shared group');

  assert.equal(private4.privateSurchargePct, 20);
  assert.ok(private4.privateSurchargeTotal > 0);

  assert.equal(private6.privateSurchargePct, 0);
  assert.equal(private6.privateSurchargeTotal, 0);
});

test('AI chat browse guard suppresses group-join card on general tour queries and handles custom no-group dates', async () => {
  // 1. General tour browsing -> NO departureDecision, NO bookingDraft
  const browse = await askGroqAssistant({
    message: 'ninh bình có tour nào',
    currentPath: '/',
    budgetExceeded: true
  });
  assert.ok(browse.reply && browse.reply.toLowerCase().includes('ninh bình'), 'Reply should introduce Ninh Binh tour');
  assert.equal(browse.departureDecision, null, 'Pure browse query must NOT trigger group-join card');
  assert.equal(browse.bookingDraft, null, 'Pure browse query must NOT open booking draft');

  // 2. Traveler picks a custom date with NO scheduled group (0 guests) -> economic comparison card
  const customDate = '2027-01-19';
  const customRes = await askGroqAssistant({
    message: `Tôi muốn đi Ninh Bình ngày ${customDate} cho 2 người lớn`,
    currentPath: '/',
    budgetExceeded: true
  });
  assert.ok(customRes.departureDecision, 'Custom no-group date must return interactive decision card');
  assert.equal(customRes.departureDecision.noGroupOnDate, true);
  assert.equal(customRes.departureDecision.needsGroupDecision, true);
  assert.equal(customRes.departureDecision.selectedDate, customDate);
  assert.equal(customRes.departureDecision.selectedDeparture.enrolledCount, 0);
  assert.equal(customRes.departureDecision.privateQuote.surchargePct, 35);
  assert.ok(
    customRes.departureDecision.privateQuote.privateTotal > customRes.departureDecision.privateQuote.sharedTotal,
    'Private quote on no-group date must exceed shared-group quote'
  );
  assert.equal(customRes.bookingDraft, null, 'Must wait for user decision before opening booking form');

  // 3. Traveler explicitly locks Private Charter on that custom date -> bookingDraft carries +35% surcharge
  const lockPrivate = await askGroqAssistant({
    message: `Tôi muốn đặt đoàn riêng ngày ${customDate} cho tour Ninh Bình cho 2 người lớn`,
    currentPath: '/',
    budgetExceeded: true
  });
  assert.ok(lockPrivate.bookingDraft, 'Explicit private decision must open quick booking draft');
  assert.equal(lockPrivate.bookingDraft.startDate, customDate);
  assert.equal(lockPrivate.bookingDraft.joinMode, 'PrivateRequest');
  assert.equal(lockPrivate.bookingDraft.privateSurchargePct, 35);
  assert.ok(lockPrivate.bookingDraft.privateSurchargeTotal > 0);
  assert.ok(lockPrivate.bookingDraft.estimatedSubtotal > lockPrivate.bookingDraft.adultPrice * 2);

  // 4. Family/child pricing question does NOT force private surcharge and does NOT claim children are free
  const famQuote = await askGroqAssistant({
    message: 'tôi định khởi hành vào cuối tháng 12, gia đình tôi gồm tôi và vợ, 2 đứa con nhỏ, giá cả như nào đấy? 2 đứa con nhỏ thì có được free ko',
    history: [
      { role: 'user', content: 'ninh bình có những tour nào' },
      { role: 'assistant', content: browse.reply }
    ],
    currentPath: '/',
    budgetExceeded: true
  });
  assert.ok(famQuote.reply.includes('không miễn phí'), 'Must clarify children are not free');
  assert.ok(!/infant/i.test(famQuote.reply), 'Must never leak English word "infant"');
  assert.equal(famQuote.bookingDraft, null);

  // 5. Company-wide December pooling query does NOT attach a single random tour card
  const allPool = await askGroqAssistant({
    message: 'tháng 12 thì có những đoàn nào đang thiếu người',
    currentPath: '/',
    budgetExceeded: true
  });
  assert.equal(allPool.departureDecision, null, 'Broad all-tours pooling query must not lock onto 1 tour card');
  assert.ok(allPool.reply.includes('16/12/2026') || allPool.reply.includes('17/12/2026'));

  // 6. Short Vietnamese landmark ("tràng an") matches Ninh Binh cleanly & conditional private quote inherits 2 NL + 2 TE (+20%)
  const trangAnPool = await askGroqAssistant({
    message: 'tôi chỉ hỏi tour tràng an vào tháng 12 thì những ngày nào có đoàn thiếu người',
    currentPath: '/',
    budgetExceeded: true
  });
  assert.ok(trangAnPool.departureDecision, 'Specific tour pooling query returns schedule card');
  assert.ok(trangAnPool.departureDecision.tourName.toLowerCase().includes('ninh bình'), 'Must match Ninh Binh via "tràng an"');
  assert.ok(!trangAnPool.reply.includes('2024'), 'Must never hallucinate past year 2024');

  const hypPrivate = await askGroqAssistant({
    message: 'nếu gia đình tôi muốn chốt đi riêng ngày 2027-01-25 thì giá sao',
    history: [
      { role: 'user', content: 'ninh bình có những tour nào' },
      { role: 'user', content: 'gia đình tôi gồm tôi và vợ, 2 đứa con nhỏ' },
      { role: 'user', content: '2 đứa con tôi mới 2 tuổi thôi' }
    ],
    currentPath: '/',
    budgetExceeded: true
  });
  assert.equal(hypPrivate.bookingDraft, null, 'Hypothetical "nếu ... giá sao" must show comparison, not auto-book');
  assert.ok(hypPrivate.departureDecision && hypPrivate.departureDecision.noGroupOnDate === true);
  assert.equal(hypPrivate.departureDecision.privateQuote.adults, 2);
  assert.equal(hypPrivate.departureDecision.privateQuote.children, 2);
  assert.equal(hypPrivate.departureDecision.privateQuote.surchargePct, 20);

  // 7. Rendered public homepage chat widget must NOT contain raw HTML entity &#34; in welcomeText
  const homeRes = await fetch(`${baseUrl}/`);
  assert.equal(homeRes.status, 200);
  const homeHtml = await homeRes.text();
  assert.ok(!homeHtml.includes('hỏi &#34;Tour này'), 'Welcome text must not emit raw &#34; HTML entities');
});

test('End-to-end PrivateRequest booking persists surcharge and displays on booking & payment pages', async () => {
  const db = await getDb();
  const tour = await db.collection('Tours').findOne({ status: { $nin: ['Deleted', 'Hidden', 'Draft'] } });
  assert.ok(tour, 'Expected at least one active tour');

  // Verify booking-create page renders custom date input and private surcharge UI row
  const createRes = await fetch(`${baseUrl}/booking/create/${tour._id}`);
  assert.equal(createRes.status, 200);
  const createHtml = await createRes.text();
  assert.ok(createHtml.includes('row-private-surcharge'), 'booking-create must render private surcharge breakdown row');
  assert.ok(createHtml.includes('type="date"'), 'booking-create must allow picking custom departure date');

  const csrfMatch = createHtml.match(/name="csrf-token"\s+content="([^"]+)"/);
  assert.ok(csrfMatch, 'Missing CSRF meta token');
  const cookieHeader = createRes.headers.getSetCookie().map((c) => c.split(';')[0]).join('; ');

  const departures = await getTourDepartures(tour);
  const expectedPricing = calculateBookingPricing({
    tour,
    departure: null,
    adults: 2,
    children: 0,
    infants: 0,
    singleRooms: 0,
    joinMode: 'PrivateRequest'
  });

  // Create private charter booking via /api/ai/book on a custom no-group date
  const customDate = '2027-01-21';
  const bookRes = await fetch(`${baseUrl}/api/ai/book`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      'x-csrf-token': csrfMatch[1],
      cookie: cookieHeader
    },
    body: JSON.stringify({
      tourId: String(tour._id),
      startDate: customDate,
      joinMode: 'PrivateRequest',
      paymentPlan: 'Full100',
      adults: 2,
      children: 0,
      infants: 0,
      contactName: 'QA Private Pricing',
      contactEmail: 'qa-private@hvtravel.local',
      contactPhone: '0909888777'
    })
  });
  assert.equal(bookRes.status, 201);
  const bookJson = await bookRes.json();
  assert.equal(bookJson.ok, true);
  assert.equal(bookJson.totalAmount, expectedPricing.totalAmount);

  try {
    const saved = await db.collection('Bookings').findOne({ bookingCode: bookJson.bookingCode });
    assert.ok(saved, 'Booking should exist in MongoDB');
    assert.equal(saved.privateSurchargePct, 35);
    assert.equal(saved.privateSurchargeTotal, expectedPricing.privateSurchargeTotal);
    assert.equal(saved.joinMode, 'PrivateRequest');

    // Merge booking access cookie set by POST /api/ai/book (anti-IDOR)
    const payCookies = [...createRes.headers.getSetCookie(), ...bookRes.headers.getSetCookie()]
      .map((c) => c.split(';')[0])
      .join('; ');

    // Verify booking-payment page renders the private surcharge line item
    const payRes = await fetch(`${baseUrl}${bookJson.paymentUrl}`, {
      headers: { cookie: payCookies }
    });
    assert.equal(payRes.status, 200);
    const payHtml = await payRes.text();
    assert.ok(payHtml.includes('Phụ thu khởi hành đoàn riêng (+35%)'), 'Payment page must display private surcharge breakdown');
  } finally {
    await db.collection('Bookings').deleteMany({ 'contactInfo.email': 'qa-private@hvtravel.local' });
  }
});
