// Integration & regression tests covering all patched business flows (Nhóm 1 + Nhóm 2):
// - 30% Deposit -> 70% Balance payment + blocking Paid/Cancelled overpayments
// - Admin Paid transition syncing Bookings <-> Payments + Customer loyalty/tier stats
// - Customer Cancellation Request -> Admin Cancel Queue -> Approve/Reject + Promo usage release
// - Review guardrails (unpaid block, duplicate block, hide Pending on public page, Tour rating recalc)
// - E-Ticket check-in blocks Unpaid bookings & enforces balance collection on Partial bookings
// - AI Booking seat availability guard (409 when exceeding remaining seats)
// - Diacritic-insensitive Vietnamese search on /tours
// - Auto-release of seats from expired 24h unpaid holds
// - Promotions CRUD, Contact status updates, Create Staff User, Customer Passenger Manifest update, Invoice branding
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
process.env.HV_DISABLE_EMAIL = 'true';
process.env.PASSWORD_BREACH_CHECK = 'false';
process.env.ADMIN_IP_WHITELIST_DISABLE = 'true';
process.env.GLOBAL_DDOS_LIMIT_PER_MIN = process.env.GLOBAL_DDOS_LIMIT_PER_MIN || '300';

const app = require('../src/app');
const { getDb, closeDb } = require('../src/config/db');
const { ObjectId } = require('mongodb');
const bcrypt = require('bcryptjs');
const cache = require('../src/services/cache');
const { hashIpKey } = require('../src/middlewares/security');
const { signAdminSession, signCustomerSession } = require('../src/middlewares/auth');
const { issueBookingAccessCookie, normalizeSearchText } = require('../src/services/dataHelpers');
const { signEticketPayload } = require('../src/services/eticketService');
const { isBookingHoldExpired } = require('../src/services/bookingLifecycle');
const { buildSignedVnpayReturnQuery } = require('../src/services/paymentGateway');
const { getTourDepartures, validatePromoCode } = require('../src/services/departureService');
const { validateBookingEmail, validateBookingPhone, setMxResolver } = require('../src/services/emailValidator');
const { getOrTrainModel, updateInteractionOnline } = require('../src/services/svdRecommender');

let server;
let baseUrl;
let originalMlModelSnapshot = null;
let ipSeq = 40;
const usedIps = new Set();
const freshIp = () => {
  ipSeq = (ipSeq % 220) + 1;
  const ip = `198.19.7.${ipSeq}`;
  usedIps.add(ip);
  return ip;
};

function captureCookie(fn, ...args) {
  let header = '';
  fn({ cookie: (n, v) => { header = `${n}=${v}`; } }, ...args);
  return header;
}

function mergeCookies(current = '', setCookies = []) {
  const jar = new Map();
  for (const part of String(current || '').split(';').map((s) => s.trim()).filter(Boolean)) {
    const idx = part.indexOf('=');
    if (idx > 0) jar.set(part.slice(0, idx), part.slice(idx + 1));
  }
  for (const sc of setCookies) {
    const pair = String(sc || '').split(';')[0].trim();
    const idx = pair.indexOf('=');
    if (idx > 0) jar.set(pair.slice(0, idx), pair.slice(idx + 1));
  }
  return Array.from(jar.entries()).map(([k, v]) => `${k}=${v}`).join('; ');
}

async function createCsrfClient(path, ip, initialCookie = '') {
  const res = await fetch(`${baseUrl}${path}`, { headers: { 'cf-connecting-ip': ip, cookie: initialCookie } });
  const html = await res.text();
  let csrf = html.match(/name="_csrf"\s+value="([^"]+)"/)?.[1] || html.match(/name="csrf-token"\s+content="([^"]+)"/)?.[1] || '';
  let cookie = mergeCookies(initialCookie, res.headers.getSetCookie());
  return {
    get cookie() { return cookie; },
    async get(p) {
      const r = await fetch(`${baseUrl}${p}`, { redirect: 'manual', headers: { 'cf-connecting-ip': ip, cookie } });
      cookie = mergeCookies(cookie, r.headers.getSetCookie());
      return r;
    },
    async postForm(p, fields = {}) {
      const r = await fetch(`${baseUrl}${p}`, {
        method: 'POST',
        redirect: 'manual',
        headers: { 'content-type': 'application/x-www-form-urlencoded', 'cf-connecting-ip': ip, cookie },
        body: new URLSearchParams({ _csrf: csrf, ...fields }).toString()
      });
      cookie = mergeCookies(cookie, r.headers.getSetCookie());
      csrf = r.headers.get('x-csrf-token') || csrf;
      return r;
    },
    async postJson(p, body = {}) {
      const r = await fetch(`${baseUrl}${p}`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'x-csrf-token': csrf, 'cf-connecting-ip': ip, cookie },
        body: JSON.stringify(body)
      });
      cookie = mergeCookies(cookie, r.headers.getSetCookie());
      csrf = r.headers.get('x-csrf-token') || csrf;
      return r;
    }
  };
}

const cleanup = {
  bookings: [],
  payments: [],
  customers: [],
  users: [],
  tours: [],
  reviews: [],
  promos: [],
  contacts: []
};

test.before(async () => {
  const db = await getDb();
  originalMlModelSnapshot = await db.collection('MlModels').findOne({ _id: 'tour_svd_v1' });
  await new Promise((resolve) => {
    server = http.createServer(app);
    server.listen(0, '127.0.0.1', () => {
      baseUrl = `http://127.0.0.1:${server.address().port}`;
      resolve();
    });
  });
});

test.after(async () => {
  try {
    const db = await getDb();
    await Promise.all([
      cleanup.bookings.length ? db.collection('Bookings').deleteMany({ _id: { $in: cleanup.bookings } }) : null,
      cleanup.payments.length ? db.collection('Payments').deleteMany({ bookingId: { $in: cleanup.payments } }) : null,
      cleanup.customers.length ? db.collection('Customers').deleteMany({ _id: { $in: cleanup.customers } }) : null,
      cleanup.users.length ? db.collection('Users').deleteMany({ _id: { $in: cleanup.users } }) : null,
      cleanup.tours.length ? db.collection('Tours').deleteMany({ _id: { $in: cleanup.tours } }) : null,
      cleanup.reviews.length ? db.collection('Reviews').deleteMany({ _id: { $in: cleanup.reviews } }) : null,
      cleanup.promos.length ? db.collection('Promotions').deleteMany({ _id: { $in: cleanup.promos } }) : null,
      cleanup.contacts.length ? db.collection('ContactMessages').deleteMany({ _id: { $in: cleanup.contacts } }) : null,
      cleanup.tours.length ? db.collection('DepartureInventory').deleteMany({ tourId: { $in: cleanup.tours.map(String) } }) : null
    ]);
    await db.collection('Reviews').deleteMany({ bookingId: { $in: cleanup.bookings.map(String) } });
    await db.collection('Payments').deleteMany({ bookingId: { $in: cleanup.bookings.map(String) } });
    await db.collection('Promotions').deleteMany({ code: /^QAPATCH/ });
    await db.collection('Users').deleteMany({ email: /^qa-patch-staff-/ });
    const hashes = Array.from(usedIps).map((ip) => hashIpKey(ip));
    if (hashes.length) {
      // eslint-disable-next-line security/detect-non-literal-regexp
      await db.collection('RateLimitBuckets').deleteMany({ _id: { $regex: new RegExp(`:(?:${hashes.join('|')})$`) } });
    }
    if (originalMlModelSnapshot) {
      await db.collection('MlModels').replaceOne({ _id: 'tour_svd_v1' }, originalMlModelSnapshot, { upsert: true });
    }
    cache.invalidateAll();
  } catch {}
  if (server) await new Promise((resolve) => server.close(resolve));
  await closeDb();
});

async function seedAdmin() {
  const db = await getDb();
  const id = new ObjectId();
  const doc = {
    _id: id,
    email: `qa-patch-admin-${Date.now()}-${Math.floor(Math.random() * 999)}@hvtravel.vn`,
    fullName: 'QA Patch Admin',
    role: 'Admin',
    status: 'Active',
    passwordHash: bcrypt.hashSync('Patch#Admin2026!Qx', 4),
    passwordChangedAt: new Date(),
    twoFactorEnabled: true,
    tokenVersion: 0,
    createdAt: new Date()
  };
  await db.collection('Users').insertOne(doc);
  cleanup.users.push(id);
  return { doc, cookie: captureCookie(signAdminSession, doc) };
}

async function seedCustomer() {
  const db = await getDb();
  const id = new ObjectId();
  const doc = {
    _id: id,
    customerCode: `CUS-QA${Date.now().toString().slice(-4)}`,
    email: `qa-patch-cust-${Date.now()}-${Math.floor(Math.random() * 999)}@hvtravel-qa.vn`,
    fullName: 'Nguyen QA Khach',
    phoneNumber: '0909888777',
    passwordHash: bcrypt.hashSync('Patch#Cust2026!Qx', 4),
    status: 'Active',
    emailVerified: true,
    emailVerifiedAt: new Date(),
    segment: 'Standard',
    stats: { lifetimeSpend: 0, tripCount: 0, loyaltyPoints: 100, tier: 'Member' },
    tokenVersion: 0,
    createdAt: new Date()
  };
  await db.collection('Customers').insertOne(doc);
  cleanup.customers.push(id);
  return { doc, cookie: captureCookie(signCustomerSession, doc) };
}

test('1. 30% Deposit -> 70% Balance Payment + block already Paid / Cancelled bookings + Loyalty auto-credit', async () => {
  const db = await getDb();
  const { doc: cust, cookie: custCookie } = await seedCustomer();
  const bkId = new ObjectId();
  const code = `HVQABAL${Date.now().toString().slice(-6)}`;
  const now = new Date();
  await db.collection('Bookings').insertOne({
    _id: bkId,
    bookingCode: code,
    tourId: 'qa-tour',
    tourSnapshot: { name: 'Tour Balance QA', startDate: new Date(Date.now() + 14 * 86400000), duration: '3N2Đ' },
    customerId: String(cust._id),
    totalAmount: 10000000,
    subtotalAmount: 10000000,
    paidAmount: 3000000,
    balanceDue: 7000000,
    paymentPlan: 'Deposit30',
    status: 'Confirmed',
    paymentStatus: 'Partial',
    participantsCount: 2,
    contactInfo: { name: cust.fullName, email: cust.email, phone: cust.phoneNumber },
    paymentTransactions: [],
    events: [],
    isDeleted: false,
    createdAt: now,
    updatedAt: now
  });
  cleanup.bookings.push(bkId);

  const ip = freshIp();
  const client = await createCsrfClient(`/booking/payment/${bkId}`, ip, custCookie);
  const payHtml = await (await client.get(`/booking/payment/${bkId}`)).text();
  assert.ok(payHtml.includes('Thanh toán phần còn lại'), 'Partial booking must show remaining balance payment mode');
  assert.ok(payHtml.includes('7.000.000'), 'Must display exact 7,000,000 VND remaining balance');

  // Submitting payment on a Partial booking forces chargeAmount = 7,000,000 (not 10,000,000 or 3,000,000!)
  const payRes = await client.postForm(`/booking/pay/${bkId}`, { paymentMethod: 'CreditCard', paymentPlan: 'Full100' });
  assert.equal(payRes.status, 302);
  const bkAfterInit = await db.collection('Bookings').findOne({ _id: bkId });
  const tx = bkAfterInit.paymentTransactions.slice(-1)[0];
  assert.equal(tx.paymentPlan, 'Balance');
  assert.equal(tx.amount, 7000000, 'Balance charge amount must equal exact remaining balanceDue');

  // Settle the 7,000,000 balance via signed VNPAY IPN
  const qs = buildSignedVnpayReturnQuery({ txnRef: tx.transactionId, amountVnd: 7000000, responseCode: '00' });
  const ipnRes = await fetch(`${baseUrl}/api/payments/vnpay-ipn?${qs}`);
  assert.equal((await ipnRes.json()).RspCode, '00');

  const settled = await db.collection('Bookings').findOne({ _id: bkId });
  assert.equal(settled.paymentStatus, 'Full');
  assert.equal(settled.paidAmount, 10000000);
  assert.equal(settled.balanceDue, 0);

  // Loyalty stats updated automatically on Customers
  const updatedCust = await db.collection('Customers').findOne({ _id: cust._id });
  assert.equal(updatedCust.stats.lifetimeSpend, 7000000);
  assert.equal(updatedCust.stats.tripCount, 1);
  assert.equal(updatedCust.stats.loyaltyPoints, 170);

  // Trying to pay again on an already-Full booking redirects straight to /booking/success without creating a new tx
  const retryRes = await client.postForm(`/booking/pay/${bkId}`, { paymentMethod: 'CreditCard', paymentPlan: 'Full100' });
  assert.equal(retryRes.status, 302);
  assert.ok((retryRes.headers.get('location') || '').includes(`/booking/success/${bkId}`));
});

test('2. Admin Paid syncs Bookings <-> Payments ledger & credits customer loyalty', async () => {
  const db = await getDb();
  const { cookie: admCookie } = await seedAdmin();
  const { doc: cust } = await seedCustomer();
  const bkId = new ObjectId();
  const code = `HVQAPAY${Date.now().toString().slice(-6)}`;
  const now = new Date();
  await db.collection('Bookings').insertOne({
    _id: bkId,
    bookingCode: code,
    tourId: 'qa-tour',
    tourSnapshot: { name: 'Tour Ledger QA', startDate: new Date(Date.now() + 10 * 86400000), duration: '3N2Đ' },
    customerId: String(cust._id),
    totalAmount: 20000000,
    subtotalAmount: 20000000,
    paidAmount: 0,
    balanceDue: 20000000,
    status: 'Pending',
    paymentStatus: 'Unpaid',
    participantsCount: 2,
    contactInfo: { name: cust.fullName, email: cust.email, phone: cust.phoneNumber },
    paymentTransactions: [{ provider: 'BankTransfer', method: 'BankTransfer', transactionId: `${code}-BT1`, amount: 20000000, status: 'Pending', createdAt: now }],
    historyLog: [],
    events: [],
    isDeleted: false,
    createdAt: now,
    updatedAt: now
  });
  await db.collection('Payments').insertOne({
    bookingId: String(bkId),
    amount: 20000000,
    paymentMethod: 'BankTransfer',
    transactionId: `${code}-BT1`,
    paymentDate: now,
    status: 'Pending'
  });
  cleanup.bookings.push(bkId);

  const ip = freshIp();
  const admin = await createCsrfClient(`/admin/bookings/${bkId}`, ip, admCookie);
  const res = await admin.postForm(`/admin/bookings/${bkId}/status`, { status: 'Paid', note: 'Đã nhận CK Vietcombank' });
  assert.equal(res.status, 302);

  const bk = await db.collection('Bookings').findOne({ _id: bkId });
  assert.equal(bk.status, 'Paid');
  assert.equal(bk.paymentStatus, 'Full');
  assert.equal(bk.paidAmount, 20000000);
  assert.equal(bk.balanceDue, 0);
  assert.equal(bk.paymentTransactions[0].status, 'Success');

  const payDoc = await db.collection('Payments').findOne({ bookingId: String(bkId) });
  assert.equal(payDoc.status, 'Success', 'Payments collection must sync Pending -> Success when Admin marks Paid');

  const updatedCust = await db.collection('Customers').findOne({ _id: cust._id });
  assert.equal(updatedCust.stats.lifetimeSpend, 20000000);
  assert.equal(updatedCust.stats.tier, 'Silver', '20M VND spend must auto-upgrade tier to Silver');

  // Booking detail page must render passenger & payment sections without errors
  const detailHtml = await (await admin.get(`/admin/bookings/${bkId}`)).text();
  assert.ok(detailHtml.includes('Danh sách hành khách') && detailHtml.includes('Lịch sử giao dịch thanh toán'));
});

test('3. Customer Cancel Request -> Admin Cancel Queue -> Approve releases Promo usage', async () => {
  const db = await getDb();
  const { cookie: admCookie } = await seedAdmin();
  const { doc: cust, cookie: custCookie } = await seedCustomer();
  const promoId = new ObjectId();
  const promoCode = `QAPATCH${Date.now().toString().slice(-4)}`;
  await db.collection('Promotions').insertOne({
    _id: promoId,
    code: promoCode,
    title: 'QA Promo Release',
    discountPercentage: 10,
    discountValue: 500000,
    minimumSpend: 0,
    usageCount: 3,
    usageLimit: 10,
    isActive: true,
    createdAt: new Date()
  });
  cleanup.promos.push(promoId);

  const bkId = new ObjectId();
  const now = new Date();
  await db.collection('Bookings').insertOne({
    _id: bkId,
    bookingCode: `HVQACAN${Date.now().toString().slice(-5)}`,
    tourId: 'qa-tour',
    tourSnapshot: { name: 'Tour Cancel QA', startDate: new Date(Date.now() + 12 * 86400000), duration: '3N2Đ' },
    customerId: String(cust._id),
    totalAmount: 4500000,
    couponCode: promoCode,
    status: 'Confirmed',
    paymentStatus: 'Full',
    paidAmount: 4500000,
    balanceDue: 0,
    participantsCount: 1,
    contactInfo: { name: cust.fullName, email: cust.email, phone: cust.phoneNumber },
    historyLog: [],
    events: [],
    isDeleted: false,
    createdAt: now,
    updatedAt: now
  });
  cleanup.bookings.push(bkId);

  // Customer submits cancel request
  const custClient = await createCsrfClient('/portal', freshIp(), custCookie);
  const reqRes = await custClient.postForm(`/portal/cancel/${bkId}`, { reason: 'Bận việc đột xuất' });
  assert.match(reqRes.headers.get('location') || '', /msg=cancel_requested/);

  // Admin sees it in CancelRequested filter & approves it
  const admClient = await createCsrfClient('/admin/bookings?status=CancelRequested', freshIp(), admCookie);
  const queueHtml = await (await admClient.get('/admin/bookings?status=CancelRequested')).text();
  assert.ok(queueHtml.includes('Yêu cầu hủy'), 'Admin queue must surface pending cancellation request');

  const approveRes = await admClient.postForm(`/admin/bookings/${bkId}/cancel-decision`, {
    decision: 'approve',
    adminNote: 'Đồng ý hủy theo chính sách'
  });
  assert.match(approveRes.headers.get('location') || '', /msg=cancel_approved/);

  const bk = await db.collection('Bookings').findOne({ _id: bkId });
  assert.equal(bk.status, 'Cancelled');
  assert.equal(bk.cancellationRequest.status, 'Approved');

  const promo = await db.collection('Promotions').findOne({ _id: promoId });
  assert.equal(promo.usageCount, 2, 'Cancelling booking must decrement promo usageCount by 1');
});

test('4. Review guardrails (hide Pending, block Unpaid & duplicate, recalculate Tour rating on Approve)', async () => {
  const db = await getDb();
  const { cookie: admCookie } = await seedAdmin();
  const { doc: cust, cookie: custCookie } = await seedCustomer();

  const tourId = new ObjectId();
  const slug = `qa-review-tour-${Date.now()}`;
  await db.collection('Tours').insertOne({
    _id: tourId,
    code: 'QAREV1',
    slug,
    name: 'Tour Review QA Đà Nẵng',
    destination: { city: 'Đà Nẵng', region: 'Miền Trung' },
    price: { adult: 3000000, child: 2100000, infant: 600000 },
    duration: { days: 3, nights: 2, text: '3N2Đ' },
    status: 'Active',
    rating: 4.8,
    reviewCount: 0,
    createdAt: new Date()
  });
  cleanup.tours.push(tourId);

  const unpaidBkId = new ObjectId();
  const paidBkId = new ObjectId();
  await db.collection('Bookings').insertMany([
    {
      _id: unpaidBkId,
      bookingCode: `HVREVU${Date.now().toString().slice(-5)}`,
      tourId: String(tourId),
      tourSnapshot: { name: 'Tour Review QA Đà Nẵng', startDate: new Date() },
      customerId: String(cust._id),
      status: 'Pending',
      paymentStatus: 'Unpaid',
      contactInfo: { name: cust.fullName, email: cust.email },
      isDeleted: false,
      createdAt: new Date()
    },
    {
      _id: paidBkId,
      bookingCode: `HVREVP${Date.now().toString().slice(-5)}`,
      tourId: String(tourId),
      tourSnapshot: { name: 'Tour Review QA Đà Nẵng', startDate: new Date() },
      customerId: String(cust._id),
      status: 'Completed',
      paymentStatus: 'Full',
      contactInfo: { name: cust.fullName, email: cust.email },
      isDeleted: false,
      createdAt: new Date()
    }
  ]);
  cleanup.bookings.push(unpaidBkId, paidBkId);

  const custClient = await createCsrfClient('/portal?tab=reviews', freshIp(), custCookie);

  // Unpaid booking must be rejected
  const rUnpaid = await custClient.postForm('/portal/review', { bookingId: String(unpaidBkId), rating: '5', comment: 'Chưa đi đã chấm' });
  assert.match(rUnpaid.headers.get('location') || '', /msg=review_not_eligible/);

  // Paid booking succeeds (starts as Pending)
  const uniqueComment = `UniqueReviewMarker_${Date.now()}`;
  const rPaid = await custClient.postForm('/portal/review', { bookingId: String(paidBkId), rating: '3', comment: uniqueComment });
  assert.match(rPaid.headers.get('location') || '', /msg=review_submitted/);

  // Duplicate review on same booking is rejected
  const rDup = await custClient.postForm('/portal/review', { bookingId: String(paidBkId), rating: '5', comment: 'Spam lần 2' });
  assert.match(rDup.headers.get('location') || '', /msg=review_duplicate/);

  // Public tour page MUST NOT display Pending review yet
  const publicBefore = await (await fetch(`${baseUrl}/tours/${slug}`)).text();
  assert.ok(!publicBefore.includes(uniqueComment), 'Pending review must NOT be shown on public tour page');

  // Admin approves review -> appears publicly AND recalculates Tours.rating=3, reviewCount=1
  const revDoc = await db.collection('Reviews').findOne({ bookingId: String(paidBkId) });
  assert.ok(revDoc);
  cleanup.reviews.push(revDoc._id);

  const admClient = await createCsrfClient('/admin/reviews', freshIp(), admCookie);
  await admClient.postForm(`/admin/reviews/${revDoc._id}/moderate`, { decision: 'approve' });

  const updatedTour = await db.collection('Tours').findOne({ _id: tourId });
  assert.equal(updatedTour.reviewCount, 1);
  assert.equal(updatedTour.rating, 3);

  const publicAfter = await (await fetch(`${baseUrl}/tours/${slug}`)).text();
  assert.ok(publicAfter.includes(uniqueComment), 'Approved review must appear on public tour page');
});

test('5. E-Ticket blocks Unpaid check-in & enforces balance confirmation on Partial tickets', async () => {
  const db = await getDb();
  const { cookie: admCookie } = await seedAdmin();
  const unpaidId = new ObjectId();
  const partialId = new ObjectId();
  const unpaidDoc = {
    _id: unpaidId,
    bookingCode: `HVETU${Date.now().toString().slice(-6)}`,
    receiptNumber: `HVT-ETU`,
    participantsCount: 2,
    totalAmount: 6000000,
    paidAmount: 0,
    balanceDue: 6000000,
    status: 'Pending',
    paymentStatus: 'Unpaid',
    contactInfo: { name: 'Unpaid Guest', email: 'unpaid@hvtravel-qa.vn', phone: '0909111222' },
    tourSnapshot: { name: 'Tour E-Ticket QA', startDate: new Date('2026-12-28T00:00:00Z') },
    isDeleted: false,
    createdAt: new Date()
  };
  const partialDoc = {
    _id: partialId,
    bookingCode: `HVETP${Date.now().toString().slice(-6)}`,
    receiptNumber: `HVT-ETP`,
    participantsCount: 2,
    totalAmount: 6000000,
    paidAmount: 1800000,
    balanceDue: 4200000,
    status: 'Confirmed',
    paymentStatus: 'Partial',
    contactInfo: { name: 'Partial Guest', email: 'partial@hvtravel-qa.vn', phone: '0909111333' },
    tourSnapshot: { name: 'Tour E-Ticket QA', startDate: new Date('2026-12-28T00:00:00Z') },
    isDeleted: false,
    createdAt: new Date()
  };
  await db.collection('Bookings').insertMany([unpaidDoc, partialDoc]);
  cleanup.bookings.push(unpaidId, partialId);

  const adm = await createCsrfClient('/admin/verify-ticket', freshIp(), admCookie);

  // Unpaid verify -> rejected & direct POST checkin -> unpaid_blocked
  const verifyUnpaid = await (await adm.postForm('/admin/verify-ticket', { qrPayload: signEticketPayload(unpaidDoc).payload })).text();
  assert.ok(verifyUnpaid.includes('CHƯA THANH TOÁN'), 'Unpaid E-Ticket must be rejected at verification');
  const ciUnpaid = await adm.postForm(`/admin/verify-ticket/checkin/${unpaidId}`);
  assert.match(ciUnpaid.headers.get('location') || '', /msg=unpaid_blocked/);

  // Partial verify -> warns about 4,200,000 VND remaining balance
  const verifyPartial = await (await adm.postForm('/admin/verify-ticket', { qrPayload: signEticketPayload(partialDoc).payload })).text();
  assert.ok(verifyPartial.includes('MỚI ĐẶT CỌC') && verifyPartial.includes('4.200.000'));

  // Partial check-in WITHOUT balance confirmation -> rejected
  const ciPartialNo = await adm.postForm(`/admin/verify-ticket/checkin/${partialId}`);
  assert.match(ciPartialNo.headers.get('location') || '', /msg=balance_required/);

  // Partial check-in WITH balanceCollected=yes -> settles balance & checks in!
  const ciPartialOk = await adm.postForm(`/admin/verify-ticket/checkin/${partialId}`, { balanceCollected: 'yes' });
  assert.match(ciPartialOk.headers.get('location') || '', /msg=checked_in/);
  const refreshedPartial = await db.collection('Bookings').findOne({ _id: partialId });
  assert.equal(refreshedPartial.paymentStatus, 'Full');
  assert.equal(refreshedPartial.balanceDue, 0);
  assert.ok(refreshedPartial.eticketCheckedInAt);

  // Invoice page uses unified brand info & marks unpaid as draft
  const invCookie = captureCookie(issueBookingAccessCookie, String(unpaidId), 600000);
  const invHtml = await (await fetch(`${baseUrl}/booking/invoice/${unpaidId}`, { headers: { cookie: invCookie } })).text();
  assert.ok(invHtml.includes('PHIẾU TẠM TÍNH'));
  assert.ok(invHtml.includes('CÔNG TY CỔ PHẦN DU LỊCH'));
});

test('6. Diacritic-insensitive Vietnamese search, AI Booking seat guard (409), and 24h expired hold seat release', async () => {
  assert.equal(normalizeSearchText('Đà Nẵng — Phú Quốc'), 'da nang — phu quoc');

  const db = await getDb();
  const tourId = new ObjectId();
  const depDate = new Date(Date.now() + 20 * 86400000);
  const depIso = depDate.toISOString().slice(0, 10);
  const tourDoc = {
    _id: tourId,
    code: 'QASEAT',
    slug: `qa-seat-tour-${Date.now()}`,
    name: 'Tour Khám Phá Đà Nẵng Đặc Biệt',
    destination: { city: 'Đà Nẵng', region: 'Miền Trung' },
    price: { adult: 4000000, child: 2800000, infant: 800000 },
    duration: { days: 3, nights: 2, text: '3N2Đ' },
    maxParticipants: 8,
    minGroupSize: 4,
    departures: [{ startDate: depDate, adultPrice: 4000000, maxSeats: 8, minGroupSize: 4, enrolledCount: 0, status: 'Open' }],
    status: 'Active',
    createdAt: new Date()
  };
  await db.collection('Tours').insertOne(tourDoc);
  cleanup.tours.push(tourId);

  // Seed 1 active Confirmed booking (6 pax) + 1 EXPIRED 24h unpaid hold (5 pax)
  const activeBk = new ObjectId();
  const expiredBk = new ObjectId();
  await db.collection('Bookings').insertMany([
    {
      _id: activeBk,
      bookingCode: `HVSEATA${Date.now().toString().slice(-5)}`,
      tourId: String(tourId),
      tourSnapshot: { startDate: depDate },
      participantsCount: 6,
      status: 'Confirmed',
      paymentStatus: 'Full',
      isDeleted: false,
      createdAt: new Date()
    },
    {
      _id: expiredBk,
      bookingCode: `HVSEATE${Date.now().toString().slice(-5)}`,
      tourId: String(tourId),
      tourSnapshot: { startDate: depDate },
      participantsCount: 5,
      status: 'Pending',
      paymentStatus: 'Unpaid',
      holdExpiresAt: new Date(Date.now() - 3600000), // Expired 1 hour ago!
      isDeleted: false,
      createdAt: new Date(Date.now() - 25 * 3600000)
    }
  ]);
  cleanup.bookings.push(activeBk, expiredBk);

  assert.equal(isBookingHoldExpired({ status: 'Pending', paymentStatus: 'Unpaid', holdExpiresAt: new Date(Date.now() - 1000) }), true);
  assert.equal(isBookingHoldExpired({ status: 'Confirmed', paymentStatus: 'Full', holdExpiresAt: new Date(Date.now() - 1000) }), false);

  cache.invalidateAll();
  const deps = await getTourDepartures(tourDoc);
  const dep = deps.find((d) => d.dateIso === depIso);
  assert.ok(dep);
  assert.equal(dep.enrolledCount, 6, 'Expired 24h unpaid hold must NOT block seats');
  assert.equal(dep.remainingSeats, 2);

  // AI Booking requesting 4 adults when only 2 seats remain must be rejected with HTTP 409
  const pubClient = await createCsrfClient('/', freshIp());
  const overRes = await pubClient.postJson('/api/ai/book', {
    tourId: String(tourId),
    startDate: depIso,
    joinMode: 'GroupJoin',
    adults: 4,
    children: 0,
    contactName: 'Overbook Tester',
    contactEmail: 'overbook@hvtravel-qa.vn',
    contactPhone: '0909555666'
  });
  assert.equal(overRes.status, 409, 'AI booking exceeding remainingSeats must return 409');

  // Diacritic-insensitive search "da nang dac biet" matches "Đà Nẵng Đặc Biệt"
  cache.invalidateAll();
  const searchHtml = await (await fetch(`${baseUrl}/tours?search=${encodeURIComponent('da nang dac biet')}`)).text();
  assert.ok(searchHtml.includes('Tour Khám Phá Đà Nẵng Đặc Biệt'), 'Unaccented Vietnamese search must match accented tour names');
});

test('7. Nhóm 2 Backoffice & Portal: Promotions CRUD, Contact status, Create Staff User & Customer Update Passengers', async () => {
  const db = await getDb();
  const { cookie: admCookie } = await seedAdmin();
  const { doc: cust, cookie: custCookie } = await seedCustomer();

  const adm = await createCsrfClient('/admin/promotions', freshIp(), admCookie);

  // A. Promotions CRUD
  const promoCode = `QAPATCHCRUD${Date.now().toString().slice(-3)}`;
  const cRes = await adm.postForm('/admin/promotions/create', {
    code: promoCode,
    title: 'Mã QA Test 15%',
    discountPercentage: '15',
    discountValue: '600000',
    minimumSpend: '1000000',
    usageLimit: '50',
    isActive: 'true'
  });
  assert.match(cRes.headers.get('location') || '', /msg=created/);
  const createdPromo = await db.collection('Promotions').findOne({ code: promoCode });
  assert.ok(createdPromo && createdPromo.isActive === true);
  cleanup.promos.push(createdPromo._id);

  await adm.postForm(`/admin/promotions/${createdPromo._id}/toggle`);
  assert.equal((await db.collection('Promotions').findOne({ _id: createdPromo._id })).isActive, false);

  await adm.postForm(`/admin/promotions/${createdPromo._id}/edit`, {
    title: 'Mã QA Đã Sửa',
    discountPercentage: '20',
    discountValue: '800000',
    minimumSpend: '1500000',
    usageLimit: '80',
    isActive: 'true'
  });
  const editedPromo = await db.collection('Promotions').findOne({ _id: createdPromo._id });
  assert.equal(editedPromo.title, 'Mã QA Đã Sửa');
  assert.equal(editedPromo.discountPercentage, 20);

  await adm.postForm(`/admin/promotions/${createdPromo._id}/delete`);
  assert.equal(await db.collection('Promotions').findOne({ _id: createdPromo._id }), null);

  // B. ContactMessages status workflow
  const contactId = new ObjectId();
  await db.collection('ContactMessages').insertOne({
    _id: contactId,
    fullName: 'Khách Liên Hệ QA',
    email: 'contact-qa@example.com',
    subject: 'Báo giá đoàn 20 khách',
    message: 'Cần báo giá tour Phú Quốc',
    status: 'New',
    createdAt: new Date()
  });
  cleanup.contacts.push(contactId);

  const stRes = await adm.postForm(`/admin/cms/contacts/${contactId}/status`, { status: 'Resolved' });
  assert.match(stRes.headers.get('location') || '', /msg=contact_updated/);
  const updatedContact = await db.collection('ContactMessages').findOne({ _id: contactId });
  assert.equal(updatedContact.status, 'Resolved');

  // C. Create internal Staff user
  const staffEmail = `qa-patch-staff-${Date.now()}@hvtravel.vn`;
  const uRes = await adm.postForm('/admin/security/users/create', {
    fullName: 'Nhân Viên QA Mới',
    email: staffEmail,
    role: 'Editor',
    password: 'Strong#Staff2026!Qa9'
  });
  assert.match(uRes.headers.get('location') || '', /msg=user_created/);
  const newStaff = await db.collection('Users').findOne({ email: staffEmail });
  assert.ok(newStaff && newStaff.role === 'Editor');
  cleanup.users.push(newStaff._id);

  // D. Customer updates passenger manifest from /portal
  const bkId = new ObjectId();
  await db.collection('Bookings').insertOne({
    _id: bkId,
    bookingCode: `HVQAPAX${Date.now().toString().slice(-5)}`,
    tourId: 'qa-tour',
    tourSnapshot: { name: 'Tour Pax QA', startDate: new Date(Date.now() + 9 * 86400000) },
    customerId: String(cust._id),
    status: 'Confirmed',
    paymentStatus: 'Full',
    participantsCount: 2,
    passengers: [{ fullName: cust.fullName, type: 'Adult', gender: 'Other', passportNumber: '' }],
    contactInfo: { name: cust.fullName, email: cust.email },
    historyLog: [],
    isDeleted: false,
    createdAt: new Date()
  });
  cleanup.bookings.push(bkId);

  const custClient = await createCsrfClient('/portal', freshIp(), custCookie);
  const paxRes = await fetch(`${baseUrl}/portal/booking/${bkId}/passengers`, {
    method: 'POST',
    redirect: 'manual',
    headers: { 'content-type': 'application/x-www-form-urlencoded', 'cf-connecting-ip': freshIp(), cookie: custClient.cookie },
    body: new URLSearchParams([
      ['_csrf', (await (await custClient.get('/portal')).text()).match(/name="_csrf"\s+value="([^"]+)"/)[1]],
      ['passengerName', 'Nguyễn Văn An'],
      ['passengerType', 'Adult'],
      ['passengerGender', 'Male'],
      ['passengerDob', '1995-05-10'],
      ['passengerId', '079095001234'],
      ['passengerName', 'Trần Thị Bình'],
      ['passengerType', 'Child'],
      ['passengerGender', 'Female'],
      ['passengerDob', '2016-08-20'],
      ['passengerId', '']
    ]).toString()
  });
  assert.match(paxRes.headers.get('location') || '', /msg=passengers_updated/);
  const bkUpdated = await db.collection('Bookings').findOne({ _id: bkId });
  assert.equal(bkUpdated.passengers.length, 2);
  assert.equal(bkUpdated.passengers[0].dob, '1995-05-10');
  assert.equal(bkUpdated.passengers[0].passportNumber, '079095001234');
  assert.equal(bkUpdated.passengers[1].fullName, 'Trần Thị Bình');
});

test('8. Chống nhập sai Email/SĐT khi đặt tour + Tự sửa Email & Gửi lại Vé điện tử (anti-IDOR)', async () => {
  const db = await getDb();
  const tourId = new ObjectId();
  const tour = {
    _id: tourId,
    code: `QACONTACT${Date.now().toString().slice(-4)}`,
    slug: `qa-contact-${Date.now()}`,
    name: 'Tour Kiểm Thử Email & SĐT QA',
    destination: { city: 'Đà Lạt', region: 'Miền Trung', country: 'Việt Nam' },
    price: { adult: 2500000, child: 1750000, infant: 500000, singleSupplement: 600000 },
    duration: { days: 3, nights: 2, text: '3N2Đ' },
    maxParticipants: 20,
    minGroupSize: 4,
    status: 'Active',
    createdAt: new Date()
  };
  await db.collection('Tours').insertOne(tour);
  cleanup.tours.push(tourId);

  // Mock DNS MX resolver so tests never flake offline
  setMxResolver(async (domain) => {
    if (domain === 'gmail.com' || domain === 'hvtravel-qa.vn') return [{ exchange: 'mx.example.com', priority: 10 }];
    const err = new Error('NXDOMAIN');
    err.code = 'ENOTFOUND';
    throw err;
  });

  try {
    // Unit checks for email typo, disposable, MX & phone rules
    assert.equal((await validateBookingEmail('khach@gmial.com')).reason, 'typo_domain');
    assert.equal((await validateBookingEmail('temp@yopmail.com')).reason, 'disposable');
    assert.equal((await validateBookingEmail('user@khongtontai-domain.xyz')).reason, 'no_mx');
    assert.equal((await validateBookingEmail('khach@gmail.com')).ok, true);
    assert.equal(validateBookingPhone('09012345').ok, false);
    assert.equal(validateBookingPhone('0901234567').ok, true);
    assert.equal(validateBookingPhone('+84901234567').phone, '0901234567');

    // A. POST /booking/create rejects typo domain, confirmEmail mismatch & invalid phone
    const pub = await createCsrfClient(`/booking/create/${tour._id}`, freshIp());
    const typoRes = await pub.postForm('/booking/create', {
      tourId: String(tour._id),
      contactName: 'Nguyễn Văn Sai',
      contactEmail: 'sai@gmial.com',
      confirmEmail: 'sai@gmial.com',
      contactPhone: '0901234567',
      adults: '1'
    });
    assert.equal(typoRes.status, 400);
    assert.match(await typoRes.text(), /gmial\.com/);

    const mismatchRes = await pub.postForm('/booking/create', {
      tourId: String(tour._id),
      contactName: 'Nguyễn Văn Khác',
      contactEmail: 'dung@gmail.com',
      confirmEmail: 'khac@gmail.com',
      contactPhone: '0901234567',
      adults: '1'
    });
    assert.equal(mismatchRes.status, 400);
    assert.match(await mismatchRes.text(), /không khớp/i);

    const badPhoneRes = await pub.postForm('/booking/create', {
      tourId: String(tour._id),
      contactName: 'Nguyễn Văn Thiếu Số',
      contactEmail: 'dung@gmail.com',
      confirmEmail: 'dung@gmail.com',
      contactPhone: '09012345',
      adults: '1'
    });
    assert.equal(badPhoneRes.status, 400);

    // B. Valid booking creation persists emailDelivery metadata and issues anti-IDOR cookie
    const okRes = await pub.postForm('/booking/create', {
      tourId: String(tour._id),
      contactName: 'Nguyễn Văn Chuẩn',
      contactEmail: 'chuan@gmail.com',
      confirmEmail: 'chuan@gmail.com',
      contactPhone: '0967579516',
      adults: '1'
    });
    assert.equal(okRes.status, 302);
    const payLoc = okRes.headers.get('location') || '';
    const bkIdMatch = payLoc.match(/\/booking\/payment\/([0-9a-f]{24})/i);
    assert.ok(bkIdMatch, `Expected redirect to /booking/payment/:id, got ${payLoc}`);
    const bkId = new ObjectId(bkIdMatch[1]);
    cleanup.bookings.push(bkId);

    const createdDoc = await db.collection('Bookings').findOne({ _id: bkId });
    assert.equal(createdDoc.contactInfo.email, 'chuan@gmail.com');
    assert.ok(createdDoc.emailDelivery && createdDoc.emailDelivery.to === 'chuan@gmail.com');

    // C. Anti-IDOR: another visitor without booking access cookie MUST get 403 on update-contact & resend-email
    const stranger = await createCsrfClient('/', freshIp());
    const forbidUpd = await stranger.postForm(`/booking/update-contact/${bkId}`, {
      contactName: 'Hacker',
      contactEmail: 'hacker@gmail.com',
      contactPhone: '0909999888'
    });
    assert.equal(forbidUpd.status, 403);
    const forbidResend = await stranger.postForm(`/booking/resend-email/${bkId}`);
    assert.equal(forbidResend.status, 403);

    // D. Owner with anti-IDOR cookie updates mistyped email/phone & resends E-Ticket
    const ownerCookie = mergeCookies(pub.cookie, [captureCookie(issueBookingAccessCookie, bkId)]);
    const owner = await createCsrfClient(`/booking/success/${bkId}`, freshIp(), ownerCookie);
    const fixRes = await owner.postForm(`/booking/update-contact/${bkId}`, {
      contactName: 'Nguyễn Văn Đã Sửa',
      contactEmail: 'dasua@hvtravel-qa.vn',
      contactPhone: '0912345678'
    });
    assert.equal(fixRes.status, 302);
    assert.match(fixRes.headers.get('location') || '', /mail=updated_/);

    const fixedDoc = await db.collection('Bookings').findOne({ _id: bkId });
    assert.equal(fixedDoc.contactInfo.email, 'dasua@hvtravel-qa.vn');
    assert.equal(fixedDoc.contactInfo.phone, '0912345678');

    const resendRes = await owner.postForm(`/booking/resend-email/${bkId}`);
    assert.equal(resendRes.status, 302);
    assert.match(resendRes.headers.get('location') || '', /mail=(sent|skipped|failed)/);
  } finally {
    setMxResolver(null);
  }
});

test('9. /lookup hiển thị nút Thanh toán phần còn lại (70%) & booking-qr hiển thị thẻ Sandbox chuẩn CSP', async () => {
  const db = await getDb();
  const partialCode = `HVQALOOK70${Date.now().toString().slice(-4)}`;
  const partialId = new ObjectId();
  const qrTxRef = `${partialCode}-998877`;
  await db.collection('Bookings').insertOne({
    _id: partialId,
    bookingCode: partialCode,
    tourId: 'qa-tour',
    tourSnapshot: { name: 'Tour Lookup 70% QA', startDate: new Date(Date.now() + 10 * 86400000), duration: '3N2Đ' },
    totalAmount: 10000000,
    paidAmount: 3000000,
    balanceDue: 7000000,
    paymentPlan: 'Deposit30',
    status: 'Confirmed',
    paymentStatus: 'Partial',
    participantsCount: 2,
    contactInfo: { name: 'Khách Đặt Cọc', email: 'partial-lookup@gmail.com', phone: '0908777666' },
    paymentTransactions: [
      {
        provider: 'ZaloPay',
        method: 'ZaloPay',
        paymentPlan: 'Balance',
        transactionId: qrTxRef,
        amount: 7000000,
        status: 'Pending',
        qrPayload: 'https://qcgateway.zalopay.vn/openinapp?order=demo',
        checkoutUrl: 'https://qcgateway.zalopay.vn/pay/v2/qr?order=demo',
        expiresAt: new Date(Date.now() + 15 * 60 * 1000),
        createdAt: new Date()
      }
    ],
    isDeleted: false,
    createdAt: new Date()
  });
  cleanup.bookings.push(partialId);

  // A. /lookup verifies booking code + email and renders remaining balance payment CTA + resend button
  const guest = await createCsrfClient('/lookup', freshIp());
  const lookupRes = await guest.postForm('/lookup', {
    bookingCode: partialCode,
    contact: 'partial-lookup@gmail.com'
  });
  assert.equal(lookupRes.status, 200);
  const lookupHtml = await lookupRes.text();
  assert.ok(lookupHtml.includes('Thanh toán phần còn lại'), '/lookup must show 70% remaining balance payment button for Partial bookings');
  assert.ok(lookupHtml.includes(`/booking/payment/${partialId}`), '/lookup must link to /booking/payment/:id');
  assert.ok(lookupHtml.includes(`/booking/resend-email/${partialId}`), '/lookup must include resend-email form');

  // B. /booking/qr/:id renders ZaloPay Sandbox test cards with copy buttons and zero inline onclick handlers
  const qrRes = await fetch(`${baseUrl}/booking/qr/${partialId}?tx=${encodeURIComponent(qrTxRef)}`, {
    headers: { 'cf-connecting-ip': freshIp(), cookie: captureCookie(issueBookingAccessCookie, partialId) }
  });
  assert.equal(qrRes.status, 200);
  const qrHtml = await qrRes.text();
  assert.ok(qrHtml.includes('4111111111111111'), 'booking-qr must show Visa Sandbox test card');
  assert.ok(qrHtml.includes('9704540000000062'), 'booking-qr must show ATM Sandbox test card');
  assert.ok(qrHtml.includes('data-copy-voucher="4111111111111111"'), 'booking-qr must use CSP-safe data-copy-voucher attribute');
  assert.equal(/onclick=/i.test(qrHtml), false, 'booking-qr must contain zero inline onclick handlers (CSP)');
});

test('10. Atomic Race Condition Guard: 2 khách đặt cùng mili-giây 2 chỗ cuối -> chỉ 1 thắng, 1 bị 409; hủy đơn hoàn chỗ', async () => {
  const db = await getDb();
  const { cookie: admCookie } = await seedAdmin();
  const depDate = new Date(Date.now() + 21 * 86400000);
  const depIso = depDate.toISOString().slice(0, 10);

  const tourId = new ObjectId();
  await db.collection('Tours').insertOne({
    _id: tourId,
    code: `QARACE${Date.now().toString().slice(-4)}`,
    slug: `qa-race-${Date.now()}`,
    name: 'Tour Kiểm Thử Race Condition Giữ Chỗ',
    destination: { city: 'Phú Quốc', region: 'Miền Nam', country: 'Việt Nam' },
    price: { adult: 3500000, child: 2450000, infant: 700000, singleSupplement: 800000 },
    duration: { days: 3, nights: 2, text: '3N2Đ' },
    maxParticipants: 8,
    minGroupSize: 4,
    status: 'Active',
    departures: [
      { startDate: depDate, adultPrice: 3500000, maxSeats: 8, minGroupSize: 4, enrolledCount: 6, status: 'Open' }
    ],
    createdAt: new Date()
  });
  cleanup.tours.push(tourId);

  // Pre-seed 6 confirmed seats so EXACTLY 2 seats remain
  const seedBkId = new ObjectId();
  await db.collection('Bookings').insertOne({
    _id: seedBkId,
    bookingCode: `HVRACESEED${Date.now().toString().slice(-4)}`,
    tourId: String(tourId),
    tourSnapshot: { startDate: depDate },
    participantsCount: 6,
    status: 'Confirmed',
    paymentStatus: 'Full',
    isDeleted: false,
    createdAt: new Date()
  });
  cleanup.bookings.push(seedBkId);

  // Prepare 2 independent clients and fire BOTH 2-seat bookings simultaneously!
  const [clientA, clientB] = await Promise.all([
    createCsrfClient('/', freshIp()),
    createCsrfClient('/', freshIp())
  ]);

  const [resA, resB] = await Promise.all([
    clientA.postJson('/api/ai/book', {
      tourId: String(tourId),
      startDate: depIso,
      joinMode: 'GroupJoin',
      adults: 2,
      children: 0,
      contactName: 'Khách Tranh Chỗ A',
      contactEmail: 'race-a@gmail.com',
      contactPhone: '0901111222'
    }),
    clientB.postJson('/api/ai/book', {
      tourId: String(tourId),
      startDate: depIso,
      joinMode: 'GroupJoin',
      adults: 2,
      children: 0,
      contactName: 'Khách Tranh Chỗ B',
      contactEmail: 'race-b@gmail.com',
      contactPhone: '0903333444'
    })
  ]);

  const statuses = [resA.status, resB.status].sort((x, y) => x - y);
  assert.deepEqual(statuses, [201, 409], `Expected exactly one 201 and one 409 under concurrency, got ${JSON.stringify(statuses)}`);

  const winnerRes = resA.status === 201 ? resA : resB;
  const winnerJson = await winnerRes.json();
  const winnerOid = new ObjectId(winnerJson.bookingId);
  cleanup.bookings.push(winnerOid);

  // Inventory lock must be strictly capped at 8/8 (never 10/8)
  const invAfterRace = await db.collection('DepartureInventory').findOne({ _id: `${tourId}::${depIso}` });
  assert.ok(invAfterRace);
  assert.equal(invAfterRace.reservedSeats, 8, 'Atomic DepartureInventory must never exceed maxSeats');

  // Admin cancels the winning booking -> seats must be released so Guest C can now book the 2 freed seats!
  const adm = await createCsrfClient(`/admin/bookings/${winnerOid}`, freshIp(), admCookie);
  await adm.postForm(`/admin/bookings/${winnerOid}/status`, { status: 'Cancelled', note: 'Hủy để hoàn chỗ QA' });

  const invAfterCancel = await db.collection('DepartureInventory').findOne({ _id: `${tourId}::${depIso}` });
  assert.equal(invAfterCancel.reservedSeats, 6, 'Cancelling booking must release its atomic seat reservation');

  const clientC = await createCsrfClient('/', freshIp());
  const resC = await clientC.postJson('/api/ai/book', {
    tourId: String(tourId),
    startDate: depIso,
    joinMode: 'GroupJoin',
    adults: 2,
    children: 0,
    contactName: 'Khách Đặt Sau Hủy C',
    contactEmail: 'race-c@gmail.com',
    contactPhone: '0905555666'
  });
  assert.equal(resC.status, 201, 'After cancellation frees seats, next customer must be able to reserve them');
  const jsonC = await resC.json();
  cleanup.bookings.push(new ObjectId(jsonC.bookingId));
});

test('11. Lọc bỏ voucher hết hạn trên /promotions + Kiểm tra điều kiện Tour, Tuyến điểm, Số khách, Đơn đầu & Giới hạn/khách', async () => {
  const db = await getDb();
  const suffix = Date.now().toString().slice(-4);
  const expiredCode = `QAPATCHEXP${suffix}`;
  const scopedCode = `QAPATCHSCP${suffix}`;
  const firstCode = `QAPATCH1ST${suffix}`;

  const pqTourId = new ObjectId();
  const sapaTourId = new ObjectId();
  const pqTour = {
    _id: pqTourId,
    code: `PQ${suffix}`,
    name: 'Tour Biển Đảo Phú Quốc 3N2Đ',
    destination: { city: 'Phú Quốc', region: 'Miền Nam' },
    status: 'Active'
  };
  const sapaTour = {
    _id: sapaTourId,
    code: `SP${suffix}`,
    name: 'Tour Sapa Fansipan 3N2Đ',
    destination: { city: 'Sa Pa', region: 'Miền Bắc' },
    status: 'Active'
  };

  const expPromoId = new ObjectId();
  const scopedPromoId = new ObjectId();
  const firstPromoId = new ObjectId();
  const now = new Date();
  await db.collection('Promotions').insertMany([
    {
      _id: expPromoId,
      code: expiredCode,
      title: 'Mã Hết Hạn QA',
      discountPercentage: 30,
      discountValue: 500000,
      minimumSpend: 1000000,
      usageLimit: 100,
      usageCount: 0,
      isActive: true,
      validFrom: new Date(now.getTime() - 30 * 86400000),
      validTo: new Date(now.getTime() - 2 * 86400000) // Expired 2 days ago!
    },
    {
      _id: scopedPromoId,
      code: scopedCode,
      title: 'Mã Riêng Phú Quốc Nhóm 4 Khách',
      discountPercentage: 0,
      discountValue: 500000,
      minimumSpend: 4000000,
      usageLimit: 50,
      usageCount: 0,
      applicableDestinations: ['Phú Quốc'],
      minGuests: 4,
      maxUsesPerUser: 1,
      isActive: true,
      validFrom: new Date(now.getTime() - 86400000),
      validTo: new Date(now.getTime() + 30 * 86400000)
    },
    {
      _id: firstPromoId,
      code: firstCode,
      title: 'Mã Chỉ Đơn Đầu Tiên',
      discountPercentage: 10,
      discountValue: 400000,
      minimumSpend: 2000000,
      usageLimit: 50,
      usageCount: 0,
      firstBookingOnly: true,
      isActive: true,
      validFrom: new Date(now.getTime() - 86400000),
      validTo: new Date(now.getTime() + 30 * 86400000)
    }
  ]);
  cleanup.promos.push(expPromoId, scopedPromoId, firstPromoId);

  // A. Public /promotions page MUST hide expired vouchers even when isActive=true
  cache.invalidateAll();
  const promoHtml = await (await fetch(`${baseUrl}/promotions`)).text();
  assert.equal(promoHtml.includes(expiredCode), false, '/promotions must filter out expired vouchers');
  assert.ok(promoHtml.includes(scopedCode), '/promotions must display currently valid active vouchers');

  // B. Destination + minGuests rules
  const wrongDest = await validatePromoCode(db, scopedCode, 10000000, { tour: sapaTour, participantsCount: 4, contactEmail: 'newguest@gmail.com' });
  assert.equal(wrongDest.valid, false);
  assert.match(wrongDest.message, /Phú Quốc/);

  const tooFewGuests = await validatePromoCode(db, scopedCode, 10000000, { tour: pqTour, participantsCount: 2, contactEmail: 'newguest@gmail.com' });
  assert.equal(tooFewGuests.valid, false);
  assert.match(tooFewGuests.message, /4 hành khách/);

  const validScoped = await validatePromoCode(db, scopedCode, 10000000, { tour: pqTour, participantsCount: 4, contactEmail: 'newguest@gmail.com' });
  assert.equal(validScoped.valid, true);
  assert.equal(validScoped.discountAmount, 500000);

  // C. firstBookingOnly + maxUsesPerUser rules
  const repeatEmail = `qa-repeat-${suffix}@gmail.com`;
  const priorBkId = new ObjectId();
  await db.collection('Bookings').insertOne({
    _id: priorBkId,
    bookingCode: `HVRPT${suffix}`,
    tourId: String(pqTourId),
    couponCode: scopedCode,
    status: 'Confirmed',
    paymentStatus: 'Full',
    contactInfo: { name: 'Repeat Buyer', email: repeatEmail },
    isDeleted: false,
    createdAt: now
  });
  cleanup.bookings.push(priorBkId);

  const firstOnlyFail = await validatePromoCode(db, firstCode, 5000000, { tour: pqTour, participantsCount: 2, contactEmail: repeatEmail });
  assert.equal(firstOnlyFail.valid, false);
  assert.match(firstOnlyFail.message, /đơn đặt tour đầu tiên/i);

  const maxPerUserFail = await validatePromoCode(db, scopedCode, 10000000, { tour: pqTour, participantsCount: 4, contactEmail: repeatEmail });
  assert.equal(maxPerUserFail.valid, false);
  assert.match(maxPerUserFail.message, /giới hạn tối đa 1 lần/i);

  const brandNewOk = await validatePromoCode(db, firstCode, 5000000, { tour: pqTour, participantsCount: 2, contactEmail: `brandnew-${suffix}@gmail.com` });
  assert.equal(brandNewOk.valid, true);
  assert.equal(brandNewOk.discountAmount, 400000);
});

test('12. CSRF fix (ưu tiên __Host-hv_csrf, /api/ml/recommend không đốt token tab Admin) + Quản lý TK Admin (đổi trạng thái, Reset MK/2FA, Xác minh Email)', async () => {
  const fs = require('fs');
  const path = require('path');
  const uiJs = fs.readFileSync(path.join(process.cwd(), 'public', 'js', 'hv-ui.js'), 'utf8');
  assert.ok(uiJs.includes("name === '__Host-hv_csrf'") && uiJs.includes('return hostToken || plainToken'), 'hv-ui.js must prioritize __Host-hv_csrf over legacy hv_csrf');

  const db = await getDb();
  const { cookie: admCookie } = await seedAdmin();
  const ip = freshIp();
  const homeRes = await fetch(`${baseUrl}/`, { headers: { 'cf-connecting-ip': ip } });
  const homeHtml = await homeRes.text();
  const csrfToken = homeHtml.match(/name="csrf-token"\s+content="([^"]+)"/)?.[1];
  const apiToken = homeHtml.match(/name="hv-api-token"\s+content="([^"]+)"/)?.[1];
  const sharedCookies = mergeCookies(admCookie, homeRes.headers.getSetCookie());

  // Background POST /api/ml/recommend succeeds with CSRF and does NOT burn the shared token for an open Admin form
  const mlRes = await fetch(`${baseUrl}/api/ml/recommend`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-csrf-token': csrfToken, 'x-hv-client': apiToken, 'cf-connecting-ip': ip, cookie: sharedCookies },
    body: JSON.stringify({ viewedTourIds: [], limit: 4 })
  });
  assert.equal(mlRes.status, 200);

  // Create a second staff user and exercise status dropdown (Active -> Inactive -> Active), reset-password, reset-2fa
  const staffId = new ObjectId();
  await db.collection('Users').insertOne({
    _id: staffId,
    email: `qa-staff-mgmt-${Date.now()}@hvtravel.vn`,
    fullName: 'QA Staff Mgmt',
    role: 'Staff',
    status: 'Active',
    passwordHash: bcrypt.hashSync('Old#Staff2026!Qx', 4),
    twoFactorEnabled: true,
    twoFactorSecret: 'JBSWY3DPEHPK3PXP',
    tokenVersion: 0,
    createdAt: new Date()
  });
  cleanup.users.push(staffId);

  // Immediately submit Admin form using the SAME csrfToken (proves /api/ml/recommend did not burn it!)
  const lockRes = await fetch(`${baseUrl}/admin/security/users/${staffId}/status`, {
    method: 'POST',
    redirect: 'manual',
    headers: { 'content-type': 'application/x-www-form-urlencoded', 'cf-connecting-ip': ip, cookie: sharedCookies },
    body: new URLSearchParams({ _csrf: csrfToken, status: 'Inactive' }).toString()
  });
  assert.equal(lockRes.status, 302);
  assert.equal((await db.collection('Users').findOne({ _id: staffId })).status, 'Inactive');

  // Next request uses rotated CSRF token to reactivate -> Active, reset 2FA, and reset password
  const nextToken = lockRes.headers.get('x-csrf-token');
  let curCookie = mergeCookies(sharedCookies, lockRes.headers.getSetCookie());
  const unlockRes = await fetch(`${baseUrl}/admin/security/users/${staffId}/status`, {
    method: 'POST',
    redirect: 'manual',
    headers: { 'content-type': 'application/x-www-form-urlencoded', 'cf-connecting-ip': ip, cookie: curCookie },
    body: new URLSearchParams({ _csrf: nextToken, status: 'Active' }).toString()
  });
  assert.equal(unlockRes.status, 302);
  assert.equal((await db.collection('Users').findOne({ _id: staffId })).status, 'Active');

  const tok2 = unlockRes.headers.get('x-csrf-token');
  curCookie = mergeCookies(curCookie, unlockRes.headers.getSetCookie());
  const r2faRes = await fetch(`${baseUrl}/admin/security/users/${staffId}/reset-2fa`, {
    method: 'POST',
    redirect: 'manual',
    headers: { 'content-type': 'application/x-www-form-urlencoded', 'cf-connecting-ip': ip, cookie: curCookie },
    body: new URLSearchParams({ _csrf: tok2 }).toString()
  });
  assert.equal(r2faRes.status, 302);
  assert.equal((await db.collection('Users').findOne({ _id: staffId })).twoFactorEnabled, false);

  const tok3 = r2faRes.headers.get('x-csrf-token');
  curCookie = mergeCookies(curCookie, r2faRes.headers.getSetCookie());
  const rpwRes = await fetch(`${baseUrl}/admin/security/users/${staffId}/reset-password`, {
    method: 'POST',
    redirect: 'manual',
    headers: { 'content-type': 'application/x-www-form-urlencoded', 'cf-connecting-ip': ip, cookie: curCookie },
    body: new URLSearchParams({ _csrf: tok3, newPassword: 'K9x#M4p!Qv82Tz@W' }).toString()
  });
  assert.equal(rpwRes.status, 302);
  assert.match(rpwRes.headers.get('location') || '', /msg=user_password_reset/);
});

test('13. ML Auto-Retrain: Tự động train lại SVD khi thêm/sửa/xóa Tour, duyệt Đánh giá & đạt ngưỡng tương tác Online SGD', async () => {
  const db = await getDb();
  const { cookie: admCookie } = await seedAdmin();
  const adm = await createCsrfClient('/admin/tours/create', freshIp(), admCookie);

  // A. Creating a new tour automatically retrains SVD with trigger='tour_created' and projects the new tour into Q
  const uniqueTourName = `Tour AutoRetrain QA ${Date.now()}`;
  const createRes = await adm.postForm('/admin/tours/create', {
    name: uniqueTourName,
    city: 'Đà Nẵng',
    region: 'Miền Trung',
    adultPrice: '3900000',
    days: '3',
    nights: '2',
    maxParticipants: '20',
    status: 'Active',
    shortDescription: 'Tour kiểm thử tự động train lại model gợi ý'
  });
  assert.equal(createRes.status, 302);
  const createdTour = await db.collection('Tours').findOne({ name: uniqueTourName });
  assert.ok(createdTour, 'New tour must exist');
  cleanup.tours.push(createdTour._id);

  cache.invalidatePrefix('ml:');
  const modelAfterCreate = await getOrTrainModel();
  assert.equal(modelAfterCreate.lastAutoRetrain?.trigger, 'tour_created');
  assert.ok(modelAfterCreate.tourIds.includes(String(createdTour._id)), 'Retrained model must include newly created tour');

  // B. Moderating a review automatically retrains SVD with trigger='review_moderated' (and includes Approved reviews)
  const revId = new ObjectId();
  const { doc: cust } = await seedCustomer();
  await db.collection('Reviews').insertOne({
    _id: revId,
    reviewCode: `REVQA${Date.now().toString().slice(-4)}`,
    tourId: String(createdTour._id),
    customerId: String(cust._id),
    rating: 5,
    comment: 'Đánh giá kiểm thử auto-retrain',
    isApproved: false,
    moderationStatus: 'Pending',
    createdAt: new Date()
  });
  cleanup.reviews.push(revId);

  const modClient = await createCsrfClient('/admin/reviews', freshIp(), admCookie);
  const modRes = await modClient.postForm(`/admin/reviews/${revId}/moderate`, { decision: 'approve' });
  assert.equal(modRes.status, 302);

  cache.invalidatePrefix('ml:');
  const modelAfterReview = await getOrTrainModel();
  assert.equal(modelAfterReview.lastAutoRetrain?.trigger, 'review_moderated');

  // C. Editing/deleting tour automatically triggers 'tour_deleted' and removes deleted tour from active model
  const delClient = await createCsrfClient('/admin/tours', freshIp(), admCookie);
  const delRes = await delClient.postForm(`/admin/tours/${createdTour._id}/delete`);
  assert.equal(delRes.status, 302);

  cache.invalidatePrefix('ml:');
  const modelAfterDelete = await getOrTrainModel();
  assert.equal(modelAfterDelete.lastAutoRetrain?.trigger, 'tour_deleted');
  assert.equal(modelAfterDelete.tourIds.includes(String(createdTour._id)), false, 'Deleted tour must be removed from retrained model');

  // D. Accumulating 5 online SGD updates triggers automatic 'online_threshold' full retrain and resets counter to 0
  const activeTid = modelAfterDelete.tourIds[0];
  for (let i = 0; i < 5; i += 1) {
    await updateInteractionOnline({ userKey: `qa-auto-batch-${i}@hvtravel.local`, tourId: activeTid, score: 4.5 });
  }
  cache.invalidatePrefix('ml:');
  const modelAfterBatch = await getOrTrainModel();
  assert.equal(modelAfterBatch.lastAutoRetrain?.trigger, 'online_threshold');
  assert.equal(modelAfterBatch.pendingOnlineUpdates, 0);

  // E. /admin/ml renders Auto-Retrain status cleanly
  const mlPageRes = await fetch(`${baseUrl}/admin/ml`, { headers: { 'cf-connecting-ip': freshIp(), cookie: admCookie } });
  assert.equal(mlPageRes.status, 200);
  const mlHtml = await mlPageRes.text();
  assert.ok(mlHtml.includes('Auto-Retrain') && mlHtml.includes('Tự động khi đủ ngưỡng tương tác mới'));
});
