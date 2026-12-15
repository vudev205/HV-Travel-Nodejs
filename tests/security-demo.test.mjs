// QR payments (MoMo / ZaloPay / VietQR), CSP reporting, tamper-evident audit log, breached-password screening,
// privacy rights (export / erasure) and the redesigned "Hồ sơ & Bảo mật" security overview.
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
process.env.HV_DISABLE_EMAIL = 'true';
const app = require('../src/app');
const { getDb, closeDb } = require('../src/config/db');
const { ObjectId } = require('mongodb');
const bcrypt = require('bcryptjs');
const { hashIpKey, writeAuditLog, verifyAuditEntry } = require('../src/middlewares/security');
const { signCustomerSession } = require('../src/middlewares/auth');
const { issueBookingAccessCookie } = require('../src/services/dataHelpers');
const {
  buildVietQrPayload, crc16ccitt, hmacHex, getZalopayConfig, verifyZalopayCallback, verifyZalopayRedirect, isTrustedCheckoutUrl, zalopayAppTransId
} = require('../src/services/qrPayments');
const { setBreachRangeFetcher, checkPasswordBreach } = require('../src/services/breachedPassword');
const { describeUserAgent, maskIp } = require('../src/services/accountActivity');

let server;
let baseUrl;
let ipCounter = Math.floor(Math.random() * 200);
const usedIps = new Set();
const freshIp = () => { ipCounter = (ipCounter % 250) + 1; const ip = `198.18.0.${ipCounter}`; usedIps.add(ip); return ip; };
const PASSWORD = 'Hv#DemoSecure2026';

function capture(fn, ...args) {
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

async function csrfFor(ip, cookie = '') {
  const res = await fetch(`${baseUrl}/auth/login`, { headers: { 'cf-connecting-ip': ip, cookie } });
  const csrf = (await res.text()).match(/name="_csrf"\s+value="([^"]+)"/)[1];
  return { csrf, cookie: mergeCookies(cookie, res.headers.getSetCookie()) };
}

async function newCustomer(db) {
  const doc = {
    _id: new ObjectId(),
    email: `qa-demo-${Date.now()}-${Math.floor(Math.random() * 1e4)}@hvtravel-qa.vn`,
    fullName: 'QA Demo',
    passwordHash: bcrypt.hashSync(PASSWORD, 4),
    twoFactorSecret: 'should-never-be-exported',
    status: 'Active',
    emailVerified: true,
    emailVerifiedAt: new Date(),
    tokenVersion: 0,
    createdAt: new Date()
  };
  await db.collection('Customers').insertOne(doc);
  return doc;
}

async function newBookingWithTx(db, tx) {
  const _id = new ObjectId();
  const bookingCode = `HVQADEMO${Date.now().toString().slice(-7)}`;
  await db.collection('Bookings').insertOne({
    _id,
    bookingCode,
    totalAmount: 50000,
    paidAmount: 0,
    balanceDue: 50000,
    status: 'Pending',
    paymentStatus: 'Unpaid',
    contactInfo: { email: 'guest@hvtravel-qa.vn', name: 'QA Guest' },
    tourSnapshot: { name: 'QA Tour', startDate: new Date(Date.now() + 7 * 86400000) },
    paymentTransactions: [{ transactionId: `${bookingCode}-000001`, amount: 50000, paymentPlan: 'Full100', status: 'Pending', createdAt: new Date(), ...tx }],
    events: [],
    isDeleted: false,
    createdAt: new Date()
  });
  return { _id, bookingCode, txRef: `${bookingCode}-000001` };
}

test.before(async () => {
  await new Promise((resolve) => {
    server = http.createServer(app);
    server.listen(0, '127.0.0.1', () => { baseUrl = `http://127.0.0.1:${server.address().port}`; resolve(); });
  });
});

test.after(async () => {
  try {
    const db = await getDb();
    await db.collection('Customers').deleteMany({ email: /^qa-demo-/ });
    await db.collection('Bookings').deleteMany({ bookingCode: /^HVQADEMO/ });
    await db.collection('Payments').deleteMany({ transactionId: /^HVQADEMO/ });
    const hashes = Array.from(usedIps).map((ip) => hashIpKey(ip));
    if (hashes.length) await db.collection('RateLimitBuckets').deleteMany({ _id: { $regex: new RegExp(`:(?:${hashes.join('|')})$`) } });
  } catch {}
  setBreachRangeFetcher(null);
  if (server) await new Promise((resolve) => server.close(resolve));
  await closeDb();
});

// ---------------------------------------------------------------------------
// QR payments
// ---------------------------------------------------------------------------
test('VietQR payload is EMVCo/NAPAS compliant with a correct CRC-16 and sanitised note', () => {
  const qr = buildVietQrPayload({ amountVnd: 150000, note: 'HV2026 đặt cọc <script>' });
  assert.ok(qr.payload.startsWith('000201010212'), 'Version 01 + dynamic QR (12)');
  assert.ok(qr.payload.includes('0010A000000727'), 'NAPAS AID');
  assert.ok(qr.payload.includes('5303704'), 'Currency VND');
  assert.ok(qr.payload.includes('5406150000'), 'Fixed amount');
  const body = qr.payload.slice(0, -4);
  assert.equal(qr.payload.slice(-4), crc16ccitt(body), 'CRC-16/CCITT matches');
  assert.equal(crc16ccitt('123456789'), '29B1', 'CRC-16/CCITT-FALSE reference vector');
  assert.ok(!/[<>]/.test(qr.note), 'Note stripped of markup');
});

test('ZaloPay callback / redirect signatures are verified with key2; checkout links are host-allow-listed', () => {
  const { key2 } = getZalopayConfig();
  const data = JSON.stringify({ app_trans_id: zalopayAppTransId('HVX-1'), amount: 50000, zp_trans_id: 123 });
  const ok = verifyZalopayCallback({ data, mac: hmacHex(key2, data) });
  assert.equal(ok.validSignature, true);
  assert.equal(ok.txnRef, 'HVX-1');
  assert.equal(verifyZalopayCallback({ data: data.replace('50000', '1000'), mac: hmacHex(key2, data) }).validSignature, false, 'Tampered amount');

  const q = { appid: '2554', apptransid: zalopayAppTransId('HVX-2'), pmcid: '38', bankcode: '', amount: '50000', discountamount: '0', status: '1' };
  q.checksum = hmacHex(key2, [q.appid, q.apptransid, q.pmcid, q.bankcode, q.amount, q.discountamount, q.status].join('|'));
  assert.equal(verifyZalopayRedirect(q).validSignature, true);
  assert.equal(verifyZalopayRedirect({ ...q, status: '1', amount: '1000' }).validSignature, false);

  assert.equal(isTrustedCheckoutUrl('https://qcgateway.zalopay.vn/openinapp?order=x'), true);
  assert.equal(isTrustedCheckoutUrl('https://test-payment.momo.vn/v2/gateway/pay?t=x'), true);
  assert.equal(isTrustedCheckoutUrl('https://evil.example/phish'), false);
  assert.equal(isTrustedCheckoutUrl('http://qcgateway.zalopay.vn/x'), false, 'https only');
});

test('QR checkout page is access-controlled, renders the QR and confirms via the status endpoint', async () => {
  const db = await getDb();
  const bk = await newBookingWithTx(db, { provider: 'ZaloPay', method: 'ZaloPay', qrPayload: 'https://qcgateway.zalopay.vn/openinapp?order=qa', checkoutUrl: 'https://evil.example/x', expiresAt: new Date(Date.now() + 600000) });
  const url = `/booking/qr/${bk._id}?tx=${encodeURIComponent(bk.txRef)}`;

  assert.equal((await fetch(`${baseUrl}${url}`)).status, 403, 'No booking access cookie -> 403 (anti-IDOR)');

  const cookie = capture(issueBookingAccessCookie, String(bk._id), 600000);
  const page = await fetch(`${baseUrl}${url}`, { headers: { cookie } });
  assert.equal(page.status, 200);
  assert.match(page.headers.get('cache-control') || '', /no-store/);
  const html = await page.text();
  assert.ok(/<svg[\s\S]*<\/svg>/.test(html), 'QR SVG rendered');
  assert.ok(!html.includes('evil.example'), 'Untrusted checkout URL is never rendered as a link');

  // Simulate a gateway-confirmed payment: the status endpoint reports paid and points to the e-ticket
  await db.collection('Bookings').updateOne({ _id: bk._id, 'paymentTransactions.transactionId': bk.txRef }, { $set: { 'paymentTransactions.$.status': 'Success' } });
  const status = await (await fetch(`${baseUrl}/booking/qr/${bk._id}/status?tx=${encodeURIComponent(bk.txRef)}`, { headers: { cookie } })).json();
  assert.equal(status.status, 'paid');
  assert.equal(status.redirect, `/booking/success/${bk._id}`);
});

test('ZaloPay IPN: valid MAC settles once, bad MAC and wrong amount are rejected', async () => {
  const db = await getDb();
  const { key2 } = getZalopayConfig();
  const bk = await newBookingWithTx(db, { provider: 'ZaloPay', method: 'ZaloPay', qrPayload: 'x' });
  const send = (payload, macKey = key2) => {
    const data = JSON.stringify(payload);
    return fetch(`${baseUrl}/api/payments/zalopay-callback`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ data, mac: hmacHex(macKey, data), type: 1 })
    }).then((r) => r.json());
  };
  const base = { app_trans_id: zalopayAppTransId(bk.txRef), zp_trans_id: 999001 };

  assert.equal((await send({ ...base, amount: 50000 }, 'wrong-key')).return_code, -1, 'Forged MAC rejected (no CSRF token needed for webhooks)');
  assert.equal((await send({ ...base, amount: 1000 })).return_code, 0, 'Amount tampering rejected');
  assert.equal((await db.collection('Bookings').findOne({ _id: bk._id })).paymentStatus, 'Unpaid');

  assert.equal((await send({ ...base, amount: 50000 })).return_code, 1);
  const paid = await db.collection('Bookings').findOne({ _id: bk._id });
  assert.equal(paid.paymentStatus, 'Full');
  assert.equal(paid.status, 'Confirmed');
  assert.equal((await send({ ...base, amount: 50000 })).return_code, 1, 'Duplicate IPN is idempotent');
  assert.equal((await db.collection('Bookings').findOne({ _id: bk._id })).paidAmount, 50000, 'No double credit');
});

test('Bank transfer success page shows a VietQR with amount and booking code', async () => {
  const db = await getDb();
  const bk = await newBookingWithTx(db, { provider: 'BankTransfer', method: 'BankTransfer' });
  await db.collection('Bookings').updateOne({ _id: bk._id }, { $set: { holdExpiresAt: new Date(Date.now() + 86400000) } });
  const html = await (await fetch(`${baseUrl}/booking/success/${bk._id}`, { headers: { cookie: capture(issueBookingAccessCookie, String(bk._id), 600000) } })).text();
  assert.ok(html.includes('Quét VietQR'));
  assert.ok(html.includes(bk.bookingCode));
});

// ---------------------------------------------------------------------------
// Monitoring & integrity
// ---------------------------------------------------------------------------
test('CSP violations reported by browsers are logged (no CSRF token, 204) and the CSP declares report endpoints', async () => {
  const marker = `https://evil-${Date.now()}.example/x.js`;
  const res = await fetch(`${baseUrl}/api/security/csp-report`, {
    method: 'POST',
    headers: { 'content-type': 'application/csp-report', 'cf-connecting-ip': freshIp() },
    body: JSON.stringify({ 'csp-report': { 'document-uri': `${baseUrl}/tours`, 'blocked-uri': marker, 'violated-directive': 'script-src-elem' } })
  });
  assert.equal(res.status, 204);
  await new Promise((r) => setTimeout(r, 300));
  const db = await getDb();
  const row = await db.collection('AuditLogs').findOne({ action: 'CSP_VIOLATION', details: { $regex: marker.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') } });
  assert.ok(row, 'CSP_VIOLATION audit entry written');

  const home = await fetch(`${baseUrl}/`);
  assert.match(home.headers.get('content-security-policy') || '', /report-uri \/api\/security\/csp-report/);
  assert.match(home.headers.get('reporting-endpoints') || '', /csp-endpoint/);
});

test('Audit log entries are HMAC-signed: editing a row in the database is detected', async () => {
  const marker = `QA integrity ${Date.now()}`;
  await writeAuditLog({ action: 'QA_INTEGRITY_PROBE', category: 'Security', actor: 'qa', ip: '203.0.113.5', details: marker, userAgent: 'qa-agent' });
  const db = await getDb();
  const row = await db.collection('AuditLogs').findOne({ details: marker });
  try {
    assert.match(row.integrity, /^[0-9a-f]{64}$/);
    assert.equal(verifyAuditEntry(row), 'valid');
    assert.equal(verifyAuditEntry({ ...row, details: `${marker} (edited)` }), 'tampered');
    assert.equal(verifyAuditEntry({ ...row, actorEmail: 'someone-else' }), 'tampered');
    assert.equal(verifyAuditEntry({ ...row, integrity: undefined }), 'unsigned');
  } finally {
    await db.collection('AuditLogs').deleteOne({ _id: row._id });
  }
});

test('Third-party CDN scripts carry Subresource Integrity hashes', () => {
  for (const f of ['src/views/admin/dashboard.ejs', 'src/views/admin/ml.ejs']) {
    const src = fs.readFileSync(f, 'utf8');
    for (const tag of src.match(/<script[^>]+src="https:\/\/[^"]+"[^>]*>/g) || []) {
      assert.match(tag, /integrity="sha384-[A-Za-z0-9+/=]{64}"/, `${f}: ${tag.slice(0, 60)}`);
      assert.match(tag, /crossorigin="anonymous"/);
    }
  }
});

// ---------------------------------------------------------------------------
// Passwords, activity, privacy
// ---------------------------------------------------------------------------
test('Breached passwords (HIBP k-anonymity) are refused at sign-up; only a 5-char hash prefix is sent', async () => {
  const crypto = require('crypto');
  const breached = 'Hv#Pwned2026!';
  const sha1 = crypto.createHash('sha1').update(breached).digest('hex').toUpperCase();
  const seenPrefixes = [];
  setBreachRangeFetcher(async (prefix) => {
    seenPrefixes.push(prefix);
    return prefix === sha1.slice(0, 5) ? `${sha1.slice(5)}:4321\r\n0000000000000000000000000000000000A:0` : 'ABCDEF0123456789ABCDEF0123456789ABC:1';
  });
  try {
    const r = await checkPasswordBreach(breached);
    assert.deepEqual(r, { checked: true, breached: true, count: 4321 });
    assert.ok(seenPrefixes.every((p) => p.length === 5), 'Only the 5-char prefix ever leaves the server');

    const ip = freshIp();
    const { csrf, cookie } = await csrfFor(ip);
    const res = await fetch(`${baseUrl}/auth/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', cookie, 'cf-connecting-ip': ip },
      body: new URLSearchParams({ _csrf: csrf, fullName: 'QA Tester', email: `qa-demo-${Date.now()}@gmail.com`, password: breached, confirmPassword: breached }).toString()
    });
    const html = await res.text();
    assert.ok(html.includes('rò rỉ dữ liệu') && html.includes('4.321'), 'Breach count shown to the user');
  } finally {
    setBreachRangeFetcher(async () => '');
  }
});

test('Profile & Security tab: clean settings layout, 2FA setup, sign-in activity with device + masked IP', async () => {
  const db = await getDb();
  const customer = await newCustomer(db);
  await writeAuditLog({ action: 'CUSTOMER_LOGIN_SUCCESS', category: 'Auth', actor: customer.email, ip: '203.0.113.77', userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 Version/17.0 Mobile/15E148 Safari/604.1' });
  const html = await (await fetch(`${baseUrl}/portal?tab=profile`, { headers: { cookie: capture(signCustomerSession, customer) } })).text();
  assert.ok(html.includes('Thông tin cá nhân') && html.includes('Xác thực 2 lớp'), 'Core settings sections rendered');
  assert.ok(!html.includes('/100</span>'), 'Gamified 0/100 security scoreboard must be removed');
  assert.ok(!html.includes('Have I Been Pwned') && !html.includes('chữ ký HMAC'), 'Internal tech jargon must not appear on customer UI');
  assert.ok(html.includes('action="/portal/2fa/start"'), '2FA setup form offered');
  assert.ok(html.includes('Safari trên iPhone'), 'Device described');
  assert.ok(html.includes('203.0.113.xxx'), 'IP masked');
  assert.ok(!html.includes('203.0.113.77'), 'Full IP never shown');
  assert.equal(describeUserAgent('Mozilla/5.0 (Windows NT 10.0) Chrome/131.0 Safari/537.36'), 'Chrome trên Windows');
  assert.equal(maskIp('2001:db8:1:2::5'), '2001:db8:1:…');
});

test('Privacy: data export needs the password and never contains secrets; erasure request is cancellable', async () => {
  const db = await getDb();
  const customer = await newCustomer(db);
  const ip = freshIp();
  let { csrf, cookie } = await csrfFor(ip, capture(signCustomerSession, customer));
  const post = async (path, fields) => {
    const res = await fetch(`${baseUrl}${path}`, {
      method: 'POST',
      redirect: 'manual',
      headers: { 'content-type': 'application/x-www-form-urlencoded', cookie, 'cf-connecting-ip': ip },
      body: new URLSearchParams({ _csrf: csrf, ...fields }).toString()
    });
    cookie = mergeCookies(cookie, res.headers.getSetCookie());
    csrf = res.headers.get('x-csrf-token') || csrf;
    return res;
  };

  assert.match((await post('/portal/privacy/export', { currentPassword: 'wrong' })).headers.get('location'), /privacy_bad_password/);
  const exp = await post('/portal/privacy/export', { currentPassword: PASSWORD });
  assert.equal(exp.status, 200);
  assert.match(exp.headers.get('content-disposition') || '', /attachment; filename="hv-travel-du-lieu-ca-nhan-/);
  const body = await exp.json();
  assert.equal(body.profile.email, customer.email);
  for (const secret of ['passwordHash', 'password', 'twoFactorSecret', 'tokenVersion']) {
    assert.ok(!(secret in body.profile), `${secret} must never be exported`);
  }

  assert.match((await post('/portal/privacy/delete', { currentPassword: PASSWORD, confirmText: 'xoa' })).headers.get('location'), /privacy_confirm_text/);
  assert.match((await post('/portal/privacy/delete', { currentPassword: PASSWORD, confirmText: 'XOA TAI KHOAN' })).headers.get('location'), /privacy_delete_requested/);
  const scheduled = await db.collection('Customers').findOne({ _id: customer._id });
  assert.ok(scheduled.deletionScheduledFor > new Date(Date.now() + 29 * 86400000), '30-day grace period');
  await post('/portal/privacy/delete/cancel', {});
  assert.equal((await db.collection('Customers').findOne({ _id: customer._id })).deletionScheduledFor, null);
});
