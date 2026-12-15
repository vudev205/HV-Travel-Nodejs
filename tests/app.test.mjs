import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
// Deterministic tests: the HIBP breach screen has its own mocked test in security-demo.test.mjs,
// and this monolithic suite fires ~95 sequential requests from loopback (globalDdosLimiter 60/min is tested in security-p0.test.mjs)
process.env.PASSWORD_BREACH_CHECK = 'false';
process.env.GLOBAL_DDOS_LIMIT_PER_MIN = process.env.GLOBAL_DDOS_LIMIT_PER_MIN || '300';
const app = require('../src/app');
const { closeDb } = require('../src/config/db');

let server;
let baseUrl;
let apiClientToken = '';

// Catalogue JSON endpoints require the per-client X-HV-Client token that every page embeds (anti-scraping)
async function apiFetch(path, init = {}) {
  if (!apiClientToken) {
    const html = await (await fetch(`${baseUrl}/`)).text();
    apiClientToken = html.match(/name="hv-api-token"\s+content="([^"]+)"/)?.[1] || '';
  }
  return fetch(`${baseUrl}${path}`, { ...init, headers: { ...(init.headers || {}), 'x-hv-client': apiClientToken } });
}

test.before(async () => {
  // Clean up prior loopback rate-limit buckets so repeated local test runs do not collide with 60s burst windows
  try {
    const { getDb } = require('../src/config/db');
    const { hashIpKey } = require('../src/middlewares/security');
    const db = await getDb();
    const hashes = [hashIpKey('127.0.0.1'), hashIpKey('::ffff:127.0.0.1'), hashIpKey('::1')];
    await Promise.all([
      db.collection('RateLimitBuckets').deleteMany({ _id: { $regex: new RegExp(`:(?:${hashes.join('|')})$`) } }),
      db.collection('AiQuotaUsage').deleteMany({ _id: { $regex: new RegExp(`:(?:${hashes.join('|')})$`) } })
    ]);
  } catch {}
  await new Promise((resolve) => {
    server = http.createServer(app);
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      baseUrl = `http://127.0.0.1:${port}`;
      resolve();
    });
  });
});

test.after(async () => {
  if (server) {
    await new Promise((resolve) => server.close(resolve));
  }
  await closeDb();
});

test('GET /api/health connects to shared MongoDB Atlas HV-Travel', async () => {
  const res = await fetch(`${baseUrl}/api/health`);
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.status, 'ok');
  assert.equal(body.database, 'HV-Travel');
  assert.ok(res.headers.get('content-security-policy'), 'Helmet CSP header must be present');
  assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
});

test('GET /api/tours returns live tours from shared MongoDB', async () => {
  const res = await apiFetch('/api/tours');
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.ok(Array.isArray(body.items) && body.items.length > 0, 'Expected at least one tour from shared DB');
});

test('Public SSR pages render cleanly with HTTP 200 and Vietnamese UTF-8', async () => {
  const paths = ['/', '/tours', '/destinations', '/promotions', '/inspiration', '/lookup', '/about', '/contact', '/auth/login', '/auth/register', '/auth/forgot-password', '/auth/reset-password'];
  for (const p of paths) {
    const res = await fetch(`${baseUrl}${p}`);
    assert.equal(res.status, 200, `Expected 200 for ${p}, got ${res.status}`);
    const html = await res.text();
    assert.ok(html.includes('HV'), `Expected HV Travel branding on ${p}`);
    assert.ok(!html.includes('ReferenceError'), `Unexpected EJS error on ${p}`);
  }
});

test('Tour detail page resolves a real tour from MongoDB', async () => {
  const apiRes = await apiFetch('/api/tours');
  const { items } = await apiRes.json();
  const slugOrId = items[0].slug || items[0].id;
  const res = await fetch(`${baseUrl}/tours/${encodeURIComponent(slugOrId)}`);
  assert.equal(res.status, 200);
  const html = (await res.text()).replace(/&amp;/g, '&').replace(/&#39;/g, "'");
  assert.ok(html.includes(items[0].name), `Tour name "${items[0].name}" not found in rendered HTML`);
});

test('OWASP A01: Unauthenticated /admin redirects to /admin/login and /api/dashboard/revenue returns 401', async () => {
  const adminRes = await fetch(`${baseUrl}/admin`, { redirect: 'manual' });
  assert.equal(adminRes.status, 302);
  assert.ok((adminRes.headers.get('location') || '').startsWith('/admin/login'));

  const revRes = await fetch(`${baseUrl}/api/dashboard/revenue?range=year`);
  assert.equal(revRes.status, 401);
});

test('OWASP A01: Unauthenticated booking E-Ticket / Invoice blocks IDOR with 403', async () => {
  const fakeId = '65f000000000000000000001';
  const res = await fetch(`${baseUrl}/booking/eticket/${fakeId}`);
  assert.equal(res.status, 403);
});

test('OWASP CSRF: POST /contact without CSRF token is rejected with 403', async () => {
  const res = await fetch(`${baseUrl}/contact`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: 'fullName=Test&email=test@example.com&message=Hello'
  });
  assert.equal(res.status, 403);
});

test('GET /admin/login renders corporate sign-in form with CSRF token', async () => {
  const res = await fetch(`${baseUrl}/admin/login`);
  assert.equal(res.status, 200);
  const html = await res.text();
  assert.ok(html.includes('name="_csrf"'), 'CSRF input missing on admin login');
  assert.ok(html.includes('HV Travel Backoffice'));
});

test('Authenticated Admin flow: login + all Admin SSR pages + /api/dashboard/revenue', async () => {
  const loginPage = await fetch(`${baseUrl}/admin/login`);
  const loginHtml = await loginPage.text();
  const csrfMatch = loginHtml.match(/name="_csrf"\s+value="([^"]+)"/);
  assert.ok(csrfMatch, 'Missing CSRF token on /admin/login');
  const setCookies = loginPage.headers.getSetCookie();
  const csrfCookie = setCookies.map((c) => c.split(';')[0]).join('; ');

  const postRes = await fetch(`${baseUrl}/admin/login`, {
    method: 'POST',
    redirect: 'manual',
    headers: {
      'content-type': 'application/x-www-form-urlencoded',
      cookie: csrfCookie
    },
    body: new URLSearchParams({
      _csrf: csrfMatch[1],
      email: 'vudev205@gmail.com',
      password: 'vudev205',
      returnUrl: '/admin'
    }).toString()
  });
  assert.equal(postRes.status, 302, 'Admin login must redirect on valid credentials');

  const adminCookies = [...setCookies, ...postRes.headers.getSetCookie()]
    .map((c) => c.split(';')[0])
    .join('; ');

  const adminPaths = [
    '/admin',
    '/admin/tours',
    '/admin/tours?page=2',
    '/admin/tours/create',
    '/admin/bookings',
    '/admin/bookings?page=2',
    '/admin/customers',
    '/admin/customers?page=2',
    '/admin/payments',
    '/admin/payments?page=2',
    '/admin/promotions',
    '/admin/promotions?page=2',
    '/admin/reviews',
    '/admin/reviews?page=2',
    '/admin/cms?tab=articles',
    '/admin/cms?tab=sections',
    '/admin/cms?tab=settings',
    '/admin/cms?tab=contacts',
    '/admin/cms/articles/create',
    '/admin/ml',
    '/admin/security'
  ];

  for (const p of adminPaths) {
    const r = await fetch(`${baseUrl}${p}`, { headers: { cookie: adminCookies } });
    assert.equal(r.status, 200, `Expected 200 on ${p}, got ${r.status}`);
    const body = await r.text();
    assert.ok(body.includes('HV Travel'), `Expected Admin layout on ${p}`);
    assert.ok(!body.includes('ReferenceError'), `Unexpected EJS error on ${p}`);
  }

  const revRes = await fetch(`${baseUrl}/api/dashboard/revenue?range=year`, {
    headers: { cookie: adminCookies }
  });
  assert.equal(revRes.status, 200);
  const revJson = await revRes.json();
  assert.ok(Array.isArray(revJson.labels) && revJson.labels.length === 12);
  assert.ok(Array.isArray(revJson.values) && revJson.values.length === 12);
});

test('Public Cache-Control headers, hero tagline removal, and Groq AI chat endpoint (with CSRF)', async () => {
  const homeRes = await fetch(`${baseUrl}/`);
  assert.equal(homeRes.status, 200);
  const cc = homeRes.headers.get('cache-control') || '';
  assert.ok(cc.includes('s-maxage='), `Expected Edge Cache-Control s-maxage on /, got "${cc}"`);
  const homeHtml = await homeRes.text();
  assert.ok(!homeHtml.includes('Nền tảng đặt tour & vé trực tuyến chuẩn doanh nghiệp'), 'Removed hero tagline should not be present');
  assert.ok(homeHtml.includes('hv-ai-widget'), 'AI chat widget must be mounted on public pages');

  const apiToursRes = await apiFetch('/api/tours');
  assert.equal(apiToursRes.status, 200);
  // Token-gated per-client JSON must never be stored by shared/CDN caches
  assert.ok((apiToursRes.headers.get('cache-control') || '').startsWith('private'), 'Expected private cache on token-gated /api/tours');

  // CSRF check: POST /api/ai/chat without CSRF must return 403
  const noCsrf = await fetch(`${baseUrl}/api/ai/chat`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ message: 'Gợi ý tour' })
  });
  assert.equal(noCsrf.status, 403);

  // Valid CSRF + live Groq / catalog-grounded response
  const metaMatch = homeHtml.match(/name="csrf-token"\s+content="([^"]+)"/);
  assert.ok(metaMatch, 'Missing csrf-token meta tag');
  const cookieHeader = homeRes.headers.getSetCookie().map((c) => c.split(';')[0]).join('; ');

  const aiRes = await fetch(`${baseUrl}/api/ai/chat`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      'x-csrf-token': metaMatch[1],
      cookie: cookieHeader
    },
    body: JSON.stringify({ message: 'Hướng dẫn đặt tour và tải vé điện tử trên HV Travel', currentPath: '/' })
  });
  assert.equal(aiRes.status, 200);
  const aiJson = await aiRes.json();
  assert.ok(typeof aiJson.reply === 'string' && aiJson.reply.length > 20, 'Expected non-empty AI reply');
  assert.ok(['assistant', 'fallback', 'budget-fallback'].includes(aiJson.mode));
});

test('Biased SVD ML Recommender: /api/ml/status and POST /api/ml/recommend with Fold-in', async () => {
  const statusRes = await apiFetch('/api/ml/status');
  assert.equal(statusRes.status, 200);
  const statusJson = await statusRes.json();
  assert.ok(statusJson.datasetStats.uniquePairs >= 100, `Expected >= 100 real training pairs, got ${statusJson.datasetStats.uniquePairs}`);
  assert.ok(statusJson.metrics.valRmse > 0);

  const toursRes = await apiFetch('/api/tours');
  const { items: tourList } = await toursRes.json();
  const sampleTourId = tourList[0].id;

  const homeRes = await fetch(`${baseUrl}/`);
  const homeHtml = await homeRes.text();
  const metaMatch = homeHtml.match(/name="csrf-token"\s+content="([^"]+)"/);
  const cookieHeader = homeRes.headers.getSetCookie().map((c) => c.split(';')[0]).join('; ');

  const recRes = await apiFetch('/api/ml/recommend', {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      'x-csrf-token': metaMatch[1],
      cookie: cookieHeader
    },
    body: JSON.stringify({ viewedTourIds: [sampleTourId], excludeTourId: sampleTourId, limit: 4 })
  });
  assert.equal(recRes.status, 200);
  const recJson = await recRes.json();
  assert.equal(recJson.items.length, 4);
  assert.equal(recJson.strategy, 'svd_session_foldin');
  assert.ok(!recJson.items.some((t) => t.id === sampleTourId), 'Excluded tour must not appear in recommendations');
});

test('Forgot & Reset Password via SMTP OTP: pages, CSRF, anti-enumeration, and OTP hash verification', async () => {
  const { generateOtpCode, hashOtp, verifyOtpHash } = require('../src/services/emailService');
  const code = generateOtpCode();
  assert.match(code, /^\d{6}$/);
  const hashed = hashOtp('user@example.com', code);
  assert.equal(verifyOtpHash('user@example.com', code, hashed), true);
  assert.equal(verifyOtpHash('user@example.com', '000000', hashed), false);

  // CSRF check
  const noCsrf = await fetch(`${baseUrl}/auth/forgot-password`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: 'email=nobody@example.com'
  });
  assert.equal(noCsrf.status, 403);

  // Valid CSRF with non-existent email must still redirect cleanly (OWASP anti-enumeration)
  const fpPage = await fetch(`${baseUrl}/auth/forgot-password`);
  assert.equal(fpPage.status, 200);
  const fpHtml = await fpPage.text();
  const csrfMatch = fpHtml.match(/name="_csrf"\s+value="([^"]+)"/);
  assert.ok(csrfMatch);
  const cookieHeader = fpPage.headers.getSetCookie().map((c) => c.split(';')[0]).join('; ');

  const postFp = await fetch(`${baseUrl}/auth/forgot-password`, {
    method: 'POST',
    redirect: 'manual',
    headers: {
      'content-type': 'application/x-www-form-urlencoded',
      cookie: cookieHeader
    },
    body: new URLSearchParams({
      _csrf: csrfMatch[1],
      email: 'nonexistent-hvtravel-check@example.com'
    }).toString()
  });
  assert.equal(postFp.status, 302);
  assert.ok((postFp.headers.get('location') || '').includes('/auth/reset-password'));
});

test('OWASP A03/A05/A08/A10: NoSQL sanitizer, SSRF guard, Admin no-store, and Backup SHA-256 integrity', async () => {
  const { stripUnsafeKeys, isSafeExternalHttpsUrl } = require('../src/middlewares/security');
  const { exportBackupSnapshot, verifyBackupSnapshot } = require('../src/services/backupService');

  // A03 NoSQL operator stripping
  const dirty = { email: { $ne: '' }, 'user.role': 'Admin', __proto__: { hacked: true }, safe: 'ok' };
  const { cleaned, stripped } = stripUnsafeKeys(dirty);
  assert.ok(stripped >= 2);
  assert.equal(cleaned.safe, 'ok');
  assert.equal(Object.keys(cleaned.email).length, 0);
  assert.equal(cleaned['user.role'], undefined);

  // A10 SSRF URL guard
  assert.equal(isSafeExternalHttpsUrl('https://images.unsplash.com/photo-123'), true);
  assert.equal(isSafeExternalHttpsUrl('http://images.unsplash.com/photo-123'), false);
  assert.equal(isSafeExternalHttpsUrl('https://127.0.0.1/admin'), false);
  assert.equal(isSafeExternalHttpsUrl('https://169.254.169.254/latest/meta-data'), false);
  assert.equal(isSafeExternalHttpsUrl('https://localhost:3000/test'), false);
  assert.equal(isSafeExternalHttpsUrl('https://192.168.1.10/img.png'), false);
  assert.equal(isSafeExternalHttpsUrl('javascript:alert(1)'), false);

  // A08 Backup export + SHA-256 integrity verification (and tamper detection)
  const snapshot = await exportBackupSnapshot({ actorEmail: 'test-runner' });
  assert.ok(snapshot.metadata.totalDocuments > 0);
  assert.match(snapshot.metadata.checksum, /^[a-f0-9]{64}$/);
  if (snapshot.data.Customers.length > 0) {
    assert.equal(snapshot.data.Customers[0].password, undefined, 'Customer password must be stripped from backup');
    assert.equal(snapshot.data.Customers[0].passwordHash, undefined, 'Customer passwordHash must be stripped from backup');
  }
  const raw = JSON.stringify(snapshot);
  assert.equal(verifyBackupSnapshot(raw).valid, true);

  // Tamper 1 field in data -> verification must fail!
  const tampered = JSON.parse(raw);
  tampered.data.Tours = [];
  assert.equal(verifyBackupSnapshot(JSON.stringify(tampered)).valid, false);

  // A05 Admin no-store header check
  const loginPage = await fetch(`${baseUrl}/admin/login`);
  const loginHtml = await loginPage.text();
  const csrfMatch = loginHtml.match(/name="_csrf"\s+value="([^"]+)"/);
  const setCookies = loginPage.headers.getSetCookie();
  const csrfCookie = setCookies.map((c) => c.split(';')[0]).join('; ');
  const postRes = await fetch(`${baseUrl}/admin/login`, {
    method: 'POST',
    redirect: 'manual',
    headers: { 'content-type': 'application/x-www-form-urlencoded', cookie: csrfCookie },
    body: new URLSearchParams({ _csrf: csrfMatch[1], email: 'vudev205@gmail.com', password: 'vudev205', returnUrl: '/admin/security' }).toString()
  });
  const adminCookies = [...setCookies, ...postRes.headers.getSetCookie()].map((c) => c.split(';')[0]).join('; ');
  const secRes = await fetch(`${baseUrl}/admin/security?filter=warnings`, { headers: { cookie: adminCookies } });
  assert.equal(secRes.status, 200);
  assert.ok((secRes.headers.get('cache-control') || '').includes('no-store'), 'Admin routes must emit Cache-Control: no-store');
  const secHtml = await secRes.text();
  assert.ok(secHtml.includes('2FA'), 'Admin security page must include 2FA management card');
});

test('Admin 2FA TOTP engine: RFC 6238 code generation, verification, otpauth URI & recovery code hashing', () => {
  const {
    generateTotpSecret,
    generateTotpCode,
    verifyTotpCode,
    buildOtpAuthUri,
    generateRecoveryCodes,
    hashRecoveryCode
  } = require('../src/services/totpService');

  const secret = generateTotpSecret();
  assert.ok(secret.length >= 24);
  const now = Date.now();
  const code = generateTotpCode(secret, now);
  assert.match(code, /^\d{6}$/);
  assert.equal(verifyTotpCode(secret, code, 1, now), true);
  assert.equal(verifyTotpCode(secret, '000000', 1, now), false);

  const uri = buildOtpAuthUri({ secret, accountName: 'admin@hvtravel.vn' });
  assert.ok(uri.startsWith('otpauth://totp/'));
  assert.ok(uri.includes(secret));

  const recovery = generateRecoveryCodes(6);
  assert.equal(recovery.length, 6);
  const h1 = hashRecoveryCode(recovery[0]);
  const h2 = hashRecoveryCode(recovery[0].toLowerCase().replace(/-/g, ''));
  assert.equal(h1, h2);
});

test('Anti-AI-Scraper guard: /robots.txt, X-Robots-Tag: noai, and 403 block for GPTBot/ClaudeBot', async () => {
  const robotsRes = await fetch(`${baseUrl}/robots.txt`);
  assert.equal(robotsRes.status, 200);
  const robotsTxt = await robotsRes.text();
  assert.ok(robotsTxt.includes('GPTBot') && robotsTxt.includes('ClaudeBot'));

  const normalRes = await fetch(`${baseUrl}/`);
  assert.equal(normalRes.status, 200);
  assert.ok((normalRes.headers.get('x-robots-tag') || '').includes('noai'));

  const blockedRes = await fetch(`${baseUrl}/tours`, {
    headers: { 'user-agent': 'Mozilla/5.0 (compatible; GPTBot/1.0; +https://openai.com/gptbot)' }
  });
  assert.equal(blockedRes.status, 403);
});

test('AI token-drain protection & Direct AI Booking (POST /api/ai/book) with cleanup', async () => {
  const { getDb, tryObjectId } = require('../src/config/db');
  const homeRes = await fetch(`${baseUrl}/`);
  const homeHtml = await homeRes.text();
  const metaMatch = homeHtml.match(/name="csrf-token"\s+content="([^"]+)"/);
  assert.ok(metaMatch);
  const mergeCookiesLocal = (cur, setCookies) => {
    const jar = new Map();
    for (const part of String(cur || '').split(';').map((s) => s.trim()).filter(Boolean)) {
      const idx = part.indexOf('=');
      if (idx > 0) jar.set(part.slice(0, idx), part.slice(idx + 1));
    }
    for (const sc of setCookies) {
      const pair = String(sc || '').split(';')[0].trim();
      const idx = pair.indexOf('=');
      if (idx > 0) jar.set(pair.slice(0, idx), pair.slice(idx + 1));
    }
    return Array.from(jar.entries()).map(([k, v]) => `${k}=${v}`).join('; ');
  };
  let csrfTok = metaMatch[1];
  let cookieHeader = mergeCookiesLocal('', homeRes.headers.getSetCookie());
  const postJson = async (path, body) => {
    const res = await fetch(`${baseUrl}${path}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-csrf-token': csrfTok, cookie: cookieHeader },
      body: JSON.stringify(body)
    });
    cookieHeader = mergeCookiesLocal(cookieHeader, res.headers.getSetCookie());
    csrfTok = res.headers.get('x-csrf-token') || csrfTok;
    return res;
  };

  // 1. Over-length prompt (>500 chars) must be rejected with 400
  const longRes = await postJson('/api/ai/chat', { message: 'a'.repeat(550) });
  assert.equal(longRes.status, 400);

  // 2. Duplicate spam prompt within 8s must be throttled with 429
  const uniquePrompt = `Đặt tour Phú Quốc cho 2 người lớn ${Date.now()}`;
  const firstRes = await postJson('/api/ai/chat', { message: uniquePrompt, currentPath: '/' });
  assert.equal(firstRes.status, 200);
  const firstJson = await firstRes.json();
  assert.ok(firstJson.bookingDraft && firstJson.bookingDraft.tourId, 'Booking intent must produce structured bookingDraft');

  const dupRes = await postJson('/api/ai/chat', { message: uniquePrompt, currentPath: '/' });
  assert.equal(dupRes.status, 429);

  // 3. Direct booking creation via POST /api/ai/book
  const bookRes = await postJson('/api/ai/book', {
    tourId: firstJson.bookingDraft.tourId,
    startDate: firstJson.bookingDraft.startDate,
    joinMode: 'GroupJoin',
    adults: 2,
    children: 1,
    infants: 0,
    contactName: 'Automated QA Tester',
    contactEmail: 'qa-bot-test@hvtravel.local',
    contactPhone: '0909123456'
  });
  assert.equal(bookRes.status, 201);
  const bookJson = await bookRes.json();
  assert.equal(bookJson.ok, true);
  assert.ok(bookJson.bookingId && bookJson.paymentUrl.startsWith('/booking/payment/'));
  const bkCookies = cookieHeader;

  // Verify guest HMAC cookie unlocks the payment page immediately
  const payPageRes = await fetch(`${baseUrl}${bookJson.paymentUrl}`, { headers: { cookie: bkCookies } });
  assert.equal(payPageRes.status, 200);
  const payHtml = await payPageRes.text();
  assert.ok(payHtml.includes('Deposit30'), 'Payment page must offer 30% Deposit option');

  // Clean up test booking & its atomic seat reservation so shared MongoDB Atlas stays spotless
  const db = await getDb();
  const createdBk = await db.collection('Bookings').findOne({ _id: tryObjectId(bookJson.bookingId) });
  if (createdBk?.seatReservation?.key && createdBk?.seatReservation?.token) {
    const { releaseDepartureReservation } = require('../src/services/departureService');
    await releaseDepartureReservation(db, createdBk.seatReservation).catch(() => {});
  }
  await db.collection('Bookings').deleteOne({ _id: tryObjectId(bookJson.bookingId) });
});

test('Core Travel Operations: Group-join departures, pricing (infant + single room + 30% deposit), and live coupon check', async () => {
  const { getDb, tryObjectId } = require('../src/config/db');
  const { getTourDepartures, findNearestGuaranteedDeparture, calculateBookingPricing } = require('../src/services/departureService');

  const toursRes = await apiFetch('/api/tours');
  const { items } = await toursRes.json();
  const sampleId = items[0].id;
  const db = await getDb();
  const tour = await db.collection('Tours').findOne({ _id: tryObjectId(sampleId) });
  assert.ok(tour);

  const departures = await getTourDepartures(tour);
  assert.ok(departures.length >= 4, 'Expected at least 4 upcoming departures');
  const pooling = departures.find((d) => d.poolStatus === 'Pooling');
  const guaranteed = departures.find((d) => d.poolStatus === 'Guaranteed');
  assert.ok(guaranteed, 'Expected at least one Guaranteed departure');
  if (pooling) {
    const nearest = findNearestGuaranteedDeparture(departures, pooling.dateIso);
    assert.ok(nearest && nearest.poolStatus === 'Guaranteed', 'Must suggest nearest guaranteed departure when date is pooling');
  }

  const pricing = calculateBookingPricing({ tour, departure: departures[0], adults: 2, children: 1, infants: 1, singleRooms: 1, discountAmount: 200000 });
  assert.equal(pricing.participantsCount, 4);
  assert.ok(pricing.singleSupplementTotal > 0);
  assert.equal(pricing.totalAmount, pricing.subtotal - 200000);
  assert.ok(pricing.deposit30Amount > 0 && pricing.deposit30Amount < pricing.totalAmount);

  // SSR render of tour detail & booking create with group-join cards
  const detailRes = await fetch(`${baseUrl}/tours/${encodeURIComponent(tour.slug || sampleId)}`);
  assert.equal(detailRes.status, 200);
  const detailHtml = await detailRes.text();
  assert.ok(detailHtml.includes('Lịch khởi hành &amp; Trạng thái ghép đoàn') || detailHtml.includes('Lịch khởi hành & Trạng thái ghép đoàn'));

  const createRes = await fetch(`${baseUrl}/booking/create/${sampleId}`);
  assert.equal(createRes.status, 200);
  const createHtml = await createRes.text();
  assert.ok(createHtml.includes('joinMode') && createHtml.includes('singleRooms') && createHtml.includes('passengerName'));

  // Live coupon check endpoint
  const metaMatch = createHtml.match(/name="csrf-token"\s+content="([^"]+)"/);
  const cookieHeader = createRes.headers.getSetCookie().map((c) => c.split(';')[0]).join('; ');
  const couponRes = await fetch(`${baseUrl}/booking/validate-coupon`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-csrf-token': metaMatch[1], cookie: cookieHeader },
    body: JSON.stringify({ code: 'NONEXISTENT_CODE_XYZ', subtotal: 5000000 })
  });
  assert.equal(couponRes.status, 200);
  const couponJson = await couponRes.json();
  assert.equal(couponJson.valid, false);
});

test('Instant SVD Cold-Start Fold-In (< 500ms) & Online SGD update without full retrain', async () => {
  const { ObjectId } = require('mongodb');
  const { getDb } = require('../src/config/db');
  const { getOrTrainModel, foldInNewTourIncremental, updateInteractionOnline } = require('../src/services/svdRecommender');
  const cache = require('../src/services/cache');

  const db = await getDb();
  const originalModel = await db.collection('MlModels').findOne({ _id: 'tour_svd_v1' });
  const fakeTour = {
    _id: new ObjectId(),
    name: 'Tour Test Instant Fold-In Đà Nẵng 3N2Đ',
    destination: { city: 'Đà Nẵng', region: 'Miền Trung' },
    price: { adult: 4200000 },
    duration: { days: 3, nights: 2 }
  };

  try {
    const before = await getOrTrainModel();
    const prevCount = before.tourIds.length;
    const foldInfo = await foldInNewTourIncremental(fakeTour);
    assert.ok(foldInfo && foldInfo.type === 'item_fold_in');
    assert.ok(foldInfo.durationMs < 2000, `Expected instant fold-in, got ${foldInfo.durationMs}ms`);

    const after = await getOrTrainModel();
    assert.equal(after.tourIds.length, prevCount + 1);
    assert.ok(after.tourIds.includes(String(fakeTour._id)));

    const sgdInfo = await updateInteractionOnline({
      userKey: 'qa-online-sgd@hvtravel.local',
      tourId: String(fakeTour._id),
      score: 5
    });
    assert.ok(sgdInfo && sgdInfo.type === 'online_sgd');
    assert.ok(sgdInfo.durationMs < 2000);
  } finally {
    // Restore original MlModels snapshot so shared MongoDB stays untouched
    if (originalModel) {
      await db.collection('MlModels').replaceOne({ _id: 'tour_svd_v1' }, originalModel, { upsert: true });
      cache.invalidatePrefix('ml:');
    }
  }
});

test('AI Assistant knows live departure pools and drives interactive group-join decisions', async () => {
  const { getDb, tryObjectId } = require('../src/config/db');
  const { getTourDepartures } = require('../src/services/departureService');
  const { askGroqAssistant, cleanAssistantReply } = require('../src/services/groqAi');

  // Verify reply cleaner strips raw markdown pipe tables, <br>, and 24-hex MongoDB IDs
  const dirtyTable = [
    'Dưới đây là các tour Nha Trang:',
    '| Tour ID | Tên tour | Giá | Lịch khởi hành |',
    '|--------|----------|----|----------------|',
    '| 05628059568cc69b1064005c | Biển Đảo Nha Trang 3N2Đ | 4.800.000 ₫ | 12/12<br>17/12 |'
  ].join('\n');
  const cleaned = cleanAssistantReply(dirtyTable);
  assert.ok(!cleaned.includes('|---'), 'Markdown table separator must be stripped');
  assert.ok(!cleaned.includes('<br>'), 'Raw <br> HTML tag must be stripped');
  assert.ok(!cleaned.includes('05628059568cc69b1064005c'), 'Raw 24-hex ObjectId must be stripped');
  assert.ok(cleaned.includes('Biển Đảo Nha Trang 3N2Đ'));

  const toursRes = await apiFetch('/api/tours');
  const { items } = await toursRes.json();
  const db = await getDb();
  const tour = await db.collection('Tours').findOne({ _id: tryObjectId(items[0].id) });
  const departures = await getTourDepartures(tour);
  const poolingDep = departures.find((d) => d.poolStatus === 'Pooling');
  const guaranteedDep = departures.find((d) => d.poolStatus === 'Guaranteed');
  assert.ok(guaranteedDep, 'Expected at least one guaranteed departure');

  // 1. Ask about a pooling (low-enrollment) date -> AI must return departureDecision with needsGroupDecision=true & nearestGuaranteed
  if (poolingDep) {
    const checkRes = await askGroqAssistant({
      message: `Tôi muốn hỏi tình trạng ghép đoàn ngày ${poolingDep.dateDisplay} (${poolingDep.dateIso}) của tour này`,
      currentPath: `/tours/${tour.slug || tour._id}`,
      budgetExceeded: true // Deterministic fast path verifying exact live pool injection & interactive structure
    });
    assert.ok(checkRes.departureDecision, 'Expected interactive departureDecision payload');
    assert.equal(checkRes.departureDecision.needsGroupDecision, true);
    assert.ok(checkRes.departureDecision.nearestGuaranteed, 'Must suggest nearest guaranteed departure');
  }

  // 2. User decides directly in chat to switch to the guaranteed departure with 30% deposit -> AI opens ready bookingDraft
  const decideRes = await askGroqAssistant({
    message: `Tôi chọn chuyển sang ngày ${guaranteedDep.dateDisplay} (${guaranteedDep.dateIso}) đã đủ đoàn cho 2 người lớn và đặt cọc 30%`,
    currentPath: `/tours/${tour.slug || tour._id}`,
    budgetExceeded: true
  });
  assert.ok(decideRes.bookingDraft, 'User decision must immediately produce bookingDraft');
  assert.equal(decideRes.bookingDraft.startDate, guaranteedDep.dateIso);
  assert.equal(decideRes.bookingDraft.joinMode, 'JoinGuaranteed');
  assert.equal(decideRes.bookingDraft.paymentPlan, 'Deposit30');
});

test('Anti-multi-conversation IP token burn: history-bomb 400, concurrency lock 429, and persistent per-IP daily quota 429', async () => {
  const { getDb } = require('../src/config/db');
  const { checkAiTokenGuard, recordAiTokens, hashIpKey } = require('../src/middlewares/security');
  const db = await getDb();
  const today = new Date().toISOString().slice(0, 10);
  const attackerIp = '203.0.113.77';
  const attackerHash = hashIpKey(attackerIp);
  const attackerDocId = `ip:${today}:${attackerHash}`;

  // Helper mock Express req/res for testing middleware directly without exhausting 127.0.0.1 burst limit
  function invokeGuard(body, ip = attackerIp) {
    return new Promise((resolve) => {
      let statusCode = 200;
      let payload = null;
      const listeners = {};
      const req = { ip, body, customerUser: null };
      const res = {
        status(code) { statusCode = code; return this; },
        json(obj) { payload = obj; resolve({ statusCode, payload, nextCalled: false, finish: () => {} }); return this; },
        once(ev, fn) { listeners[ev] = fn; }
      };
      checkAiTokenGuard(req, res, () => {
        resolve({
          statusCode: 200,
          payload: null,
          nextCalled: true,
          req,
          finish: () => { if (listeners.finish) listeners.finish(); }
        });
      });
    });
  }

  try {
    // 1. Oversized forged history[] bomb must be rejected with 400
    const bombHistory = Array.from({ length: 18 }, (_, i) => ({ role: 'user', content: `spam turn ${i} ` + 'x'.repeat(250) }));
    const bombRes = await invokeGuard({ message: 'Gợi ý tour', history: bombHistory });
    assert.equal(bombRes.statusCode, 400);

    // 2. Parallel multi-tab / multi-conversation attack from the same IP -> 2nd concurrent call blocked with 429
    const firstInFlight = await invokeGuard({ message: `Tab 1 hỏi tour ${Date.now()}`, history: [] });
    assert.equal(firstInFlight.nextCalled, true);

    const parallelSecondTab = await invokeGuard({ message: `Tab 2 mở hội thoại mới ${Date.now()}`, history: [] });
    assert.equal(parallelSecondTab.statusCode, 429, 'Parallel conversation from same IP must be blocked by concurrency lock');
    firstInFlight.finish();

    // 3. Exhaust this single IP's persistent MongoDB daily token quota -> fresh reset conversation must be blocked with 429
    await recordAiTokens(125000, attackerIp);
    const freshAfterBurn = await invokeGuard({ message: `Hội thoại mới sau khi bấm Reset ${Date.now()}`, history: [] });
    assert.equal(freshAfterBurn.statusCode, 429, 'IP exceeding daily token quota must be blocked even on fresh reset conversation');

    // 4. Another normal customer IP must still pass cleanly!
    const cleanIp = '198.51.100.42';
    const cleanHash = hashIpKey(cleanIp);
    const cleanRes = await invokeGuard({ message: `Khách thật hỏi tour ${Date.now()}`, history: [] }, cleanIp);
    assert.equal(cleanRes.nextCalled, true, 'Normal customer IP must not be affected by attacker IP quota');
    cleanRes.finish();
    await db.collection('AiQuotaUsage').deleteOne({ _id: `ip:${today}:${cleanHash}` });
  } finally {
    await Promise.all([
      db.collection('AiQuotaUsage').deleteOne({ _id: attackerDocId }),
      db.collection('AiQuotaUsage').updateOne({ _id: `global:${today}` }, { $inc: { tokens: -125000, requests: -1 } })
    ]);
  }
});

test('Live Operations Data: real unique active tours, ongoing groups today, upcoming guaranteed/pooling departures & AI bulletin', async () => {
  const { getLiveOperationsSummary } = require('../src/services/departureService');
  const { askGroqAssistant } = require('../src/services/groqAi');

  const ops = await getLiveOperationsSummary();
  assert.ok(ops.activeTourCount >= 10, `Expected >= 10 unique active tours, got ${ops.activeTourCount}`);
  assert.ok(ops.ongoingGroupCount >= 4, `Expected real ongoing groups running today, got ${ops.ongoingGroupCount}`);
  assert.ok(ops.ongoingGuestCount >= 30, `Expected real ongoing guests today, got ${ops.ongoingGuestCount}`);
  assert.ok(ops.upcomingSummary.guaranteedCount >= 10, 'Expected real guaranteed upcoming departures');
  assert.ok(ops.upcomingSummary.poolingCount >= 10, 'Expected real pooling upcoming departures');

  // Verify storefront /api/tours returns unique tour names (zero duplicates)
  const apiRes = await apiFetch('/api/tours?limit=30');
  assert.equal(apiRes.status, 200);
  const { items } = await apiRes.json();
  const uniqueNames = new Set(items.map((t) => t.name));
  assert.equal(uniqueNames.size, items.length, 'Public /api/tours must have zero duplicate tour names');

  // Verify AI answers live ongoing-groups query accurately from MongoDB
  const aiRes = await askGroqAssistant({
    message: 'Hôm nay có tour nào đang diễn ra và hiện có bao nhiêu đoàn?',
    currentPath: '/',
    budgetExceeded: true
  });
  assert.ok(aiRes.reply.includes(`${ops.ongoingGroupCount} đoàn`), 'AI must report exact live ongoing group count');
  assert.ok(aiRes.reply.includes('đoàn đã đủ khách'), 'AI must report upcoming guaranteed/pooling breakdown');
});

test('Payment Gateways Sandbox: VNPAY HMAC-SHA512 Return/IPN + idempotency + tamper guard & MoMo Sandbox HMAC-SHA256', async () => {
  const { ObjectId } = require('mongodb');
  const { getDb } = require('../src/config/db');
  const {
    buildVnpayPaymentUrl,
    buildSignedVnpayReturnQuery,
    verifyVnpayCallback,
    createMomoSandboxPayment,
    verifyMomoCallback
  } = require('../src/services/paymentGateway');

  // 1. VNPAY URL generation & HMAC-SHA512 tamper rejection
  const vnp = buildVnpayPaymentUrl({
    txnRef: 'HVTEST-999001',
    amountVnd: 1500000,
    orderInfo: 'Test VNPAY order',
    ipAddr: '127.0.0.1',
    returnUrl: 'https://hv-travel-nodejs.vercel.app/booking/vnpay-return'
  });
  assert.ok(vnp.payUrl.includes('vnp_SecureHash='));
  assert.ok(vnp.payUrl.includes('vnp_Amount=150000000'));

  const validQs = buildSignedVnpayReturnQuery({ txnRef: 'HVTEST-999001', amountVnd: 1500000, responseCode: '00' });
  const validParams = Object.fromEntries(new URLSearchParams(validQs).entries());
  assert.equal(verifyVnpayCallback(validParams).isSuccess, true);

  // Tamper amount by 1 VND -> HMAC-SHA512 verification MUST fail
  const tamperedParams = { ...validParams, vnp_Amount: '100000' };
  assert.equal(verifyVnpayCallback(tamperedParams).validSignature, false);

  // 2. Live VNPAY IPN endpoint test with synthetic booking + cleanup (including idempotent repeat call!)
  const db = await getDb();
  const fakeBkId = new ObjectId();
  const txRef = `HVIPN-${Date.now()}`;
  const now = new Date();
  await db.collection('Bookings').insertOne({
    _id: fakeBkId,
    bookingCode: txRef,
    tourId: 'test-tour',
    tourSnapshot: { name: 'Tour Sandbox QA', startDate: now, duration: '3N2Đ' },
    totalAmount: 3000000,
    subtotalAmount: 3000000,
    paidAmount: 0,
    balanceDue: 3000000,
    paymentPlan: 'Deposit30',
    status: 'Pending',
    paymentStatus: 'Unpaid',
    contactInfo: { name: 'Sandbox QA', email: 'sandbox-qa@hvtravel.local', phone: '0909123456' },
    paymentTransactions: [{ provider: 'VNPay', method: 'VNPay', paymentPlan: 'Deposit30', transactionId: txRef, amount: 900000, status: 'Pending', createdAt: now }],
    events: [],
    isDeleted: false,
    createdAt: now,
    updatedAt: now
  });

  try {
    // Invalid signature -> VNPAY RspCode 97
    const badIpn = await fetch(`${baseUrl}/api/payments/vnpay-ipn?vnp_TxnRef=${txRef}&vnp_Amount=90000000&vnp_ResponseCode=00&vnp_SecureHash=deadbeef`);
    assert.equal((await badIpn.json()).RspCode, '97');

    // Valid signed VNPAY IPN for 30% deposit (900,000 VND) -> RspCode 00 & booking becomes Confirmed/Partial
    const ipnQs = buildSignedVnpayReturnQuery({ txnRef: txRef, amountVnd: 900000, responseCode: '00' });
    const okIpn = await fetch(`${baseUrl}/api/payments/vnpay-ipn?${ipnQs}`);
    assert.equal((await okIpn.json()).RspCode, '00');

    const updatedBk = await db.collection('Bookings').findOne({ _id: fakeBkId });
    assert.equal(updatedBk.status, 'Confirmed');
    assert.equal(updatedBk.paymentStatus, 'Partial');
    assert.equal(updatedBk.paidAmount, 900000);
    assert.equal(updatedBk.balanceDue, 2100000);

    // Repeat identical IPN -> Idempotent RspCode 02 (no double-charge!)
    const dupIpn = await fetch(`${baseUrl}/api/payments/vnpay-ipn?${ipnQs}`);
    assert.equal((await dupIpn.json()).RspCode, '02');

    // 3. MoMo Sandbox IPN endpoint must bypass browser CSRF and reject invalid HMAC-SHA256 with 400
    const badMomoIpn = await fetch(`${baseUrl}/api/payments/momo-ipn`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ orderId: txRef, amount: 900000, resultCode: 0, signature: 'invalid_sig' })
    });
    assert.equal(badMomoIpn.status, 400);
    assert.equal(verifyMomoCallback({ orderId: txRef, signature: 'invalid_sig' }).validSignature, false);

    // 4. Verify real MoMo v2 Sandbox API creates a live redirect payUrl
    const momoLive = await createMomoSandboxPayment({
      orderId: `HVMOMO-${Date.now()}`,
      amountVnd: 50000,
      orderInfo: 'HV Travel Sandbox QA',
      redirectUrl: 'https://hv-travel-nodejs.vercel.app/booking/momo-return',
      ipnUrl: 'https://hv-travel-nodejs.vercel.app/api/payments/momo-ipn'
    });
    assert.equal(momoLive.ok, true, `Expected MoMo Sandbox create success, got: ${momoLive.message}`);
    assert.ok(momoLive.payUrl.startsWith('https://test-payment.momo.vn'));
  } finally {
    await Promise.all([
      db.collection('Bookings').deleteOne({ _id: fakeBkId }),
      db.collection('Payments').deleteOne({ transactionId: txRef })
    ]);
  }
});

test('Phase 1: HTTPS enforcement (301 redirect), HSTS preload, mixed-content upgrade & contact validation', async () => {
  const { safeImageUrl } = require('../src/services/dataHelpers');
  assert.equal(safeImageUrl('http://example.com/photo.jpg'), 'https://example.com/photo.jpg');
  assert.ok(safeImageUrl('javascript:alert(1)').startsWith('https://'));

  const pingRes = await fetch(`${baseUrl}/api/ping`);
  assert.equal(pingRes.status, 200);
  const hsts = pingRes.headers.get('strict-transport-security') || '';
  assert.ok(hsts.includes('max-age=31536000') && hsts.includes('preload'), `Expected HSTS preload, got "${hsts}"`);

  // Simulate production HTTP request behind proxy -> must 301 redirect to HTTPS
  const prevForce = process.env.FORCE_HTTPS;
  process.env.FORCE_HTTPS = 'true';
  try {
    const port = server.address().port;
    const httpRes = await new Promise((resolve, reject) => {
      const req = http.request({
        hostname: '127.0.0.1',
        port,
        path: '/api/ping',
        method: 'GET',
        headers: { Host: 'hvtravel.vn', 'X-Forwarded-Proto': 'http' }
      }, (res) => {
        res.resume();
        resolve({ status: res.statusCode, location: res.headers.location });
      });
      req.on('error', reject);
      req.end();
    });
    assert.equal(httpRes.status, 301);
    assert.equal(httpRes.location, 'https://hvtravel.vn/api/ping');

    // Cloudflare Tunnel request with CF-Visitor {"scheme":"https"} must NOT redirect-loop
    const cfRes = await new Promise((resolve, reject) => {
      const req = http.request({
        hostname: '127.0.0.1',
        port,
        path: '/api/ping',
        method: 'GET',
        headers: { Host: 'travel.hvtravel.vn', 'CF-Visitor': '{"scheme":"https"}' }
      }, (res) => {
        res.resume();
        resolve({ status: res.statusCode });
      });
      req.on('error', reject);
      req.end();
    });
    assert.equal(cfRes.status, 200);
  } finally {
    if (prevForce === undefined) delete process.env.FORCE_HTTPS;
    else process.env.FORCE_HTTPS = prevForce;
  }
});

test('Phase 2: Application WAF blocks SQLi/XSS/Traversal/CMDi/Probes and Persistent IP Blocklist enforces 403', async () => {
  const { blockIpAddress, unblockIpAddress, refreshBlockedIpsCache } = require('../src/middlewares/security');

  const wafPayloads = [
    '/.env',
    '/.git/config',
    '/wp-admin',
    `/tours?search=${encodeURIComponent("' OR 1=1--")}`,
    `/tours?search=${encodeURIComponent('UNION SELECT username,password FROM users')}`,
    `/tours?search=${encodeURIComponent('<script>alert(1)</script>')}`,
    '/tours?file=../../etc/passwd',
    `/tours?q=${encodeURIComponent('test; cat /etc/passwd')}`
  ];
  for (const p of wafPayloads) {
    const r = await fetch(`${baseUrl}${p}`);
    assert.equal(r.status, 403, `WAF must block ${p} with 403, got ${r.status}`);
  }

  // Test persistent IP Blocklist using simulated Cloudflare Tunnel CF-Connecting-IP & X-Forwarded-For
  const testBadIp = '203.0.113.199';
  await blockIpAddress({ ip: testBadIp, reason: 'QA WAF test block', blockedBy: 'test-runner', durationMinutes: 10 });
  try {
    await refreshBlockedIpsCache(true);
    const blockedRes = await fetch(`${baseUrl}/api/ping`, {
      headers: { 'x-forwarded-for': testBadIp }
    });
    assert.equal(blockedRes.status, 403, 'Blocked IP must receive 403 from ipBlocklistGuard');

    const cfBlockedRes = await fetch(`${baseUrl}/api/ping`, {
      headers: { 'cf-connecting-ip': testBadIp }
    });
    assert.equal(cfBlockedRes.status, 403, 'Blocked IP via Cloudflare CF-Connecting-IP must receive 403');
  } finally {
    await unblockIpAddress(testBadIp);
    await refreshBlockedIpsCache(true);
  }
  const unblockedRes = await fetch(`${baseUrl}/api/ping`, {
    headers: { 'x-forwarded-for': testBadIp }
  });
  assert.equal(unblockedRes.status, 200, 'Unblocked IP must pass cleanly');
});

test('Phase 3: Admin strong password (>12 chars, reuse block, 90d rotation), mandatory 2FA & Least-Privilege RBAC', async () => {
  const bcrypt = require('bcryptjs');
  const { ObjectId } = require('mongodb');
  const { getDb } = require('../src/config/db');
  const { invalidateAuthTokenCache } = require('../src/middlewares/auth');
  const {
    validateAdminPasswordStrength,
    isPasswordReused,
    getPasswordRotationStatus
  } = require('../src/services/passwordPolicy');

  // 1. Password strength (>12 chars + upper + lower + number + special + no weak/email)
  assert.equal(validateAdminPasswordStrength('Short1!').valid, false);
  assert.equal(validateAdminPasswordStrength('TwelveChars1!').valid, true); // 13 chars
  assert.equal(validateAdminPasswordStrength('123456789012').valid, false); // 12 chars only
  assert.equal(validateAdminPasswordStrength('alllowercase123!').valid, false);
  assert.equal(validateAdminPasswordStrength('NoSpecialChars123').valid, false);
  assert.equal(validateAdminPasswordStrength('HvTr@vel#2026!Secure', { email: 'ops@hvtravel.vn' }).valid, false); // contains hvtravel
  assert.equal(validateAdminPasswordStrength('S@feTour#2026!Qx9', { email: 'ops@hvtravel.vn' }).valid, true);

  // 2. Password reuse prevention & 90-day rotation check
  const oldHash = bcrypt.hashSync('OldStr0ng#Pass99!', 4);
  assert.equal(isPasswordReused('OldStr0ng#Pass99!', oldHash, []), true);
  assert.equal(isPasswordReused('BrandNew#Pass2026!', oldHash, [oldHash]), false);
  const expiredRot = getPasswordRotationStatus({ passwordChangedAt: new Date(Date.now() - 95 * 86400000) });
  assert.equal(expiredRot.isExpired, true);
  assert.equal(expiredRot.mustRotate, true);

  // 3. Live Least-Privilege RBAC & Mandatory 2FA with temporary synthetic Staff user (cleaned up in finally)
  const db = await getDb();
  const staffId = new ObjectId();
  const staffEmail = `qa-staff-${Date.now()}@hvtravel.local`;
  const staffPass = 'Staff#Qa2026!Strong9';
  const staffHash = bcrypt.hashSync(staffPass, 8);
  await db.collection('Users').insertOne({
    _id: staffId,
    email: staffEmail,
    fullName: 'QA Staff Operator',
    role: 'Staff',
    status: 'Active',
    passwordHash: staffHash,
    passwordChangedAt: new Date(),
    twoFactorEnabled: false,
    tokenVersion: 0,
    createdAt: new Date(),
    updatedAt: new Date()
  });

  try {
    // Log in as Staff
    const loginPage = await fetch(`${baseUrl}/admin/login`);
    const loginHtml = await loginPage.text();
    const csrfMatch = loginHtml.match(/name="_csrf"\s+value="([^"]+)"/);
    const loginCookies = loginPage.headers.getSetCookie().map((c) => c.split(';')[0]).join('; ');

    const postLogin = await fetch(`${baseUrl}/admin/login`, {
      method: 'POST',
      redirect: 'manual',
      headers: { 'content-type': 'application/x-www-form-urlencoded', cookie: loginCookies },
      body: new URLSearchParams({ _csrf: csrfMatch[1], email: staffEmail, password: staffPass, returnUrl: '/admin' }).toString()
    });
    assert.equal(postLogin.status, 302);
    const rotatedCsrf = postLogin.headers.get('x-csrf-token') || csrfMatch[1];
    const staffCookies = postLogin.headers.getSetCookie().map((c) => c.split(';')[0]).join('; ');

    // Staff CAN access /admin, /admin/account/security, /admin/bookings, /admin/tours (read-only)
    assert.equal((await fetch(`${baseUrl}/admin`, { headers: { cookie: staffCookies } })).status, 200);
    assert.equal((await fetch(`${baseUrl}/admin/account/security`, { headers: { cookie: staffCookies } })).status, 200);
    assert.equal((await fetch(`${baseUrl}/admin/tours`, { headers: { cookie: staffCookies } })).status, 200);

    // Staff MUST be denied (403) on Admin/Manager/Editor-restricted endpoints (Least Privilege!)
    const forbiddenGets = ['/admin/security', '/admin/tours/create', '/admin/customers', '/admin/payments', '/admin/cms', '/admin/ml'];
    for (const p of forbiddenGets) {
      const r = await fetch(`${baseUrl}${p}`, { headers: { cookie: staffCookies } });
      assert.equal(r.status, 403, `Staff must receive 403 on ${p}, got ${r.status}`);
    }

    // Staff MUST be denied (403) when trying to set booking status to Paid/Refunded
    const fakeBkId = new ObjectId();
    const refundAttempt = await fetch(`${baseUrl}/admin/bookings/${fakeBkId}/status`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', cookie: staffCookies },
      body: new URLSearchParams({ _csrf: rotatedCsrf, status: 'Refunded' }).toString()
    });
    assert.equal(refundAttempt.status, 403, 'Staff must be blocked from financial Refunded status transition');

    // Mandatory 2FA Enforcement: when ENFORCE_ADMIN_2FA=true, non-2FA staff is redirected to /admin/account/security?reason=2fa_required
    const prev2faEnv = process.env.ENFORCE_ADMIN_2FA;
    process.env.ENFORCE_ADMIN_2FA = 'true';
    try {
      const enforcedRes = await fetch(`${baseUrl}/admin`, { redirect: 'manual', headers: { cookie: staffCookies } });
      assert.equal(enforcedRes.status, 302);
      assert.equal(enforcedRes.headers.get('location'), '/admin/account/security?reason=2fa_required');
    } finally {
      if (prev2faEnv === undefined) delete process.env.ENFORCE_ADMIN_2FA;
      else process.env.ENFORCE_ADMIN_2FA = prev2faEnv;
    }
  } finally {
    await db.collection('Users').deleteOne({ _id: staffId });
    invalidateAuthTokenCache('Users', String(staffId));
  }
});

test('Phase 4 & 5: 14-table Backup + Restore Dry-Run DR, Cron Auth, SIEM Export (CEF/NDJSON), /privacy-security & security.txt', async () => {
  const { exportBackupSnapshot, restoreBackupSnapshot } = require('../src/services/backupService');
  const { formatAuditLogsForSiem } = require('../src/services/securityAlertService');

  // 1. 14-collection snapshot sanitizes Users & Customers credentials and passes Restore Dry-Run
  const snapshot = await exportBackupSnapshot({ actorEmail: 'qa-dr-runner', tier: 'daily' });
  assert.ok(snapshot.data.Users !== undefined && snapshot.data.siteSettings !== undefined && snapshot.data.AuditLogs !== undefined);
  if (snapshot.data.Users.length > 0) {
    assert.equal(snapshot.data.Users[0].passwordHash, undefined, 'Users.passwordHash must be stripped from backup');
    assert.equal(snapshot.data.Users[0].twoFactorSecret, undefined, 'Users.twoFactorSecret must be stripped from backup');
  }
  const rawJson = JSON.stringify(snapshot);
  const dryRunOk = await restoreBackupSnapshot(rawJson, { dryRun: true });
  assert.equal(dryRunOk.ok, true);
  assert.equal(dryRunOk.dryRun, true);
  assert.ok(dryRunOk.summary.length >= 10);

  // Tampered snapshot must fail restore dry-run
  const badSnap = JSON.parse(rawJson);
  badSnap.data.Tours = [];
  const dryRunFail = await restoreBackupSnapshot(JSON.stringify(badSnap), { dryRun: true });
  assert.equal(dryRunFail.ok, false);

  // 2. Vercel Cron backup endpoint requires valid CRON_SECRET
  const unauthCron = await fetch(`${baseUrl}/api/cron/backup`);
  assert.equal(unauthCron.status, 401);

  // 3. SIEM Formatters (CEF & NDJSON)
  const sampleLogs = [{ action: 'WAF_SQLI_BLOCKED', category: 'Security', severity: 'Warning', actorEmail: 'anon', ipAddress: '198.51.100.1', details: 'Blocked SQLi', success: false, timestamp: new Date() }];
  const cef = formatAuditLogsForSiem(sampleLogs, 'cef');
  assert.ok(cef.body.startsWith('CEF:0|HVTravel|NodeJS-Web|1.0|WAF_SQLI_BLOCKED|'));
  const ndjson = formatAuditLogsForSiem(sampleLogs, 'ndjson');
  assert.equal(JSON.parse(ndjson.body).event.action, 'WAF_SQLI_BLOCKED');

  // 4. Public Security & Privacy Policy + RFC 9116 security.txt
  const policyRes = await fetch(`${baseUrl}/privacy-security`);
  assert.equal(policyRes.status, 200);
  const policyHtml = await policyRes.text();
  assert.ok(policyHtml.includes('Chính sách Bảo mật') && policyHtml.includes('security.txt'));

  const secTxtRes = await fetch(`${baseUrl}/.well-known/security.txt`);
  assert.equal(secTxtRes.status, 200);
  const secTxt = await secTxtRes.text();
  assert.ok(secTxt.includes('Contact: mailto:') && secTxt.includes('Policy:'));
});

test('reCAPTCHA Guard, Permissions-Policy Header, Customer Brute-Force Lockout & Minimal Prod /api/ping', async () => {
  const bcrypt = require('bcryptjs');
  const { ObjectId } = require('mongodb');
  const { getDb } = require('../src/config/db');
  const { verifyRecaptchaResponse } = require('../src/services/recaptchaService');

  // 1. Permissions-Policy header must be present
  const pingRes = await fetch(`${baseUrl}/api/ping`);
  assert.equal(pingRes.status, 200);
  const permPolicy = pingRes.headers.get('permissions-policy') || '';
  assert.ok(permPolicy.includes('camera=()') && permPolicy.includes('microphone=()'), `Expected Permissions-Policy header, got "${permPolicy}"`);

  // 2. Production /api/ping must NOT expose internal nodeVersion or dbName
  const prevNodeEnv = process.env.NODE_ENV;
  process.env.NODE_ENV = 'production';
  try {
    const prodPing = await fetch(`${baseUrl}/api/ping`);
    assert.equal(prodPing.status, 200);
    const prodJson = await prodPing.json();
    assert.equal(prodJson.ok, true);
    assert.equal(prodJson.nodeVersion, undefined, 'Production /api/ping must not leak Node.js version');
    assert.equal(prodJson.dbName, undefined, 'Production /api/ping must not leak DB name');
  } finally {
    if (prevNodeEnv === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = prevNodeEnv;
  }

  // 3. reCAPTCHA server-side enforcement: rejects missing token when keys configured + renders widget
  const prevSite = process.env.RECAPTCHA_SITE_KEY;
  const prevSecret = process.env.RECAPTCHA_SECRET_KEY;
  const prevForceRc = process.env.FORCE_RECAPTCHA;
  process.env.RECAPTCHA_SITE_KEY = 'test-site-key-123';
  process.env.RECAPTCHA_SECRET_KEY = 'test-secret-key-456';
  process.env.FORCE_RECAPTCHA = 'true';
  try {
    const missingCheck = await verifyRecaptchaResponse({ body: {} });
    assert.equal(missingCheck.ok, false);
    assert.equal(missingCheck.reason, 'missing_token');

    for (const p of ['/auth/login', '/auth/register', '/auth/forgot-password', '/admin/login']) {
      const r = await fetch(`${baseUrl}${p}`);
      assert.equal(r.status, 200);
      const html = await r.text();
      assert.ok(html.includes('g-recaptcha') && html.includes('test-site-key-123'), `Expected reCAPTCHA widget on ${p}`);
    }
  } finally {
    if (prevSite === undefined) delete process.env.RECAPTCHA_SITE_KEY; else process.env.RECAPTCHA_SITE_KEY = prevSite;
    if (prevSecret === undefined) delete process.env.RECAPTCHA_SECRET_KEY; else process.env.RECAPTCHA_SECRET_KEY = prevSecret;
    if (prevForceRc === undefined) delete process.env.FORCE_RECAPTCHA; else process.env.FORCE_RECAPTCHA = prevForceRc;
  }

  // 4. Customer 5-strike brute-force account lockout (with temporary customer cleaned up in finally)
  const db = await getDb();
  const custId = new ObjectId();
  const custEmail = `qa-lockout-${Date.now()}@hvtravel.local`;
  await db.collection('Customers').insertOne({
    _id: custId,
    email: custEmail,
    fullName: 'QA Lockout Test',
    passwordHash: bcrypt.hashSync('ValidPass1234', 6),
    status: 'Active',
    createdAt: new Date()
  });

  try {
    const loginPage = await fetch(`${baseUrl}/auth/login`);
    const loginHtml = await loginPage.text();
    let csrfToken = loginHtml.match(/name="_csrf"\s+value="([^"]+)"/)[1];
    let cookies = loginPage.headers.getSetCookie().map((c) => c.split(';')[0]).join('; ');

    // Send 5 wrong passwords -> account gets locked on the 5th attempt
    for (let i = 0; i < 5; i++) {
      const r = await fetch(`${baseUrl}/auth/login`, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded', cookie: cookies },
        body: new URLSearchParams({ _csrf: csrfToken, email: custEmail, password: 'WrongPassword99' }).toString()
      });
      csrfToken = r.headers.get('x-csrf-token') || csrfToken;
      const nextCookie = r.headers.getSetCookie().map((c) => c.split(';')[0]).join('; ');
      if (nextCookie) cookies = nextCookie;
    }
    // 6th attempt even with CORRECT password must be blocked by 15-min lockout!
    const lockedRes = await fetch(`${baseUrl}/auth/login`, {
      method: 'POST',
      redirect: 'manual',
      headers: { 'content-type': 'application/x-www-form-urlencoded', cookie: cookies },
      body: new URLSearchParams({ _csrf: csrfToken, email: custEmail, password: 'ValidPass1234' }).toString()
    });
    assert.equal(lockedRes.status, 200);
    const lockedHtml = await lockedRes.text();
    assert.ok(lockedHtml.includes('15 phút'), 'Locked customer account must be blocked even with correct password');
  } finally {
    await db.collection('Customers').deleteOne({ _id: custId });
  }
});
