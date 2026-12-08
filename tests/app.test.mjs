import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const app = require('../src/app');
const { closeDb } = require('../src/config/db');

let server;
let baseUrl;

test.before(async () => {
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
  const res = await fetch(`${baseUrl}/api/tours`);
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
  const apiRes = await fetch(`${baseUrl}/api/tours`);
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

  const apiToursRes = await fetch(`${baseUrl}/api/tours`);
  assert.equal(apiToursRes.status, 200);
  assert.ok((apiToursRes.headers.get('cache-control') || '').includes('s-maxage='), 'Expected Edge cache on /api/tours');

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
  assert.ok(['groq', 'fallback'].includes(aiJson.mode));
});

test('Biased SVD ML Recommender: /api/ml/status and POST /api/ml/recommend with Fold-in', async () => {
  const statusRes = await fetch(`${baseUrl}/api/ml/status`);
  assert.equal(statusRes.status, 200);
  const statusJson = await statusRes.json();
  assert.ok(statusJson.datasetStats.uniquePairs >= 100, `Expected >= 100 real training pairs, got ${statusJson.datasetStats.uniquePairs}`);
  assert.ok(statusJson.metrics.valRmse > 0);

  const toursRes = await fetch(`${baseUrl}/api/tours`);
  const { items: tourList } = await toursRes.json();
  const sampleTourId = tourList[0].id;

  const homeRes = await fetch(`${baseUrl}/`);
  const homeHtml = await homeRes.text();
  const metaMatch = homeHtml.match(/name="csrf-token"\s+content="([^"]+)"/);
  const cookieHeader = homeRes.headers.getSetCookie().map((c) => c.split(';')[0]).join('; ');

  const recRes = await fetch(`${baseUrl}/api/ml/recommend`, {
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
});
