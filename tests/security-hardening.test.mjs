// P1/P2 hardening: API client tokens, data minimisation, honeypots, login throttling & anti-enumeration,
// 2FA brute-force/replay, key separation, JWT/cookie hardening, expiring booking tokens, body limits, nonce CSP.
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
// Deterministic tests: the HIBP breach screen has its own mocked test in security-demo.test.mjs
process.env.PASSWORD_BREACH_CHECK = 'false';
const app = require('../src/app');
const { getDb, closeDb } = require('../src/config/db');
const { ObjectId } = require('mongodb');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const { hashIpKey, issueApiClientToken, verifyApiClientToken, unblockIpAddress, refreshBlockedIpsCache } = require('../src/middlewares/security');
const { signCustomerSession, signPending2faSession } = require('../src/middlewares/auth');
const { getSecret, getMasterSecret } = require('../src/services/secrets');
const { cookieName, cookieOptions } = require('../src/services/cookies');
const { signBookingAccessToken, verifyBookingAccessToken } = require('../src/services/dataHelpers');
const { generateTotpSecret, generateTotpCode, findMatchingRecoveryHash } = require('../src/services/totpService');
const { clearAllLoginFailures, verifyPasswordTimingSafe } = require('../src/services/loginThrottle');

let server;
let baseUrl;
const usedTestIps = new Set();
let ipCounter = Math.floor(Math.random() * 200);
function freshIp() {
  ipCounter = (ipCounter % 250) + 1;
  const ip = `203.0.113.${ipCounter}`;
  usedTestIps.add(ip);
  return ip;
}

const asIp = (ip, headers = {}) => ({ ...headers, 'cf-connecting-ip': ip });

async function pageToken(ip) {
  const html = await (await fetch(`${baseUrl}/`, { headers: asIp(ip) })).text();
  return html.match(/name="hv-api-token"\s+content="([^"]+)"/)?.[1];
}

async function formSession(path, ip) {
  const res = await fetch(`${baseUrl}${path}`, { headers: asIp(ip) });
  const html = await res.text();
  return {
    csrf: html.match(/name="_csrf"\s+value="([^"]+)"/)?.[1],
    cookie: res.headers.getSetCookie().map((c) => c.split(';')[0]).join('; ')
  };
}

function captureCookie(signer, ...args) {
  let header = '';
  signer({ cookie: (name, value) => { header = `${name}=${value}`; } }, ...args);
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

const postForm = (path, ip, cookie, fields) => fetch(`${baseUrl}${path}`, {
  method: 'POST',
  redirect: 'manual',
  headers: asIp(ip, { 'content-type': 'application/x-www-form-urlencoded', cookie }),
  body: new URLSearchParams(fields).toString()
});

test.before(async () => {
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
    const hashes = Array.from(usedTestIps).map((ip) => hashIpKey(ip));
    if (hashes.length) {
      await db.collection('RateLimitBuckets').deleteMany({ _id: { $regex: new RegExp(`:(?:${hashes.join('|')})$`) } });
    }
  } catch {}
  if (server) await new Promise((resolve) => server.close(resolve));
  await closeDb();
});

// ---------------------------------------------------------------------------
// P1 · Anti-scraping
// ---------------------------------------------------------------------------
test('Catalogue API requires a fresh, IP-bound X-HV-Client token and is never shared-cached', async () => {
  const ipA = freshIp();
  const ipB = freshIp();
  const tokenA = await pageToken(ipA);
  assert.ok(tokenA, 'Pages embed hv-api-token');

  const noToken = await fetch(`${baseUrl}/api/tours`, { headers: asIp(ipA) });
  assert.equal(noToken.status, 401);
  assert.equal((await noToken.json()).code, 'API_CLIENT_TOKEN_REQUIRED');

  const stolen = await fetch(`${baseUrl}/api/tours`, { headers: asIp(ipB, { 'x-hv-client': tokenA }) });
  assert.equal(stolen.status, 401, 'Token minted for IP A must not work from IP B (no proxy-pool replay)');

  const tampered = await fetch(`${baseUrl}/api/tours`, { headers: asIp(ipA, { 'x-hv-client': tokenA.replace(/.$/, (c) => (c === '0' ? '1' : '0')) }) });
  assert.equal(tampered.status, 401);

  const ok = await fetch(`${baseUrl}/api/tours`, { headers: asIp(ipA, { 'x-hv-client': tokenA }) });
  assert.equal(ok.status, 200);
  assert.ok((ok.headers.get('cache-control') || '').startsWith('private'));

  // Expired tokens are rejected
  const realNow = Date.now;
  const fakeReq = { socket: { remoteAddress: '127.0.0.1' }, ip: '127.0.0.1', get: () => ipA };
  Date.now = () => realNow() - 2 * 60 * 60 * 1000;
  const oldToken = issueApiClientToken(fakeReq);
  Date.now = realNow;
  assert.equal(verifyApiClientToken(fakeReq, oldToken), false);
  assert.equal(verifyApiClientToken(fakeReq, issueApiClientToken(fakeReq)), true);
});

test('Tour detail API returns an allow-listed DTO and hides unpublished tours', async () => {
  const ip = freshIp();
  const token = await pageToken(ip);
  const list = await (await fetch(`${baseUrl}/api/tours?limit=1`, { headers: asIp(ip, { 'x-hv-client': token }) })).json();
  const slug = list.items[0].slug;

  const detail = await fetch(`${baseUrl}/api/tours/${encodeURIComponent(slug)}`, { headers: asIp(ip, { 'x-hv-client': token }) });
  assert.equal(detail.status, 200);
  const body = await detail.json();
  for (const leaked of ['_id', 'departures', 'currentParticipants', 'createdAt', 'updatedAt', 'status', 'generatedInclusions']) {
    assert.ok(!(leaked in body), `Internal field "${leaked}" must not be exposed`);
  }
  assert.equal(body.slug, slug);
  assert.ok(typeof body.price === 'number');

  const db = await getDb();
  const hiddenId = new ObjectId();
  const hiddenSlug = `qa-hidden-${Date.now()}`;
  await db.collection('Tours').insertOne({ _id: hiddenId, slug: hiddenSlug, name: 'QA Hidden Tour', status: 'Hidden', createdAt: new Date() });
  try {
    const hidden = await fetch(`${baseUrl}/api/tours/${hiddenSlug}`, { headers: asIp(ip, { 'x-hv-client': token }) });
    assert.equal(hidden.status, 404, 'Hidden/Draft tours must 404 on the public API');
    const byId = await fetch(`${baseUrl}/api/tours/${hiddenId}`, { headers: asIp(ip, { 'x-hv-client': token }) });
    assert.equal(byId.status, 404);
  } finally {
    await db.collection('Tours').deleteOne({ _id: hiddenId });
  }
});

test('Honeypot trap link bans crawlers that follow it (robots-disallowed, hidden in footer)', async () => {
  const robots = await (await fetch(`${baseUrl}/robots.txt`)).text();
  assert.ok(robots.includes('Disallow: /hv-internal/'));
  const homeHtml = await (await fetch(`${baseUrl}/`)).text();
  assert.ok(homeHtml.includes('href="/hv-internal/catalog-export"') && homeHtml.includes('aria-hidden="true"'));

  const botIp = freshIp();
  try {
    const trap = await fetch(`${baseUrl}/hv-internal/catalog-export`, { headers: asIp(botIp, { 'user-agent': 'python-requests/2.31' }) });
    assert.equal(trap.status, 404, 'Trap looks like an ordinary missing page');
    const after = await fetch(`${baseUrl}/tours`, { headers: asIp(botIp) });
    assert.equal(after.status, 403, 'Crawler IP is banned after touching the trap');

    // Loopback / operators are never banned by the trap
    const localTrap = await fetch(`${baseUrl}/hv-internal/catalog-export`);
    assert.equal(localTrap.status, 404);
    assert.equal((await fetch(`${baseUrl}/api/ping`)).status, 200);
  } finally {
    await unblockIpAddress(botIp);
    await refreshBlockedIpsCache(true);
  }
});

test('Invisible form honeypot silently drops bot submissions on the contact form', async () => {
  const ip = freshIp();
  const { csrf, cookie } = await formSession('/contact', ip);
  const marker = `QA honeypot ${Date.now()}`;
  const res = await postForm('/contact', ip, cookie, {
    _csrf: csrf, fullName: 'Bot Bot', email: 'bot@gmail.com', message: marker, website: 'http://spam.example'
  });
  assert.equal(res.status, 302);
  assert.equal(res.headers.get('location'), '/contact?sent=1', 'Bot is told it succeeded');
  const db = await getDb();
  assert.equal(await db.collection('ContactMessages').countDocuments({ message: marker }), 0, 'Nothing stored');
});

// ---------------------------------------------------------------------------
// P1 · Authentication hardening
// ---------------------------------------------------------------------------
test('Login lockout is per (account, client): attackers lock only themselves; unknown e-mails look identical', async () => {
  const db = await getDb();
  const email = `qa-throttle-${Date.now()}@hvtravel-qa.vn`;
  const ghost = `qa-ghost-${Date.now()}@hvtravel-qa.vn`;
  const customerId = new ObjectId();
  await db.collection('Customers').insertOne({ _id: customerId, email, fullName: 'QA Throttle', passwordHash: bcrypt.hashSync('Hv#Valid2026', 4), status: 'Active', createdAt: new Date() });
  const errorText = (html) => (html.match(/bg-red-50[^>]*>([^<]+)</) || [])[1]?.trim();

  try {
    const attacker = freshIp();
    let { csrf, cookie } = await formSession('/auth/login', attacker);
    const login = async (ip, user, password) => {
      const res = await postForm('/auth/login', ip, cookie, { _csrf: csrf, email: user, password });
      cookie = mergeCookies(cookie, res.headers.getSetCookie());
      csrf = res.headers.get('x-csrf-token') || csrf;
      return res;
    };

    const firstReal = errorText(await (await login(attacker, email, 'Wrong#Pass1')).text());
    const firstGhost = errorText(await (await login(attacker, ghost, 'Wrong#Pass1')).text());
    assert.equal(firstReal, firstGhost, 'Same message whether or not the account exists');

    let lastReal = '';
    let lastGhost = '';
    for (let i = 0; i < 4; i++) {
      lastReal = errorText(await (await login(attacker, email, 'Wrong#Pass1')).text());
      lastGhost = errorText(await (await login(attacker, ghost, 'Wrong#Pass1')).text());
    }
    assert.match(lastReal, /khóa 15 phút/);
    assert.equal(lastReal, lastGhost, 'Lockout behaves identically for unknown e-mails (no enumeration)');

    const attackerCorrect = await login(attacker, email, 'Hv#Valid2026');
    assert.equal(attackerCorrect.status, 200, 'Locked client stays locked even with the right password');

    const owner = freshIp();
    const ownerSession = await formSession('/auth/login', owner);
    const ownerLogin = await postForm('/auth/login', owner, ownerSession.cookie, { _csrf: ownerSession.csrf, email, password: 'Hv#Valid2026' });
    assert.equal(ownerLogin.status, 302, 'Real owner on another network is NOT locked out by the attacker');
    assert.equal(ownerLogin.headers.get('location'), '/portal');
  } finally {
    await db.collection('Customers').deleteOne({ _id: customerId });
    await clearAllLoginFailures('customer', email);
    await clearAllLoginFailures('customer', ghost);
  }
});

test('verifyPasswordTimingSafe always runs bcrypt and never accepts a missing hash', async () => {
  const hash = bcrypt.hashSync('Hv#Valid2026', 4);
  assert.equal(await verifyPasswordTimingSafe('Hv#Valid2026', hash), true);
  assert.equal(await verifyPasswordTimingSafe('Hv#Valid2026', null), false);
  assert.equal(await verifyPasswordTimingSafe('wrong', hash), false);
});

test('Admin 2FA: one-time TOTP (replay blocked) and lock after 5 wrong codes', async () => {
  const db = await getDb();
  const userId = new ObjectId();
  const secret = generateTotpSecret();
  const user = {
    _id: userId,
    email: `qa-2fa-${Date.now()}@hvtravel-qa.vn`,
    fullName: 'QA TwoFactor',
    role: 'Admin',
    status: 'Active',
    passwordHash: bcrypt.hashSync('Hv#Admin-Strong-2026', 4),
    passwordChangedAt: new Date(),
    twoFactorEnabled: true,
    twoFactorSecret: secret,
    twoFactorRecoveryHashes: [],
    createdAt: new Date()
  };
  await db.collection('Users').insertOne(user);

  try {
    const ip = freshIp();
    let { csrf, cookie: csrfCookie } = await formSession('/admin/login', ip);
    const submit = async (code) => {
      const pending = captureCookie(signPending2faSession, user, '/admin');
      const res = await postForm('/admin/login/2fa', ip, mergeCookies(csrfCookie, [pending]), { _csrf: csrf, code });
      csrfCookie = mergeCookies(csrfCookie, res.headers.getSetCookie());
      csrf = res.headers.get('x-csrf-token') || csrf;
      return res;
    };

    const code = generateTotpCode(secret);
    const ok = await submit(code);
    assert.equal(ok.status, 302);
    assert.equal(ok.headers.get('location'), '/admin');

    const replay = await submit(code);
    assert.equal(replay.status, 200);
    assert.ok((await replay.text()).includes('đã được sử dụng'), 'Re-used TOTP code must be rejected');

    const wrong = code === '000000' ? '111111' : '000000';
    for (let i = 1; i <= 4; i++) {
      const r = await submit(wrong);
      assert.equal(r.status, 200);
      assert.ok((await r.text()).includes(`còn ${5 - i} lần thử`));
    }
    const fifth = await submit(wrong);
    assert.equal(fifth.headers.get('location'), '/admin/login?reason=2fa_locked');

    const whileLocked = await submit(generateTotpCode(secret, Date.now() + 30000));
    assert.equal(whileLocked.headers.get('location'), '/admin/login?reason=2fa_locked', '2FA stays locked even for a valid code');
  } finally {
    await db.collection('Users').deleteOne({ _id: userId });
  }
});

test('Recovery codes issued before key separation still verify (legacy hash) exactly once', () => {
  const crypto = require('crypto');
  const legacy = crypto.createHmac('sha256', process.env.JWT_SECRET || 'hv-travel-2fa-salt').update('ABCD1234').digest('hex');
  assert.equal(findMatchingRecoveryHash('abcd-1234', [legacy]), legacy);
  assert.equal(findMatchingRecoveryHash('abcd-9999', [legacy]), null);
});

// ---------------------------------------------------------------------------
// P2 · Keys, tokens, cookies
// ---------------------------------------------------------------------------
test('Per-purpose secrets are independent of each other and of JWT_SECRET', () => {
  const purposes = ['csrf', 'otp', 'booking-token', 'api-token', 'ip-hash', 'recovery-code', 'login-throttle'];
  const keys = purposes.map((p) => getSecret(p));
  assert.equal(new Set(keys).size, purposes.length);
  assert.ok(!keys.includes(getMasterSecret()));
  assert.equal(getSecret('otp'), getSecret('otp'), 'Derivation is deterministic');
});

test('Booking access tokens expire and are bound to the booking id', () => {
  const id = new ObjectId().toString();
  const token = signBookingAccessToken(id);
  assert.equal(verifyBookingAccessToken(id, token), true);
  assert.equal(verifyBookingAccessToken(new ObjectId().toString(), token), false, 'Other booking');
  assert.equal(verifyBookingAccessToken(id, signBookingAccessToken(id, -1000)), false, 'Expired');
  assert.equal(verifyBookingAccessToken(id, 'a'.repeat(32)), false, 'Legacy non-expiring format rejected');
  const [exp, sig] = token.split('.');
  assert.equal(verifyBookingAccessToken(id, `${Number(exp) + 86400}.${sig}`), false, 'Extending the expiry breaks the signature');
});

test('Session JWTs pin HS256 + issuer + audience: forged, alg=none and cross-kind tokens are rejected', async () => {
  const db = await getDb();
  const customerId = new ObjectId();
  const email = `qa-jwt-${Date.now()}@hvtravel-qa.vn`;
  await db.collection('Customers').insertOne({ _id: customerId, email, fullName: 'QA JWT', status: 'Active', createdAt: new Date() });
  const portal = (cookie) => fetch(`${baseUrl}/portal`, { redirect: 'manual', headers: { cookie } });
  try {
    const good = captureCookie(signCustomerSession, { _id: customerId, email, fullName: 'QA JWT', tokenVersion: 0 });
    assert.equal((await portal(good)).status, 200);

    const payload = { sub: String(customerId), email, kind: 'customer', tv: 0 };
    const noAudience = jwt.sign(payload, getMasterSecret(), { expiresIn: '5m' });
    assert.equal((await portal(`hv_node_customer=${noAudience}`)).status, 302, 'Token without iss/aud rejected');

    const header = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url');
    const body = Buffer.from(JSON.stringify({ ...payload, iss: 'hv-travel', aud: 'hv-travel:customer' })).toString('base64url');
    assert.equal((await portal(`hv_node_customer=${header}.${body}.`)).status, 302, 'alg=none rejected');

    // A customer token cannot be replayed as an admin session
    const asAdmin = good.replace(/^hv_node_customer=/, 'hv_node_admin=');
    const adminRes = await fetch(`${baseUrl}/admin`, { redirect: 'manual', headers: { cookie: asAdmin } });
    assert.equal(adminRes.status, 302);
    assert.match(adminRes.headers.get('location'), /^\/admin\/login/);
  } finally {
    await db.collection('Customers').deleteOne({ _id: customerId });
  }
});

test('Production cookies use the __Host- prefix with Secure + Path=/', () => {
  const prev = process.env.NODE_ENV;
  try {
    process.env.NODE_ENV = 'production';
    assert.equal(cookieName('hv_csrf'), '__Host-hv_csrf');
    const opts = cookieOptions({ maxAge: 1000 });
    assert.equal(opts.secure, true);
    assert.equal(opts.path, '/');
    assert.equal(opts.domain, undefined, '__Host- cookies must not carry a Domain attribute');
  } finally {
    if (prev === undefined) delete process.env.NODE_ENV; else process.env.NODE_ENV = prev;
  }
  assert.equal(cookieName('hv_csrf'), 'hv_csrf', 'Plain name on http://localhost');
});

test('Public request bodies are capped at 100kb (413), the back-office keeps 2mb', async () => {
  const big = new URLSearchParams({ message: 'x'.repeat(150 * 1024) }).toString();
  const res = await fetch(`${baseUrl}/contact`, {
    method: 'POST',
    headers: asIp(freshIp(), { 'content-type': 'application/x-www-form-urlencoded' }),
    body: big
  });
  assert.equal(res.status, 413);

  const adminBig = await fetch(`${baseUrl}/admin/login`, {
    method: 'POST',
    redirect: 'manual',
    headers: asIp(freshIp(), { 'content-type': 'application/x-www-form-urlencoded' }),
    body: big
  });
  assert.notEqual(adminBig.status, 413, 'Admin routes accept larger payloads (rejected later by CSRF instead)');
});

// ---------------------------------------------------------------------------
// P2 · Content-Security-Policy
// ---------------------------------------------------------------------------
test('Nonce-based CSP: no unsafe-inline scripts, no inline handlers, no Tailwind Play CDN', async () => {
  for (const path of ['/', '/tours', '/auth/register', '/contact', '/promotions', '/admin/login']) {
    const res = await fetch(`${baseUrl}${path}`);
    assert.equal(res.status, 200, path);
    const csp = res.headers.get('content-security-policy') || '';
    const scriptSrc = (csp.match(/script-src ([^;]+)/) || [])[1] || '';
    const nonce = (scriptSrc.match(/'nonce-([^']+)'/) || [])[1];
    assert.ok(nonce, `${path}: script-src must carry a nonce`);
    assert.ok(!scriptSrc.includes("'unsafe-inline'"), `${path}: no unsafe-inline for scripts`);
    assert.match(csp, /script-src-attr 'none'/);
    assert.ok(!csp.includes('cdn.tailwindcss.com'));

    const html = await res.text();
    const scripts = html.match(/<script\b[^>]*>/g) || [];
    for (const tag of scripts) {
      assert.ok(tag.includes(`nonce="${nonce}"`), `${path}: script without this response's nonce: ${tag.slice(0, 80)}`);
    }
    assert.ok(!/\son[a-z]+\s*=\s*["']/i.test(html.replace(/<script\b[\s\S]*?<\/script>/g, '')), `${path}: inline on*= handler found`);
    assert.ok(!html.includes('cdn.tailwindcss.com'), `${path}: Tailwind Play CDN still referenced`);
  }

  const n1 = (await fetch(`${baseUrl}/`)).headers.get('content-security-policy').match(/'nonce-([^']+)'/)[1];
  const n2 = (await fetch(`${baseUrl}/`)).headers.get('content-security-policy').match(/'nonce-([^']+)'/)[1];
  assert.notEqual(n1, n2, 'Nonce is unique per response');

  const css = await fetch(`${baseUrl}/css/hv-public.css`);
  assert.equal(css.status, 200);
  assert.match(css.headers.get('content-type') || '', /text\/css/);
  assert.ok((await css.text()).includes('.bg-brand'), 'Compiled Tailwind contains theme utilities');
});
