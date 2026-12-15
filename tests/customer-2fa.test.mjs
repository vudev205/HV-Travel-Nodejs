// Customer TOTP 2FA: setup with QR + manual key, encrypted seed, recovery codes, second sign-in step,
// anti-replay, lockout, disable (password + code) and lost-phone recovery by e-mail OTP.
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
// Deterministic tests: the HIBP breach screen has its own mocked test in security-demo.test.mjs
process.env.PASSWORD_BREACH_CHECK = 'false';
// Never send real security-notice e-mails to the throwaway test addresses
process.env.HV_DISABLE_EMAIL = 'true';
const app = require('../src/app');
const { getDb, closeDb } = require('../src/config/db');
const { ObjectId } = require('mongodb');
const bcrypt = require('bcryptjs');
const { hashIpKey } = require('../src/middlewares/security');
const { signCustomerSession } = require('../src/middlewares/auth');
const { decryptField } = require('../src/services/secrets');
const { generateTotpCode, formatManualKey } = require('../src/services/totpService');
const { hashOtp } = require('../src/services/emailService');
const { clearAllLoginFailures } = require('../src/services/loginThrottle');

const PASSWORD = 'Hv#TwoFactor2026';
let server;
let baseUrl;
let ipCounter = Math.floor(Math.random() * 200);
const usedIps = new Set();
const freshIp = () => { ipCounter = (ipCounter % 250) + 1; const ip = `192.0.2.${ipCounter}`; usedIps.add(ip); return ip; };

function cookieJar(initial = '') {
  const jar = new Map(initial.split('; ').filter(Boolean).map((p) => [p.split('=')[0], p.slice(p.indexOf('=') + 1)]));
  return {
    header: () => Array.from(jar.entries()).map(([k, v]) => `${k}=${v}`).join('; '),
    absorb(res) {
      for (const sc of res.headers.getSetCookie()) {
        const [pair, ...attrs] = sc.split(';');
        const name = pair.split('=')[0];
        const value = pair.slice(name.length + 1);
        if (!value || attrs.some((a) => /expires=Thu, 01 Jan 1970/i.test(a))) jar.delete(name);
        else jar.set(name, value);
      }
    }
  };
}

function sessionCookie(customer) {
  let header = '';
  signCustomerSession({ cookie: (n, v) => { header = `${n}=${v}`; } }, customer);
  return header;
}

async function client(ip, initialCookie = '') {
  const jar = cookieJar(initialCookie);
  const page = await fetch(`${baseUrl}/auth/login`, { headers: { 'cf-connecting-ip': ip, cookie: jar.header() } });
  jar.absorb(page);
  let csrf = (await page.text()).match(/name="_csrf"\s+value="([^"]+)"/)[1];
  const req = async (method, path, fields) => {
    const res = await fetch(`${baseUrl}${path}`, {
      method,
      redirect: 'manual',
      headers: { 'cf-connecting-ip': ip, cookie: jar.header(), ...(fields ? { 'content-type': 'application/x-www-form-urlencoded' } : {}) },
      body: fields ? new URLSearchParams({ _csrf: csrf, ...fields }).toString() : undefined
    });
    jar.absorb(res);
    const rotated = res.headers.get('x-csrf-token');
    if (rotated) csrf = rotated;
    return res;
  };
  return { get: (p) => req('GET', p), post: (p, f = {}) => req('POST', p, f), jar };
}

async function createCustomer(db) {
  const doc = {
    _id: new ObjectId(),
    email: `qa-c2fa-${Date.now()}-${Math.floor(Math.random() * 1e4)}@hvtravel-qa.vn`,
    fullName: 'QA Khach 2FA',
    passwordHash: bcrypt.hashSync(PASSWORD, 4),
    status: 'Active',
    emailVerified: true,
    emailVerifiedAt: new Date(),
    tokenVersion: 0,
    createdAt: new Date()
  };
  await db.collection('Customers').insertOne(doc);
  return doc;
}

async function enable2fa(db, customer) {
  const c = await client(freshIp(), sessionCookie(customer));
  await c.post('/portal/2fa/start');
  const stored = await db.collection('Customers').findOne({ _id: customer._id });
  const secret = decryptField(stored.twoFactorPendingSecret);
  const res = await c.post('/portal/2fa/enable', { totpCode: generateTotpCode(secret) });
  const html = await res.text();
  const codes = [...html.matchAll(/<code[^>]*>([0-9A-F]{4}-[0-9A-F]{4})<\/code>/g)].map((m) => m[1]);
  return { secret, codes, html, res, client: c };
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
    await db.collection('Customers').deleteMany({ email: /^qa-c2fa-/ });
    const hashes = Array.from(usedIps).map((ip) => hashIpKey(ip));
    if (hashes.length) await db.collection('RateLimitBuckets').deleteMany({ _id: { $regex: new RegExp(`:(?:${hashes.join('|')})$`) } });
  } catch {}
  if (server) await new Promise((resolve) => server.close(resolve));
  await closeDb();
});

test('Setup shows a QR code AND a grouped manual key (+ copy button, otpauth link); the seed is stored encrypted', async () => {
  const db = await getDb();
  const customer = await createCustomer(db);
  const c = await client(freshIp(), sessionCookie(customer));

  const before = await (await c.get('/portal?tab=profile')).text();
  assert.ok(before.includes('action="/portal/2fa/start"'), 'Turn-on button offered while 2FA is off');

  assert.equal((await c.post('/portal/2fa/start')).status, 302);
  const stored = await db.collection('Customers').findOne({ _id: customer._id });
  assert.match(stored.twoFactorPendingSecret, /^enc:v1:/, 'Pending TOTP seed must be encrypted at rest');
  const secret = decryptField(stored.twoFactorPendingSecret);
  assert.match(secret, /^[A-Z2-7]{32}$/);

  const html = await (await c.get('/portal?tab=profile')).text();
  assert.ok(/<svg[\s\S]*<\/svg>/.test(html), 'QR code rendered');
  const grouped = formatManualKey(secret);
  const groups = grouped.split(' ');
  assert.equal(groups.length, 8, 'Manual key is shown in 8 groups');
  assert.ok(groups.every((g) => /^[A-Z2-7]{4}$/.test(g)), 'Each group has exactly 4 base32 characters');
  assert.equal(groups.join(''), secret);
  for (const group of grouped.split(' ')) assert.ok(html.includes(`>${group}</span>`), `Group ${group} rendered`);
  assert.ok(html.includes(`data-copy-code="${secret}"`), 'Copy button carries the raw key');
  assert.ok(html.includes('otpauth://totp/'), 'Deep link for phones that cannot scan their own screen');
  assert.ok(html.includes('Nhập khóa thủ công'));
});

test('Enabling: wrong code refused; right code -> 6 one-time recovery codes, encrypted secret, other sessions revoked', async () => {
  const db = await getDb();
  const customer = await createCustomer(db);
  const c = await client(freshIp(), sessionCookie(customer));
  await c.post('/portal/2fa/start');

  const wrong = await c.post('/portal/2fa/enable', { totpCode: '000000' });
  assert.match(wrong.headers.get('location'), /msg=2fa_bad_code/);

  const { codes, res } = await enable2fa(db, customer);
  assert.equal(res.status, 200);
  assert.equal(codes.length, 6);
  assert.match(res.headers.get('cache-control') || '', /no-store/, 'Recovery codes page must never be cached');

  const stored = await db.collection('Customers').findOne({ _id: customer._id });
  assert.equal(stored.twoFactorEnabled, true);
  assert.match(stored.twoFactorSecret, /^enc:v1:/);
  assert.equal(stored.twoFactorRecoveryHashes.length, 6);
  assert.ok(!stored.twoFactorRecoveryHashes.includes(codes[0]), 'Only hashes of recovery codes are stored');
  assert.equal(stored.tokenVersion, 1, 'Sessions opened before 2FA are revoked');

  const oldSession = await fetch(`${baseUrl}/portal`, { redirect: 'manual', headers: { cookie: sessionCookie(customer) } });
  assert.equal(oldSession.status, 302, 'Pre-2FA session (old tokenVersion) no longer works');
});

test('Sign-in: password alone is not enough; TOTP is single-use; recovery code works exactly once', async () => {
  const db = await getDb();
  const customer = await createCustomer(db);
  const { secret, codes } = await enable2fa(db, customer);

  const c = await client(freshIp());
  const login = await c.post('/auth/login', { email: customer.email, password: PASSWORD, returnUrl: '/portal' });
  assert.equal(login.headers.get('location'), '/auth/login/2fa');
  assert.equal((await c.get('/portal')).status, 302, 'No portal access before the second factor');

  const page = await (await c.get('/auth/login/2fa')).text();
  assert.ok(page.includes('qa*') && !page.includes(customer.email), 'E-mail is masked on the 2FA page');

  // The code used to confirm setup is already consumed; use the next time step (inside the ±1 window)
  const code = generateTotpCode(secret, Date.now() + 30000);
  const ok = await c.post('/auth/login/2fa', { code });
  assert.equal(ok.headers.get('location'), '/portal');
  assert.equal((await c.get('/portal')).status, 200);

  const c2 = await client(freshIp());
  await c2.post('/auth/login', { email: customer.email, password: PASSWORD });
  const replay = await c2.post('/auth/login/2fa', { code });
  assert.equal(replay.status, 200);
  assert.ok((await replay.text()).includes('vừa được sử dụng'), 'Same TOTP code cannot open a second session');

  const rec = await c2.post('/auth/login/2fa', { code: codes[0].toLowerCase() });
  assert.equal(rec.status, 302, 'Recovery code (case-insensitive) signs in');
  assert.match(rec.headers.get('location'), /msg=2fa_recovery_used/);

  const c3 = await client(freshIp());
  await c3.post('/auth/login', { email: customer.email, password: PASSWORD });
  const reuse = await c3.post('/auth/login/2fa', { code: codes[0] });
  assert.equal(reuse.status, 200, 'A recovery code works only once');
  await clearAllLoginFailures('customer', customer.email);
});

test('Five wrong codes lock the 2FA step for 15 minutes (even for a correct code afterwards)', async () => {
  const db = await getDb();
  const customer = await createCustomer(db);
  const { secret } = await enable2fa(db, customer);

  const c = await client(freshIp());
  await c.post('/auth/login', { email: customer.email, password: PASSWORD });
  for (let i = 1; i <= 4; i++) {
    const r = await c.post('/auth/login/2fa', { code: '000000' });
    assert.ok((await r.text()).includes(`còn ${5 - i} lần thử`));
  }
  const fifth = await c.post('/auth/login/2fa', { code: '000000' });
  assert.equal(fifth.headers.get('location'), '/auth/login?reason=2fa_locked');

  const c2 = await client(freshIp());
  await c2.post('/auth/login', { email: customer.email, password: PASSWORD });
  const locked = await c2.post('/auth/login/2fa', { code: generateTotpCode(secret, Date.now() + 30000) });
  assert.equal(locked.headers.get('location'), '/auth/login?reason=2fa_locked');
});

test('Disabling 2FA needs BOTH the password and a valid code', async () => {
  const db = await getDb();
  const customer = await createCustomer(db);
  const { secret, client: c } = await enable2fa(db, customer);

  const noPw = await c.post('/portal/2fa/disable', { currentPassword: 'Wrong#Pass2026', code: generateTotpCode(secret, Date.now() + 30000) });
  assert.match(noPw.headers.get('location'), /msg=2fa_bad_password/);
  const noCode = await c.post('/portal/2fa/disable', { currentPassword: PASSWORD, code: '000000' });
  assert.match(noCode.headers.get('location'), /msg=2fa_bad_code/);
  assert.equal((await db.collection('Customers').findOne({ _id: customer._id })).twoFactorEnabled, true);

  const ok = await c.post('/portal/2fa/disable', { currentPassword: PASSWORD, code: generateTotpCode(secret, Date.now() + 30000) });
  assert.match(ok.headers.get('location'), /msg=2fa_disabled/);
  const stored = await db.collection('Customers').findOne({ _id: customer._id });
  assert.equal(stored.twoFactorEnabled, false);
  assert.equal(stored.twoFactorSecret, null);
});

test('Lost phone: e-mail OTP (after the password step) turns 2FA off and revokes every session', async () => {
  const db = await getDb();
  const customer = await createCustomer(db);
  await enable2fa(db, customer);
  const email = customer.email.toLowerCase();

  const c = await client(freshIp());
  await c.post('/auth/login', { email: customer.email, password: PASSWORD });

  // Without the pending (password-verified) token the recovery endpoint is unreachable
  const stranger = await client(freshIp());
  assert.equal((await stranger.post('/auth/login/2fa/email-reset/confirm', { otp: '123456' })).headers.get('location'), '/auth/login');

  // Simulate the e-mailed code (SMTP is not exercised in tests)
  const otp = '482910';
  await db.collection('otp_verifications').insertOne({
    email, type: 'twofa_reset', customerId: String(customer._id), otp: hashOtp(email, otp),
    expiresAt: new Date(Date.now() + 10 * 60 * 1000), purgeAt: new Date(Date.now() + 3600000), isUsed: false, attempts: 0, createdAt: new Date()
  });
  try {
    const bad = await c.post('/auth/login/2fa/email-reset/confirm', { otp: '000000' });
    assert.ok((await bad.text()).includes('không chính xác'));

    const ok = await c.post('/auth/login/2fa/email-reset/confirm', { otp });
    assert.equal(ok.headers.get('location'), '/portal?tab=profile&msg=2fa_reset#bao-mat-2fa');
    const stored = await db.collection('Customers').findOne({ _id: customer._id });
    assert.equal(stored.twoFactorEnabled, false);
    assert.equal(stored.tokenVersion, 2, 'All previous sessions revoked (enable +1, reset +1)');
    assert.equal((await c.get('/portal')).status, 200, 'Signed in after recovery');
  } finally {
    await db.collection('otp_verifications').deleteMany({ email, type: 'twofa_reset' });
  }
});
