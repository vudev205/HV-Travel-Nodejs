// Automated tests for the 5 demo security upgrades:
// 1. Hash-Chained Audit Log (detects both row tampering AND deleted/broken chain links)
// 2. Cryptographically Signed E-Ticket QR (HVET1 HMAC-SHA256) + Anti-Reuse Boarding Check-in
// 3. Per-Device Active Session Manager (revoke Device B while Device A stays signed in)
// 4. FIDO2 / WebAuthn Passkeys (ECDSA P-256 registration, phishing origin rejection, passwordless login, signCount clone detection)
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import crypto from 'node:crypto';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
process.env.HV_DISABLE_EMAIL = 'true';
process.env.PASSWORD_BREACH_CHECK = 'false';

const app = require('../src/app');
const { getDb, closeDb } = require('../src/config/db');
const { ObjectId } = require('mongodb');
const bcrypt = require('bcryptjs');
const {
  hashIpKey,
  computeAuditIntegrity,
  computeAuditChainHash,
  verifyAuditChain
} = require('../src/middlewares/security');
const { signAdminSession } = require('../src/middlewares/auth');
const { issueBookingAccessCookie } = require('../src/services/dataHelpers');
const { signEticketPayload, verifyEticketPayload } = require('../src/services/eticketService');
const { toBase64Url, verifyRegistration, verifyAuthentication } = require('../src/services/passkeyService');

let server;
let baseUrl;
let ipSeq = Math.floor(Math.random() * 180) + 10;
const usedIps = new Set();
const freshIp = () => {
  ipSeq = (ipSeq % 240) + 1;
  const ip = `198.19.1.${ipSeq}`;
  usedIps.add(ip);
  return ip;
};

const PASS = 'Hv#UpgradeDemo2026!';

function captureCookie(fn, ...args) {
  let header = '';
  fn({ cookie: (n, v) => { header = `${n}=${v}`; } }, ...args);
  return header;
}

async function getCsrf(path, ip, cookie = '') {
  const res = await fetch(`${baseUrl}${path}`, { headers: { 'cf-connecting-ip': ip, cookie } });
  const html = await res.text();
  const csrf = html.match(/name="_csrf"\s+value="([^"]+)"/)?.[1] || html.match(/name="csrf-token"\s+content="([^"]+)"/)?.[1];
  const setCookies = res.headers.getSetCookie().map((c) => c.split(';')[0]);
  return { csrf, cookie: [cookie, ...setCookies].filter(Boolean).join('; ') };
}

// Tiny CBOR encoder strictly for test fixture generation (WebAuthn attestationObject + COSE EC2 key)
function encodeCborInt(major, n) {
  if (n < 24) return Buffer.from([(major << 5) | n]);
  if (n < 256) return Buffer.from([(major << 5) | 24, n]);
  if (n < 65536) { const b = Buffer.alloc(3); b[0] = (major << 5) | 25; b.writeUInt16BE(n, 1); return b; }
  const b = Buffer.alloc(5); b[0] = (major << 5) | 26; b.writeUInt32BE(n, 1); return b;
}
function cborVal(v) {
  if (typeof v === 'number') return v >= 0 ? encodeCborInt(0, v) : encodeCborInt(1, -1 - v);
  if (typeof v === 'string') { const b = Buffer.from(v, 'utf8'); return Buffer.concat([encodeCborInt(3, b.length), b]); }
  if (Buffer.isBuffer(v)) return Buffer.concat([encodeCborInt(2, v.length), v]);
  if (v instanceof Map) {
    const parts = [encodeCborInt(5, v.size)];
    for (const [k, val] of v.entries()) parts.push(cborVal(k), cborVal(val));
    return Buffer.concat(parts);
  }
  throw new Error('Unsupported test CBOR value');
}

function buildTestPasskeyFixtures({ rpId, origin, challenge, credIdBuf, signCount = 1 }) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = publicKey.export({ format: 'jwk' });
  const x = Buffer.from(jwk.x.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
  const y = Buffer.from(jwk.y.replace(/-/g, '+').replace(/_/g, '/'), 'base64');

  const coseKey = new Map([
    [1, 2],      // kty: EC2
    [3, -7],     // alg: ES256
    [-1, 1],     // crv: P-256
    [-2, x],
    [-3, y]
  ]);
  const coseBytes = cborVal(coseKey);

  const rpHash = crypto.createHash('sha256').update(rpId).digest();
  const flags = Buffer.from([0x45]); // UP (0x01) + UV (0x04) + AT (0x40)
  const counterBuf = Buffer.alloc(4);
  counterBuf.writeUInt32BE(signCount, 0);
  const aaguid = Buffer.alloc(16, 0);
  const credLen = Buffer.alloc(2);
  credLen.writeUInt16BE(credIdBuf.length, 0);
  const authData = Buffer.concat([rpHash, flags, counterBuf, aaguid, credLen, credIdBuf, coseBytes]);

  const attObj = cborVal(new Map([['fmt', 'none'], ['attStmt', new Map()], ['authData', authData]]));
  const regClientData = Buffer.from(JSON.stringify({ type: 'webauthn.create', challenge, origin }));

  function makeAssertion(loginChallenge, nextCounter, customOrigin = origin) {
    const cd = Buffer.from(JSON.stringify({ type: 'webauthn.get', challenge: loginChallenge, origin: customOrigin }));
    const aFlags = Buffer.from([0x05]); // UP + UV
    const aCounter = Buffer.alloc(4);
    aCounter.writeUInt32BE(nextCounter, 0);
    const aData = Buffer.concat([rpHash, aFlags, aCounter]);
    const cdHash = crypto.createHash('sha256').update(cd).digest();
    const sig = crypto.sign('sha256', Buffer.concat([aData, cdHash]), privateKey);
    return {
      clientDataJSON: toBase64Url(cd),
      authenticatorData: toBase64Url(aData),
      signature: toBase64Url(sig)
    };
  }

  return {
    regResponse: {
      clientDataJSON: toBase64Url(regClientData),
      attestationObject: toBase64Url(attObj)
    },
    credentialId: toBase64Url(credIdBuf),
    makeAssertion
  };
}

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
    await db.collection('Customers').deleteMany({ email: /^qa-upg-/ });
    await db.collection('Users').deleteMany({ email: /^qa-upg-admin-/ });
    await db.collection('Bookings').deleteMany({ bookingCode: /^HVQAUPG/ });
    await db.collection('ActiveSessions').deleteMany({ email: /^qa-upg-/ });
    await db.collection('WebAuthnCredentials').deleteMany({ email: /^qa-upg-/ });
    await db.collection('WebAuthnChallenges').deleteMany({ email: /^qa-upg-/ });
    const hashes = Array.from(usedIps).map((ip) => hashIpKey(ip));
    if (hashes.length) {
      await db.collection('RateLimitBuckets').deleteMany({ _id: { $regex: new RegExp(`:(?:${hashes.join('|')})$`) } });
    }
  } catch {}
  if (server) await new Promise((resolve) => server.close(resolve));
  await closeDb();
});

// ---------------------------------------------------------------------------
// 1. Hash-Chained Audit Log
// ---------------------------------------------------------------------------
test('Hash-Chained Audit Log detects both in-place edits AND deleted/broken rows', () => {
  function makeRow(seq, prevHash, details) {
    const row = {
      _id: `row-${seq}`,
      action: 'QA_CHAIN',
      category: 'Security',
      severity: 'Info',
      actorEmail: 'admin@hvtravel.vn',
      ipAddress: '203.0.113.10',
      userAgent: 'qa',
      details,
      success: true,
      source: 'NodeJS-Web',
      timestamp: new Date(1700000000000 + seq * 1000),
      chainSeq: seq,
      prevHash
    };
    row.integrity = computeAuditIntegrity(row);
    row.chainHash = computeAuditChainHash(row);
    return row;
  }

  const r1 = makeRow(1, 'GENESIS', 'event 1');
  const r2 = makeRow(2, r1.chainHash, 'event 2');
  const r3 = makeRow(3, r2.chainHash, 'event 3');

  const okReport = verifyAuditChain([r3, r1, r2]);
  assert.equal(okReport.ok, true);
  assert.equal(okReport.chained, 3);
  assert.equal(okReport.tampered, 0);
  assert.equal(okReport.deletedRows, 0);

  // Deleting r2 in the middle breaks the sequence gap + prevHash
  const deletedReport = verifyAuditChain([r1, r3]);
  assert.equal(deletedReport.ok, false);
  assert.equal(deletedReport.deletedRows, 1);
  assert.equal(deletedReport.brokenLinks, 1);

  // Editing r2 details breaks HMAC integrity
  const editedReport = verifyAuditChain([r1, { ...r2, details: 'tampered!' }, r3]);
  assert.equal(editedReport.ok, false);
  assert.equal(editedReport.tampered, 1);
});

// ---------------------------------------------------------------------------
// 2. Cryptographically Signed E-Ticket QR & Anti-Reuse Check-in
// ---------------------------------------------------------------------------
test('E-Ticket QR carries HMAC-SHA256 signature; forgery & duplicate check-in are blocked', async () => {
  const db = await getDb();
  const bookingId = new ObjectId();
  const bookingCode = `HVQAUPG${Date.now().toString().slice(-6)}`;
  const booking = {
    _id: bookingId,
    bookingCode,
    receiptNumber: `RC-${bookingCode}`,
    participantsCount: 2,
    totalAmount: 10000000,
    paidAmount: 10000000,
    status: 'Confirmed',
    paymentStatus: 'Full',
    contactInfo: { name: 'QA Pax', email: 'pax@hvtravel-qa.vn', phone: '0909000111' },
    tourSnapshot: { name: 'Tour Da Nang 4N3D', code: 'DN4N', startDate: new Date('2026-12-24T00:00:00Z') },
    isDeleted: false,
    createdAt: new Date()
  };
  await db.collection('Bookings').insertOne(booking);

  const signed = signEticketPayload(booking);
  assert.ok(signed.payload.startsWith(`HVET1|${bookingCode}|`));
  assert.equal(verifyEticketPayload(signed.payload).valid, true);

  // Tamper passenger count 2 -> 9
  const forged = signed.payload.replace('|2|', '|9|');
  assert.equal(verifyEticketPayload(forged).reason, 'forged_signature');
  assert.equal(verifyEticketPayload(`HVTRAVEL|${bookingCode}|RC|2`).reason, 'invalid_format');

  // E-ticket page renders signed payload
  const bkCookie = captureCookie(issueBookingAccessCookie, String(bookingId), 600000);
  const ticketHtml = await (await fetch(`${baseUrl}/booking/eticket/${bookingId}`, { headers: { cookie: bkCookie } })).text();
  assert.ok(ticketHtml.includes(signed.signature), 'E-Ticket page shows HMAC signature');

  // Admin verify-ticket & single-use check-in
  const adminId = new ObjectId();
  const adminDoc = { _id: adminId, email: `qa-upg-admin-${Date.now()}@hvtravel.vn`, fullName: 'QA Admin', role: 'Admin', status: 'Active', tokenVersion: 0, twoFactorEnabled: true, passwordChangedAt: new Date() };
  await db.collection('Users').insertOne(adminDoc);
  const admCookie = captureCookie(signAdminSession, adminDoc);
  const ip = freshIp();
  const { csrf, cookie } = await getCsrf('/admin/verify-ticket', ip, admCookie);

  const postVerify = (qrPayload) => fetch(`${baseUrl}/admin/verify-ticket`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', cookie, 'cf-connecting-ip': ip },
    body: new URLSearchParams({ _csrf: csrf, qrPayload }).toString()
  }).then((r) => r.text());

  assert.ok((await postVerify(signed.payload)).includes('HỢP LỆ'));
  assert.ok((await postVerify(forged)).includes('GIẢ MẠO'));

  // First check-in succeeds
  const ci1 = await fetch(`${baseUrl}/admin/verify-ticket/checkin/${bookingId}`, {
    method: 'POST',
    redirect: 'manual',
    headers: { 'content-type': 'application/x-www-form-urlencoded', cookie, 'cf-connecting-ip': ip },
    body: new URLSearchParams({ _csrf: csrf }).toString()
  });
  assert.match(ci1.headers.get('location') || '', /msg=checked_in/);

  // Second check-in is blocked (anti-reuse)
  const ci2 = await fetch(`${baseUrl}/admin/verify-ticket/checkin/${bookingId}`, {
    method: 'POST',
    redirect: 'manual',
    headers: { 'content-type': 'application/x-www-form-urlencoded', cookie, 'cf-connecting-ip': ip },
    body: new URLSearchParams({ _csrf: csrf }).toString()
  });
  assert.match(ci2.headers.get('location') || '', /msg=already_checked_in/);
  assert.ok((await postVerify(signed.payload)).includes('ĐÃ ĐƯỢC CHECK-IN'));
});

// ---------------------------------------------------------------------------
// 3. Per-Device Active Session Manager
// ---------------------------------------------------------------------------
test('Active Session Manager lets Device A revoke ONLY Device B while Device A stays logged in', async () => {
  const db = await getDb();
  const email = `qa-upg-sess-${Date.now()}@hvtravel-qa.vn`;
  const customerId = new ObjectId();
  await db.collection('Customers').insertOne({
    _id: customerId,
    email,
    fullName: 'QA Session User',
    passwordHash: bcrypt.hashSync(PASS, 4),
    status: 'Active',
    emailVerified: true,
    tokenVersion: 0,
    createdAt: new Date()
  });

  async function loginDevice(ua) {
    const ip = freshIp();
    const { csrf, cookie } = await getCsrf('/auth/login', ip);
    const res = await fetch(`${baseUrl}/auth/login`, {
      method: 'POST',
      redirect: 'manual',
      headers: { 'content-type': 'application/x-www-form-urlencoded', cookie, 'cf-connecting-ip': ip, 'user-agent': ua },
      body: new URLSearchParams({ _csrf: csrf, email, password: PASS }).toString()
    });
    assert.equal(res.status, 302);
    const authCookie = res.headers.getSetCookie().map((c) => c.split(';')[0]).join('; ');
    return { ip, cookie: [cookie, authCookie].filter(Boolean).join('; ') };
  }

  const devA = await loginDevice('Mozilla/5.0 (Windows NT 10.0) Chrome/131.0 Safari/537.36');
  const devB = await loginDevice('Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) Safari/604.1');
  await new Promise((r) => setTimeout(r, 150));

  // Both devices can access /portal
  assert.equal((await fetch(`${baseUrl}/portal?tab=profile`, { headers: { cookie: devA.cookie, 'cf-connecting-ip': devA.ip } })).status, 200);
  assert.equal((await fetch(`${baseUrl}/portal?tab=profile`, { headers: { cookie: devB.cookie, 'cf-connecting-ip': devB.ip } })).status, 200);

  // Device A lists sessions and revokes Device B
  const sessions = await db.collection('ActiveSessions').find({ kind: 'customer', userId: String(customerId), revokedAt: null }).toArray();
  assert.equal(sessions.length, 2, 'Both devices tracked in ActiveSessions');
  const iphoneSess = sessions.find((s) => s.device.includes('iPhone'));
  assert.ok(iphoneSess, 'iPhone session recorded');

  const { csrf, cookie } = await getCsrf('/portal?tab=profile', devA.ip, devA.cookie);
  const revRes = await fetch(`${baseUrl}/portal/sessions/${iphoneSess.sid}/revoke`, {
    method: 'POST',
    redirect: 'manual',
    headers: { 'content-type': 'application/x-www-form-urlencoded', cookie, 'cf-connecting-ip': devA.ip },
    body: new URLSearchParams({ _csrf: csrf }).toString()
  });
  assert.match(revRes.headers.get('location') || '', /session_revoked/);

  // Device B is kicked out immediately; Device A stays authenticated!
  const checkB = await fetch(`${baseUrl}/portal`, { redirect: 'manual', headers: { cookie: devB.cookie, 'cf-connecting-ip': devB.ip } });
  assert.equal(checkB.status, 302);
  assert.match(checkB.headers.get('location') || '', /\/auth\/login/);

  const checkA = await fetch(`${baseUrl}/portal`, { redirect: 'manual', headers: { cookie: devA.cookie, 'cf-connecting-ip': devA.ip } });
  assert.equal(checkA.status, 200, 'Device A remains signed in');
});

// ---------------------------------------------------------------------------
// 4. FIDO2 / WebAuthn Passkeys (Register, Phishing Check, Passwordless Login, Clone Detection)
// ---------------------------------------------------------------------------
test('FIDO2 Passkey: register ECDSA P-256, reject phishing origin, passwordless login & detect cloned signCount', async () => {
  const db = await getDb();
  const email = `qa-upg-pk-${Date.now()}@hvtravel-qa.vn`;
  const customerId = new ObjectId();
  await db.collection('Customers').insertOne({
    _id: customerId,
    email,
    fullName: 'QA Passkey User',
    passwordHash: bcrypt.hashSync(PASS, 4),
    status: 'Active',
    emailVerified: true,
    tokenVersion: 0,
    createdAt: new Date()
  });

  // Sign in once to register Passkey
  const ip = freshIp();
  const loginForm = await getCsrf('/auth/login', ip);
  const loginRes = await fetch(`${baseUrl}/auth/login`, {
    method: 'POST',
    redirect: 'manual',
    headers: { 'content-type': 'application/x-www-form-urlencoded', cookie: loginForm.cookie, 'cf-connecting-ip': ip },
    body: new URLSearchParams({ _csrf: loginForm.csrf, email, password: PASS }).toString()
  });
  const sessCookie = [loginForm.cookie, ...loginRes.headers.getSetCookie().map((c) => c.split(';')[0])].join('; ');
  const { csrf, cookie } = await getCsrf('/portal?tab=profile', ip, sessCookie);

  // 1) Request registration options
  const optRes = await fetch(`${baseUrl}/portal/passkeys/register/options`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', accept: 'application/json', 'x-csrf-token': csrf, cookie, 'cf-connecting-ip': ip },
    body: '{}'
  });
  assert.equal(optRes.status, 200);
  const { challengeId, publicKey } = await optRes.json();
  const origin = baseUrl;
  const rpId = publicKey.rp.id;
  const credIdBuf = crypto.randomBytes(32);

  // 2) Phishing origin check (unit verifyRegistration)
  const phishFixtures = buildTestPasskeyFixtures({ rpId, origin: 'https://evil-hvtravel.example', challenge: publicKey.challenge, credIdBuf });
  assert.equal(verifyRegistration({ expectedChallenge: publicKey.challenge, expectedOrigin: origin, expectedRpId: rpId, response: phishFixtures.regResponse }).reason, 'origin_mismatch');

  // 3) Genuine registration verify
  const fixtures = buildTestPasskeyFixtures({ rpId, origin, challenge: publicKey.challenge, credIdBuf, signCount: 1 });
  const verRes = await fetch(`${baseUrl}/portal/passkeys/register/verify`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', accept: 'application/json', 'x-csrf-token': csrf, cookie, 'cf-connecting-ip': ip },
    body: JSON.stringify({ challengeId, deviceName: 'Windows Hello QA', response: fixtures.regResponse })
  });
  assert.equal(verRes.status, 200);
  assert.equal((await verRes.json()).ok, true);

  // 4) Passwordless login via Passkey (fresh browser with no auth cookie)
  const ip2 = freshIp();
  const anon = await getCsrf('/auth/login', ip2);
  const authOpt = await (await fetch(`${baseUrl}/auth/passkey/login/options`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', accept: 'application/json', 'x-csrf-token': anon.csrf, cookie: anon.cookie, 'cf-connecting-ip': ip2 },
    body: JSON.stringify({ email })
  })).json();
  assert.equal(authOpt.publicKey.allowCredentials.length, 1);

  const authVerRes = await fetch(`${baseUrl}/auth/passkey/login/verify`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', accept: 'application/json', 'x-csrf-token': anon.csrf, cookie: anon.cookie, 'cf-connecting-ip': ip2 },
    body: JSON.stringify({
      challengeId: authOpt.challengeId,
      credentialId: fixtures.credentialId,
      response: fixtures.makeAssertion(authOpt.publicKey.challenge, 2)
    })
  });
  assert.equal(authVerRes.status, 200);
  const authBody = await authVerRes.json();
  assert.equal(authBody.ok, true);
  assert.equal(authBody.redirect, '/portal');
  const pkCookie = authVerRes.headers.getSetCookie().map((c) => c.split(';')[0]).join('; ');
  assert.equal((await fetch(`${baseUrl}/portal`, { redirect: 'manual', headers: { cookie: pkCookie, 'cf-connecting-ip': ip2 } })).status, 200);

  // 5) Clone detection: signCount did NOT increase (2 <= 2) -> rejected!
  const authOpt2 = await (await fetch(`${baseUrl}/auth/passkey/login/options`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', accept: 'application/json', 'x-csrf-token': anon.csrf, cookie: anon.cookie, 'cf-connecting-ip': ip2 },
    body: JSON.stringify({ email })
  })).json();
  const cloneRes = await fetch(`${baseUrl}/auth/passkey/login/verify`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', accept: 'application/json', 'x-csrf-token': anon.csrf, cookie: anon.cookie, 'cf-connecting-ip': ip2 },
    body: JSON.stringify({
      challengeId: authOpt2.challengeId,
      credentialId: fixtures.credentialId,
      response: fixtures.makeAssertion(authOpt2.publicKey.challenge, 2)
    })
  });
  assert.equal(cloneRes.status, 401);
  assert.match((await cloneRes.json()).error, /sao chép|signCount/i);

  // 6) Challenge anti-replay: reusing authOpt2.challengeId fails
  const replayRes = await fetch(`${baseUrl}/auth/passkey/login/verify`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', accept: 'application/json', 'x-csrf-token': anon.csrf, cookie: anon.cookie, 'cf-connecting-ip': ip2 },
    body: JSON.stringify({
      challengeId: authOpt2.challengeId,
      credentialId: fixtures.credentialId,
      response: fixtures.makeAssertion(authOpt2.publicKey.challenge, 3)
    })
  });
  assert.equal(replayRes.status, 400);
  assert.equal(verifyAuthentication({ expectedChallenge: 'x', expectedOrigin: origin, expectedRpId: rpId, response: null, credential: null }).ok, false);
});
