// FIDO2 / WebAuthn Passkey routes for BOTH Customers and Admin Backoffice.
// Split into 3 composable routers so admin routes cleanly obey pre-auth vs post-auth compliance middleware.
const express = require('express');
const { getDb, tryObjectId } = require('../config/db');
const {
  requireCustomer,
  signCustomerSession,
  signAdminSession
} = require('../middlewares/auth');
const {
  authRateLimiter,
  isSafeLocalUrl,
  getClientIp,
  writeAuditLog
} = require('../middlewares/security');
const { describeUserAgent, alertIfNewDevice } = require('../services/accountActivity');
const {
  toBase64Url,
  getRpContext,
  createChallenge,
  consumeChallenge,
  verifyRegistration,
  verifyAuthentication,
  saveCredential,
  listCredentials,
  findCredentialsByEmail,
  findCredentialById,
  updateCredentialCounter,
  deleteCredential
} = require('../services/passkeyService');

function buildRegistrationOptions({ rp, challenge, user, existingCreds }) {
  return {
    challenge,
    rp: { name: rp.rpName, id: rp.rpId },
    user: {
      id: toBase64Url(Buffer.from(String(user.id), 'utf8')),
      name: user.email,
      displayName: user.displayName || user.email
    },
    pubKeyCredParams: [
      { type: 'public-key', alg: -7 },   // ES256 (P-256 — Windows Hello, Touch ID, Face ID, Android)
      { type: 'public-key', alg: -257 }  // RS256 (TPM / older hardware keys)
    ],
    timeout: 60000,
    attestation: 'none',
    authenticatorSelection: {
      residentKey: 'preferred',
      userVerification: 'preferred'
    },
    excludeCredentials: existingCreds.map((c) => ({
      type: 'public-key',
      id: c.credentialId,
      transports: Array.isArray(c.transports) && c.transports.length ? c.transports : undefined
    }))
  };
}

function buildAuthOptions({ rp, challenge, creds }) {
  const opts = {
    challenge,
    rpId: rp.rpId,
    timeout: 60000,
    userVerification: 'preferred'
  };
  if (creds.length > 0) {
    opts.allowCredentials = creds.map((c) => ({
      type: 'public-key',
      id: c.credentialId,
      transports: Array.isArray(c.transports) && c.transports.length ? c.transports : undefined
    }));
  }
  return opts;
}

// =============================================================================
// 1. Customer Passkeys (Mounted on '/')
// =============================================================================
const customerPasskeyRouter = express.Router();

customerPasskeyRouter.post('/portal/passkeys/register/options', requireCustomer, authRateLimiter, async (req, res, next) => {
  try {
    const rp = getRpContext(req);
    const existing = await listCredentials('customer', req.customerUser.sub);
    if (existing.length >= 8) {
      return res.status(400).json({ error: 'Bạn đã đăng ký tối đa 8 Passkey. Hãy xóa khóa cũ trước khi thêm mới.' });
    }
    const { challengeId, challenge } = await createChallenge({
      kind: 'customer',
      flow: 'register',
      userId: req.customerUser.sub,
      email: req.customerUser.email
    });
    const publicKey = buildRegistrationOptions({
      rp,
      challenge,
      user: { id: req.customerUser.sub, email: req.customerUser.email, displayName: req.customerUser.fullName },
      existingCreds: existing
    });
    return res.json({ challengeId, publicKey });
  } catch (err) {
    next(err);
  }
});

customerPasskeyRouter.post('/portal/passkeys/register/verify', requireCustomer, authRateLimiter, async (req, res, next) => {
  try {
    const { challengeId, response, deviceName, transports } = req.body || {};
    const ch = await consumeChallenge({ challengeId, kind: 'customer', flow: 'register' });
    if (!ch || ch.userId !== String(req.customerUser.sub)) {
      return res.status(400).json({ error: 'Phiên tạo Passkey đã hết hạn hoặc không hợp lệ. Vui lòng thử lại.' });
    }
    const rp = getRpContext(req);
    const verified = verifyRegistration({
      expectedChallenge: ch.challenge,
      expectedOrigin: rp.origin,
      expectedRpId: rp.rpId,
      response
    });
    if (!verified.ok) {
      await writeAuditLog({
        action: 'CUSTOMER_PASSKEY_REGISTER_FAILED',
        category: 'Security',
        severity: 'Warning',
        actor: req.customerUser.email,
        ip: getClientIp(req),
        userAgent: req.get('user-agent'),
        details: `WebAuthn registration rejected (${verified.reason})`,
        success: false
      });
      return res.status(400).json({ error: `Không thể xác minh Passkey (${verified.reason}).` });
    }

    const label = String(deviceName || '').trim() || `Passkey · ${describeUserAgent(req.get('user-agent'))}`;
    await saveCredential({
      kind: 'customer',
      userId: req.customerUser.sub,
      email: req.customerUser.email,
      credentialId: verified.credentialId,
      publicKeyPem: verified.publicKeyPem,
      alg: verified.alg,
      counter: verified.counter,
      deviceName: label,
      transports
    });
    await writeAuditLog({
      action: 'CUSTOMER_PASSKEY_REGISTERED',
      category: 'Auth',
      actor: req.customerUser.email,
      ip: getClientIp(req),
      userAgent: req.get('user-agent'),
      details: `Registered FIDO2 Passkey "${label}" (rpId=${rp.rpId})`
    });
    return res.json({ ok: true, deviceName: label });
  } catch (err) {
    if (err && err.code === 11000) {
      return res.status(400).json({ error: 'Thiết bị Passkey này đã được đăng ký trước đó.' });
    }
    next(err);
  }
});

customerPasskeyRouter.post('/portal/passkeys/:credId/delete', requireCustomer, async (req, res, next) => {
  try {
    const ok = await deleteCredential('customer', req.customerUser.sub, req.params.credId);
    if (ok) {
      await writeAuditLog({
        action: 'CUSTOMER_PASSKEY_DELETED',
        category: 'Auth',
        severity: 'Warning',
        actor: req.customerUser.email,
        ip: getClientIp(req),
        userAgent: req.get('user-agent'),
        details: 'Removed a registered FIDO2 Passkey'
      });
    }
    return res.redirect('/portal?tab=profile&msg=passkey_deleted#passkey');
  } catch (err) {
    next(err);
  }
});

customerPasskeyRouter.post('/auth/passkey/login/options', authRateLimiter, async (req, res, next) => {
  try {
    const email = String(req.body?.email || '').trim().toLowerCase();
    const rp = getRpContext(req);
    const creds = email ? await findCredentialsByEmail('customer', email) : [];
    const { challengeId, challenge } = await createChallenge({ kind: 'customer', flow: 'login', email });
    return res.json({
      challengeId,
      publicKey: buildAuthOptions({ rp, challenge, creds })
    });
  } catch (err) {
    next(err);
  }
});

customerPasskeyRouter.post('/auth/passkey/login/verify', authRateLimiter, async (req, res, next) => {
  try {
    const { challengeId, credentialId, response, returnUrl } = req.body || {};
    const ch = await consumeChallenge({ challengeId, kind: 'customer', flow: 'login' });
    if (!ch) {
      return res.status(400).json({ error: 'Thử thách đăng nhập Passkey đã hết hạn. Vui lòng bấm thử lại.' });
    }
    const cred = await findCredentialById('customer', credentialId);
    if (!cred) {
      return res.status(401).json({ error: 'Không tìm thấy Passkey khớp với tài khoản nào trên HV Travel.' });
    }

    const rp = getRpContext(req);
    const check = verifyAuthentication({
      expectedChallenge: ch.challenge,
      expectedOrigin: rp.origin,
      expectedRpId: rp.rpId,
      response,
      credential: cred
    });
    if (!check.ok) {
      await writeAuditLog({
        action: check.reason === 'cloned_authenticator' ? 'PASSKEY_CLONE_DETECTED' : 'CUSTOMER_PASSKEY_LOGIN_FAILED',
        category: 'Security',
        severity: check.reason === 'cloned_authenticator' ? 'Critical' : 'Warning',
        actor: cred.email,
        ip: getClientIp(req),
        userAgent: req.get('user-agent'),
        details: `WebAuthn assertion failed (${check.reason})`,
        success: false
      });
      return res.status(401).json({
        error: check.reason === 'cloned_authenticator'
          ? 'Cảnh báo an ninh: Phát hiện dấu hiệu sao chép khóa Passkey (signCount bất thường).'
          : 'Xác thực chữ ký Passkey thất bại.'
      });
    }

    const db = await getDb();
    const oid = tryObjectId(cred.userId);
    const customer = oid ? await db.collection('Customers').findOne({ _id: oid }) : null;
    if (!customer || String(customer.status || 'Active').toLowerCase() === 'inactive') {
      return res.status(401).json({ error: 'Tài khoản không khả dụng.' });
    }

    await updateCredentialCounter('customer', cred.credentialId, check.newCounter);
    signCustomerSession(res, customer, req);
    await writeAuditLog({
      action: 'CUSTOMER_PASSKEY_LOGIN_SUCCESS',
      category: 'Auth',
      actor: customer.email,
      ip: getClientIp(req),
      userAgent: req.get('user-agent'),
      details: `Passwordless FIDO2 Passkey sign-in (${cred.deviceName}, UV=${check.userVerified})`
    });
    alertIfNewDevice(customer, { ip: getClientIp(req), userAgent: req.get('user-agent') }).catch(() => {});
    const safeRedirect = isSafeLocalUrl(returnUrl) ? returnUrl : '/portal';
    return res.json({ ok: true, redirect: safeRedirect });
  } catch (err) {
    next(err);
  }
});

// =============================================================================
// 2. Admin Passkeys — Pre-auth Login (Mounted in admin.routes.js before guards)
// =============================================================================
const adminPreAuthPasskeyRouter = express.Router();

adminPreAuthPasskeyRouter.post('/passkey/login/options', authRateLimiter, async (req, res, next) => {
  try {
    const email = String(req.body?.email || '').trim().toLowerCase();
    const rp = getRpContext(req);
    const creds = email ? await findCredentialsByEmail('admin', email) : [];
    const { challengeId, challenge } = await createChallenge({ kind: 'admin', flow: 'login', email });
    return res.json({
      challengeId,
      publicKey: buildAuthOptions({ rp, challenge, creds })
    });
  } catch (err) {
    next(err);
  }
});

adminPreAuthPasskeyRouter.post('/passkey/login/verify', authRateLimiter, async (req, res, next) => {
  try {
    const { challengeId, credentialId, response, returnUrl } = req.body || {};
    const ch = await consumeChallenge({ challengeId, kind: 'admin', flow: 'login' });
    if (!ch) {
      return res.status(400).json({ error: 'Thử thách Passkey đã hết hạn. Vui lòng thử lại.' });
    }
    const cred = await findCredentialById('admin', credentialId);
    if (!cred) {
      return res.status(401).json({ error: 'Passkey chưa được đăng ký cho tài khoản quản trị nào.' });
    }
    const rp = getRpContext(req);
    const check = verifyAuthentication({
      expectedChallenge: ch.challenge,
      expectedOrigin: rp.origin,
      expectedRpId: rp.rpId,
      response,
      credential: cred
    });
    if (!check.ok) {
      await writeAuditLog({
        action: check.reason === 'cloned_authenticator' ? 'PASSKEY_CLONE_DETECTED' : 'ADMIN_PASSKEY_LOGIN_FAILED',
        category: 'Security',
        severity: 'Critical',
        actor: cred.email,
        ip: getClientIp(req),
        userAgent: req.get('user-agent'),
        details: `Admin WebAuthn assertion failed (${check.reason})`,
        success: false
      });
      return res.status(401).json({ error: 'Xác thực chữ ký Passkey quản trị thất bại.' });
    }

    const db = await getDb();
    const oid = tryObjectId(cred.userId);
    const user = oid ? await db.collection('Users').findOne({ _id: oid }) : null;
    if (!user || String(user.status || '').toLowerCase() !== 'active') {
      return res.status(401).json({ error: 'Tài khoản quản trị đã bị khóa hoặc không hoạt động.' });
    }

    await updateCredentialCounter('admin', cred.credentialId, check.newCounter);
    await db.collection('Users').updateOne(
      { _id: user._id },
      { $set: { failedLoginAttempts: 0, lockoutEnd: null, lastLogin: new Date(), lastLoginIp: getClientIp(req) } }
    );
    signAdminSession(res, user, req);
    await writeAuditLog({
      action: 'ADMIN_PASSKEY_LOGIN_SUCCESS',
      category: 'Auth',
      actor: user.email,
      ip: getClientIp(req),
      userAgent: req.get('user-agent'),
      details: `Passwordless FIDO2 Admin Passkey sign-in (${cred.deviceName}, NIST AAL3)`
    });
    const safeRedirect = isSafeLocalUrl(returnUrl) ? returnUrl : '/admin';
    return res.json({ ok: true, redirect: safeRedirect });
  } catch (err) {
    next(err);
  }
});

// =============================================================================
// 3. Admin Passkeys — Self-Service Enrollment (Mounted post-auth under /admin)
// =============================================================================
const adminAccountPasskeyRouter = express.Router();

adminAccountPasskeyRouter.post('/account/passkeys/register/options', authRateLimiter, async (req, res, next) => {
  try {
    const rp = getRpContext(req);
    const existing = await listCredentials('admin', req.adminUser.sub);
    if (existing.length >= 6) {
      return res.status(400).json({ error: 'Mỗi tài khoản quản trị đăng ký tối đa 6 Passkey.' });
    }
    const { challengeId, challenge } = await createChallenge({
      kind: 'admin',
      flow: 'register',
      userId: req.adminUser.sub,
      email: req.adminUser.email
    });
    const publicKey = buildRegistrationOptions({
      rp,
      challenge,
      user: { id: req.adminUser.sub, email: req.adminUser.email, displayName: req.adminUser.fullName },
      existingCreds: existing
    });
    return res.json({ challengeId, publicKey });
  } catch (err) {
    next(err);
  }
});

adminAccountPasskeyRouter.post('/account/passkeys/register/verify', authRateLimiter, async (req, res, next) => {
  try {
    const { challengeId, response, deviceName, transports } = req.body || {};
    const ch = await consumeChallenge({ challengeId, kind: 'admin', flow: 'register' });
    if (!ch || ch.userId !== String(req.adminUser.sub)) {
      return res.status(400).json({ error: 'Phiên tạo Passkey quản trị đã hết hạn.' });
    }
    const rp = getRpContext(req);
    const verified = verifyRegistration({
      expectedChallenge: ch.challenge,
      expectedOrigin: rp.origin,
      expectedRpId: rp.rpId,
      response
    });
    if (!verified.ok) {
      return res.status(400).json({ error: `Xác minh Passkey thất bại (${verified.reason}).` });
    }
    const label = String(deviceName || '').trim() || `Admin Passkey · ${describeUserAgent(req.get('user-agent'))}`;
    await saveCredential({
      kind: 'admin',
      userId: req.adminUser.sub,
      email: req.adminUser.email,
      credentialId: verified.credentialId,
      publicKeyPem: verified.publicKeyPem,
      alg: verified.alg,
      counter: verified.counter,
      deviceName: label,
      transports
    });
    await writeAuditLog({
      action: 'ADMIN_PASSKEY_REGISTERED',
      category: 'Auth',
      actor: req.adminUser.email,
      ip: getClientIp(req),
      userAgent: req.get('user-agent'),
      details: `Registered Admin FIDO2 Passkey "${label}" (rpId=${rp.rpId})`
    });
    return res.json({ ok: true, deviceName: label });
  } catch (err) {
    if (err && err.code === 11000) {
      return res.status(400).json({ error: 'Khóa Passkey này đã được đăng ký trước đó.' });
    }
    next(err);
  }
});

adminAccountPasskeyRouter.post('/account/passkeys/:credId/delete', async (req, res, next) => {
  try {
    const ok = await deleteCredential('admin', req.adminUser.sub, req.params.credId);
    if (ok) {
      await writeAuditLog({
        action: 'ADMIN_PASSKEY_DELETED',
        category: 'Auth',
        severity: 'Warning',
        actor: req.adminUser.email,
        ip: getClientIp(req),
        userAgent: req.get('user-agent'),
        details: 'Removed an Admin FIDO2 Passkey'
      });
    }
    return res.redirect('/admin/account/security?tab=passkey&msg=passkey_deleted');
  } catch (err) {
    next(err);
  }
});

module.exports = {
  customerPasskeyRouter,
  adminPreAuthPasskeyRouter,
  adminAccountPasskeyRouter
};
