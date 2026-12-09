// Optional TOTP two-factor authentication for customers (Google Authenticator, Microsoft Authenticator, Authy...).
//
//  Setup:     QR code  OR  manual key (grouped "ABCD EFGH ...", copy button, otpauth:// deep link for phones)
//             -> confirm with a live 6-digit code -> 6 one-time recovery codes shown exactly once.
//  Sign-in:   password -> 5-minute pending token -> TOTP or recovery code.
//             5 wrong codes = 15-minute 2FA lock; every TOTP time-step is single-use (anti-replay).
//  Lost phone: recovery code, or e-mail OTP (password already proven) which turns 2FA off.
//  Seeds are stored AES-256-GCM encrypted; every enable/disable/reset triggers an out-of-band e-mail.
const express = require('express');
const { alertIfNewDevice } = require('../services/accountActivity');
const { revokeAllUserSessions } = require('../services/sessionService');
const bcrypt = require('bcryptjs');
const QRCode = require('qrcode');
const { getDb, tryObjectId } = require('../config/db');
const {
  signCustomerSession,
  readCustomerPending2fa,
  clearCustomerPending2fa,
  invalidateAuthTokenCache,
  requireCustomer
} = require('../middlewares/auth');
const { authRateLimiter, isSafeLocalUrl, getClientIp, writeAuditLog } = require('../middlewares/security');
const {
  generateTotpSecret,
  matchTotpCounter,
  findMatchingRecoveryHash,
  formatManualKey,
  buildOtpAuthUri,
  generateRecoveryCodes,
  hashRecoveryCode
} = require('../services/totpService');
const { encryptField, decryptField } = require('../services/secrets');
const { isSmtpConfigured, verifyOtpHash, sendAccountSecurityNotice } = require('../services/emailService');
const { OTP_TYPE_2FA_RESET, OTP_MAX_ATTEMPTS, issueEmailOtp } = require('../services/emailOtpService');

const router = express.Router();

const TOTP_ISSUER = 'HV Travel';
const MAX_2FA_FAILURES = 5;
const TWO_FA_LOCK_MS = 15 * 60 * 1000;
const PENDING_SETUP_TTL_MS = 15 * 60 * 1000;
const RECOVERY_CODE_COUNT = 6;

function maskEmail(email) {
  const [local, domain] = String(email || '').split('@');
  if (!domain) return '';
  return `${local.slice(0, 2)}${'*'.repeat(Math.max(1, local.length - 2))}@${domain}`;
}

function notifySecurityEvent(customer, event, req) {
  if (!isSmtpConfigured() || !customer?.email) return;
  sendAccountSecurityNotice({ email: customer.email, fullName: customer.fullName, event, ip: getClientIp(req), userAgent: req.get('user-agent') })
    .catch((err) => console.error('[HV-Travel SMTP Error]', err));
}

/** View model for the "Xác thực 2 lớp" card in the portal's profile tab. */
async function buildTwoFaViewModel(customer) {
  const enabled = Boolean(customer?.twoFactorEnabled && customer?.twoFactorSecret);
  const vm = {
    enabled,
    pending: false,
    qrSvg: null,
    manualKey: null,
    rawKey: null,
    otpauthUri: null,
    accountName: customer?.email || '',
    issuer: TOTP_ISSUER,
    recoveryRemaining: Array.isArray(customer?.twoFactorRecoveryHashes) ? customer.twoFactorRecoveryHashes.length : 0
  };
  const pendingFresh = customer?.twoFactorPendingSecret && customer?.twoFactorPendingAt
    && Date.now() - new Date(customer.twoFactorPendingAt).getTime() < PENDING_SETUP_TTL_MS;
  if (!enabled && pendingFresh) {
    const secret = decryptField(customer.twoFactorPendingSecret);
    const otpauthUri = buildOtpAuthUri({ secret, accountName: customer.email, issuer: TOTP_ISSUER });
    vm.pending = true;
    vm.rawKey = secret;
    vm.manualKey = formatManualKey(secret);
    vm.otpauthUri = otpauthUri;
    vm.qrSvg = await QRCode.toString(otpauthUri, { type: 'svg', margin: 1, width: 176 });
  }
  return vm;
}

/**
 * Verifies a TOTP or recovery code against an ENABLED second factor, with lockout and anti-replay.
 * @returns {Promise<{ok:true, method:'totp'|'recovery'} | {ok:false, reason:'locked'|'replay'|'invalid', remaining?:number, justLocked?:boolean}>}
 */
async function verifySecondFactor(db, customer, rawCode, req) {
  const now = Date.now();
  if (customer.twoFactorLockUntil && new Date(customer.twoFactorLockUntil).getTime() > now) {
    return { ok: false, reason: 'locked' };
  }
  const code = String(rawCode || '').trim();
  const secret = decryptField(customer.twoFactorSecret);
  const counter = matchTotpCounter(secret, code.replace(/\s+/g, ''), 1);

  if (counter !== null) {
    // Atomic compare-and-set: a code (time-step) can open at most one session
    const claim = await db.collection('Customers').updateOne(
      { _id: customer._id, $or: [{ twoFactorLastCounter: { $exists: false } }, { twoFactorLastCounter: null }, { twoFactorLastCounter: { $lt: counter } }] },
      { $set: { twoFactorLastCounter: counter, twoFactorFailedAttempts: 0, twoFactorLockUntil: null } }
    );
    if (claim.modifiedCount === 1) return { ok: true, method: 'totp' };
    await writeAuditLog({ action: 'CUSTOMER_2FA_REPLAY_BLOCKED', category: 'Security', severity: 'Warning', actor: customer.email, ip: getClientIp(req), userAgent: req.get('user-agent'), success: false });
    return { ok: false, reason: 'replay' };
  }

  const recoveryHash = findMatchingRecoveryHash(code, customer.twoFactorRecoveryHashes);
  if (recoveryHash) {
    const pulled = await db.collection('Customers').updateOne(
      { _id: customer._id, twoFactorRecoveryHashes: recoveryHash },
      { $pull: { twoFactorRecoveryHashes: recoveryHash }, $set: { twoFactorFailedAttempts: 0, twoFactorLockUntil: null } }
    );
    if (pulled.modifiedCount === 1) return { ok: true, method: 'recovery' };
  }

  const failures = Number(customer.twoFactorFailedAttempts || 0) + 1;
  const justLocked = failures >= MAX_2FA_FAILURES;
  await db.collection('Customers').updateOne(
    { _id: customer._id },
    { $set: justLocked
      ? { twoFactorFailedAttempts: 0, twoFactorLockUntil: new Date(now + TWO_FA_LOCK_MS) }
      : { twoFactorFailedAttempts: failures } }
  );
  await writeAuditLog({
    action: justLocked ? 'CUSTOMER_2FA_LOCKED' : 'CUSTOMER_2FA_FAILED',
    category: 'Auth',
    severity: 'Warning',
    actor: customer.email,
    ip: getClientIp(req), userAgent: req.get('user-agent'),
    details: justLocked ? '5 wrong 2FA codes: 2FA locked 15 minutes' : `Wrong 2FA code (${failures}/${MAX_2FA_FAILURES})`,
    success: false
  });
  return { ok: false, reason: justLocked ? 'locked' : 'invalid', justLocked, remaining: MAX_2FA_FAILURES - failures };
}

async function loadCustomer(db, id) {
  const oid = tryObjectId(id);
  return oid ? db.collection('Customers').findOne({ _id: oid }) : null;
}

function renderRecoveryCodes(res, { codes, regenerated }) {
  // Plaintext recovery codes: never store this response in any cache
  res.set('Cache-Control', 'no-store, private');
  return res.render('public/customer-2fa-recovery-codes', {
    title: res.locals.t('Mã dự phòng 2FA', '2FA Recovery Codes'),
    activePage: 'portal',
    codes,
    regenerated
  });
}

// ---------------------------------------------------------------------------
// Portal: setup / enable / disable / regenerate
// ---------------------------------------------------------------------------
router.post('/portal/2fa/start', requireCustomer, async (req, res, next) => {
  try {
    const db = await getDb();
    const customer = await loadCustomer(db, req.customerUser.sub);
    if (!customer) return res.redirect('/portal');
    if (customer.twoFactorEnabled) return res.redirect('/portal?tab=profile#bao-mat-2fa');
    await db.collection('Customers').updateOne(
      { _id: customer._id },
      { $set: { twoFactorPendingSecret: encryptField(generateTotpSecret()), twoFactorPendingAt: new Date() } }
    );
    return res.redirect('/portal?tab=profile#bao-mat-2fa');
  } catch (err) {
    next(err);
  }
});

router.post('/portal/2fa/cancel', requireCustomer, async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.customerUser.sub);
    if (oid) {
      await db.collection('Customers').updateOne({ _id: oid }, { $set: { twoFactorPendingSecret: null, twoFactorPendingAt: null } });
    }
    return res.redirect('/portal?tab=profile#bao-mat-2fa');
  } catch (err) {
    next(err);
  }
});

router.post('/portal/2fa/enable', requireCustomer, authRateLimiter, async (req, res, next) => {
  try {
    const db = await getDb();
    const customer = await loadCustomer(db, req.customerUser.sub);
    if (!customer) return res.redirect('/portal');
    if (customer.twoFactorEnabled) return res.redirect('/portal?tab=profile#bao-mat-2fa');

    const pendingFresh = customer.twoFactorPendingSecret && customer.twoFactorPendingAt
      && Date.now() - new Date(customer.twoFactorPendingAt).getTime() < PENDING_SETUP_TTL_MS;
    if (!pendingFresh) return res.redirect('/portal?tab=profile&msg=2fa_expired#bao-mat-2fa');

    const secret = decryptField(customer.twoFactorPendingSecret);
    const counter = matchTotpCounter(secret, String(req.body.totpCode || '').replace(/\s+/g, ''), 1);
    if (counter === null) return res.redirect('/portal?tab=profile&msg=2fa_bad_code#bao-mat-2fa');

    const codes = generateRecoveryCodes(RECOVERY_CODE_COUNT);
    const nextTv = Number(customer.tokenVersion || 0) + 1;
    await db.collection('Customers').updateOne(
      { _id: customer._id },
      {
        $set: {
          twoFactorEnabled: true,
          twoFactorSecret: encryptField(secret),
          twoFactorPendingSecret: null,
          twoFactorPendingAt: null,
          twoFactorRecoveryHashes: codes.map((c) => hashRecoveryCode(c)),
          twoFactorLastCounter: counter, // the confirmation code itself cannot be replayed at sign-in
          twoFactorFailedAttempts: 0,
          twoFactorLockUntil: null,
          twoFactorEnabledAt: new Date(),
          tokenVersion: nextTv, // sign out every other device: they never passed the second factor
          updatedAt: new Date()
        }
      }
    );
    invalidateAuthTokenCache('Customers', String(customer._id));
    const newSid = signCustomerSession(res, { ...customer, tokenVersion: nextTv }, req);
    await revokeAllUserSessions({ kind: 'customer', userId: customer._id, exceptSid: newSid });
    await writeAuditLog({ action: 'CUSTOMER_2FA_ENABLED', category: 'Auth', actor: customer.email, ip: getClientIp(req), userAgent: req.get('user-agent'), details: `TOTP 2FA enabled with ${RECOVERY_CODE_COUNT} recovery codes; other sessions revoked` });
    notifySecurityEvent(customer, 'twofa_enabled', req);
    return renderRecoveryCodes(res, { codes, regenerated: false });
  } catch (err) {
    next(err);
  }
});

// Disabling or regenerating requires BOTH the password and a valid second factor (a hijacked session alone is not enough)
async function reauthenticate(db, req) {
  const customer = await loadCustomer(db, req.customerUser.sub);
  if (!customer || !customer.twoFactorEnabled) return { customer, error: 'not_enabled' };
  const storedHash = customer.passwordHash || customer.password;
  if (!storedHash || !(await bcrypt.compare(String(req.body.currentPassword || ''), String(storedHash)))) {
    return { customer, error: '2fa_bad_password' };
  }
  const check = await verifySecondFactor(db, customer, req.body.code, req);
  if (!check.ok) return { customer, error: check.reason === 'locked' ? '2fa_locked' : '2fa_bad_code' };
  return { customer, error: null };
}

router.post('/portal/2fa/disable', requireCustomer, authRateLimiter, async (req, res, next) => {
  try {
    const db = await getDb();
    const { customer, error } = await reauthenticate(db, req);
    if (error === 'not_enabled') return res.redirect('/portal?tab=profile#bao-mat-2fa');
    if (error) return res.redirect(`/portal?tab=profile&msg=${error}#bao-mat-2fa`);

    await db.collection('Customers').updateOne(
      { _id: customer._id },
      { $set: { twoFactorEnabled: false, twoFactorSecret: null, twoFactorPendingSecret: null, twoFactorRecoveryHashes: [], twoFactorLastCounter: null, updatedAt: new Date() } }
    );
    invalidateAuthTokenCache('Customers', String(customer._id));
    await writeAuditLog({ action: 'CUSTOMER_2FA_DISABLED', category: 'Auth', severity: 'Warning', actor: customer.email, ip: getClientIp(req), userAgent: req.get('user-agent') });
    notifySecurityEvent(customer, 'twofa_disabled', req);
    return res.redirect('/portal?tab=profile&msg=2fa_disabled#bao-mat-2fa');
  } catch (err) {
    next(err);
  }
});

router.post('/portal/2fa/recovery-codes', requireCustomer, authRateLimiter, async (req, res, next) => {
  try {
    const db = await getDb();
    const { customer, error } = await reauthenticate(db, req);
    if (error === 'not_enabled') return res.redirect('/portal?tab=profile#bao-mat-2fa');
    if (error) return res.redirect(`/portal?tab=profile&msg=${error}#bao-mat-2fa`);

    const codes = generateRecoveryCodes(RECOVERY_CODE_COUNT);
    await db.collection('Customers').updateOne(
      { _id: customer._id },
      { $set: { twoFactorRecoveryHashes: codes.map((c) => hashRecoveryCode(c)), updatedAt: new Date() } }
    );
    await writeAuditLog({ action: 'CUSTOMER_2FA_RECOVERY_REGENERATED', category: 'Auth', actor: customer.email, ip: getClientIp(req), userAgent: req.get('user-agent') });
    notifySecurityEvent(customer, 'recovery_codes_regenerated', req);
    return renderRecoveryCodes(res, { codes, regenerated: true });
  } catch (err) {
    next(err);
  }
});

// ---------------------------------------------------------------------------
// Sign-in: second step
// ---------------------------------------------------------------------------
function renderLogin2fa(res, pending, { error = null, mode = 'code', notice = null } = {}) {
  return res.render('public/customer-login-2fa', {
    title: res.locals.t('Xác thực 2 lớp', 'Two-Factor Authentication'),
    activePage: 'login',
    maskedEmail: maskEmail(pending.email),
    error,
    mode,
    notice,
    smtpReady: isSmtpConfigured()
  });
}

router.get('/auth/login/2fa', (req, res) => {
  const pending = readCustomerPending2fa(req);
  if (!pending) return res.redirect('/auth/login');
  return renderLogin2fa(res, pending);
});

router.post('/auth/login/2fa', authRateLimiter, async (req, res, next) => {
  try {
    const pending = readCustomerPending2fa(req);
    if (!pending) return res.redirect('/auth/login');
    const db = await getDb();
    const customer = await loadCustomer(db, pending.sub);
    if (!customer || !customer.twoFactorEnabled || !customer.twoFactorSecret) {
      clearCustomerPending2fa(res);
      return res.redirect('/auth/login');
    }

    const check = await verifySecondFactor(db, customer, req.body.code, req);
    if (!check.ok) {
      if (check.reason === 'locked') {
        clearCustomerPending2fa(res);
        return res.redirect('/auth/login?reason=2fa_locked');
      }
      if (check.reason === 'replay') {
        return renderLogin2fa(res, pending, { error: 'Mã này vừa được sử dụng. Vui lòng chờ mã mới trên ứng dụng xác thực (khoảng 30 giây).' });
      }
      return renderLogin2fa(res, pending, { error: `Mã xác thực hoặc mã dự phòng không đúng (còn ${check.remaining} lần thử).` });
    }

    clearCustomerPending2fa(res);
    signCustomerSession(res, customer, req);
    await writeAuditLog({ action: 'CUSTOMER_LOGIN_SUCCESS', category: 'Auth', actor: customer.email, ip: getClientIp(req), userAgent: req.get('user-agent'), details: check.method === 'recovery' ? '2FA via one-time recovery code' : '2FA via TOTP' });
    alertIfNewDevice(customer, { ip: getClientIp(req), userAgent: req.get('user-agent') }).catch(() => {});
    const remaining = Array.isArray(customer.twoFactorRecoveryHashes) ? customer.twoFactorRecoveryHashes.length - 1 : 0;
    if (check.method === 'recovery') {
      return res.redirect(`/portal?tab=profile&msg=${remaining <= 2 ? '2fa_recovery_low' : '2fa_recovery_used'}#bao-mat-2fa`);
    }
    return res.redirect(isSafeLocalUrl(pending.returnUrl) ? pending.returnUrl : '/portal');
  } catch (err) {
    next(err);
  }
});

// Lost authenticator AND recovery codes: password is already proven (pending token), prove the mailbox too
router.post('/auth/login/2fa/email-reset', authRateLimiter, async (req, res, next) => {
  try {
    const pending = readCustomerPending2fa(req);
    if (!pending) return res.redirect('/auth/login');
    if (!isSmtpConfigured()) {
      return renderLogin2fa(res, pending, { error: 'Hệ thống gửi email tạm thời gián đoạn. Vui lòng dùng mã dự phòng hoặc gọi Hotline 1900 1808.' });
    }
    const db = await getDb();
    const customer = await loadCustomer(db, pending.sub);
    if (!customer || !customer.twoFactorEnabled) return res.redirect('/auth/login');

    const issued = await issueEmailOtp(db, {
      type: OTP_TYPE_2FA_RESET,
      email: String(customer.email).toLowerCase(),
      canonical: String(customer.email).toLowerCase(),
      fullName: customer.fullName,
      customerId: String(customer._id),
      ip: getClientIp(req)
    });
    if (!issued.ok) return renderLogin2fa(res, pending, { error: issued.message });
    await writeAuditLog({ action: 'CUSTOMER_2FA_RESET_REQUESTED', category: 'Security', severity: 'Warning', actor: customer.email, ip: getClientIp(req), userAgent: req.get('user-agent') });
    return renderLogin2fa(res, pending, { mode: 'email', notice: 'sent' });
  } catch (err) {
    next(err);
  }
});

router.post('/auth/login/2fa/email-reset/confirm', authRateLimiter, async (req, res, next) => {
  try {
    const pending = readCustomerPending2fa(req);
    if (!pending) return res.redirect('/auth/login');
    const otp = String(req.body.otp || '').trim();
    const renderErr = (error) => renderLogin2fa(res, pending, { mode: 'email', error });
    if (!/^\d{6}$/.test(otp)) return renderErr('Vui lòng nhập mã gồm 6 chữ số được gửi tới email.');

    const db = await getDb();
    const customer = await loadCustomer(db, pending.sub);
    if (!customer || !customer.twoFactorEnabled) return res.redirect('/auth/login');
    const email = String(customer.email).toLowerCase();

    const record = await db.collection('otp_verifications').findOne(
      { email, type: OTP_TYPE_2FA_RESET, customerId: String(customer._id), isUsed: false },
      { sort: { createdAt: -1 } }
    );
    if (!record || new Date(record.expiresAt) < new Date()) return renderErr('Mã không hợp lệ hoặc đã hết hạn (10 phút). Vui lòng gửi lại mã.');
    if (Number(record.attempts || 0) >= OTP_MAX_ATTEMPTS) {
      await db.collection('otp_verifications').updateOne({ _id: record._id }, { $set: { isUsed: true } });
      return renderErr('Bạn đã nhập sai quá 5 lần. Vui lòng gửi lại mã mới.');
    }
    if (!verifyOtpHash(email, otp, record.otp)) {
      await db.collection('otp_verifications').updateOne({ _id: record._id }, { $inc: { attempts: 1 } });
      return renderErr(`Mã không chính xác (còn ${Math.max(0, OTP_MAX_ATTEMPTS - 1 - Number(record.attempts || 0))} lần thử).`);
    }
    const consumed = await db.collection('otp_verifications').findOneAndUpdate(
      { _id: record._id, isUsed: false },
      { $set: { isUsed: true, usedAt: new Date() } }
    );
    if (!consumed) return renderErr('Mã này đã được sử dụng.');

    const nextTv = Number(customer.tokenVersion || 0) + 1;
    await db.collection('Customers').updateOne(
      { _id: customer._id },
      { $set: { twoFactorEnabled: false, twoFactorSecret: null, twoFactorPendingSecret: null, twoFactorRecoveryHashes: [], twoFactorLastCounter: null, twoFactorFailedAttempts: 0, twoFactorLockUntil: null, tokenVersion: nextTv, updatedAt: new Date() } }
    );
    invalidateAuthTokenCache('Customers', String(customer._id));
    clearCustomerPending2fa(res);
    const newSid = signCustomerSession(res, { ...customer, tokenVersion: nextTv }, req);
    await revokeAllUserSessions({ kind: 'customer', userId: customer._id, exceptSid: newSid });
    await writeAuditLog({ action: 'CUSTOMER_2FA_RESET_VIA_EMAIL', category: 'Security', severity: 'Warning', actor: customer.email, ip: getClientIp(req), userAgent: req.get('user-agent'), details: 'Lost authenticator: 2FA disabled after password + e-mail OTP; all sessions revoked' });
    notifySecurityEvent(customer, 'twofa_reset_via_email', req);
    return res.redirect('/portal?tab=profile&msg=2fa_reset#bao-mat-2fa');
  } catch (err) {
    next(err);
  }
});

module.exports = router;
module.exports.buildTwoFaViewModel = buildTwoFaViewModel;
module.exports.verifySecondFactor = verifySecondFactor;
module.exports.maskEmail = maskEmail;
