const crypto = require('crypto');
const express = require('express');
const { alertIfNewDevice, getRecentActivity } = require('../services/accountActivity');
const { listUserSessions, revokeSingleSession, revokeAllUserSessions } = require('../services/sessionService');
const { listCredentials } = require('../services/passkeyService');
const bcrypt = require('bcryptjs');
const { getDb, tryObjectId } = require('../config/db');
const {
  signCustomerSession,
  clearCustomerSession,
  signCustomerPending2fa,
  invalidateAuthTokenCache,
  requireCustomer
} = require('../middlewares/auth');
const {
  authRateLimiter,
  noStoreHeaders,
  isSafeLocalUrl,
  getClientIp,
  getRateLimitKey,
  isFormHoneypotTripped,
  writeAuditLog
} = require('../middlewares/security');
const {
  getLoginLockState,
  recordLoginFailure,
  clearLoginFailures,
  clearAllLoginFailures,
  verifyPasswordTimingSafe
} = require('../services/loginThrottle');

const CUSTOMER_LOGIN_FAILED_MESSAGE = 'Email hoặc mật khẩu không chính xác. Sau 5 lần sai liên tiếp, đăng nhập từ thiết bị này sẽ bị tạm khóa 15 phút.';
const CUSTOMER_LOGIN_LOCKED_MESSAGE = 'Đăng nhập tạm thời bị khóa 15 phút do nhập sai nhiều lần. Vui lòng thử lại sau hoặc dùng Quên mật khẩu.';
const { verifyRecaptchaResponse } = require('../services/recaptchaService');
const cache = require('../services/cache');

const { validateCustomerPasswordStrength, CUSTOMER_PASSWORD_RULES_VI } = require('../services/passwordPolicy');
const { checkPasswordBreach, breachMessage } = require('../services/breachedPassword');

function passwordPolicyError(password, context) {
  const check = validateCustomerPasswordStrength(password, context);
  return check.valid ? null : check.errors.join(' ');
}

// Local policy first (cheap, offline), then the global breach corpus (HIBP k-anonymity, fail-open)
async function passwordProblem(password, context) {
  const policy = passwordPolicyError(password, context);
  if (policy) return { code: 'password_invalid', message: policy };
  const breach = await checkPasswordBreach(password);
  if (breach.breached) return { code: 'password_breached', message: breachMessage(breach.count) };
  return null;
}
const {
  isSmtpConfigured,
  generateOtpCode,
  hashOtp,
  verifyOtpHash,
  sendPasswordResetOtp,
  sendExistingAccountNotice
} = require('../services/emailService');
const { normalizeEmail, canonicalizeEmail, validateSignupEmail } = require('../services/emailValidator');
const { buildTwoFaViewModel } = require('./customer-2fa.routes');
const { toNumber } = require('../services/dataHelpers');
const { parsePassengersFromBody } = require('../services/bookingLifecycle');

const router = express.Router();

const {
  OTP_TYPE_SIGNUP,
  OTP_TYPE_VERIFY,
  OTP_RESEND_COOLDOWN_MS,
  OTP_DAILY_CAP_PER_EMAIL,
  OTP_MAX_ATTEMPTS,
  issueEmailOtp
} = require('../services/emailOtpService');

function escapeRegex(str) {
  return String(str).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

// Matches the exact address (case-insensitive, legacy rows) or the canonical mailbox (gmail dots / +tags)
async function findCustomerByEmail(db, email, canonical) {
  return db.collection('Customers').findOne({
    $or: [
      { email: { $regex: `^${escapeRegex(email)}$`, $options: 'i' } },
      { emailCanonical: canonical || canonicalizeEmail(email) }
    ]
  }, { projection: { _id: 1 } });
}

/**
 * Only an account whose owner proved control of the mailbox may claim guest bookings made with that e-mail.
 * Legacy NodeJS-Web sign-ups were stamped emailVerified:true without any check, so they need emailVerifiedAt.
 */
function isEmailOwnershipVerified(customer) {
  if (!customer) return false;
  if (customer.emailVerifiedAt) return true;
  const isLegacyNodeSignup = Array.isArray(customer.tags) && customer.tags.includes('NodeJS-Web');
  return customer.emailVerified === true && !isLegacyNodeSignup;
}

// "Already registered" notice with the same 60s cooldown / 5-per-day cap as OTPs (no inbox bombing)
async function sendExistingAccountNoticeThrottled(db, email, ip) {
  const coll = db.collection('otp_verifications');
  const now = Date.now();
  const recent = await coll.countDocuments({
    email,
    type: 'exists_notice',
    createdAt: { $gt: new Date(now - 24 * 60 * 60 * 1000) }
  });
  const latest = await coll.findOne({ email, type: 'exists_notice' }, { sort: { createdAt: -1 } });
  if (recent >= OTP_DAILY_CAP_PER_EMAIL || (latest && now - new Date(latest.createdAt).getTime() < OTP_RESEND_COOLDOWN_MS)) {
    return;
  }
  await coll.insertOne({ email, type: 'exists_notice', isUsed: true, requestIp: ip, createdAt: new Date(now), purgeAt: new Date(now + 24 * 60 * 60 * 1000) });
  try {
    await sendExistingAccountNotice({ email, baseUrl: String(process.env.PUBLIC_BASE_URL || '').trim().replace(/\/+$/, '') });
  } catch (mailErr) {
    console.error('[HV-Travel SMTP Error]', mailErr);
  }
}

async function customerOwnsBooking(db, customerUser, booking) {
  if (!customerUser || !booking) return false;
  if (booking.customerId && String(booking.customerId) === String(customerUser.sub)) return true;
  const bookingEmail = normalizeEmail(booking.contactInfo?.email);
  if (!bookingEmail || bookingEmail !== normalizeEmail(customerUser.email)) return false;
  const oid = tryObjectId(customerUser.sub);
  const customer = oid
    ? await db.collection('Customers').findOne({ _id: oid }, { projection: { emailVerified: 1, emailVerifiedAt: 1, tags: 1 } })
    : null;
  return isEmailOwnershipVerified(customer);
}

/**
 * Security score shown at the top of "Hồ sơ & Bảo mật": each control the customer has in place earns points.
 */
function buildSecurityOverview({ customer, emailVerified, twoFa, activity }) {
  const now = Date.now();
  const pwChangedAt = customer?.passwordChangedAt || customer?.createdAt || null;
  const pwAgeDays = pwChangedAt ? Math.floor((now - new Date(pwChangedAt).getTime()) / 86400000) : null;
  const weekAgo = now - 7 * 86400000;
  const recentFailures = (activity || []).filter((a) => (a.tone === 'warn' || a.tone === 'bad') && new Date(a.at).getTime() > weekAgo).length;
  const items = [
    { key: 'email', label: 'Email đã được xác minh', ok: Boolean(emailVerified), points: 20, href: '#thong-tin', action: 'Xác minh email' },
    { key: '2fa', label: 'Bật xác thực 2 lớp (2FA)', ok: Boolean(twoFa?.enabled), points: 40, href: '#bao-mat-2fa', action: 'Bật ngay' },
    { key: 'recovery', label: 'Còn đủ mã dự phòng 2FA (≥ 3)', ok: Boolean(twoFa?.enabled) && Number(twoFa?.recoveryRemaining || 0) >= 3, points: 10, href: '#bao-mat-2fa', action: twoFa?.enabled ? 'Tạo mã mới' : 'Cần bật 2FA trước' },
    { key: 'password', label: 'Mật khẩu được đổi trong 180 ngày', ok: pwAgeDays !== null && pwAgeDays <= 180, points: 15, href: '#mat-khau', action: 'Đổi mật khẩu' },
    { key: 'activity', label: 'Không có đăng nhập đáng ngờ trong 7 ngày', ok: recentFailures === 0, points: 15, href: '#hoat-dong', action: `Xem ${recentFailures} sự kiện` }
  ];
  const score = items.reduce((sum, it) => sum + (it.ok ? it.points : 0), 0);
  const level = score >= 85 ? 'strong' : (score >= 55 ? 'medium' : 'weak');
  return {
    score,
    level,
    items,
    pwAgeDays,
    recentFailures,
    deletionScheduledFor: customer?.deletionScheduledFor || null
  };
}

function renderVerifyEmail(res, { email, sent, error }) {
  return res.render('public/customer-verify-email', {
    title: res.locals.t('Xác minh email', 'Verify Email'),
    activePage: 'register',
    email,
    sent,
    error
  });
}

router.get('/auth/login', (req, res) => {
  if (req.customerUser) return res.redirect('/portal');
  let success = null;
  if (req.query.registered === '1') success = 'Đăng ký thành công. Bạn có thể đăng nhập ngay.';
  if (req.query.reset === '1') success = 'Đặt lại mật khẩu thành công. Vui lòng đăng nhập bằng mật khẩu mới.';
  res.render('public/customer-login', {
    title: res.locals.t('Đăng nhập khách hàng', 'Customer Sign In'),
    activePage: 'login',
    error: req.query.reason === '2fa_locked'
      ? 'Bước xác thực 2 lớp bị tạm khóa 15 phút do nhập sai mã quá 5 lần. Vui lòng thử lại sau.'
      : null,
    success,
    returnUrl: req.query.returnUrl || '/portal'
  });
});

router.get('/auth/forgot-password', (req, res) => {
  if (req.customerUser) return res.redirect('/portal');
  res.render('public/customer-forgot-password', {
    title: res.locals.t('Quên mật khẩu', 'Forgot Password'),
    activePage: 'login',
    error: null,
    email: req.query.email || '',
    smtpReady: isSmtpConfigured()
  });
});

router.post('/auth/forgot-password', authRateLimiter, async (req, res, next) => {
  try {
    const email = String(req.body.email || '').trim().toLowerCase();
    if (isFormHoneypotTripped(req)) {
      await writeAuditLog({ action: 'HONEYPOT_FORM_TRIPPED', category: 'Security', severity: 'Warning', actor: 'bot', ip: getClientIp(req), userAgent: req.get('user-agent'), details: 'Forgot-password honeypot field filled', success: false });
      return res.redirect(`/auth/reset-password?email=${encodeURIComponent(email)}&sent=1`);
    }
    const captchaCheck = await verifyRecaptchaResponse(req);
    if (!captchaCheck.ok) {
      await writeAuditLog({ action: 'RECAPTCHA_FAILED', category: 'Security', severity: 'Warning', actor: email || 'anonymous', ip: getClientIp(req), userAgent: req.get('user-agent'), details: `Forgot-password reCAPTCHA failed (${captchaCheck.reason})`, success: false });
      return res.render('public/customer-forgot-password', {
        title: res.locals.t('Quên mật khẩu', 'Forgot Password'),
        activePage: 'login',
        error: captchaCheck.message,
        email: req.body.email || '',
        smtpReady: isSmtpConfigured()
      });
    }

    if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return res.render('public/customer-forgot-password', {
        title: res.locals.t('Quên mật khẩu', 'Forgot Password'),
        activePage: 'login',
        error: 'Vui lòng nhập địa chỉ email hợp lệ.',
        email: req.body.email || '',
        smtpReady: isSmtpConfigured()
      });
    }

    if (!isSmtpConfigured()) {
      return res.render('public/customer-forgot-password', {
        title: res.locals.t('Quên mật khẩu', 'Forgot Password'),
        activePage: 'login',
        error: 'Hệ thống gửi email tạm thời gián đoạn. Vui lòng thử lại sau hoặc liên hệ hotline 1900 1808.',
        email,
        smtpReady: false
      });
    }

    const db = await getDb();
    const escaped = email.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const customer = await db.collection('Customers').findOne({
      email: { $regex: `^${escaped}$`, $options: 'i' }
    });

    // OWASP anti-enumeration: only send email if account exists, always redirect to same confirmation step
    if (customer && String(customer.status || 'Active').toLowerCase() !== 'inactive') {
      const now = new Date();
      const otp = generateOtpCode();
      const otpHash = hashOtp(email, otp);

      await db.collection('otp_verifications').updateMany(
        { email, type: 'forgot_password', isUsed: false },
        { $set: { isUsed: true } }
      );

      await db.collection('otp_verifications').insertOne({
        email,
        otp: otpHash,
        type: 'forgot_password',
        expiresAt: new Date(now.getTime() + 5 * 60 * 1000),
        isUsed: false,
        attempts: 0,
        resetTokenHash: otpHash,
        resetTokenExpiresAt: new Date(now.getTime() + 5 * 60 * 1000),
        resetTokenUsedAt: null,
        createdAt: now
      });

      try {
        await sendPasswordResetOtp({ email: customer.email || email, fullName: customer.fullName, otp });
        await writeAuditLog({
          action: 'PASSWORD_RESET_OTP_SENT',
          category: 'Auth',
          actor: email,
          ip: req.ip,
          details: 'Sent 6-digit OTP via SMTP'
        });
      } catch (mailErr) {
        console.error('[HV-Travel SMTP Error]', mailErr);
        return res.render('public/customer-forgot-password', {
          title: res.locals.t('Quên mật khẩu', 'Forgot Password'),
          activePage: 'login',
          error: 'Không thể gửi email xác nhận lúc này. Vui lòng thử lại sau ít phút hoặc liên hệ hotline 1900 1808.',
          email,
          smtpReady: true
        });
      }
    }

    return res.redirect(`/auth/reset-password?email=${encodeURIComponent(email)}&sent=1`);
  } catch (err) {
    next(err);
  }
});

router.get('/auth/reset-password', (req, res) => {
  if (req.customerUser) return res.redirect('/portal');
  res.render('public/customer-reset-password', {
    title: res.locals.t('Đặt lại mật khẩu', 'Reset Password'),
    activePage: 'login',
    email: String(req.query.email || '').trim().toLowerCase(),
    sent: req.query.sent === '1',
    error: null
  });
});

router.post('/auth/reset-password', authRateLimiter, async (req, res, next) => {
  try {
    const email = String(req.body.email || '').trim().toLowerCase();
    const otp = String(req.body.otp || '').trim();
    const newPassword = String(req.body.newPassword || '');
    const confirmPassword = String(req.body.confirmPassword || '');

    const renderErr = (error) => res.render('public/customer-reset-password', {
      title: res.locals.t('Đặt lại mật khẩu', 'Reset Password'),
      activePage: 'login',
      email,
      sent: false,
      error
    });

    if (!email || !/^\d{6}$/.test(otp)) {
      return renderErr('Vui lòng nhập đúng Email và mã OTP gồm 6 chữ số.');
    }
    const problem = await passwordProblem(newPassword, { email });
    if (problem) {
      return renderErr(problem.message);
    }
    if (newPassword !== confirmPassword) {
      return renderErr('Mật khẩu xác nhận không khớp với mật khẩu mới.');
    }

    const db = await getDb();
    const record = await db.collection('otp_verifications').findOne(
      { email, type: 'forgot_password', isUsed: false },
      { sort: { createdAt: -1 } }
    );

    if (!record || new Date(record.expiresAt) < new Date()) {
      return renderErr('Mã OTP không hợp lệ hoặc đã hết hạn (5 phút). Vui lòng gửi yêu cầu mã mới.');
    }

    const attempts = Number(record.attempts || 0);
    if (attempts >= 5) {
      await db.collection('otp_verifications').updateOne({ _id: record._id }, { $set: { isUsed: true } });
      return renderErr('Bạn đã nhập sai mã OTP quá 5 lần. Vui lòng yêu cầu gửi lại mã mới.');
    }

    const validOtp = verifyOtpHash(email, otp, record.otp);
    if (!validOtp) {
      await db.collection('otp_verifications').updateOne({ _id: record._id }, { $inc: { attempts: 1 } });
      await writeAuditLog({ action: 'PASSWORD_RESET_OTP_FAILED', category: 'Auth', severity: 'Warning', actor: email, ip: req.ip, success: false });
      return renderErr(`Mã OTP không chính xác (còn ${Math.max(0, 4 - attempts)} lần thử).`);
    }

    const escaped = email.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const hash = await bcrypt.hash(newPassword, 11);
    const now = new Date();

    const updateRes = await db.collection('Customers').updateOne(
      { email: { $regex: `^${escaped}$`, $options: 'i' } },
      // Completing an e-mailed OTP also proves mailbox ownership (unlocks email-linked guest bookings)
      { $set: { password: hash, passwordHash: hash, passwordChangedAt: now, emailVerified: true, emailVerifiedAt: now, updatedAt: now }, $inc: { tokenVersion: 1 } }
    );

    if (updateRes.matchedCount === 0) {
      return renderErr('Không tìm thấy tài khoản tương ứng với email này.');
    }

    const updatedCustomer = await db.collection('Customers').findOne(
      { email: { $regex: `^${escaped}$`, $options: 'i' } },
      { projection: { _id: 1 } }
    );
    if (updatedCustomer) invalidateAuthTokenCache('Customers', String(updatedCustomer._id));
    // Proven mailbox owner just set a new password: lift any brute-force locks on this account
    await clearAllLoginFailures('customer', email);

    await db.collection('otp_verifications').updateOne(
      { _id: record._id },
      { $set: { isUsed: true, resetTokenUsedAt: now } }
    );

    await writeAuditLog({
      action: 'PASSWORD_RESET_SUCCESS',
      category: 'Auth',
      actor: email,
      ip: req.ip,
      details: 'Customer password reset via SMTP OTP'
    });

    return res.redirect('/auth/login?reset=1');
  } catch (err) {
    next(err);
  }
});

router.post('/auth/login', authRateLimiter, async (req, res, next) => {
  try {
    const db = await getDb();
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');
    const returnUrl = isSafeLocalUrl(req.body.returnUrl) ? req.body.returnUrl : '/portal';

    const captchaCheck = await verifyRecaptchaResponse(req);
    if (!captchaCheck.ok) {
      await writeAuditLog({ action: 'RECAPTCHA_FAILED', category: 'Security', severity: 'Warning', actor: email || 'anonymous', ip: getClientIp(req), userAgent: req.get('user-agent'), details: `Customer login reCAPTCHA failed (${captchaCheck.reason})`, success: false });
      return res.render('public/customer-login', {
        title: 'Đăng nhập khách hàng',
        activePage: 'login',
        error: captchaCheck.message,
        success: null,
        returnUrl
      });
    }

    const renderLoginError = (error) => res.render('public/customer-login', {
      title: 'Đăng nhập khách hàng',
      activePage: 'login',
      error,
      success: null,
      returnUrl
    });
    const clientKey = getRateLimitKey(req);

    // Brute-force protection keyed by (e-mail, client): an attacker guessing a victim's password only locks
    // themselves out, and unknown e-mails are throttled identically, so the lock reveals nothing
    const lock = await getLoginLockState('customer', email, clientKey);
    if (lock.locked) {
      await writeAuditLog({ action: 'CUSTOMER_LOGIN_LOCKED', category: 'Auth', severity: 'Warning', actor: email, ip: getClientIp(req), userAgent: req.get('user-agent'), details: `Throttled (${lock.scope})`, success: false });
      return renderLoginError(CUSTOMER_LOGIN_LOCKED_MESSAGE);
    }

    const customer = await db.collection('Customers').findOne({
      email: { $regex: `^${email.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`, $options: 'i' }
    });

    // Exactly one bcrypt comparison whether or not the account exists -> no timing side channel
    const passwordOk = await verifyPasswordTimingSafe(password, customer && (customer.passwordHash || customer.password));
    const valid = passwordOk && String(customer.status || 'Active').toLowerCase() !== 'inactive';

    if (!valid) {
      const outcome = await recordLoginFailure('customer', email, clientKey);
      if (outcome.pairLocked || outcome.accountLocked) {
        await writeAuditLog({ action: 'CUSTOMER_LOGIN_THROTTLED', category: 'Security', severity: 'Warning', actor: email, ip: getClientIp(req), userAgent: req.get('user-agent'), details: outcome.accountLocked ? 'Account-wide lock (distributed guessing)' : 'Client locked 15m after 5 failures', success: false });
      }
      await writeAuditLog({ action: 'CUSTOMER_LOGIN_FAILED', category: 'Auth', severity: 'Warning', actor: email, ip: getClientIp(req), userAgent: req.get('user-agent'), success: false });
      return renderLoginError(outcome.pairLocked || outcome.accountLocked ? CUSTOMER_LOGIN_LOCKED_MESSAGE : CUSTOMER_LOGIN_FAILED_MESSAGE);
    }

    await clearLoginFailures('customer', email, clientKey);
    await db.collection('Customers').updateOne(
      { _id: customer._id },
      { $set: { failedLoginAttempts: 0, lockoutEnd: null, lastLoginAt: new Date() } }
    );

    // Optional TOTP 2FA: the password alone only buys a 5-minute "second factor owed" token
    if (customer.twoFactorEnabled && customer.twoFactorSecret) {
      signCustomerPending2fa(res, customer, returnUrl);
      await writeAuditLog({ action: 'CUSTOMER_2FA_CHALLENGE', category: 'Auth', actor: customer.email, ip: getClientIp(req), userAgent: req.get('user-agent') });
      return res.redirect('/auth/login/2fa');
    }

    signCustomerSession(res, customer, req);
    await writeAuditLog({ action: 'CUSTOMER_LOGIN_SUCCESS', category: 'Auth', actor: customer.email, ip: getClientIp(req), userAgent: req.get('user-agent') });
    alertIfNewDevice(customer, { ip: getClientIp(req), userAgent: req.get('user-agent') }).catch(() => {});
    return res.redirect(returnUrl);
  } catch (err) {
    next(err);
  }
});

router.get('/auth/register', (req, res) => {
  if (req.customerUser) return res.redirect('/portal');
  res.render('public/customer-register', {
    title: res.locals.t('Đăng ký tài khoản', 'Create Account'),
    activePage: 'register',
    error: null,
    form: { fullName: '', email: '', phoneNumber: '' },
    passwordRules: CUSTOMER_PASSWORD_RULES_VI
  });
});

router.post('/auth/register', authRateLimiter, async (req, res, next) => {
  try {
    const fullName = String(req.body.fullName || '').trim().slice(0, 100);
    const email = normalizeEmail(req.body.email).slice(0, 254);
    const phoneNumber = String(req.body.phoneNumber || '').trim().slice(0, 24);
    const password = String(req.body.password || '');
    const confirmPassword = String(req.body.confirmPassword || '');
    // Re-fill non-secret fields so a rejected password doesn't wipe the whole form
    const renderRegisterError = (error) => res.render('public/customer-register', {
      title: 'Đăng ký tài khoản',
      activePage: 'register',
      error,
      form: { fullName, email, phoneNumber },
      passwordRules: CUSTOMER_PASSWORD_RULES_VI
    });

    if (isFormHoneypotTripped(req)) {
      await writeAuditLog({ action: 'HONEYPOT_FORM_TRIPPED', category: 'Security', severity: 'Warning', actor: 'bot', ip: getClientIp(req), userAgent: req.get('user-agent'), details: 'Register form honeypot field filled', success: false });
      return res.redirect(`/auth/verify-email?email=${encodeURIComponent(email)}&sent=1`);
    }

    const captchaCheck = await verifyRecaptchaResponse(req);
    if (!captchaCheck.ok) {
      await writeAuditLog({ action: 'RECAPTCHA_FAILED', category: 'Security', severity: 'Warning', actor: email || 'anonymous', ip: getClientIp(req), userAgent: req.get('user-agent'), details: `Customer register reCAPTCHA failed (${captchaCheck.reason})`, success: false });
      return renderRegisterError(captchaCheck.message);
    }

    if (!fullName || fullName.length < 2) {
      return renderRegisterError('Vui lòng nhập Họ tên (tối thiểu 2 ký tự).');
    }
    const problem = await passwordProblem(password, { email, fullName });
    if (problem) {
      return renderRegisterError(problem.message);
    }
    // Both values come from the same request body (no stored secret), so a timing side channel reveals nothing
    // eslint-disable-next-line security/detect-possible-timing-attacks
    if (password !== confirmPassword) {
      return renderRegisterError('Mật khẩu xác nhận không khớp.');
    }
    if (phoneNumber && phoneNumber.replace(/\D/g, '').length < 8) {
      return renderRegisterError('Số điện thoại không hợp lệ (cần tối thiểu 8 chữ số).');
    }

    // Format -> disposable/temporary provider -> MX record (rejects fake & throwaway mailboxes before any DB write)
    const emailCheck = await validateSignupEmail(email);
    if (!emailCheck.ok) {
      await writeAuditLog({ action: 'SIGNUP_EMAIL_REJECTED', category: 'Security', severity: 'Info', actor: email || 'anonymous', ip: getClientIp(req), userAgent: req.get('user-agent'), details: `Signup e-mail rejected (${emailCheck.reason})`, success: false });
      return renderRegisterError(emailCheck.message);
    }

    if (!isSmtpConfigured()) {
      return renderRegisterError('Hệ thống gửi email xác minh tạm thời gián đoạn. Vui lòng thử lại sau hoặc liên hệ hotline 1900 1808.');
    }

    const db = await getDb();
    const verifyPageUrl = `/auth/verify-email?email=${encodeURIComponent(email)}&sent=1`;
    if (await findCustomerByEmail(db, email, emailCheck.canonical)) {
      // Anti-enumeration: same response as a fresh sign-up; the real owner gets a "you already have an account" e-mail
      await sendExistingAccountNoticeThrottled(db, email, getClientIp(req));
      await writeAuditLog({ action: 'SIGNUP_EXISTING_EMAIL', category: 'Auth', severity: 'Info', actor: email, ip: getClientIp(req), userAgent: req.get('user-agent'), details: 'Sign-up attempted for registered e-mail; notice e-mailed to owner' });
      return res.redirect(verifyPageUrl);
    }

    // Account is NOT created yet: credentials wait inside the OTP record until the mailbox owner proves control
    const passwordHash = await bcrypt.hash(password, 11);
    const issued = await issueEmailOtp(db, {
      type: OTP_TYPE_SIGNUP,
      email,
      canonical: emailCheck.canonical,
      fullName,
      payload: { fullName, phoneNumber, passwordHash },
      ip: getClientIp(req)
    });
    if (!issued.ok) return renderRegisterError(issued.message);

    await writeAuditLog({ action: 'CUSTOMER_SIGNUP_OTP_SENT', category: 'Auth', actor: email, ip: getClientIp(req), userAgent: req.get('user-agent'), details: issued.reused ? 'Cooldown: reused pending OTP' : 'Signup OTP e-mailed' });
    return res.redirect(verifyPageUrl);
  } catch (err) {
    next(err);
  }
});

router.get('/auth/verify-email', (req, res) => {
  renderVerifyEmail(res, {
    email: normalizeEmail(req.query.email).slice(0, 254),
    sent: req.query.sent === '1',
    error: null
  });
});

router.post('/auth/verify-email', authRateLimiter, async (req, res, next) => {
  try {
    const email = normalizeEmail(req.body.email).slice(0, 254);
    const otp = String(req.body.otp || '').trim();
    const renderErr = (error) => renderVerifyEmail(res, { email, sent: false, error });

    if (!email || !/^\d{6}$/.test(otp)) {
      return renderErr('Vui lòng nhập đúng Email và mã xác minh gồm 6 chữ số.');
    }

    const db = await getDb();
    const record = await db.collection('otp_verifications').findOne(
      { email, type: { $in: [OTP_TYPE_SIGNUP, OTP_TYPE_VERIFY] }, isUsed: false },
      { sort: { createdAt: -1 } }
    );
    if (!record || new Date(record.expiresAt) < new Date()) {
      return renderErr('Mã xác minh không hợp lệ hoặc đã hết hạn (10 phút). Vui lòng bấm "Gửi lại mã".');
    }

    const attempts = Number(record.attempts || 0);
    if (attempts >= OTP_MAX_ATTEMPTS) {
      await db.collection('otp_verifications').updateOne({ _id: record._id }, { $set: { isUsed: true } });
      return renderErr('Bạn đã nhập sai mã quá 5 lần. Vui lòng bấm "Gửi lại mã" để nhận mã mới.');
    }

    if (!verifyOtpHash(email, otp, record.otp)) {
      await db.collection('otp_verifications').updateOne({ _id: record._id }, { $inc: { attempts: 1 } });
      await writeAuditLog({ action: 'EMAIL_VERIFY_OTP_FAILED', category: 'Auth', severity: 'Warning', actor: email, ip: getClientIp(req), userAgent: req.get('user-agent'), success: false });
      return renderErr(`Mã xác minh không chính xác (còn ${Math.max(0, OTP_MAX_ATTEMPTS - 1 - attempts)} lần thử).`);
    }

    // Atomic single-use consumption: two parallel submits of the same code cannot both succeed
    const now = new Date();
    const consumed = await db.collection('otp_verifications').findOneAndUpdate(
      { _id: record._id, isUsed: false },
      { $set: { isUsed: true, usedAt: now } }
    );
    if (!consumed) {
      return renderErr('Mã xác minh này đã được sử dụng. Vui lòng đăng nhập hoặc yêu cầu mã mới.');
    }

    if (record.type === OTP_TYPE_VERIFY) {
      const oid = tryObjectId(record.customerId);
      if (!oid) return renderErr('Không tìm thấy tài khoản cần xác minh.');
      await db.collection('Customers').updateOne(
        { _id: oid },
        { $set: { emailVerified: true, emailVerifiedAt: now, emailCanonical: canonicalizeEmail(email), updatedAt: now } }
      );
      invalidateAuthTokenCache('Customers', String(oid));
      await writeAuditLog({ action: 'CUSTOMER_EMAIL_VERIFIED', category: 'Auth', actor: email, ip: getClientIp(req), userAgent: req.get('user-agent'), details: 'Existing account proved mailbox ownership' });
      return res.redirect('/portal?tab=profile&msg=email_verified');
    }

    // OTP_TYPE_SIGNUP: create the account only now that mailbox ownership is proven
    const payload = record.payload || {};
    if (!payload.passwordHash) {
      return renderErr('Yêu cầu đăng ký đã hết hiệu lực. Vui lòng đăng ký lại.');
    }
    const canonical = record.canonical || canonicalizeEmail(email);
    if (await findCustomerByEmail(db, email, canonical)) {
      return renderErr('Email này đã được đăng ký tài khoản HV Travel. Vui lòng đăng nhập.');
    }
    const customerCode = `CUS-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
    const insertRes = await db.collection('Customers').insertOne({
      customerCode,
      fullName: payload.fullName || email,
      email,
      emailCanonical: canonical,
      password: payload.passwordHash,
      passwordHash: payload.passwordHash,
      phoneNumber: payload.phoneNumber || '',
      segment: 'Standard',
      status: 'Active',
      emailVerified: true,
      emailVerifiedAt: now,
      stats: { lifetimeSpend: 0, tripCount: 0, loyaltyPoints: 100, tier: 'Member' },
      tags: ['NodeJS-Web'],
      createdAt: now,
      updatedAt: now
    });
    // Credentials no longer needed inside the OTP record
    await db.collection('otp_verifications').updateOne({ _id: record._id }, { $unset: { payload: '' } });

    signCustomerSession(res, { _id: insertRes.insertedId, email, fullName: payload.fullName, customerCode }, req);
    await writeAuditLog({ action: 'CUSTOMER_REGISTERED', category: 'Auth', actor: email, ip: getClientIp(req), userAgent: req.get('user-agent'), details: `New customer ${customerCode} (email verified via OTP)` });
    return res.redirect('/portal?msg=welcome_verified');
  } catch (err) {
    next(err);
  }
});

router.post('/auth/verify-email/resend', authRateLimiter, async (req, res, next) => {
  try {
    const email = normalizeEmail(req.body.email).slice(0, 254);
    const done = () => res.redirect(`/auth/verify-email?email=${encodeURIComponent(email)}&sent=1`);
    if (!email || !isSmtpConfigured()) return done();

    const db = await getDb();
    // Re-issue only for a pending (never successfully consumed) request from the last 24h; always answer the same way
    const latest = await db.collection('otp_verifications').findOne(
      {
        email,
        type: { $in: [OTP_TYPE_SIGNUP, OTP_TYPE_VERIFY] },
        usedAt: { $exists: false },
        createdAt: { $gt: new Date(Date.now() - 24 * 60 * 60 * 1000) }
      },
      { sort: { createdAt: -1 } }
    );
    if (!latest) return done();
    if (latest.type === OTP_TYPE_SIGNUP && !latest.payload?.passwordHash) return done();
    if (latest.type === OTP_TYPE_VERIFY && !latest.customerId) return done();

    const issued = await issueEmailOtp(db, {
      type: latest.type,
      email,
      canonical: latest.canonical || canonicalizeEmail(email),
      fullName: latest.payload?.fullName || latest.fullName || '',
      payload: latest.payload || null,
      customerId: latest.customerId || null,
      ip: getClientIp(req)
    });
    if (!issued.ok) {
      return renderVerifyEmail(res, { email, sent: false, error: issued.message });
    }
    return done();
  } catch (err) {
    next(err);
  }
});

// Legacy accounts created before OTP verification existed can prove mailbox ownership from the portal
router.post('/portal/verify-email', requireCustomer, async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.customerUser.sub);
    const customer = oid ? await db.collection('Customers').findOne({ _id: oid }) : null;
    if (!customer) return res.redirect('/portal');
    if (isEmailOwnershipVerified(customer)) return res.redirect('/portal?tab=profile&msg=email_verified');
    if (!isSmtpConfigured()) return res.redirect('/portal?tab=profile&msg=email_verify_unavailable');

    const email = normalizeEmail(customer.email);
    const issued = await issueEmailOtp(db, {
      type: OTP_TYPE_VERIFY,
      email,
      canonical: canonicalizeEmail(email),
      fullName: customer.fullName || '',
      customerId: String(customer._id),
      ip: getClientIp(req)
    });
    if (!issued.ok) return res.redirect('/portal?tab=profile&msg=email_verify_limited');
    return res.redirect(`/auth/verify-email?email=${encodeURIComponent(email)}&sent=1`);
  } catch (err) {
    next(err);
  }
});

router.post('/auth/logout', (req, res) => {
  if (req.customerUser) {
    if (req.customerUser.sid) {
      revokeSingleSession({ kind: 'customer', userId: req.customerUser.sub, sid: req.customerUser.sid }).catch(() => {});
    }
    writeAuditLog({ action: 'CUSTOMER_LOGOUT', category: 'Auth', actor: req.customerUser.email, ip: getClientIp(req), userAgent: req.get('user-agent') });
  }
  clearCustomerSession(res);
  res.redirect('/');
});

router.use('/portal', noStoreHeaders);

router.get('/portal', requireCustomer, async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.customerUser.sub);
    const tab = ['trips', 'reviews', 'profile'].includes(req.query.tab) ? req.query.tab : 'trips';
    const filter = ['all', 'upcoming', 'completed', 'cancelled'].includes(req.query.filter) ? req.query.filter : 'all';

    const customer = oid ? await db.collection('Customers').findOne({ _id: oid }) : null;
    const emailVerified = isEmailOwnershipVerified(customer);
    // Guest bookings are linked by contact e-mail ONLY after the account proved it owns that mailbox (anti account pre-hijacking)
    const ownershipFilters = [{ customerId: String(req.customerUser.sub) }];
    if (emailVerified && customer.email) {
      ownershipFilters.push({ 'contactInfo.email': { $in: Array.from(new Set([customer.email, normalizeEmail(customer.email)])) } });
    }
    const [bookings, tours, myReviews] = await Promise.all([
      db.collection('Bookings').find({
        $or: ownershipFilters,
        isDeleted: { $ne: true }
      }).sort({ createdAt: -1 }).limit(30).toArray(),
      db.collection('Tours').find({ status: { $ne: 'Deleted' } }, { projection: { _id: 1, slug: 1, code: 1 } }).toArray(),
      db.collection('Reviews').find({ customerId: String(req.customerUser.sub) }).sort({ createdAt: -1 }).limit(30).toArray()
    ]);

    const reviewedBookingIds = new Set(myReviews.map((r) => String(r.bookingId || '')));
    const tourLinkMap = {};
    for (const t of tours) {
      tourLinkMap[String(t._id)] = `/tours/${encodeURIComponent(t.slug || String(t._id))}`;
      if (t.code) tourLinkMap[String(t.code).toUpperCase()] = `/tours/${encodeURIComponent(t.slug || String(t._id))}`;
    }

    const enrichedBookings = bookings.map((b) => {
      const st = String(b.status || '').toLowerCase();
      const pay = String(b.paymentStatus || '').toLowerCase();
      const totalAmt = toNumber(b.totalAmount, 0);
      const paidAmt = Math.max(0, toNumber(b.paidAmount, (pay === 'full' || pay === 'paid') ? totalAmt : 0));
      const balanceDue = Math.max(0, totalAmt - paidAmt);
      const isCancelled = st === 'cancelled' || st === 'refunded';
      const isCompleted = st === 'completed';
      const isPaid = pay === 'full' || pay === 'paid' || st === 'paid' || st === 'completed';
      const isPartial = !isCancelled && !isPaid && pay === 'partial' && paidAmt > 0 && balanceDue > 0;
      const isConfirmed = st === 'confirmed' || st === 'paid' || st === 'completed';
      const canReview = !isCancelled && (isPaid || isPartial || isConfirmed) && !reviewedBookingIds.has(String(b._id));
      const step = isCancelled ? 0 : (isCompleted ? 4 : (isConfirmed ? 3 : (isPaid ? 2 : 1)));

      const startDt = b.tourSnapshot?.startDate ? new Date(b.tourSnapshot.startDate) : null;
      const daysUntil = startDt && !Number.isNaN(startDt.getTime())
        ? Math.ceil((startDt.getTime() - Date.now()) / 86400000)
        : null;

      let nextStepNote = 'Vui lòng hoàn tất thanh toán để hệ thống giữ chỗ và phát hành vé điện tử.';
      if (isCancelled) {
        nextStepNote = 'Đơn đặt tour này đã được hủy. Nếu cần hỗ trợ hoàn tiền hoặc đặt lại lịch mới, vui lòng gọi 1900 1808.';
      } else if (isCompleted) {
        nextStepNote = 'Chuyến đi đã hoàn tất. Cảm ơn bạn đã đồng hành cùng HV Travel — hãy chia sẻ đánh giá cho hành trình này.';
      } else if (isConfirmed && isPaid) {
        nextStepNote = 'Chỗ của bạn đã được xác nhận chắc chắn. Hướng dẫn viên sẽ liên hệ trước giờ khởi hành 24 giờ để thông báo điểm đón và biển số xe.';
      } else if (isPartial) {
        nextStepNote = `Bạn đã đặt cọc ${new Intl.NumberFormat('vi-VN').format(paidAmt)} ₫. Vui lòng thanh toán phần còn lại ${new Intl.NumberFormat('vi-VN').format(balanceDue)} ₫ trước ngày khởi hành 3 ngày.`;
      } else if (isPaid) {
        nextStepNote = 'Đã nhận thanh toán đầy đủ. Bộ phận điều hành đang chốt danh sách đoàn và sẽ gửi thông tin trưởng đoàn trước ngày khởi hành 24 giờ.';
      } else if (isConfirmed) {
        nextStepNote = 'Lịch khởi hành đã được xác nhận. Vui lòng hoàn tất thanh toán trước ngày khởi hành để nhận vé điện tử chính thức.';
      }

      const tourUrl = tourLinkMap[String(b.tourId || '')]
        || tourLinkMap[String(b.tourSnapshot?.code || '').toUpperCase()]
        || '/tours';

      return {
        ...b,
        _ui: { step, isCancelled, isCompleted, isPaid, isPartial, isConfirmed, paidAmt, balanceDue, canReview, alreadyReviewed: reviewedBookingIds.has(String(b._id)), daysUntil, nextStepNote, tourUrl }
      };
    });

    const upcomingList = enrichedBookings.filter((b) => !b._ui.isCancelled && !b._ui.isCompleted);
    const completedList = enrichedBookings.filter((b) => b._ui.isCompleted);
    const cancelledList = enrichedBookings.filter((b) => b._ui.isCancelled);
    const nextTrip = upcomingList[0] || null;

    let filteredBookings = enrichedBookings;
    if (filter === 'upcoming') filteredBookings = upcomingList;
    if (filter === 'completed') filteredBookings = completedList;
    if (filter === 'cancelled') filteredBookings = cancelledList;

    const [twoFa, activity, activeSessions, passkeys] = tab === 'profile'
      ? await Promise.all([
          buildTwoFaViewModel(customer),
          getRecentActivity(customer?.email || req.customerUser.email, 12),
          listUserSessions('customer', req.customerUser.sub, req.customerUser.sid),
          listCredentials('customer', req.customerUser.sub)
        ])
      : [await buildTwoFaViewModel(customer), [], [], []];
    res.render('public/customer-portal', {
      title: res.locals.t('Tài khoản của tôi', 'My Account'),
      activePage: 'portal',
      customer: customer || req.customerUser,
      bookings: enrichedBookings,
      filteredBookings,
      myReviews,
      nextTrip,
      counts: {
        all: enrichedBookings.length,
        upcoming: upcomingList.length,
        completed: completedList.length,
        cancelled: cancelledList.length
      },
      tab,
      filter,
      emailVerified,
      twoFa,
      activity,
      activeSessions,
      passkeys,
      security: buildSecurityOverview({ customer, emailVerified, twoFa, activity }),
      message: req.query.msg || null
    });
  } catch (err) {
    next(err);
  }
});

router.post('/portal/password', requireCustomer, async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.customerUser.sub);
    if (!oid) return res.redirect('/portal?tab=profile');

    const currentPassword = String(req.body.currentPassword || '');
    const newPassword = String(req.body.newPassword || '');
    const confirmPassword = String(req.body.confirmPassword || '');

    if (newPassword !== confirmPassword) {
      return res.redirect('/portal?tab=profile&msg=password_mismatch');
    }

    const customer = await db.collection('Customers').findOne({ _id: oid });
    const problem = await passwordProblem(newPassword, { email: customer?.email, fullName: customer?.fullName });
    if (problem) {
      return res.redirect(`/portal?tab=profile&msg=${problem.code}#mat-khau`);
    }
    const storedHash = customer && (customer.passwordHash || customer.password);
    if (!storedHash || !(await bcrypt.compare(currentPassword, String(storedHash)))) {
      return res.redirect('/portal?tab=profile&msg=password_wrong');
    }
    if (await bcrypt.compare(newPassword, String(storedHash))) {
      return res.redirect('/portal?tab=profile&msg=password_same');
    }

    const nextHash = await bcrypt.hash(newPassword, 11);
    const nextTv = Number(customer.tokenVersion || 0) + 1;
    await db.collection('Customers').updateOne(
      { _id: oid },
      { $set: { password: nextHash, passwordHash: nextHash, passwordChangedAt: new Date(), tokenVersion: nextTv, updatedAt: new Date() } }
    );
    invalidateAuthTokenCache('Customers', String(oid));
    // Re-sign current active session with the new tokenVersion so other older sessions are immediately revoked
    const newSid = signCustomerSession(res, { ...customer, tokenVersion: nextTv }, req);
    await revokeAllUserSessions({ kind: 'customer', userId: oid, exceptSid: newSid });
    await writeAuditLog({ action: 'CUSTOMER_PASSWORD_CHANGED', category: 'Auth', actor: req.customerUser.email, ip: getClientIp(req), userAgent: req.get('user-agent') });
    return res.redirect('/portal?tab=profile&msg=password_updated');
  } catch (err) {
    next(err);
  }
});

router.post('/portal/sessions/:sid/revoke', requireCustomer, async (req, res, next) => {
  try {
    const targetSid = String(req.params.sid || '').trim();
    const ok = await revokeSingleSession({ kind: 'customer', userId: req.customerUser.sub, sid: targetSid });
    if (ok) {
      await writeAuditLog({
        action: 'CUSTOMER_SESSION_REVOKED',
        category: 'Auth',
        actor: req.customerUser.email,
        ip: getClientIp(req),
        userAgent: req.get('user-agent'),
        details: `Revoked individual device session (${targetSid.slice(0, 8)}...)`
      });
    }
    if (req.customerUser.sid && req.customerUser.sid === targetSid) {
      clearCustomerSession(res);
      return res.redirect('/auth/login');
    }
    return res.redirect('/portal?tab=profile&msg=session_revoked#thiet-bi');
  } catch (err) {
    next(err);
  }
});

router.post('/portal/logout-all', requireCustomer, async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.customerUser.sub);
    if (oid) {
      const customer = await db.collection('Customers').findOne({ _id: oid });
      if (customer) {
        const nextTv = Number(customer.tokenVersion || 0) + 1;
        await db.collection('Customers').updateOne(
          { _id: oid },
          { $set: { tokenVersion: nextTv, updatedAt: new Date() } }
        );
        invalidateAuthTokenCache('Customers', String(oid));
        const newSid = signCustomerSession(res, { ...customer, tokenVersion: nextTv }, req);
        await revokeAllUserSessions({ kind: 'customer', userId: oid, exceptSid: newSid });
        await writeAuditLog({ action: 'CUSTOMER_SESSIONS_REVOKED', category: 'Auth', actor: req.customerUser.email, ip: getClientIp(req), userAgent: req.get('user-agent'), details: 'Signed out all other customer devices' });
      }
    }
    return res.redirect('/portal?tab=profile&msg=updated');
  } catch (err) {
    next(err);
  }
});

router.post('/portal/profile', requireCustomer, async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.customerUser.sub);
    if (!oid) return res.redirect('/portal');
    const fullName = String(req.body.fullName || '').trim().slice(0, 100);
    const phoneNumber = String(req.body.phoneNumber || '').trim().slice(0, 24);
    if (fullName && fullName.length >= 2) {
      await db.collection('Customers').updateOne(
        { _id: oid },
        { $set: { fullName, phoneNumber, updatedAt: new Date() } }
      );
      await writeAuditLog({ action: 'CUSTOMER_PROFILE_UPDATED', category: 'Customer', actor: req.customerUser.email, ip: req.ip });
    }
    return res.redirect('/portal?tab=profile&msg=updated');
  } catch (err) {
    next(err);
  }
});

router.post('/portal/cancel/:id', requireCustomer, async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.params.id);
    const booking = oid ? await db.collection('Bookings').findOne({ _id: oid }) : null;
    if (!booking) return res.redirect('/portal');
    const owns = await customerOwnsBooking(db, req.customerUser, booking);
    if (!owns) return res.status(403).send('Không có quyền hủy đơn hàng này.');

    const stLower = String(booking.status || '').toLowerCase();
    if (['cancelled', 'refunded', 'completed'].includes(stLower)) {
      return res.redirect('/portal?msg=cancel_not_allowed');
    }
    if (booking.cancellationRequest && String(booking.cancellationRequest.status || '').toLowerCase() === 'pending') {
      return res.redirect('/portal?msg=cancel_requested');
    }

    const reason = String(req.body.reason || 'Khách hàng yêu cầu hủy từ cổng thành viên').trim().slice(0, 300);
    const now = new Date();
    await db.collection('Bookings').updateOne(
      { _id: booking._id },
      {
        $set: {
          cancellationRequest: { status: 'Pending', reason, requestedAt: now, requestedBy: req.customerUser.email },
          updatedAt: now
        },
        $push: {
          historyLog: {
            action: 'CancellationRequested',
            timestamp: now,
            user: req.customerUser.email,
            note: reason
          },
          events: {
            type: 'CancellationRequested',
            title: 'Khách hàng gửi yêu cầu hủy tour',
            description: reason,
            occurredAt: now,
            actor: req.customerUser.email,
            visibleToCustomer: true
          }
        }
      }
    );
    cache.invalidatePrefix('admin:');
    await writeAuditLog({
      action: 'CUSTOMER_CANCEL_REQUESTED',
      category: 'Booking',
      actor: req.customerUser.email,
      ip: req.ip,
      details: `Booking ${booking.bookingCode || booking._id}: ${reason.slice(0, 100)}`
    });
    return res.redirect('/portal?msg=cancel_requested');
  } catch (err) {
    next(err);
  }
});

router.post('/portal/booking/:id/passengers', requireCustomer, async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.params.id);
    const booking = oid ? await db.collection('Bookings').findOne({ _id: oid }) : null;
    if (!booking) return res.redirect('/portal');
    const owns = await customerOwnsBooking(db, req.customerUser, booking);
    if (!owns) return res.status(403).send('Không có quyền cập nhật danh sách hành khách cho đơn này.');

    const stLower = String(booking.status || '').toLowerCase();
    if (['cancelled', 'refunded', 'completed'].includes(stLower)) {
      return res.redirect('/portal?msg=passengers_locked');
    }

    const passengers = parsePassengersFromBody(req.body, booking.contactInfo?.name || req.customerUser.fullName || 'Hành khách');
    const now = new Date();
    await db.collection('Bookings').updateOne(
      { _id: booking._id },
      {
        $set: { passengers, updatedAt: now },
        $push: {
          historyLog: {
            action: 'PassengersUpdated',
            timestamp: now,
            user: req.customerUser.email,
            note: `Cập nhật danh sách ${passengers.length} hành khách từ cổng thành viên`
          }
        }
      }
    );
    cache.invalidatePrefix('admin:');
    await writeAuditLog({
      action: 'CUSTOMER_PASSENGERS_UPDATED',
      category: 'Booking',
      actor: req.customerUser.email,
      ip: getClientIp(req),
      details: `Booking ${booking.bookingCode || booking._id}: updated ${passengers.length} passenger(s)`
    });
    return res.redirect('/portal?msg=passengers_updated');
  } catch (err) {
    next(err);
  }
});

router.post('/portal/review', requireCustomer, async (req, res, next) => {
  try {
    const db = await getDb();
    const bookingOid = tryObjectId(req.body.bookingId);
    const rating = Math.max(1, Math.min(5, parseInt(req.body.rating, 10) || 5));
    const comment = String(req.body.comment || '').trim().slice(0, 1000);
    const booking = bookingOid ? await db.collection('Bookings').findOne({ _id: bookingOid }) : null;

    // Anti-spoofing: verify customer actually owns this booking and derive tourId server-side
    const owns = booking && await customerOwnsBooking(db, req.customerUser, booking);
    if (!owns || !comment) {
      return res.redirect('/portal?tab=reviews&msg=review_invalid');
    }

    const stLower = String(booking.status || '').toLowerCase();
    const payLower = String(booking.paymentStatus || '').toLowerCase();
    const eligible = !['cancelled', 'refunded'].includes(stLower)
      && (['confirmed', 'paid', 'completed'].includes(stLower) || ['full', 'paid', 'partial'].includes(payLower));
    if (!eligible) {
      return res.redirect('/portal?tab=reviews&msg=review_not_eligible');
    }

    const existing = await db.collection('Reviews').findOne({ bookingId: String(booking._id) });
    if (existing) {
      return res.redirect('/portal?tab=reviews&msg=review_duplicate');
    }

    await db.collection('Reviews').insertOne({
      reviewCode: `REV-${Date.now().toString().slice(-6)}`,
      tourId: String(booking.tourId),
      customerId: String(req.customerUser.sub),
      bookingId: String(booking._id),
      rating,
      comment,
      displayName: req.customerUser.fullName || req.customerUser.email,
      isApproved: false,
      isVerifiedBooking: true,
      moderationStatus: 'Pending',
      createdAt: new Date()
    });
    cache.invalidatePrefix('admin:');
    await writeAuditLog({
      action: 'CUSTOMER_REVIEW_SUBMITTED',
      category: 'Moderation',
      actor: req.customerUser.email,
      ip: req.ip,
      details: `Rating ${rating}/5 for booking ${booking.bookingCode || booking._id}`
    });

    return res.redirect('/portal?tab=reviews&msg=review_submitted');
  } catch (err) {
    next(err);
  }
});

module.exports = router;
