// Back-office sign-in: password login (throttled), TOTP 2FA step, logout. Public (pre-auth) routes.
const {
  getDb,
  tryObjectId
} = require('../../config/db');
const {
  signAdminSession,
  clearAdminSession,
  signPending2faSession,
  readPending2faSession,
  clearPending2faSession
} = require('../../middlewares/auth');
const {
  authRateLimiter,
  isSafeLocalUrl,
  getClientIp,
  getRateLimitKey,
  writeAuditLog
} = require('../../middlewares/security');
const {
  verifyRecaptchaResponse
} = require('../../services/recaptchaService');
const {
  toNumber
} = require('../../services/dataHelpers');
const {
  matchTotpCounter,
  findMatchingRecoveryHash
} = require('../../services/totpService');
const {
  getLoginLockState,
  recordLoginFailure,
  clearLoginFailures,
  verifyPasswordTimingSafe
} = require('../../services/loginThrottle');
const express = require('express');
const { LOGIN_FAILED_MESSAGE, LOGIN_LOCKED_MESSAGE } = require('./helpers');
const { revokeSingleSession } = require('../../services/sessionService');

const router = express.Router();

router.get('/login', (req, res) => {
  if (req.adminUser) return res.redirect('/admin');
  res.render('admin/login', {
    title: 'Đăng nhập Quản trị',
    error: req.query.reason === '2fa_locked'
      ? 'Bước xác thực 2 lớp bị tạm khóa 15 phút do nhập sai mã quá 5 lần.'
      : null,
    returnUrl: req.query.returnUrl || '/admin'
  });
});

router.post('/login', authRateLimiter, async (req, res, next) => {
  try {
    const db = await getDb();
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');
    const returnUrl = isSafeLocalUrl(req.body.returnUrl) ? req.body.returnUrl : '/admin';

    const captchaCheck = await verifyRecaptchaResponse(req);
    if (!captchaCheck.ok) {
      await writeAuditLog({ action: 'RECAPTCHA_FAILED', category: 'Security', severity: 'Warning', actor: email || 'anonymous', ip: getClientIp(req), details: `Admin login reCAPTCHA failed (${captchaCheck.reason})`, success: false });
      return res.render('admin/login', {
        title: 'Đăng nhập Quản trị',
        error: captchaCheck.message,
        returnUrl
      });
    }

    const renderLoginError = (error) => res.render('admin/login', { title: 'Đăng nhập Quản trị', error, returnUrl });
    const clientKey = getRateLimitKey(req);

    // Lock state is keyed by (e-mail, client) and looked up identically for unknown e-mails -> no enumeration
    const lock = await getLoginLockState('admin', email, clientKey);
    if (lock.locked) {
      await writeAuditLog({ action: 'ADMIN_LOGIN_LOCKED', category: 'Auth', severity: 'Warning', actor: email, ip: getClientIp(req), details: `Throttled (${lock.scope})`, success: false });
      return renderLoginError(LOGIN_LOCKED_MESSAGE);
    }

    const user = await db.collection('Users').findOne({
      email: { $regex: `^${email.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`, $options: 'i' }
    });

    // Always exactly one bcrypt comparison (dummy hash for unknown e-mails) -> constant response time
    const passwordOk = await verifyPasswordTimingSafe(password, user && user.passwordHash);
    const valid = passwordOk && String(user.status || '').toLowerCase() === 'active';
    if (!valid) {
      const outcome = await recordLoginFailure('admin', email, clientKey);
      if (user) {
        const update = { failedLoginAttempts: toNumber(user.failedLoginAttempts, 0) + 1, lastFailedLoginAt: new Date() };
        // Surface account-wide (distributed) lockouts in the Security Center's locked-accounts panel
        if (outcome.accountLocked) update.lockoutEnd = outcome.accountLockedUntil;
        await db.collection('Users').updateOne({ _id: user._id }, { $set: update });
      }
      await writeAuditLog({ action: 'ADMIN_LOGIN_FAILED', category: 'Auth', severity: 'Warning', actor: email, ip: getClientIp(req), success: false });
      return renderLoginError(outcome.pairLocked || outcome.accountLocked ? LOGIN_LOCKED_MESSAGE : LOGIN_FAILED_MESSAGE);
    }

    await clearLoginFailures('admin', email, clientKey);
    await db.collection('Users').updateOne(
      { _id: user._id },
      { $set: { failedLoginAttempts: 0, lockoutEnd: null, lastLogin: new Date(), lastLoginIp: getClientIp(req) } }
    );

    // If 2FA TOTP is enabled on this admin account, require second factor before issuing full session
    if (user.twoFactorEnabled && user.twoFactorSecret) {
      signPending2faSession(res, user, returnUrl);
      await writeAuditLog({ action: 'ADMIN_2FA_CHALLENGE', category: 'Auth', actor: user.email, ip: req.ip });
      return res.redirect('/admin/login/2fa');
    }

    signAdminSession(res, user, req);
    await writeAuditLog({ action: 'ADMIN_LOGIN_SUCCESS', category: 'Auth', actor: user.email, ip: getClientIp(req), userAgent: req.get('user-agent') });
    return res.redirect(returnUrl);
  } catch (err) {
    next(err);
  }
});

router.get('/login/2fa', (req, res) => {
  if (req.adminUser) return res.redirect('/admin');
  const pending = readPending2faSession(req);
  if (!pending) return res.redirect('/admin/login');
  res.render('admin/login-2fa', {
    title: 'Xác thực 2 lớp (2FA)',
    email: pending.email,
    error: null
  });
});

router.post('/login/2fa', authRateLimiter, async (req, res, next) => {
  try {
    const pending = readPending2faSession(req);
    if (!pending) return res.redirect('/admin/login');

    const code = String(req.body.code || '').trim();
    const db = await getDb();
    const oid = tryObjectId(pending.sub);
    const user = oid ? await db.collection('Users').findOne({ _id: oid }) : null;
    if (!user || !user.twoFactorEnabled || !user.twoFactorSecret) {
      clearPending2faSession(res);
      return res.redirect('/admin/login');
    }

    const render2faError = (error) => res.render('admin/login-2fa', {
      title: 'Xác thực 2 lớp (2FA)',
      email: pending.email,
      error
    });

    // 2FA brute-force lock: 5 wrong codes -> 2FA step frozen for 15 min and the pending session is discarded
    if (user.twoFactorLockUntil && new Date(user.twoFactorLockUntil) > new Date()) {
      clearPending2faSession(res);
      return res.redirect('/admin/login?reason=2fa_locked');
    }

    const matchedCounter = matchTotpCounter(user.twoFactorSecret, code, 1);
    let ok = false;
    let usedRecoveryHash = null;
    if (matchedCounter !== null) {
      // Anti-replay: each TOTP time-step can be consumed once. Atomic compare-and-set on the last used counter,
      // so a code shoulder-surfed or phished in the same 30-90s window cannot open a second session.
      const claim = await db.collection('Users').updateOne(
        {
          _id: user._id,
          $or: [{ twoFactorLastCounter: { $exists: false } }, { twoFactorLastCounter: { $lt: matchedCounter } }]
        },
        { $set: { twoFactorLastCounter: matchedCounter } }
      );
      if (claim.modifiedCount === 1) {
        ok = true;
      } else {
        await writeAuditLog({ action: 'ADMIN_2FA_REPLAY_BLOCKED', category: 'Security', severity: 'Critical', actor: user.email, ip: getClientIp(req), details: 'Re-used TOTP code rejected', success: false });
        return render2faError('Mã này đã được sử dụng. Vui lòng chờ mã mới trên ứng dụng xác thực (30 giây).');
      }
    } else {
      const recoveryHash = findMatchingRecoveryHash(code, user.twoFactorRecoveryHashes);
      if (recoveryHash) {
        // Atomic single-use pull: if two requests race with the same recovery code only one succeeds
        const pulled = await db.collection('Users').updateOne(
          { _id: user._id, twoFactorRecoveryHashes: recoveryHash },
          { $pull: { twoFactorRecoveryHashes: recoveryHash } }
        );
        if (pulled.modifiedCount === 1) {
          ok = true;
          usedRecoveryHash = recoveryHash;
        }
      }
    }

    if (!ok) {
      const failures = toNumber(user.twoFactorFailedAttempts, 0) + 1;
      const update = { twoFactorFailedAttempts: failures, twoFactorLastFailedAt: new Date() };
      if (failures >= 5) {
        update.twoFactorFailedAttempts = 0;
        update.twoFactorLockUntil = new Date(Date.now() + 15 * 60 * 1000);
      }
      await db.collection('Users').updateOne({ _id: user._id }, { $set: update });
      await writeAuditLog({
        action: failures >= 5 ? 'ADMIN_2FA_LOCKED' : 'ADMIN_2FA_FAILED',
        category: 'Auth',
        severity: failures >= 5 ? 'Critical' : 'Warning',
        actor: user.email,
        ip: getClientIp(req),
        details: failures >= 5 ? '5 wrong 2FA codes: 2FA step locked 15 minutes' : `Wrong 2FA code (${failures}/5)`,
        success: false
      });
      if (failures >= 5) {
        clearPending2faSession(res);
        return res.redirect('/admin/login?reason=2fa_locked');
      }
      return render2faError(`Mã xác thực 6 số hoặc mã dự phòng không đúng / đã hết hạn (còn ${5 - failures} lần thử).`);
    }

    await db.collection('Users').updateOne(
      { _id: user._id },
      { $set: { twoFactorFailedAttempts: 0, twoFactorLockUntil: null } }
    );

    clearPending2faSession(res);
    signAdminSession(res, user, req);
    await writeAuditLog({
      action: 'ADMIN_2FA_VERIFIED',
      category: 'Auth',
      actor: user.email,
      ip: getClientIp(req),
      userAgent: req.get('user-agent'),
      details: usedRecoveryHash ? 'Verified with one-time recovery code' : 'Verified with TOTP'
    });
    return res.redirect(isSafeLocalUrl(pending.returnUrl) ? pending.returnUrl : '/admin');
  } catch (err) {
    next(err);
  }
});

router.post('/logout', (req, res) => {
  if (req.adminUser) {
    if (req.adminUser.sid) {
      revokeSingleSession({ kind: 'admin', userId: req.adminUser.sub, sid: req.adminUser.sid }).catch(() => {});
    }
    writeAuditLog({ action: 'ADMIN_LOGOUT', category: 'Auth', actor: req.adminUser.email, ip: getClientIp(req), userAgent: req.get('user-agent') });
  }
  clearPending2faSession(res);
  clearAdminSession(res);
  res.redirect('/admin/login');
});

module.exports = router;
