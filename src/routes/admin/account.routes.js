// Self-service account security for every back-office role: password rotation, sessions, personal 2FA.
const {
  getDb,
  tryObjectId
} = require('../../config/db');
const {
  ROLE_PERMISSIONS,
  getSecurityPolicy,
  signAdminSession,
  clearAdminSession,
  clearPending2faSession,
  invalidateAuthTokenCache
} = require('../../middlewares/auth');
const {
  authRateLimiter,
  getClientIp,
  writeAuditLog
} = require('../../middlewares/security');
const {
  validateAdminPasswordStrength,
  isPasswordReusedAsync,
  buildUpdatedPasswordHistory,
  getPasswordRotationStatus
} = require('../../services/passwordPolicy');
const {
  generateTotpSecret,
  verifyTotpCode,
  buildOtpAuthUri,
  generateRecoveryCodes,
  hashRecoveryCode
} = require('../../services/totpService');
const express = require('express');
const { checkPasswordBreach, breachMessage } = require('../../services/breachedPassword');
const { listUserSessions, revokeSingleSession, revokeAllUserSessions } = require('../../services/sessionService');
const { listCredentials } = require('../../services/passkeyService');
const bcrypt = require('bcryptjs');
const QRCode = require('qrcode');

const router = express.Router();

const ACCOUNT_TABS = ['password', '2fa', 'passkey', 'sessions'];

function resolveAccountTab(req) {
  const raw = String(req.query.tab || '').toLowerCase();
  if (ACCOUNT_TABS.includes(raw)) return raw;
  const reason = String(req.query.reason || '').toLowerCase();
  const msg = String(req.query.msg || '').toLowerCase();
  if (reason === '2fa_required' || msg.startsWith('2fa_')) return '2fa';
  if (msg === 'passkey_deleted') return 'passkey';
  if (msg === 'session_revoked') return 'sessions';
  return 'password';
}

// =============================================================================
// Self-Service Account Security (ALL Backoffice Roles: Admin, Manager, Editor, Staff)
// =============================================================================
router.get('/account/security', async (req, res, next) => {
  try {
    const tab = resolveAccountTab(req);
    const db = await getDb();
    const oid = tryObjectId(req.adminUser.sub);
    const [userDoc, policy, activeSessions, passkeys] = await Promise.all([
      oid ? db.collection('Users').findOne({ _id: oid }, {
        projection: { email: 1, fullName: 1, role: 1, twoFactorEnabled: 1, twoFactorPendingSecret: 1, twoFactorRecoveryHashes: 1, passwordChangedAt: 1, mustChangePassword: 1 }
      }) : null,
      getSecurityPolicy(),
      listUserSessions('admin', req.adminUser.sub, req.adminUser.sid),
      listCredentials('admin', req.adminUser.sub)
    ]);

    let qrSvg = null;
    const pendingSecret = userDoc?.twoFactorPendingSecret || null;
    if (pendingSecret && !userDoc?.twoFactorEnabled) {
      const otpUri = buildOtpAuthUri({ secret: pendingSecret, accountName: req.adminUser.email });
      qrSvg = await QRCode.toString(otpUri, { type: 'svg', margin: 1, width: 170 });
    }

    const roleKey = String(req.adminUser.role || 'staff').toLowerCase();
    const roleInfo = ROLE_PERMISSIONS[roleKey] || ROLE_PERMISSIONS.staff;
    const rotation = getPasswordRotationStatus(userDoc || req.adminUser);
    const tabTitles = {
      password: 'Đổi mật khẩu quản trị',
      '2fa': 'Xác thực 2 lớp (2FA)',
      passkey: 'Passkey / Windows Hello (FIDO2)',
      sessions: 'Phiên đăng nhập đang hoạt động'
    };

    return res.render('admin/account-security', {
      title: tabTitles[tab] || 'Tài khoản & Đăng nhập',
      adminSection: 'account-security',
      accountTab: tab,
      roleInfo,
      policy,
      rotation,
      activeSessions,
      passkeys,
      twoFa: {
        enabled: Boolean(userDoc?.twoFactorEnabled),
        pendingSecret,
        qrSvg,
        remainingRecoveryCount: Array.isArray(userDoc?.twoFactorRecoveryHashes) ? userDoc.twoFactorRecoveryHashes.length : 0,
        newRecoveryCodes: null
      },
      reason: req.query.reason || null,
      notice: req.query.msg || null,
      error: req.query.err || null
    });
  } catch (err) {
    next(err);
  }
});

router.post('/account/password', authRateLimiter, async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.adminUser.sub);
    const user = oid ? await db.collection('Users').findOne({ _id: oid }) : null;
    if (!user) return res.redirect('/admin/login');

    const currentPassword = String(req.body.currentPassword || '');
    const newPassword = String(req.body.newPassword || '');
    const confirmPassword = String(req.body.confirmPassword || '');

    if (!user.passwordHash || !(await bcrypt.compare(currentPassword, String(user.passwordHash)))) {
      return res.redirect(`/admin/account/security?tab=password&err=${encodeURIComponent('Mật khẩu hiện tại không chính xác.')}`);
    }
    if (newPassword !== confirmPassword) {
      return res.redirect(`/admin/account/security?tab=password&err=${encodeURIComponent('Mật khẩu xác nhận không khớp.')}`);
    }

    const strength = validateAdminPasswordStrength(newPassword, { email: user.email, fullName: user.fullName });
    if (!strength.valid) {
      return res.redirect(`/admin/account/security?tab=password&err=${encodeURIComponent(strength.errors[0])}`);
    }
    const breach = await checkPasswordBreach(newPassword);
    if (breach.breached) {
      return res.redirect(`/admin/account/security?tab=password&err=${encodeURIComponent(breachMessage(breach.count))}`);
    }

    if (await isPasswordReusedAsync(newPassword, user.passwordHash, user.passwordHistory)) {
      await writeAuditLog({
        action: 'ADMIN_PASSWORD_REUSE_BLOCKED',
        category: 'Auth',
        severity: 'Warning',
        actor: user.email,
        ip: req.ip,
        details: 'Attempted to reuse current or one of last 5 passwords',
        success: false
      });
      return res.redirect(`/admin/account/security?tab=password&err=${encodeURIComponent('Không được tái sử dụng mật khẩu hiện tại hoặc 5 mật khẩu đã dùng gần đây.')}`);
    }

    const now = new Date();
    const nextHash = await bcrypt.hash(newPassword, 11);
    const nextHistory = buildUpdatedPasswordHistory(user.passwordHash, user.passwordHistory);
    const nextTv = Number(user.tokenVersion || 0) + 1;

    await db.collection('Users').updateOne(
      { _id: oid },
      {
        $set: {
          passwordHash: nextHash,
          passwordChangedAt: now,
          mustChangePassword: false,
          passwordHistory: nextHistory,
          tokenVersion: nextTv,
          updatedAt: now
        }
      }
    );
    invalidateAuthTokenCache('Users', String(oid));
    const newSid = signAdminSession(res, { ...user, tokenVersion: nextTv }, req);
    await revokeAllUserSessions({ kind: 'admin', userId: oid, exceptSid: newSid });

    await writeAuditLog({
      action: 'ADMIN_PASSWORD_CHANGED',
      category: 'Auth',
      actor: user.email,
      ip: getClientIp(req),
      details: 'Updated strong admin password (>12 chars), rotated 90-day cycle & revoked older sessions'
    });
    return res.redirect('/admin/account/security?tab=password&msg=password_updated');
  } catch (err) {
    next(err);
  }
});

router.post('/account/sessions/:sid/revoke', async (req, res, next) => {
  try {
    const targetSid = String(req.params.sid || '').trim();
    const ok = await revokeSingleSession({ kind: 'admin', userId: req.adminUser.sub, sid: targetSid });
    if (ok) {
      await writeAuditLog({
        action: 'ADMIN_SESSION_REVOKED',
        category: 'Auth',
        severity: 'Warning',
        actor: req.adminUser.email,
        ip: getClientIp(req),
        userAgent: req.get('user-agent'),
        details: `Revoked individual admin session (${targetSid.slice(0, 8)}...)`
      });
    }
    if (req.adminUser.sid && req.adminUser.sid === targetSid) {
      clearPending2faSession(res);
      clearAdminSession(res);
      return res.redirect('/admin/login');
    }
    return res.redirect('/admin/account/security?tab=sessions&msg=session_revoked');
  } catch (err) {
    next(err);
  }
});

router.post('/account/revoke-all', async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.adminUser.sub);
    if (oid) {
      await db.collection('Users').updateOne(
        { _id: oid },
        { $inc: { tokenVersion: 1 }, $set: { updatedAt: new Date() } }
      );
      invalidateAuthTokenCache('Users', String(oid));
      await revokeAllUserSessions({ kind: 'admin', userId: oid });
      await writeAuditLog({
        action: 'ADMIN_SELF_REVOKED_ALL_SESSIONS',
        category: 'Auth',
        severity: 'Warning',
        actor: req.adminUser.email,
        ip: getClientIp(req),
        details: 'Revoked all active sessions across devices'
      });
    }
    clearPending2faSession(res);
    clearAdminSession(res);
    return res.redirect('/admin/login');
  } catch (err) {
    next(err);
  }
});

router.post('/account/2fa/start', async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.adminUser.sub);
    if (!oid) return res.redirect('/admin/account/security');
    const secret = generateTotpSecret();
    await db.collection('Users').updateOne(
      { _id: oid },
      { $set: { twoFactorPendingSecret: secret, updatedAt: new Date() } }
    );
    return res.redirect('/admin/account/security?tab=2fa&msg=2fa_started');
  } catch (err) {
    next(err);
  }
});

router.post('/account/2fa/cancel', async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.adminUser.sub);
    if (oid) {
      await db.collection('Users').updateOne({ _id: oid }, { $set: { twoFactorPendingSecret: null } });
    }
    return res.redirect('/admin/account/security?tab=2fa');
  } catch (err) {
    next(err);
  }
});

router.post('/account/2fa/enable', async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.adminUser.sub);
    const code = String(req.body.totpCode || '').trim();
    const [user, policy] = await Promise.all([
      oid ? db.collection('Users').findOne({ _id: oid }) : null,
      getSecurityPolicy()
    ]);
    if (!user || !user.twoFactorPendingSecret) {
      return res.redirect(`/admin/account/security?tab=2fa&err=${encodeURIComponent('Vui lòng bấm Thiết lập 2FA trước khi xác nhận mã.')}`);
    }
    if (!verifyTotpCode(user.twoFactorPendingSecret, code, 1)) {
      return res.redirect(`/admin/account/security?tab=2fa&err=${encodeURIComponent('Mã xác thực 6 chữ số không đúng. Vui lòng kiểm tra đồng hồ thiết bị và thử lại.')}`);
    }

    const recoveryCodes = generateRecoveryCodes(6);
    const recoveryHashes = recoveryCodes.map((c) => hashRecoveryCode(c));

    await db.collection('Users').updateOne(
      { _id: oid },
      {
        $set: {
          twoFactorEnabled: true,
          twoFactorSecret: user.twoFactorPendingSecret,
          twoFactorPendingSecret: null,
          twoFactorRecoveryHashes: recoveryHashes,
          updatedAt: new Date()
        }
      }
    );
    invalidateAuthTokenCache('Users', String(oid));
    await writeAuditLog({ action: 'ADMIN_2FA_ENABLED', category: 'Auth', actor: req.adminUser.email, ip: req.ip, details: 'Enabled TOTP 2FA with 6 recovery codes' });

    const roleKey = String(req.adminUser.role || 'staff').toLowerCase();
    return res.render('admin/account-security', {
      title: 'Xác thực 2 lớp (2FA)',
      adminSection: 'account-security',
      accountTab: '2fa',
      roleInfo: ROLE_PERMISSIONS[roleKey] || ROLE_PERMISSIONS.staff,
      policy,
      rotation: getPasswordRotationStatus(user),
      activeSessions: await listUserSessions('admin', req.adminUser.sub, req.adminUser.sid),
      passkeys: await listCredentials('admin', req.adminUser.sub),
      twoFa: { enabled: true, pendingSecret: null, qrSvg: null, remainingRecoveryCount: 6, newRecoveryCodes: recoveryCodes },
      reason: null,
      notice: '2fa_enabled',
      error: null
    });
  } catch (err) {
    next(err);
  }
});

router.post('/account/2fa/disable', async (req, res, next) => {
  try {
    const policy = await getSecurityPolicy();
    if (policy.enforceAdmin2FA || process.env.ENFORCE_ADMIN_2FA === 'true') {
      return res.redirect(`/admin/account/security?tab=2fa&err=${encodeURIComponent('Không thể tắt 2FA khi chính sách Bắt buộc MFA/2FA đang được kích hoạt.')}`);
    }
    const db = await getDb();
    const oid = tryObjectId(req.adminUser.sub);
    const adminPassword = String(req.body.adminPassword || '');
    const user = oid ? await db.collection('Users').findOne({ _id: oid }) : null;
    if (!user || !user.passwordHash || !(await bcrypt.compare(adminPassword, String(user.passwordHash)))) {
      return res.redirect(`/admin/account/security?tab=2fa&err=${encodeURIComponent('Mật khẩu xác nhận không chính xác — không thể tắt 2FA.')}`);
    }

    await db.collection('Users').updateOne(
      { _id: oid },
      {
        $set: {
          twoFactorEnabled: false,
          twoFactorSecret: null,
          twoFactorPendingSecret: null,
          twoFactorRecoveryHashes: [],
          updatedAt: new Date()
        }
      }
    );
    invalidateAuthTokenCache('Users', String(oid));
    await writeAuditLog({ action: 'ADMIN_2FA_DISABLED', category: 'Auth', severity: 'Warning', actor: req.adminUser.email, ip: req.ip });
    return res.redirect('/admin/account/security?tab=2fa&msg=2fa_disabled');
  } catch (err) {
    next(err);
  }
});

module.exports = router;
