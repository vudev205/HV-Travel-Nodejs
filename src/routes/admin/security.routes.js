// Security Center (Admin only): audit/SIEM export, backup & restore, admin 2FA, user RBAC, policy, WAF IP blocklist.
const {
  getDb,
  tryObjectId
} = require('../../config/db');
const {
  BACKOFFICE_ROLES,
  getSecurityPolicy,
  invalidateSecurityPolicyCache,
  invalidateAuthTokenCache,
  requireRole
} = require('../../middlewares/auth');
const {
  blockIpAddress,
  unblockIpAddress,
  listBlockedIps,
  getClientIp,
  normalizeClientIp,
  parseWhitelistEntry,
  isIpAllowedByWhitelist,
  getAdminIpWhitelistConfig,
  saveAdminIpWhitelistConfig,
  writeAuditLog,
  verifyAuditChain
} = require('../../middlewares/security');
const {
  getPasswordRotationStatus
} = require('../../services/passwordPolicy');
const {
  exportBackupSnapshot,
  verifyBackupSnapshot,
  restoreBackupSnapshot,
  recordBackupRunMetadata,
  listRecentBackupRuns
} = require('../../services/backupService');
const {
  getBackupScheduleConfig,
  saveBackupScheduleConfig,
  runScheduledBackupNow
} = require('../../services/backupScheduler');
const {
  formatAuditLogsForSiem,
  getAlertChannelStatus
} = require('../../services/securityAlertService');
const {
  generateTotpSecret,
  verifyTotpCode,
  buildOtpAuthUri,
  generateRecoveryCodes,
  hashRecoveryCode
} = require('../../services/totpService');
const {
  clearAllLoginFailures
} = require('../../services/loginThrottle');
const express = require('express');
const bcrypt = require('bcryptjs');
const QRCode = require('qrcode');
const { clearAllCaches, paginateList } = require('./helpers');

const router = express.Router();

const SECURITY_TABS = ['whitelist', 'waf', 'users', 'policy', 'backup', 'logs'];
const SECURITY_TAB_TITLES = {
  whitelist: 'IP Whitelist Quản trị',
  waf: 'Tường lửa WAF & Chặn IP',
  users: 'Tài khoản & Phân quyền (RBAC)',
  policy: 'Chính sách Bảo mật & OWASP',
  backup: 'Sao lưu & Phục hồi (DR)',
  logs: 'Nhật ký Kiểm toán & SIEM'
};

function resolveSecurityTab(req, fallback = 'whitelist') {
  const raw = String(req.query.tab || '').toLowerCase();
  if (SECURITY_TABS.includes(raw)) return raw;
  if (req.query.filter || req.query.search || req.query.page || req.query.integrity) return 'logs';
  return fallback;
}

async function loadSecurityCenterViewData(req, { tab = 'whitelist', filter = 'all', search = '', page = 1, verifyResult = null, restoreResult = null, notice = null, error = null, newRecoveryCodes = null } = {}) {
  const activeTab = SECURITY_TABS.includes(tab) ? tab : 'whitelist';
  const db = await getDb();
  const [
    allLogs,
    adminUsers,
    currentAdminDoc,
    usersCount,
    toursCount,
    bookingsCount,
    customersCount,
    blockedIps,
    securityPolicy,
    adminIpWhitelist,
    recentBackups,
    backupSchedule
  ] = await Promise.all([
    db.collection('AuditLogs').find({}).sort({ timestamp: -1, createdAt: -1 }).limit(300).toArray(),
    db.collection('Users').find({}, { projection: { passwordHash: 0, password: 0, passwordHistory: 0, twoFactorSecret: 0, twoFactorPendingSecret: 0, twoFactorRecoveryHashes: 0 } }).sort({ role: 1, email: 1 }).toArray(),
    db.collection('Users').findOne({ _id: tryObjectId(req.adminUser.sub) }, { projection: { email: 1, twoFactorEnabled: 1, twoFactorPendingSecret: 1, twoFactorRecoveryHashes: 1 } }),
    db.collection('Users').countDocuments(),
    db.collection('Tours').countDocuments(),
    db.collection('Bookings').countDocuments(),
    db.collection('Customers').countDocuments(),
    listBlockedIps(),
    getSecurityPolicy(),
    getAdminIpWhitelistConfig(true),
    listRecentBackupRuns(8),
    getBackupScheduleConfig()
  ]);

  let twoFaQrSvg = null;
  const pendingSecret = currentAdminDoc?.twoFactorPendingSecret || null;
  if (pendingSecret && !currentAdminDoc?.twoFactorEnabled) {
    const otpUri = buildOtpAuthUri({ secret: pendingSecret, accountName: req.adminUser.email });
    twoFaQrSvg = await QRCode.toString(otpUri, { type: 'svg', margin: 1, width: 170 });
  }

  const dayAgo = Date.now() - 24 * 60 * 60 * 1000;
  const failedLogins24h = allLogs.filter((l) => {
    const ts = new Date(l.timestamp || l.createdAt || 0).getTime();
    return ts >= dayAgo && (l.success === false || /FAILED|BLOCKED|DENIED/i.test(String(l.action || '')));
  }).length;
  const wafBlocked24h = allLogs.filter((l) => {
    const ts = new Date(l.timestamp || l.createdAt || 0).getTime();
    return ts >= dayAgo && /WAF_|NOSQL_|AI_SCRAPER|DDOS_|ADMIN_IP_WHITELIST/i.test(String(l.action || ''));
  }).length;
  const lockedUsersCount = adminUsers.filter((u) => u.lockoutEnd && new Date(u.lockoutEnd) > new Date()).length;
  const lastBackupLog = allLogs.find((l) => /DATABASE_BACKUP_EXPORTED|AUTOMATED_BACKUP_COMPLETED|DatabaseBackupCreated/.test(String(l.action || ''))) || null;

  const enrichedUsers = adminUsers.map((u) => {
    const rot = getPasswordRotationStatus(u);
    const lastLoginMs = u.lastLogin ? new Date(u.lastLogin).getTime() : 0;
    const dormantDays = lastLoginMs ? Math.floor((Date.now() - lastLoginMs) / 86400000) : null;
    const reviewMs = u.lastAccessReviewAt ? new Date(u.lastAccessReviewAt).getTime() : 0;
    const needsAccessReview = !reviewMs || (Date.now() - reviewMs) > 90 * 86400000;
    return {
      ...u,
      _rot: rot,
      _dormant: dormantDays !== null && dormantDays >= 90,
      _dormantDays: dormantDays,
      _needsAccessReview: needsAccessReview
    };
  });

  const cleanSearch = String(search || '').trim().toLowerCase();
  const filteredLogs = allLogs.filter((l) => {
    if (filter === 'warnings' && !(String(l.severity || '').toLowerCase() === 'warning' || String(l.severity || '').toLowerCase() === 'critical' || l.success === false)) return false;
    if (filter === 'auth' && String(l.category || '').toLowerCase() !== 'auth') return false;
    if (filter === 'backup' && !/BACKUP/i.test(String(l.action || ''))) return false;
    if (filter === 'waf' && !/WAF_|NOSQL_|DDOS_|AI_SCRAPER|RBAC_|ADMIN_IP_WHITELIST/i.test(String(l.action || ''))) return false;
    if (cleanSearch) {
      const hay = `${l.action || ''} ${l.category || ''} ${l.actorEmail || l.actor || ''} ${l.ipAddress || ''} ${l.details || ''}`.toLowerCase();
      if (!hay.includes(cleanSearch)) return false;
    }
    return true;
  });

  const pg = paginateList(filteredLogs, page, 20);
  const qs = new URLSearchParams();
  qs.set('tab', 'logs');
  if (filter !== 'all') qs.set('filter', filter);
  if (search) qs.set('search', search);

  const currentClientIp = getClientIp(req);
  const currentIpWhitelisted = isIpAllowedByWhitelist(currentClientIp, adminIpWhitelist);

  return {
    title: SECURITY_TAB_TITLES[activeTab] || 'Trung tâm Bảo mật',
    adminSection: 'security',
    securityTab: activeTab,
    logs: pg.items,
    adminUsers: enrichedUsers,
    roles: BACKOFFICE_ROLES,
    blockedIps,
    securityPolicy,
    adminIpWhitelist,
    currentClientIp,
    currentIpWhitelisted,
    recentBackups,
    backupSchedule,
    alertStatus: getAlertChannelStatus(),
    twoFa: {
      enabled: Boolean(currentAdminDoc?.twoFactorEnabled),
      pendingSecret,
      qrSvg: twoFaQrSvg,
      remainingRecoveryCount: Array.isArray(currentAdminDoc?.twoFactorRecoveryHashes) ? currentAdminDoc.twoFactorRecoveryHashes.length : 0,
      newRecoveryCodes
    },
    failedLogins24h,
    wafBlocked24h,
    lockedUsersCount,
    lastBackupLog,
    verifyResult,
    restoreResult,
    notice,
    error,
    filter,
    search: search || '',
    page: pg.page,
    pageSize: pg.pageSize,
    totalItems: pg.totalItems,
    totalPages: pg.totalPages,
    queryString: qs.toString(),
    stats: { usersCount, toursCount, bookingsCount, customersCount }
  };
}

router.get('/security', requireRole('admin'), async (req, res, next) => {
  try {
    const tab = resolveSecurityTab(req, 'whitelist');
    const filter = ['all', 'warnings', 'auth', 'backup', 'waf'].includes(req.query.filter) ? req.query.filter : 'all';
    const vm = await loadSecurityCenterViewData(req, {
      tab,
      filter,
      search: req.query.search || '',
      page: req.query.page,
      notice: req.query.msg || null,
      error: req.query.err || null
    });
    const integrityParts = String(req.query.integrity || '').split('-');
    const integrityValid = (integrityParts.length === 4 || integrityParts.length === 7)
      && integrityParts.every((p) => /^\d{1,7}$/.test(p));
    vm.integrityResult = integrityValid
      ? {
          valid: Number(integrityParts[0]),
          tampered: Number(integrityParts[1]),
          unsigned: Number(integrityParts[2]),
          scanned: Number(integrityParts[3]),
          chained: Number(integrityParts[4] || 0),
          brokenLinks: Number(integrityParts[5] || 0),
          deletedRows: Number(integrityParts[6] || 0)
        }
      : null;
    res.render('admin/security', vm);
  } catch (err) {
    next(err);
  }
});

// Tamper-evidence check: recompute HMAC + blockchain-style Hash Chain over the latest 2,000 audit rows
router.post('/security/logs/verify-integrity', requireRole('admin'), async (req, res, next) => {
  try {
    const db = await getDb();
    const rows = await db.collection('AuditLogs').find({}).sort({ timestamp: -1 }).limit(2000).toArray();
    const report = verifyAuditChain(rows);
    const hasAlert = !report.ok;
    await writeAuditLog({
      action: hasAlert ? 'AUDIT_LOG_TAMPERING_DETECTED' : 'AUDIT_LOG_INTEGRITY_VERIFIED',
      category: 'Security',
      severity: hasAlert ? 'Critical' : 'Info',
      actor: req.adminUser.email,
      ip: req.ip,
      details: `Scanned ${report.scanned}: valid=${report.valid}, tampered=${report.tampered}${report.tamperedIds.length ? ` [${report.tamperedIds.join(',')}]` : ''}, chained=${report.chained}, brokenLinks=${report.brokenLinks}, deletedRows=${report.deletedRows}${report.brokenSeqs.length ? ` (${report.brokenSeqs.join(',')})` : ''}, unsigned=${report.unsigned}`,
      success: report.ok
    });
    return res.redirect(`/admin/security?tab=logs&integrity=${report.valid}-${report.tampered}-${report.unsigned}-${report.scanned}-${report.chained}-${report.brokenLinks}-${report.deletedRows}`);
  } catch (err) {
    next(err);
  }
});

router.get('/security/logs/export', requireRole('admin'), async (req, res, next) => {
  try {
    const format = ['ndjson', 'cef', 'json'].includes(String(req.query.format || '').toLowerCase())
      ? String(req.query.format).toLowerCase()
      : 'ndjson';
    const db = await getDb();
    const logs = await db.collection('AuditLogs').find({}).sort({ timestamp: -1, createdAt: -1 }).limit(1000).toArray();
    const exported = formatAuditLogsForSiem(logs, format);
    const stamp = new Date().toISOString().slice(0, 19).replace(/[-:T]/g, '');

    await writeAuditLog({
      action: 'SIEM_LOGS_EXPORTED',
      category: 'Security',
      actor: req.adminUser.email,
      ip: req.ip,
      details: `Exported ${logs.length} AuditLogs in ${format.toUpperCase()} format`
    });

    res.set('Content-Type', exported.contentType);
    res.set('Content-Disposition', `attachment; filename="hv-travel-siem-${stamp}.${exported.extension}"`);
    return res.send(exported.body);
  } catch (err) {
    next(err);
  }
});

router.post('/security/backup/schedule', requireRole('admin'), async (req, res, next) => {
  try {
    const enabled = req.body.enabled === 'on' || req.body.enabled === 'true';
    const intervalHours = parseInt(req.body.intervalHours, 10) || 24;
    const retainCount = parseInt(req.body.retainCount, 10) || 7;
    const runDryRunVerify = req.body.runDryRunVerify === 'on' || req.body.runDryRunVerify === 'true';

    const saved = await saveBackupScheduleConfig({
      enabled,
      intervalHours,
      retainCount,
      runDryRunVerify,
      updatedBy: req.adminUser.email
    });
    await writeAuditLog({
      action: 'BACKUP_SCHEDULE_UPDATED',
      category: 'Backup',
      actor: req.adminUser.email,
      ip: getClientIp(req),
      details: `enabled=${saved.enabled}, intervalHours=${saved.intervalHours}, retainCount=${saved.retainCount}, dryRun=${saved.runDryRunVerify}`
    });
    return res.redirect('/admin/security?tab=backup&msg=backup_schedule_saved');
  } catch (err) {
    next(err);
  }
});

router.post('/security/backup/run-now', requireRole('admin'), async (req, res, next) => {
  try {
    const cfg = await getBackupScheduleConfig();
    const result = await runScheduledBackupNow({
      actorEmail: req.adminUser.email,
      tier: 'scheduled',
      saveToDisk: !process.env.VERCEL,
      runDryRunVerify: cfg.runDryRunVerify,
      retainCount: cfg.retainCount
    });
    if (!result.ok) {
      return res.redirect('/admin/security?tab=backup&err=backup_run_failed');
    }
    return res.redirect('/admin/security?tab=backup&msg=backup_run_ok');
  } catch (err) {
    next(err);
  }
});

router.post('/security/backup/download', requireRole('admin'), async (req, res, next) => {
  try {
    const snapshot = await exportBackupSnapshot({ actorEmail: req.adminUser.email, tier: 'manual' });
    const stamp = new Date().toISOString().slice(0, 19).replace(/[-:T]/g, '');
    const fileName = `hv-travel-backup-${stamp}.json`;

    await recordBackupRunMetadata({ snapshot, tier: 'manual', storageTargets: ['admin-download'] });
    await writeAuditLog({
      action: 'DATABASE_BACKUP_EXPORTED',
      category: 'Backup',
      actor: req.adminUser.email,
      ip: req.ip,
      details: `${snapshot.metadata.totalDocuments} docs | SHA-256: ${snapshot.metadata.checksum.slice(0, 16)}...`
    });

    res.set('Content-Type', 'application/json; charset=utf-8');
    res.set('Content-Disposition', `attachment; filename="${fileName}"`);
    res.set('X-Backup-Checksum', snapshot.metadata.checksum);
    return res.send(JSON.stringify(snapshot, null, 2));
  } catch (err) {
    next(err);
  }
});

router.post('/security/backup/verify', requireRole('admin'), async (req, res, next) => {
  try {
    const rawJson = String(req.body.backupJson || '').trim();
    const verifyResult = verifyBackupSnapshot(rawJson);

    await writeAuditLog({
      action: verifyResult.valid ? 'DATABASE_BACKUP_VERIFIED' : 'DATABASE_BACKUP_TAMPERED',
      category: 'Backup',
      severity: verifyResult.valid ? 'Info' : 'Critical',
      actor: req.adminUser.email,
      ip: req.ip,
      details: verifyResult.valid
        ? `Valid SHA-256 (${verifyResult.totalDocuments} docs)`
        : verifyResult.reason,
      success: verifyResult.valid
    });

    const vm = await loadSecurityCenterViewData(req, { tab: 'backup', verifyResult });
    return res.render('admin/security', vm);
  } catch (err) {
    next(err);
  }
});

router.post('/security/backup/restore', requireRole('admin'), async (req, res, next) => {
  try {
    const rawJson = String(req.body.backupJson || '').trim();
    const mode = req.body.mode === 'apply' && req.body.confirmRestore === 'yes' ? 'apply' : 'dryrun';
    const dryRun = mode !== 'apply';
    const restoreResult = await restoreBackupSnapshot(rawJson, { dryRun });

    if (!dryRun && restoreResult.ok) {
      clearAllCaches();
    }

    await writeAuditLog({
      action: dryRun ? 'DATABASE_BACKUP_DRYRUN' : 'DATABASE_BACKUP_RESTORED',
      category: 'Backup',
      severity: dryRun ? 'Info' : 'Critical',
      actor: req.adminUser.email,
      ip: req.ip,
      details: restoreResult.reason,
      success: restoreResult.ok
    });

    const vm = await loadSecurityCenterViewData(req, { tab: 'backup', restoreResult });
    return res.render('admin/security', vm);
  } catch (err) {
    next(err);
  }
});

router.post('/security/2fa/start', requireRole('admin'), async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.adminUser.sub);
    if (!oid) return res.redirect('/admin/security');
    const secret = generateTotpSecret();
    await db.collection('Users').updateOne(
      { _id: oid },
      { $set: { twoFactorPendingSecret: secret, updatedAt: new Date() } }
    );
    return res.redirect('/admin/security?msg=2fa_started');
  } catch (err) {
    next(err);
  }
});

router.post('/security/2fa/cancel', requireRole('admin'), async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.adminUser.sub);
    if (oid) {
      await db.collection('Users').updateOne({ _id: oid }, { $set: { twoFactorPendingSecret: null } });
    }
    return res.redirect('/admin/security');
  } catch (err) {
    next(err);
  }
});

router.post('/security/2fa/enable', requireRole('admin'), async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.adminUser.sub);
    const code = String(req.body.totpCode || '').trim();
    const user = oid ? await db.collection('Users').findOne({ _id: oid }) : null;
    if (!user || !user.twoFactorPendingSecret) {
      return res.redirect('/admin/security?err=2fa_not_started');
    }
    if (!verifyTotpCode(user.twoFactorPendingSecret, code, 1)) {
      return res.redirect('/admin/security?err=2fa_invalid_code');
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

    const vm = await loadSecurityCenterViewData(req, { notice: '2fa_enabled', newRecoveryCodes: recoveryCodes });
    return res.render('admin/security', vm);
  } catch (err) {
    next(err);
  }
});

router.post('/security/2fa/disable', requireRole('admin'), async (req, res, next) => {
  try {
    const policy = await getSecurityPolicy();
    if (policy.enforceAdmin2FA || process.env.ENFORCE_ADMIN_2FA === 'true') {
      return res.redirect('/admin/security?err=2fa_mandatory');
    }
    const db = await getDb();
    const oid = tryObjectId(req.adminUser.sub);
    const adminPassword = String(req.body.adminPassword || '');
    const user = oid ? await db.collection('Users').findOne({ _id: oid }) : null;
    if (!user || !user.passwordHash || !(await bcrypt.compare(adminPassword, String(user.passwordHash)))) {
      return res.redirect('/admin/security?err=2fa_wrong_password');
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
    return res.redirect('/admin/security?msg=2fa_disabled');
  } catch (err) {
    next(err);
  }
});

router.post('/security/users/:id/unlock', requireRole('admin'), async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.params.id);
    if (oid) {
      const target = await db.collection('Users').findOne({ _id: oid }, { projection: { email: 1 } });
      await db.collection('Users').updateOne(
        { _id: oid },
        { $set: { failedLoginAttempts: 0, lockoutEnd: null, twoFactorFailedAttempts: 0, twoFactorLockUntil: null, updatedAt: new Date() } }
      );
      if (target?.email) await clearAllLoginFailures('admin', target.email);
      invalidateAuthTokenCache('Users', String(oid));
      await writeAuditLog({
        action: 'ADMIN_ACCOUNT_UNLOCKED',
        category: 'Auth',
        actor: req.adminUser.email,
        ip: req.ip,
        details: `Unlocked user ${oid}`
      });
    }
    return res.redirect('/admin/security?tab=users&msg=unlocked');
  } catch (err) {
    next(err);
  }
});

router.post('/security/users/:id/role', requireRole('admin'), async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.params.id);
    const nextRole = BACKOFFICE_ROLES.find((r) => r.toLowerCase() === String(req.body.role || '').trim().toLowerCase());
    if (!oid || !nextRole) return res.redirect('/admin/security?tab=users&err=invalid_role');

    const target = await db.collection('Users').findOne({ _id: oid });
    if (!target) return res.redirect('/admin/security?tab=users');

    // Prevent demoting the last active Admin account
    if (String(target.role || '').toLowerCase() === 'admin' && nextRole !== 'Admin') {
      const activeAdmins = await db.collection('Users').countDocuments({
        role: { $regex: /^admin$/i },
        status: { $ne: 'Inactive' }
      });
      if (activeAdmins <= 1) {
        return res.redirect('/admin/security?tab=users&err=last_admin');
      }
    }

    await db.collection('Users').updateOne(
      { _id: oid },
      { $set: { role: nextRole, updatedAt: new Date() }, $inc: { tokenVersion: 1 } }
    );
    invalidateAuthTokenCache('Users', String(oid));
    await writeAuditLog({
      action: 'ADMIN_ROLE_UPDATED',
      category: 'Security',
      severity: 'Warning',
      actor: req.adminUser.email,
      ip: req.ip,
      details: `Changed ${target.email} role: ${target.role || 'Staff'} -> ${nextRole} (sessions revoked)`
    });
    return res.redirect('/admin/security?tab=users&msg=role_updated');
  } catch (err) {
    next(err);
  }
});

router.post('/security/users/:id/status', requireRole('admin'), async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.params.id);
    if (!oid || String(oid) === String(req.adminUser.sub)) {
      return res.redirect('/admin/security?tab=users&err=cannot_disable_self');
    }
    const target = await db.collection('Users').findOne({ _id: oid });
    if (!target) return res.redirect('/admin/security?tab=users');

    const nextStatus = String(target.status || 'Active').toLowerCase() === 'active' ? 'Inactive' : 'Active';
    await db.collection('Users').updateOne(
      { _id: oid },
      { $set: { status: nextStatus, updatedAt: new Date() }, $inc: { tokenVersion: 1 } }
    );
    invalidateAuthTokenCache('Users', String(oid));
    await writeAuditLog({
      action: 'ADMIN_STATUS_UPDATED',
      category: 'Security',
      severity: 'Warning',
      actor: req.adminUser.email,
      ip: req.ip,
      details: `Set ${target.email} status -> ${nextStatus}`
    });
    return res.redirect('/admin/security?tab=users&msg=status_updated');
  } catch (err) {
    next(err);
  }
});

router.post('/security/users/:id/revoke', requireRole('admin'), async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.params.id);
    if (oid) {
      await db.collection('Users').updateOne(
        { _id: oid },
        { $inc: { tokenVersion: 1 }, $set: { updatedAt: new Date() } }
      );
      invalidateAuthTokenCache('Users', String(oid));
      await writeAuditLog({
        action: 'ADMIN_SESSIONS_REVOKED',
        category: 'Auth',
        severity: 'Warning',
        actor: req.adminUser.email,
        ip: req.ip,
        details: `Revoked all active JWT sessions for user ${oid}`
      });
    }
    return res.redirect('/admin/security?tab=users&msg=sessions_revoked');
  } catch (err) {
    next(err);
  }
});

router.post('/security/users/:id/review', requireRole('admin'), async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.params.id);
    if (oid) {
      await db.collection('Users').updateOne(
        { _id: oid },
        { $set: { lastAccessReviewAt: new Date(), lastAccessReviewedBy: req.adminUser.email, updatedAt: new Date() } }
      );
      await writeAuditLog({
        action: 'ADMIN_ACCESS_REVIEWED',
        category: 'Security',
        actor: req.adminUser.email,
        ip: req.ip,
        details: `Completed periodic least-privilege access review for user ${oid}`
      });
    }
    return res.redirect('/admin/security?tab=users&msg=access_reviewed');
  } catch (err) {
    next(err);
  }
});

router.post('/security/policy', requireRole('admin'), async (req, res, next) => {
  try {
    const db = await getDb();
    const enforceAdmin2FA = req.body.enforceAdmin2FA === 'on' || req.body.enforceAdmin2FA === 'true';
    const enforcePasswordRotation90d = req.body.enforcePasswordRotation90d === 'on' || req.body.enforcePasswordRotation90d === 'true';
    await db.collection('siteSettings').updateOne(
      { settingsKey: 'hv_security_policy' },
      {
        $set: {
          settingsKey: 'hv_security_policy',
          enforceAdmin2FA,
          enforcePasswordRotation90d,
          updatedBy: req.adminUser.email,
          updatedAt: new Date()
        },
        $setOnInsert: { createdAt: new Date() }
      },
      { upsert: true }
    );
    invalidateSecurityPolicyCache();
    await writeAuditLog({
      action: 'SECURITY_POLICY_UPDATED',
      category: 'Security',
      severity: 'Warning',
      actor: req.adminUser.email,
      ip: req.ip,
      details: `enforceAdmin2FA=${enforceAdmin2FA}, enforcePasswordRotation90d=${enforcePasswordRotation90d}`
    });
    return res.redirect('/admin/security?tab=policy&msg=policy_saved');
  } catch (err) {
    next(err);
  }
});

router.post('/security/waf/block-ip', requireRole('admin'), async (req, res, next) => {
  try {
    const rawIp = normalizeClientIp(req.body.ip);
    const reason = String(req.body.reason || 'Blocked manually by Administrator').trim().slice(0, 200);
    const durationMinutes = Math.max(0, Math.min(43200, parseInt(req.body.durationMinutes, 10) || 1440));
    if (!rawIp || rawIp === 'unknown' || rawIp === normalizeClientIp(req.ip)) {
      return res.redirect('/admin/security?tab=waf&err=invalid_ip');
    }
    await blockIpAddress({
      ip: rawIp,
      reason,
      blockedBy: req.adminUser.email,
      durationMinutes,
      autoBanned: false
    });
    await writeAuditLog({
      action: 'WAF_IP_BLOCKED_MANUAL',
      category: 'Security',
      severity: 'Warning',
      actor: req.adminUser.email,
      ip: req.ip,
      details: `Blocked IP ${rawIp} (${durationMinutes ? `${durationMinutes}m` : 'permanent'}): ${reason}`
    });
    return res.redirect('/admin/security?tab=waf&msg=ip_blocked');
  } catch (err) {
    next(err);
  }
});

router.post('/security/waf/unblock-ip', requireRole('admin'), async (req, res, next) => {
  try {
    const rawIp = normalizeClientIp(req.body.ip);
    if (rawIp && rawIp !== 'unknown') {
      await unblockIpAddress(rawIp);
      await writeAuditLog({
        action: 'WAF_IP_UNBLOCKED',
        category: 'Security',
        actor: req.adminUser.email,
        ip: req.ip,
        details: `Unblocked IP ${rawIp}`
      });
    }
    return res.redirect('/admin/security?tab=waf&msg=ip_unblocked');
  } catch (err) {
    next(err);
  }
});

router.post('/security/ip-whitelist/toggle', requireRole('admin'), async (req, res, next) => {
  try {
    const enabled = req.body.enabled === 'on' || req.body.enabled === 'true';
    const allowLoopback = req.body.allowLoopback === 'on' || req.body.allowLoopback === 'true';
    const cfg = await getAdminIpWhitelistConfig(true);
    const clientIp = getClientIp(req);

    // Anti-lockout: refuse enabling unless the current admin's IP is allowed under the proposed config
    if (enabled && !cfg.envDisabled) {
      const candidate = { allowLoopback, effectiveEntries: cfg.effectiveEntries };
      if (!isIpAllowedByWhitelist(clientIp, candidate)) {
        return res.redirect('/admin/security?tab=whitelist&err=whitelist_lockout');
      }
    }

    await saveAdminIpWhitelistConfig({
      enabled,
      allowLoopback,
      entries: cfg.dbEntries,
      updatedBy: req.adminUser.email
    });
    await writeAuditLog({
      action: 'ADMIN_IP_WHITELIST_UPDATED',
      category: 'Security',
      severity: 'Warning',
      actor: req.adminUser.email,
      ip: clientIp,
      details: `enabled=${enabled}, allowLoopback=${allowLoopback}, entries=${cfg.dbEntries.length}`
    });
    return res.redirect('/admin/security?tab=whitelist&msg=whitelist_saved');
  } catch (err) {
    next(err);
  }
});

router.post('/security/ip-whitelist/add', requireRole('admin'), async (req, res, next) => {
  try {
    const clientIp = getClientIp(req);
    const useCurrent = req.body.useCurrentIp === '1' || req.body.useCurrentIp === 'true';
    const rawInput = useCurrent ? clientIp : req.body.ip;
    const parsed = parseWhitelistEntry(rawInput);
    if (!parsed) {
      return res.redirect('/admin/security?tab=whitelist&err=whitelist_invalid_ip');
    }

    const cfg = await getAdminIpWhitelistConfig(true);
    if (cfg.dbEntries.some((e) => e.cidr === parsed.cidr)) {
      return res.redirect('/admin/security?tab=whitelist&err=whitelist_duplicate');
    }

    const label = String(req.body.label || (useCurrent ? 'IP hiện tại của quản trị viên' : '')).trim().slice(0, 80);
    const nextEntries = [
      ...cfg.dbEntries,
      { cidr: parsed.cidr, label, addedBy: req.adminUser.email, addedAt: new Date() }
    ];
    await saveAdminIpWhitelistConfig({
      enabled: cfg.dbEnabled,
      allowLoopback: cfg.allowLoopback,
      entries: nextEntries,
      updatedBy: req.adminUser.email
    });
    await writeAuditLog({
      action: 'ADMIN_IP_WHITELIST_UPDATED',
      category: 'Security',
      severity: 'Warning',
      actor: req.adminUser.email,
      ip: clientIp,
      details: `Added ${parsed.cidr}${label ? ` (${label})` : ''} to Admin IP Whitelist`
    });
    return res.redirect('/admin/security?tab=whitelist&msg=whitelist_added');
  } catch (err) {
    next(err);
  }
});

router.post('/security/ip-whitelist/remove', requireRole('admin'), async (req, res, next) => {
  try {
    const clientIp = getClientIp(req);
    const parsed = parseWhitelistEntry(req.body.cidr);
    if (!parsed) {
      return res.redirect('/admin/security?tab=whitelist&err=whitelist_invalid_ip');
    }

    const cfg = await getAdminIpWhitelistConfig(true);
    const nextEntries = cfg.dbEntries.filter((e) => e.cidr !== parsed.cidr);

    // Anti-lockout: prevent removing an entry that keeps the current admin allowed while whitelist is active
    if (cfg.effectiveEnabled) {
      const candidate = { allowLoopback: cfg.allowLoopback, effectiveEntries: [...cfg.envEntries, ...nextEntries] };
      if (!isIpAllowedByWhitelist(clientIp, candidate)) {
        return res.redirect('/admin/security?tab=whitelist&err=whitelist_lockout');
      }
    }

    await saveAdminIpWhitelistConfig({
      enabled: cfg.dbEnabled,
      allowLoopback: cfg.allowLoopback,
      entries: nextEntries,
      updatedBy: req.adminUser.email
    });
    await writeAuditLog({
      action: 'ADMIN_IP_WHITELIST_UPDATED',
      category: 'Security',
      severity: 'Warning',
      actor: req.adminUser.email,
      ip: clientIp,
      details: `Removed ${parsed.cidr} from Admin IP Whitelist`
    });
    return res.redirect('/admin/security?tab=whitelist&msg=whitelist_removed');
  } catch (err) {
    next(err);
  }
});

module.exports = router;
