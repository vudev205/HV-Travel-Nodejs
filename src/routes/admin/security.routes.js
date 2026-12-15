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
  getWafRulesConfig,
  toggleWafRule,
  writeAuditLog,
  verifyAuditChain
} = require('../../middlewares/security');
const {
  getPasswordRotationStatus,
  validateAdminPasswordStrength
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
  getCloudBackupStatus,
  listCloudBackups,
  uploadBackupToCloud
} = require('../../services/cloudBackupStorage');
const {
  revokeAllUserSessions
} = require('../../services/sessionService');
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
  clearAllLoginFailures,
  getBulkLoginThrottleStates
} = require('../../services/loginThrottle');
const express = require('express');
const bcrypt = require('bcryptjs');
const QRCode = require('qrcode');
const { clearAllCaches, paginateList } = require('./helpers');

const router = express.Router();

const SECURITY_TABS = ['whitelist', 'waf', 'users', 'customers', 'policy', 'backup', 'logs'];
const SECURITY_TAB_TITLES = {
  whitelist: 'IP Whitelist Quản trị',
  waf: 'Tường lửa WAF & Luật chặn',
  users: 'Tài khoản nội bộ (RBAC)',
  customers: 'Tài khoản Khách hàng (User)',
  policy: 'Chính sách Bảo mật & OWASP',
  backup: 'Sao lưu & Cloud R2/S3 (DR)',
  logs: 'Nhật ký Kiểm toán & SIEM'
};

function resolveSecurityTab(req, fallback = 'whitelist') {
  const raw = String(req.query.tab || '').toLowerCase();
  if (SECURITY_TABS.includes(raw)) return raw;
  if (req.query.filter || req.query.search || req.query.page || req.query.integrity) return 'logs';
  return fallback;
}

async function loadSecurityCenterViewData(req, { tab = 'whitelist', filter = 'all', customerFilter = 'all', search = '', page = 1, verifyResult = null, restoreResult = null, notice = null, error = null, newRecoveryCodes = null } = {}) {
  const activeTab = SECURITY_TABS.includes(tab) ? tab : 'whitelist';
  const db = await getDb();
  const cloudBackupStatus = getCloudBackupStatus();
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
    wafRulesRaw,
    recentBackups,
    backupSchedule,
    cloudBackups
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
    getWafRulesConfig(true),
    listRecentBackupRuns(8),
    getBackupScheduleConfig(),
    activeTab === 'backup' && cloudBackupStatus.configured
      ? listCloudBackups(10)
      : Promise.resolve({ ok: false, configured: cloudBackupStatus.configured, items: [] })
  ]);

  const ruleHits = new Map();
  for (const log of allLogs) {
    const act = String(log.action || '');
    if (act.startsWith('WAF_')) {
      ruleHits.set(act, (ruleHits.get(act) || 0) + 1);
    }
  }
  const wafRules = wafRulesRaw.map((r) => ({ ...r, hits: ruleHits.get(r.id) || 0 }));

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
  const nowDate = new Date();
  const adminThrottleMap = await getBulkLoginThrottleStates('admin', adminUsers.map((u) => u.email));
  const lastBackupLog = allLogs.find((l) => /DATABASE_BACKUP_EXPORTED|AUTOMATED_BACKUP_COMPLETED|DatabaseBackupCreated/.test(String(l.action || ''))) || null;

  const enrichedUsers = adminUsers.map((u) => {
    const rot = getPasswordRotationStatus(u);
    const lastLoginMs = u.lastLogin ? new Date(u.lastLogin).getTime() : 0;
    const dormantDays = lastLoginMs ? Math.floor((Date.now() - lastLoginMs) / 86400000) : null;
    const reviewMs = u.lastAccessReviewAt ? new Date(u.lastAccessReviewAt).getTime() : 0;
    const needsAccessReview = !reviewMs || (Date.now() - reviewMs) > 90 * 86400000;
    const throttle = adminThrottleMap.get(String(u.email || '').trim().toLowerCase()) || null;
    const dbLocked = Boolean(u.lockoutEnd && new Date(u.lockoutEnd) > nowDate);
    const twoFaLocked = Boolean(u.twoFactorLockUntil && new Date(u.twoFactorLockUntil) > nowDate);
    const throttleLocked = Boolean(throttle && throttle.locked);
    const isLocked = dbLocked || twoFaLocked || throttleLocked;
    const effectiveFailures = Math.max(Number(u.failedLoginAttempts) || 0, Number(throttle?.maxFailures) || 0);
    return {
      ...u,
      _rot: rot,
      _dormant: dormantDays !== null && dormantDays >= 90,
      _dormantDays: dormantDays,
      _needsAccessReview: needsAccessReview,
      _isLocked: isLocked,
      _twoFaLocked: twoFaLocked,
      _throttleLocked: throttleLocked,
      _throttleScope: throttle?.scope || null,
      _throttleLockedClients: throttle?.lockedClients || 0,
      _throttleLockedUntil: throttle?.lockedUntil || u.lockoutEnd || u.twoFactorLockUntil || null,
      _effectiveFailedAttempts: effectiveFailures
    };
  });
  const lockedUsersCount = enrichedUsers.filter((u) => u._isLocked).length;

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

  // Customer / User security directory (only fetched in detail when Customers tab is open)
  let customerAccounts = [];
  let customerSummary = { total: customersCount, with2fa: 0, verified: 0, locked: 0, inactive: 0, deletionPending: 0 };
  let pg = paginateList(filteredLogs, page, 20);
  const qs = new URLSearchParams();

  if (activeTab === 'customers') {
    const [rawCustomers, sessCounts, pkCounts] = await Promise.all([
      db.collection('Customers').find({}, {
        projection: {
          password: 0,
          passwordHash: 0,
          passwordHistory: 0,
          twoFactorSecret: 0,
          twoFactorPendingSecret: 0,
          twoFactorRecoveryHashes: 0,
          resetTokenHash: 0
        }
      }).sort({ createdAt: -1 }).limit(500).toArray(),
      db.collection('ActiveSessions').aggregate([
        { $match: { kind: 'customer', expiresAt: { $gt: nowDate } } },
        { $group: { _id: '$userId', count: { $sum: 1 } } }
      ]).toArray().catch(() => []),
      db.collection('WebAuthnCredentials').aggregate([
        { $match: { kind: 'customer' } },
        { $group: { _id: '$userId', count: { $sum: 1 } } }
      ]).toArray().catch(() => [])
    ]);

    const custThrottleMap = await getBulkLoginThrottleStates('customer', rawCustomers.map((c) => c.email));
    const sessMap = new Map(sessCounts.map((s) => [String(s._id), Number(s.count) || 0]));
    const pkMap = new Map(pkCounts.map((p) => [String(p._id), Number(p.count) || 0]));

    const enrichedCustomers = rawCustomers.map((c) => {
      const idStr = String(c._id);
      const isInactive = String(c.status || 'Active').toLowerCase() === 'inactive';
      const throttle = custThrottleMap.get(String(c.email || '').trim().toLowerCase()) || null;
      const dbLocked = Boolean(c.lockoutEnd && new Date(c.lockoutEnd) > nowDate);
      const twoFaLocked = Boolean(c.twoFactorLockUntil && new Date(c.twoFactorLockUntil) > nowDate);
      const throttleLocked = Boolean(throttle && throttle.locked);
      const isLocked = dbLocked || twoFaLocked || throttleLocked;
      const effectiveFailures = Math.max(Number(c.failedLoginAttempts) || 0, Number(throttle?.maxFailures) || 0);
      const has2fa = Boolean(c.twoFactorEnabled);
      const isVerified = Boolean(c.emailVerified);
      const deletionPending = Boolean(c.deletionRequestedAt);
      if (has2fa) customerSummary.with2fa += 1;
      if (isVerified) customerSummary.verified += 1;
      if (isLocked) customerSummary.locked += 1;
      if (isInactive) customerSummary.inactive += 1;
      if (deletionPending) customerSummary.deletionPending += 1;
      return {
        ...c,
        _isInactive: isInactive,
        _isLocked: isLocked,
        _twoFaLocked: twoFaLocked,
        _throttleLocked: throttleLocked,
        _throttleScope: throttle?.scope || null,
        _throttleLockedClients: throttle?.lockedClients || 0,
        _throttleLockedUntil: throttle?.lockedUntil || c.lockoutEnd || c.twoFactorLockUntil || null,
        _effectiveFailedAttempts: effectiveFailures,
        _has2fa: has2fa,
        _isVerified: isVerified,
        _deletionPending: deletionPending,
        _activeSessions: sessMap.get(idStr) || 0,
        _passkeysCount: pkMap.get(idStr) || 0
      };
    });

    const filteredCustomers = enrichedCustomers.filter((c) => {
      if (customerFilter === '2fa' && !c._has2fa) return false;
      if (customerFilter === 'unverified' && c._isVerified) return false;
      if (customerFilter === 'locked' && !c._isLocked) return false;
      if (customerFilter === 'inactive' && !c._isInactive) return false;
      if (customerFilter === 'deletion' && !c._deletionPending) return false;
      if (cleanSearch) {
        const hay = `${c.customerCode || ''} ${c.fullName || ''} ${c.email || ''} ${c.phoneNumber || ''}`.toLowerCase();
        if (!hay.includes(cleanSearch)) return false;
      }
      return true;
    });

    pg = paginateList(filteredCustomers, page, 20);
    customerAccounts = pg.items;
    qs.set('tab', 'customers');
    if (customerFilter !== 'all') qs.set('customerFilter', customerFilter);
    if (search) qs.set('search', search);
  } else {
    qs.set('tab', 'logs');
    if (filter !== 'all') qs.set('filter', filter);
    if (search) qs.set('search', search);
  }

  const currentClientIp = getClientIp(req);
  const currentIpWhitelisted = isIpAllowedByWhitelist(currentClientIp, adminIpWhitelist);

  return {
    title: SECURITY_TAB_TITLES[activeTab] || 'Trung tâm Bảo mật',
    adminSection: 'security',
    securityTab: activeTab,
    logs: activeTab === 'customers' ? [] : pg.items,
    adminUsers: enrichedUsers,
    customerAccounts,
    customerSummary,
    customerFilter,
    roles: BACKOFFICE_ROLES,
    blockedIps,
    wafRules,
    securityPolicy,
    adminIpWhitelist,
    currentClientIp,
    currentIpWhitelisted,
    recentBackups,
    backupSchedule,
    cloudBackupStatus,
    cloudBackups,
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
    const customerFilter = ['all', '2fa', 'unverified', 'locked', 'inactive', 'deletion'].includes(req.query.customerFilter) ? req.query.customerFilter : 'all';
    const vm = await loadSecurityCenterViewData(req, {
      tab,
      filter,
      customerFilter,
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

router.post('/security/users/create', requireRole('admin'), async (req, res, next) => {
  try {
    const db = await getDb();
    const fullName = String(req.body.fullName || '').trim().slice(0, 100);
    const email = String(req.body.email || '').trim().toLowerCase().slice(0, 160);
    const role = BACKOFFICE_ROLES.find((r) => r.toLowerCase() === String(req.body.role || '').trim().toLowerCase()) || 'Staff';
    const password = String(req.body.password || '');

    if (!fullName || fullName.length < 2 || !/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email)) {
      return res.redirect('/admin/security?tab=users&err=user_invalid_input');
    }
    const strength = validateAdminPasswordStrength(password, { email, fullName });
    if (!strength.valid) {
      return res.redirect('/admin/security?tab=users&err=user_weak_password');
    }

    const escaped = email.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    // eslint-disable-next-line security/detect-non-literal-regexp
    const exists = await db.collection('Users').findOne({ email: { $regex: new RegExp(`^${escaped}$`, 'i') } });
    if (exists) {
      return res.redirect('/admin/security?tab=users&err=user_duplicate_email');
    }

    const now = new Date();
    const passwordHash = await bcrypt.hash(password, 11);
    await db.collection('Users').insertOne({
      fullName,
      email,
      role,
      status: 'Active',
      passwordHash,
      passwordChangedAt: now,
      passwordHistory: [],
      mustChangePassword: false,
      twoFactorEnabled: false,
      failedLoginAttempts: 0,
      lockoutEnd: null,
      tokenVersion: 0,
      createdBy: req.adminUser.email,
      createdAt: now,
      updatedAt: now
    });
    clearAllCaches();
    await writeAuditLog({
      action: 'ADMIN_USER_CREATED',
      category: 'Security',
      severity: 'Warning',
      actor: req.adminUser.email,
      ip: getClientIp(req),
      details: `Created internal user ${email} (${role})`
    });
    return res.redirect('/admin/security?tab=users&msg=user_created');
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

    const rawNext = String(req.body.status || '').trim().toLowerCase();
    const nextStatus = rawNext === 'active'
      ? 'Active'
      : (rawNext === 'inactive' ? 'Inactive' : (String(target.status || 'Active').toLowerCase() === 'active' ? 'Inactive' : 'Active'));
    const updateFields = { status: nextStatus, updatedAt: new Date() };
    if (nextStatus === 'Active') {
      updateFields.failedLoginAttempts = 0;
      updateFields.lockoutEnd = null;
      updateFields.twoFactorFailedAttempts = 0;
      updateFields.twoFactorLockUntil = null;
      if (target.email) await clearAllLoginFailures('admin', target.email);
    }
    await db.collection('Users').updateOne(
      { _id: oid },
      { $set: updateFields, $inc: { tokenVersion: 1 } }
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

router.post('/security/users/:id/reset-2fa', requireRole('admin'), async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.params.id);
    if (!oid || String(oid) === String(req.adminUser.sub)) {
      return res.redirect('/admin/security?tab=users&err=cannot_disable_self');
    }
    const target = await db.collection('Users').findOne({ _id: oid }, { projection: { email: 1 } });
    if (target) {
      await db.collection('Users').updateOne(
        { _id: oid },
        {
          $set: {
            twoFactorEnabled: false,
            twoFactorSecret: null,
            twoFactorPendingSecret: null,
            twoFactorRecoveryHashes: [],
            twoFactorFailedAttempts: 0,
            twoFactorLockUntil: null,
            updatedAt: new Date()
          },
          $inc: { tokenVersion: 1 }
        }
      );
      invalidateAuthTokenCache('Users', String(oid));
      await revokeAllUserSessions({ kind: 'admin', userId: oid });
      await writeAuditLog({
        action: 'ADMIN_USER_2FA_RESET',
        category: 'Security',
        severity: 'Warning',
        actor: req.adminUser.email,
        ip: getClientIp(req),
        details: `Reset 2FA & revoked sessions for staff ${target.email}`
      });
    }
    return res.redirect('/admin/security?tab=users&msg=user_2fa_reset');
  } catch (err) {
    next(err);
  }
});

router.post('/security/users/:id/reset-password', requireRole('admin'), async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.params.id);
    if (!oid || String(oid) === String(req.adminUser.sub)) {
      return res.redirect('/admin/security?tab=users&err=cannot_disable_self');
    }
    const target = await db.collection('Users').findOne({ _id: oid }, { projection: { email: 1, fullName: 1, passwordHistory: 1 } });
    if (!target) return res.redirect('/admin/security?tab=users');

    const newPassword = String(req.body.newPassword || '');
    const pwCheck = validateAdminPasswordStrength(newPassword, { email: target.email, fullName: target.fullName });
    if (!pwCheck.valid) {
      return res.redirect('/admin/security?tab=users&err=user_weak_password');
    }

    const hash = await bcrypt.hash(newPassword, 12);
    const prevHistory = Array.isArray(target.passwordHistory) ? target.passwordHistory : [];
    const nextHistory = [hash, ...prevHistory].slice(0, 5);
    const now = new Date();
    await db.collection('Users').updateOne(
      { _id: oid },
      {
        $set: {
          passwordHash: hash,
          passwordHistory: nextHistory,
          passwordChangedAt: now,
          failedLoginAttempts: 0,
          lockoutEnd: null,
          updatedAt: now
        },
        $inc: { tokenVersion: 1 }
      }
    );
    if (target.email) await clearAllLoginFailures('admin', target.email);
    invalidateAuthTokenCache('Users', String(oid));
    await revokeAllUserSessions({ kind: 'admin', userId: oid });
    await writeAuditLog({
      action: 'ADMIN_USER_PASSWORD_RESET',
      category: 'Security',
      severity: 'Warning',
      actor: req.adminUser.email,
      ip: getClientIp(req),
      details: `Reset password & revoked all sessions for staff ${target.email}`
    });
    return res.redirect('/admin/security?tab=users&msg=user_password_reset');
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

router.post('/security/waf/toggle-rule', requireRole('admin'), async (req, res, next) => {
  try {
    const ruleId = String(req.body.ruleId || '').trim();
    const enabled = req.body.enabled === 'true' || req.body.enabled === '1';
    const updated = await toggleWafRule(ruleId, enabled, req.adminUser.email);
    if (!updated) {
      return res.redirect('/admin/security?tab=waf&err=waf_invalid_rule');
    }
    await writeAuditLog({
      action: 'WAF_RULE_UPDATED',
      category: 'Security',
      severity: 'Warning',
      actor: req.adminUser.email,
      ip: getClientIp(req),
      details: `Set WAF rule ${ruleId} -> ${enabled ? 'ENABLED' : 'DISABLED'}`
    });
    return res.redirect('/admin/security?tab=waf&msg=waf_rule_updated');
  } catch (err) {
    next(err);
  }
});

router.post('/security/backup/upload-cloud', requireRole('admin'), async (req, res, next) => {
  try {
    const cloudStatus = getCloudBackupStatus();
    if (!cloudStatus.configured) {
      return res.redirect('/admin/security?tab=backup&err=cloud_not_configured');
    }
    const snapshot = await exportBackupSnapshot({ actorEmail: req.adminUser.email, tier: 'cloud' });
    const rawJson = JSON.stringify(snapshot, null, 2);
    const verified = verifyBackupSnapshot(rawJson);
    if (!verified.valid) {
      return res.redirect('/admin/security?tab=backup&err=cloud_backup_failed');
    }
    const dryRun = await restoreBackupSnapshot(rawJson, { dryRun: true });
    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    const fileName = `hv-travel-backup-cloud-${stamp}.json`;
    const up = await uploadBackupToCloud({
      rawJson,
      fileName,
      checksum: snapshot.metadata.checksum,
      tier: 'cloud'
    });
    if (!up.ok) {
      await writeAuditLog({
        action: 'CLOUD_BACKUP_FAILED',
        category: 'Backup',
        severity: 'Warning',
        actor: req.adminUser.email,
        ip: getClientIp(req),
        details: up.error || 'Upload to R2/S3 failed',
        success: false
      });
      return res.redirect('/admin/security?tab=backup&err=cloud_backup_failed');
    }
    await recordBackupRunMetadata({
      snapshot,
      dryRunResult: dryRun,
      tier: 'cloud',
      storageTargets: ['mongodb-manifest', `cloud-s3:${up.bucket}/${up.key}`],
      cloudKey: up.key,
      cloudBucket: up.bucket,
      cloudProvider: up.provider
    });
    await writeAuditLog({
      action: 'CLOUD_BACKUP_UPLOADED',
      category: 'Backup',
      actor: req.adminUser.email,
      ip: getClientIp(req),
      details: `Uploaded ${up.key} (${up.sizeBytes} bytes, SHA-256 ${snapshot.metadata.checksum.slice(0, 16)}...) to ${up.provider}`
    });
    return res.redirect('/admin/security?tab=backup&msg=cloud_backup_ok');
  } catch (err) {
    next(err);
  }
});

router.post('/security/customers/:id/unlock', requireRole('admin'), async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.params.id);
    if (oid) {
      const target = await db.collection('Customers').findOne({ _id: oid }, { projection: { email: 1 } });
      await db.collection('Customers').updateOne(
        { _id: oid },
        { $set: { failedLoginAttempts: 0, lockoutEnd: null, twoFactorFailedAttempts: 0, twoFactorLockUntil: null, updatedAt: new Date() } }
      );
      if (target?.email) await clearAllLoginFailures('customer', target.email);
      invalidateAuthTokenCache('Customers', String(oid));
      await writeAuditLog({
        action: 'ADMIN_CUSTOMER_UNLOCKED',
        category: 'Auth',
        actor: req.adminUser.email,
        ip: getClientIp(req),
        details: `Unlocked customer account ${target?.email || oid}`
      });
    }
    return res.redirect('/admin/security?tab=customers&msg=customer_unlocked');
  } catch (err) {
    next(err);
  }
});

router.post('/security/customers/:id/revoke', requireRole('admin'), async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.params.id);
    if (oid) {
      const target = await db.collection('Customers').findOne({ _id: oid }, { projection: { email: 1 } });
      await db.collection('Customers').updateOne(
        { _id: oid },
        { $inc: { tokenVersion: 1 }, $set: { updatedAt: new Date() } }
      );
      invalidateAuthTokenCache('Customers', String(oid));
      await revokeAllUserSessions({ kind: 'customer', userId: oid });
      await writeAuditLog({
        action: 'ADMIN_CUSTOMER_SESSIONS_REVOKED',
        category: 'Auth',
        severity: 'Warning',
        actor: req.adminUser.email,
        ip: getClientIp(req),
        details: `Revoked all sessions for customer ${target?.email || oid}`
      });
    }
    return res.redirect('/admin/security?tab=customers&msg=customer_revoked');
  } catch (err) {
    next(err);
  }
});

router.post('/security/customers/:id/status', requireRole('admin'), async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.params.id);
    if (oid) {
      const target = await db.collection('Customers').findOne({ _id: oid }, { projection: { email: 1, status: 1 } });
      if (target) {
        const rawNext = String(req.body.status || '').trim().toLowerCase();
        const nextStatus = rawNext === 'active'
          ? 'Active'
          : (rawNext === 'inactive' ? 'Inactive' : (String(target.status || 'Active').toLowerCase() === 'inactive' ? 'Active' : 'Inactive'));
        const updateFields = { status: nextStatus, updatedAt: new Date() };
        if (nextStatus === 'Active') {
          updateFields.failedLoginAttempts = 0;
          updateFields.lockoutEnd = null;
          updateFields.twoFactorFailedAttempts = 0;
          updateFields.twoFactorLockUntil = null;
          if (target.email) await clearAllLoginFailures('customer', target.email);
        }
        await db.collection('Customers').updateOne(
          { _id: oid },
          { $set: updateFields, $inc: { tokenVersion: 1 } }
        );
        invalidateAuthTokenCache('Customers', String(oid));
        if (nextStatus === 'Inactive') {
          await revokeAllUserSessions({ kind: 'customer', userId: oid });
        }
        await writeAuditLog({
          action: 'ADMIN_CUSTOMER_STATUS_UPDATED',
          category: 'Security',
          severity: 'Warning',
          actor: req.adminUser.email,
          ip: getClientIp(req),
          details: `Set customer ${target.email} status -> ${nextStatus}`
        });
      }
    }
    return res.redirect('/admin/security?tab=customers&msg=customer_status_updated');
  } catch (err) {
    next(err);
  }
});

router.post('/security/customers/:id/verify-email', requireRole('admin'), async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.params.id);
    if (oid) {
      const target = await db.collection('Customers').findOne({ _id: oid }, { projection: { email: 1 } });
      if (target) {
        const now = new Date();
        await db.collection('Customers').updateOne(
          { _id: oid },
          { $set: { emailVerified: true, emailVerifiedAt: now, updatedAt: now } }
        );
        invalidateAuthTokenCache('Customers', String(oid));
        await writeAuditLog({
          action: 'ADMIN_CUSTOMER_EMAIL_VERIFIED',
          category: 'Security',
          actor: req.adminUser.email,
          ip: getClientIp(req),
          details: `Manually verified email for customer ${target.email}`
        });
      }
    }
    return res.redirect('/admin/security?tab=customers&msg=customer_verified');
  } catch (err) {
    next(err);
  }
});

router.post('/security/customers/:id/cancel-deletion', requireRole('admin'), async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.params.id);
    if (oid) {
      const target = await db.collection('Customers').findOne({ _id: oid }, { projection: { email: 1 } });
      if (target) {
        await db.collection('Customers').updateOne(
          { _id: oid },
          { $set: { deletionRequestedAt: null, deletionScheduledFor: null, updatedAt: new Date() } }
        );
        await writeAuditLog({
          action: 'ADMIN_CUSTOMER_DELETION_CANCELLED',
          category: 'Privacy',
          actor: req.adminUser.email,
          ip: getClientIp(req),
          details: `Cancelled Decree 13 deletion request for customer ${target.email}`
        });
      }
    }
    return res.redirect('/admin/security?tab=customers&msg=customer_deletion_cancelled');
  } catch (err) {
    next(err);
  }
});

router.post('/security/customers/:id/reset-2fa', requireRole('admin'), async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.params.id);
    if (oid) {
      const target = await db.collection('Customers').findOne({ _id: oid }, { projection: { email: 1 } });
      await db.collection('Customers').updateOne(
        { _id: oid },
        {
          $set: {
            twoFactorEnabled: false,
            twoFactorSecret: null,
            twoFactorPendingSecret: null,
            twoFactorRecoveryHashes: [],
            twoFactorFailedAttempts: 0,
            twoFactorLockUntil: null,
            updatedAt: new Date()
          },
          $inc: { tokenVersion: 1 }
        }
      );
      invalidateAuthTokenCache('Customers', String(oid));
      await revokeAllUserSessions({ kind: 'customer', userId: oid });
      await writeAuditLog({
        action: 'ADMIN_CUSTOMER_2FA_RESET',
        category: 'Security',
        severity: 'Warning',
        actor: req.adminUser.email,
        ip: getClientIp(req),
        details: `Admin reset 2FA & revoked sessions for customer ${target?.email || oid}`
      });
    }
    return res.redirect('/admin/security?tab=customers&msg=customer_2fa_reset');
  } catch (err) {
    next(err);
  }
});

module.exports = router;
