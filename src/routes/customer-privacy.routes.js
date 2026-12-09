// Data-subject rights (Vietnam Decree 13/2023/ND-CP on personal data protection, GDPR-style):
//  - right of access / portability: download every personal record we hold as JSON;
//  - right to erasure: request account deletion with a 30-day cancellable grace period.
// Both require re-entering the password (a stolen session cookie alone cannot exfiltrate or delete data).
const express = require('express');
const bcrypt = require('bcryptjs');
const { getDb, tryObjectId } = require('../config/db');
const { requireCustomer } = require('../middlewares/auth');
const { authRateLimiter, getClientIp, writeAuditLog } = require('../middlewares/security');
const { isSmtpConfigured, sendAccountSecurityNotice } = require('../services/emailService');
const { getRecentActivity } = require('../services/accountActivity');

const router = express.Router();
const DELETION_GRACE_MS = 30 * 24 * 60 * 60 * 1000;

// Never exported: credentials, second-factor material, internal counters
const SENSITIVE_CUSTOMER_FIELDS = [
  'password', 'passwordHash', 'passwordHistory', 'tokenVersion',
  'twoFactorSecret', 'twoFactorPendingSecret', 'twoFactorRecoveryHashes', 'twoFactorLastCounter',
  'twoFactorFailedAttempts', 'twoFactorLockUntil', 'failedLoginAttempts', 'lockoutEnd'
];

async function reauthenticate(req) {
  const db = await getDb();
  const oid = tryObjectId(req.customerUser.sub);
  const customer = oid ? await db.collection('Customers').findOne({ _id: oid }) : null;
  const hash = customer && (customer.passwordHash || customer.password);
  const ok = Boolean(hash) && await bcrypt.compare(String(req.body.currentPassword || ''), String(hash));
  return { db, customer, ok };
}

router.post('/portal/privacy/export', requireCustomer, authRateLimiter, async (req, res, next) => {
  try {
    const { db, customer, ok } = await reauthenticate(req);
    if (!customer) return res.redirect('/portal');
    if (!ok) return res.redirect('/portal?tab=profile&msg=privacy_bad_password#du-lieu');

    const profile = { ...customer, _id: String(customer._id) };
    for (const f of SENSITIVE_CUSTOMER_FIELDS) delete profile[f];
    profile.twoFactorEnabled = Boolean(customer.twoFactorEnabled);

    const [bookings, reviews, activity] = await Promise.all([
      db.collection('Bookings').find({ customerId: String(customer._id), isDeleted: { $ne: true } })
        .project({ paymentTransactions: 0, events: 0 }).limit(500).toArray(),
      db.collection('Reviews').find({ customerId: String(customer._id) }).limit(500).toArray(),
      getRecentActivity(customer.email, 100)
    ]);

    await writeAuditLog({ action: 'CUSTOMER_DATA_EXPORTED', category: 'Privacy', actor: customer.email, ip: getClientIp(req), userAgent: req.get('user-agent') });
    const payload = {
      exportedAt: new Date().toISOString(),
      controller: 'HV Travel JSC',
      legalBasis: 'Nghị định 13/2023/NĐ-CP — quyền truy cập và nhận bản sao dữ liệu cá nhân',
      profile,
      bookings,
      reviews,
      securityActivity: activity
    };
    res.set('Cache-Control', 'no-store, private');
    res.set('Content-Disposition', `attachment; filename="hv-travel-du-lieu-ca-nhan-${new Date().toISOString().slice(0, 10)}.json"`);
    return res.type('application/json; charset=utf-8').send(JSON.stringify(payload, null, 2));
  } catch (err) {
    next(err);
  }
});

router.post('/portal/privacy/delete', requireCustomer, authRateLimiter, async (req, res, next) => {
  try {
    const { db, customer, ok } = await reauthenticate(req);
    if (!customer) return res.redirect('/portal');
    if (!ok) return res.redirect('/portal?tab=profile&msg=privacy_bad_password#du-lieu');
    if (String(req.body.confirmText || '').trim().toUpperCase() !== 'XOA TAI KHOAN') {
      return res.redirect('/portal?tab=profile&msg=privacy_confirm_text#du-lieu');
    }
    const now = new Date();
    await db.collection('Customers').updateOne(
      { _id: customer._id },
      { $set: { deletionRequestedAt: now, deletionScheduledFor: new Date(now.getTime() + DELETION_GRACE_MS), updatedAt: now } }
    );
    await writeAuditLog({ action: 'CUSTOMER_DELETION_REQUESTED', category: 'Privacy', severity: 'Warning', actor: customer.email, ip: getClientIp(req), userAgent: req.get('user-agent'), details: 'Erasure requested; scheduled in 30 days' });
    if (isSmtpConfigured()) {
      sendAccountSecurityNotice({ email: customer.email, fullName: customer.fullName, event: 'account_deletion_requested', ip: getClientIp(req) }).catch(() => {});
    }
    return res.redirect('/portal?tab=profile&msg=privacy_delete_requested#du-lieu');
  } catch (err) {
    next(err);
  }
});

router.post('/portal/privacy/delete/cancel', requireCustomer, async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.customerUser.sub);
    if (oid) {
      await db.collection('Customers').updateOne({ _id: oid }, { $set: { deletionRequestedAt: null, deletionScheduledFor: null, updatedAt: new Date() } });
      await writeAuditLog({ action: 'CUSTOMER_DELETION_CANCELLED', category: 'Privacy', actor: req.customerUser.email, ip: getClientIp(req), userAgent: req.get('user-agent') });
    }
    return res.redirect('/portal?tab=profile&msg=privacy_delete_cancelled#du-lieu');
  } catch (err) {
    next(err);
  }
});

module.exports = router;
