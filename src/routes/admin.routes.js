// Back-office router: composes the feature routers under /admin.
// Order matters: the pre-auth sign-in routes are mounted BEFORE the guard chain; everything after the guards
// requires an authenticated back-office role and passes mandatory 2FA / password-rotation compliance.
const express = require('express');
const { requireAdmin, enforceAdminCompliance } = require('../middlewares/auth');
const { noStoreHeaders, adminIpWhitelistGuard } = require('../middlewares/security');
const { adminPreAuthPasskeyRouter, adminAccountPasskeyRouter } = require('./passkey.routes');

const router = express.Router();

// Enforce optional Admin IP Whitelist before ANY pre-auth or authenticated /admin route
router.use(adminIpWhitelistGuard);

router.use(require('./admin/auth.routes'));
router.use(adminPreAuthPasskeyRouter);

// Prevent browser caching on all Admin routes, require authenticated backoffice role,
// and enforce mandatory 2FA / 90-day password rotation policies
router.use(noStoreHeaders);
router.use(requireAdmin);
router.use(enforceAdminCompliance);

router.use(require('./admin/account.routes'));
router.use(adminAccountPasskeyRouter);
router.use(require('./admin/operations.routes'));
router.use(require('./admin/eticket.routes'));
router.use(require('./admin/security.routes'));
router.use(require('./admin/content.routes'));

module.exports = router;
