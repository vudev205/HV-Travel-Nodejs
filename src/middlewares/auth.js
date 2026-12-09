const jwt = require('jsonwebtoken');
const { getDb, tryObjectId } = require('../config/db');
const cache = require('../services/cache');
const { writeAuditLog } = require('./security');
const { getPasswordRotationStatus } = require('../services/passwordPolicy');

const { getMasterSecret } = require('../services/secrets');
const { COOKIE, cookieName, cookieOptions: buildCookieOptions, clearCookie, readCookie } = require('../services/cookies');
const { createSessionRecord, isSessionActive, touchSession } = require('../services/sessionService');

// JWT hardening: pinned algorithm (no "none"/RS-HS confusion), issuer and a distinct audience per token kind,
// so a customer token can never be replayed as an admin or pending-2FA token even with the same signing key
const JWT_ISSUER = 'hv-travel';
const JWT_AUDIENCE = {
  admin: 'hv-travel:admin',
  admin_2fa_pending: 'hv-travel:admin-2fa',
  customer: 'hv-travel:customer',
  customer_2fa_pending: 'hv-travel:customer-2fa'
};

function signJwt(payload, kind, expiresIn) {
  return jwt.sign(payload, getJwtSecret(), { algorithm: 'HS256', issuer: JWT_ISSUER, audience: JWT_AUDIENCE[kind], expiresIn });
}

function verifyJwt(token, kind) {
  const decoded = jwt.verify(token, getJwtSecret(), { algorithms: ['HS256'], issuer: JWT_ISSUER, audience: JWT_AUDIENCE[kind] });
  return decoded && decoded.kind === kind ? decoded : null;
}

const BACKOFFICE_ROLES = ['Admin', 'Manager', 'Editor', 'Staff'];

const ROLE_PERMISSIONS = {
  admin: {
    label: 'Admin (Quản trị hệ thống)',
    scope: 'Toàn quyền: Bảo mật, WAF/IP Blocklist, Backup/Restore, Phân quyền & đánh giá quyền định kỳ, Xóa bản ghi, Cấu hình toàn site, ML và toàn bộ nghiệp vụ.'
  },
  manager: {
    label: 'Manager (Quản lý điều hành)',
    scope: 'Quản lý Tour (tạo/sửa), Đơn đặt tour (kể cả xác nhận Thanh toán/Hoàn tiền), Khách hàng, Đối soát thanh toán, Khuyến mãi, CMS bài viết, Duyệt đánh giá, Xem ML.'
  },
  editor: {
    label: 'Editor (Biên tập viên nội dung)',
    scope: 'Quản trị bài viết Cẩm nang, Nội dung trang CMS (không sửa cấu hình toàn site, không xóa), Hộp thư liên hệ và Kiểm duyệt đánh giá.'
  },
  staff: {
    label: 'Staff (Nhân viên vận hành)',
    scope: 'Xem bảng điều khiển, xem Tour & Khuyến mãi, xử lý đơn đặt tour (Pending/Confirmed/Completed — không xác nhận Thanh toán/Hoàn tiền) và Kiểm duyệt đánh giá.'
  }
};

function getJwtSecret() {
  return getMasterSecret();
}

// Back-office cookies are SameSite=Strict: no cross-site navigation or request ever carries an admin session
const ADMIN_SAMESITE = 'strict';

const ADMIN_SESSION_TTL_MS = 1000 * 60 * 60 * 8;
const CUSTOMER_SESSION_TTL_MS = 1000 * 60 * 60 * 24 * 7;

function signAdminSession(res, user, req = null) {
  const sid = req ? createSessionRecord({ kind: 'admin', userId: user._id, email: user.email, req, ttlMs: ADMIN_SESSION_TTL_MS }) : null;
  const payload = {
    sub: String(user._id),
    email: user.email,
    fullName: user.fullName || user.email,
    role: user.role || 'Staff',
    tv: Number(user.tokenVersion || 0),
    kind: 'admin'
  };
  if (sid) payload.sid = sid;
  const token = signJwt(payload, 'admin', '8h');
  res.cookie(cookieNameFor(COOKIE.ADMIN), token, buildCookieOptions({ maxAge: ADMIN_SESSION_TTL_MS, sameSite: ADMIN_SAMESITE }));
  return sid;
}

function clearAdminSession(res) {
  clearCookie(res, COOKIE.ADMIN, { sameSite: ADMIN_SAMESITE });
}

function signPending2faSession(res, user, returnUrl = '/admin') {
  const payload = {
    sub: String(user._id),
    email: user.email,
    returnUrl,
    kind: 'admin_2fa_pending'
  };
  const token = signJwt(payload, 'admin_2fa_pending', '5m');
  res.cookie(cookieNameFor(COOKIE.ADMIN_2FA), token, buildCookieOptions({ maxAge: 1000 * 60 * 5, sameSite: ADMIN_SAMESITE }));
}

function readPending2faSession(req) {
  const token = readCookie(req, COOKIE.ADMIN_2FA);
  if (!token) return null;
  try {
    return verifyJwt(token, 'admin_2fa_pending');
  } catch {
    return null;
  }
}

function clearPending2faSession(res) {
  clearCookie(res, COOKIE.ADMIN_2FA, { sameSite: ADMIN_SAMESITE });
}

function signCustomerSession(res, customer, req = null) {
  const sid = req ? createSessionRecord({ kind: 'customer', userId: customer._id, email: customer.email, req, ttlMs: CUSTOMER_SESSION_TTL_MS }) : null;
  const payload = {
    sub: String(customer._id),
    email: customer.email,
    fullName: customer.fullName || customer.email,
    customerCode: customer.customerCode || '',
    tv: Number(customer.tokenVersion || 0),
    kind: 'customer'
  };
  if (sid) payload.sid = sid;
  const token = signJwt(payload, 'customer', '7d');
  res.cookie(cookieNameFor(COOKIE.CUSTOMER), token, buildCookieOptions({ maxAge: CUSTOMER_SESSION_TTL_MS }));
  return sid;
}

function clearCustomerSession(res) {
  clearCookie(res, COOKIE.CUSTOMER);
}

// Password verified, second factor still owed: a 5-minute token that grants NOTHING except the 2FA step
function signCustomerPending2fa(res, customer, returnUrl = '/portal') {
  const payload = {
    sub: String(customer._id),
    email: customer.email,
    returnUrl,
    kind: 'customer_2fa_pending'
  };
  const token = signJwt(payload, 'customer_2fa_pending', '5m');
  res.cookie(cookieNameFor(COOKIE.CUSTOMER_2FA), token, buildCookieOptions({ maxAge: 1000 * 60 * 5 }));
}

function readCustomerPending2fa(req) {
  const token = readCookie(req, COOKIE.CUSTOMER_2FA);
  if (!token) return null;
  try {
    return verifyJwt(token, 'customer_2fa_pending');
  } catch {
    return null;
  }
}

function clearCustomerPending2fa(res) {
  clearCookie(res, COOKIE.CUSTOMER_2FA);
}

function cookieNameFor(base) {
  return cookieName(base);
}

async function getSecurityPolicy() {
  return cache.getOrSet('security:policy', 15000, async () => {
    const envEnforce2fa = process.env.ENFORCE_ADMIN_2FA === 'true';
    const envEnforce90d = process.env.ENFORCE_PASSWORD_ROTATION === 'true';
    try {
      const db = await getDb();
      const doc = await db.collection('siteSettings').findOne({ settingsKey: 'hv_security_policy' });
      return {
        enforceAdmin2FA: doc && typeof doc.enforceAdmin2FA === 'boolean' ? doc.enforceAdmin2FA : envEnforce2fa,
        enforcePasswordRotation90d: doc && typeof doc.enforcePasswordRotation90d === 'boolean' ? doc.enforcePasswordRotation90d : envEnforce90d,
        updatedAt: doc?.updatedAt || null,
        updatedBy: doc?.updatedBy || null
      };
    } catch {
      return {
        enforceAdmin2FA: envEnforce2fa,
        enforcePasswordRotation90d: envEnforce90d,
        updatedAt: null,
        updatedBy: null
      };
    }
  });
}

function invalidateSecurityPolicyCache() {
  cache.invalidatePrefix('security:policy');
}

async function getStoredUserState(collectionName, id) {
  const cacheKey = `auth:tv:${collectionName}:${id}`;
  return cache.getOrSet(cacheKey, 15000, async () => {
    const oid = tryObjectId(id);
    if (!oid) return null;
    const db = await getDb();
    const doc = await db.collection(collectionName).findOne(
      { _id: oid },
      { projection: { tokenVersion: 1, status: 1, role: 1, twoFactorEnabled: 1, passwordChangedAt: 1, mustChangePassword: 1 } }
    );
    if (!doc) return null;
    if (String(doc.status || 'Active').toLowerCase() === 'inactive') return null;
    return {
      tokenVersion: Number(doc.tokenVersion || 0),
      role: doc.role || 'Staff',
      twoFactorEnabled: Boolean(doc.twoFactorEnabled),
      passwordChangedAt: doc.passwordChangedAt || null,
      mustChangePassword: Boolean(doc.mustChangePassword)
    };
  });
}

function invalidateAuthTokenCache(collectionName, id) {
  cache.invalidatePrefix(`auth:tv:${collectionName}:${id}`);
}

async function attachAuthUsers(req, res, next) {
  req.adminUser = null;
  req.customerUser = null;

  const adminToken = readCookie(req, COOKIE.ADMIN);
  if (adminToken) {
    try {
      const decoded = verifyJwt(adminToken, 'admin');
      if (decoded) {
        const state = await getStoredUserState('Users', decoded.sub);
        const sessionOk = decoded.sid ? await isSessionActive(decoded.sid) : true;
        if (state && Number(decoded.tv || 0) === state.tokenVersion && sessionOk) {
          req.adminUser = {
            ...decoded,
            role: state.role || decoded.role,
            twoFactorEnabled: state.twoFactorEnabled,
            passwordChangedAt: state.passwordChangedAt,
            mustChangePassword: state.mustChangePassword
          };
          if (decoded.sid) touchSession(decoded.sid, req);
        } else {
          clearAdminSession(res);
        }
      }
    } catch {
      // Invalid/expired admin cookie
    }
  }

  const customerToken = readCookie(req, COOKIE.CUSTOMER);
  if (customerToken) {
    try {
      const decoded = verifyJwt(customerToken, 'customer');
      if (decoded) {
        const state = await getStoredUserState('Customers', decoded.sub);
        const sessionOk = decoded.sid ? await isSessionActive(decoded.sid) : true;
        if (state && Number(decoded.tv || 0) === state.tokenVersion && sessionOk) {
          req.customerUser = decoded;
          if (decoded.sid) touchSession(decoded.sid, req);
        } else {
          clearCustomerSession(res);
        }
      }
    } catch {
      // Invalid/expired customer cookie
    }
  }

  res.locals.adminUser = req.adminUser;
  res.locals.customerUser = req.customerUser;
  next();
}

function requireRole(...roles) {
  const allowed = roles.map((r) => String(r).toLowerCase());
  return function roleGuard(req, res, next) {
    const isApi = (req.originalUrl || '').startsWith('/api');
    if (!req.adminUser) {
      if (isApi) return res.status(401).json({ error: 'Unauthorized' });
      return res.redirect(`/admin/login?returnUrl=${encodeURIComponent(req.originalUrl || '/admin')}`);
    }
    const userRole = String(req.adminUser.role || '').toLowerCase();
    if (!allowed.includes(userRole)) {
      writeAuditLog({
        action: 'RBAC_ACCESS_DENIED',
        category: 'Security',
        severity: 'Warning',
        actor: req.adminUser.email,
        ip: req.ip,
        details: `Role '${req.adminUser.role}' denied on ${req.method} ${req.originalUrl} (required: ${roles.join('/')})`,
        success: false
      });
      if (isApi) return res.status(403).json({ error: 'Insufficient role privileges' });
      return res.status(403).send(`Tài khoản vai trò "${req.adminUser.role}" không đủ quyền hạn theo nguyên tắc quyền tối thiểu (Least Privilege) để thực hiện thao tác này.`);
    }
    return next();
  };
}

function requireAdmin(req, res, next) {
  const isApi = (req.originalUrl || '').startsWith('/api');
  if (!req.adminUser) {
    if (isApi) return res.status(401).json({ error: 'Unauthorized' });
    const returnUrl = encodeURIComponent(req.originalUrl || '/admin');
    return res.redirect(`/admin/login?returnUrl=${returnUrl}`);
  }
  const allowed = ['admin', 'manager', 'editor', 'staff'];
  if (!allowed.includes(String(req.adminUser.role || '').toLowerCase())) {
    if (isApi) return res.status(403).json({ error: 'Forbidden' });
    return res.status(403).send('Không có quyền truy cập khu vực quản trị.');
  }
  return next();
}

async function enforceAdminCompliance(req, res, next) {
  if (!req.adminUser) return next();
  // Always allow access to self-service account security & logout so user can enroll 2FA / rotate expired password
  if (req.path.startsWith('/account') || req.path === '/logout') {
    return next();
  }

  const policy = await getSecurityPolicy();
  const rotation = getPasswordRotationStatus(req.adminUser);
  const envForce2fa = process.env.ENFORCE_ADMIN_2FA === 'true';

  if ((policy.enforceAdmin2FA || envForce2fa) && !req.adminUser.twoFactorEnabled) {
    return res.redirect('/admin/account/security?reason=2fa_required');
  }
  if (rotation.mustRotate || (policy.enforcePasswordRotation90d && rotation.isExpired)) {
    return res.redirect('/admin/account/security?reason=password_expired');
  }

  return next();
}

function requireCustomer(req, res, next) {
  if (!req.customerUser) {
    const returnUrl = encodeURIComponent(req.originalUrl || '/portal');
    return res.redirect(`/auth/login?returnUrl=${returnUrl}`);
  }
  return next();
}

module.exports = {
  BACKOFFICE_ROLES,
  ROLE_PERMISSIONS,
  getSecurityPolicy,
  invalidateSecurityPolicyCache,
  signAdminSession,
  clearAdminSession,
  signPending2faSession,
  readPending2faSession,
  clearPending2faSession,
  signCustomerSession,
  clearCustomerSession,
  signCustomerPending2fa,
  readCustomerPending2fa,
  clearCustomerPending2fa,
  invalidateAuthTokenCache,
  attachAuthUsers,
  requireAdmin,
  enforceAdminCompliance,
  requireRole,
  requireCustomer
};
