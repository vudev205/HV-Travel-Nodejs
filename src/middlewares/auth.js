const jwt = require('jsonwebtoken');
const { getDb, tryObjectId } = require('../config/db');
const cache = require('../services/cache');

const ADMIN_COOKIE = 'hv_node_admin';
const ADMIN_PENDING_2FA_COOKIE = 'hv_node_admin_2fa';
const CUSTOMER_COOKIE = 'hv_node_customer';

function getJwtSecret() {
  return process.env.JWT_SECRET || 'hv-travel-nodejs-dev-secret-change-in-prod';
}

function cookieOptions(maxAgeMs) {
  return {
    httpOnly: true,
    sameSite: 'lax',
    secure: process.env.NODE_ENV === 'production',
    maxAge: maxAgeMs
  };
}

function signAdminSession(res, user) {
  const payload = {
    sub: String(user._id),
    email: user.email,
    fullName: user.fullName || user.email,
    role: user.role || 'Staff',
    tv: Number(user.tokenVersion || 0),
    kind: 'admin'
  };
  const token = jwt.sign(payload, getJwtSecret(), { expiresIn: '8h' });
  res.cookie(ADMIN_COOKIE, token, cookieOptions(1000 * 60 * 60 * 8));
}

function clearAdminSession(res) {
  res.clearCookie(ADMIN_COOKIE);
}

function signPending2faSession(res, user, returnUrl = '/admin') {
  const payload = {
    sub: String(user._id),
    email: user.email,
    returnUrl,
    kind: 'admin_2fa_pending'
  };
  const token = jwt.sign(payload, getJwtSecret(), { expiresIn: '5m' });
  res.cookie(ADMIN_PENDING_2FA_COOKIE, token, cookieOptions(1000 * 60 * 5));
}

function readPending2faSession(req) {
  const token = req.cookies && req.cookies[ADMIN_PENDING_2FA_COOKIE];
  if (!token) return null;
  try {
    const decoded = jwt.verify(token, getJwtSecret());
    return decoded && decoded.kind === 'admin_2fa_pending' ? decoded : null;
  } catch {
    return null;
  }
}

function clearPending2faSession(res) {
  res.clearCookie(ADMIN_PENDING_2FA_COOKIE);
}

function signCustomerSession(res, customer) {
  const payload = {
    sub: String(customer._id),
    email: customer.email,
    fullName: customer.fullName || customer.email,
    customerCode: customer.customerCode || '',
    tv: Number(customer.tokenVersion || 0),
    kind: 'customer'
  };
  const token = jwt.sign(payload, getJwtSecret(), { expiresIn: '7d' });
  res.cookie(CUSTOMER_COOKIE, token, cookieOptions(1000 * 60 * 60 * 24 * 7));
}

function clearCustomerSession(res) {
  res.clearCookie(CUSTOMER_COOKIE);
}

async function getStoredTokenVersion(collectionName, id) {
  const cacheKey = `auth:tv:${collectionName}:${id}`;
  return cache.getOrSet(cacheKey, 15000, async () => {
    const oid = tryObjectId(id);
    if (!oid) return 0;
    const db = await getDb();
    const doc = await db.collection(collectionName).findOne(
      { _id: oid },
      { projection: { tokenVersion: 1, status: 1 } }
    );
    if (!doc) return -1;
    if (String(doc.status || 'Active').toLowerCase() === 'inactive') return -1;
    return Number(doc.tokenVersion || 0);
  });
}

function invalidateAuthTokenCache(collectionName, id) {
  cache.invalidatePrefix(`auth:tv:${collectionName}:${id}`);
}

async function attachAuthUsers(req, res, next) {
  const secret = getJwtSecret();
  req.adminUser = null;
  req.customerUser = null;

  const adminToken = req.cookies && req.cookies[ADMIN_COOKIE];
  if (adminToken) {
    try {
      const decoded = jwt.verify(adminToken, secret);
      if (decoded && decoded.kind === 'admin') {
        const currentTv = await getStoredTokenVersion('Users', decoded.sub);
        if (currentTv >= 0 && Number(decoded.tv || 0) === currentTv) {
          req.adminUser = decoded;
        } else {
          clearAdminSession(res);
        }
      }
    } catch {
      // Invalid/expired admin cookie
    }
  }

  const customerToken = req.cookies && req.cookies[CUSTOMER_COOKIE];
  if (customerToken) {
    try {
      const decoded = jwt.verify(customerToken, secret);
      if (decoded && decoded.kind === 'customer') {
        const currentTv = await getStoredTokenVersion('Customers', decoded.sub);
        if (currentTv >= 0 && Number(decoded.tv || 0) === currentTv) {
          req.customerUser = decoded;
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
      if (isApi) return res.status(403).json({ error: 'Insufficient role privileges' });
      return res.status(403).send('Tài khoản của bạn không có đủ quyền hạn để thực hiện thao tác quản trị này (yêu cầu quyền Admin).');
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
  const allowed = ['admin', 'manager', 'staff'];
  if (!allowed.includes(String(req.adminUser.role || '').toLowerCase())) {
    if (isApi) return res.status(403).json({ error: 'Forbidden' });
    return res.status(403).send('Không có quyền truy cập khu vực quản trị.');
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
  signAdminSession,
  clearAdminSession,
  signPending2faSession,
  readPending2faSession,
  clearPending2faSession,
  signCustomerSession,
  clearCustomerSession,
  invalidateAuthTokenCache,
  attachAuthUsers,
  requireAdmin,
  requireRole,
  requireCustomer
};
