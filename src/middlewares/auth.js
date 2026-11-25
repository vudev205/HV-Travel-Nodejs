const jwt = require('jsonwebtoken');

const ADMIN_COOKIE = 'hv_node_admin';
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
    kind: 'admin'
  };
  const token = jwt.sign(payload, getJwtSecret(), { expiresIn: '8h' });
  res.cookie(ADMIN_COOKIE, token, cookieOptions(1000 * 60 * 60 * 8));
}

function clearAdminSession(res) {
  res.clearCookie(ADMIN_COOKIE);
}

function signCustomerSession(res, customer) {
  const payload = {
    sub: String(customer._id),
    email: customer.email,
    fullName: customer.fullName || customer.email,
    customerCode: customer.customerCode || '',
    kind: 'customer'
  };
  const token = jwt.sign(payload, getJwtSecret(), { expiresIn: '7d' });
  res.cookie(CUSTOMER_COOKIE, token, cookieOptions(1000 * 60 * 60 * 24 * 7));
}

function clearCustomerSession(res) {
  res.clearCookie(CUSTOMER_COOKIE);
}

function attachAuthUsers(req, res, next) {
  const secret = getJwtSecret();
  req.adminUser = null;
  req.customerUser = null;

  const adminToken = req.cookies && req.cookies[ADMIN_COOKIE];
  if (adminToken) {
    try {
      const decoded = jwt.verify(adminToken, secret);
      if (decoded && decoded.kind === 'admin') {
        req.adminUser = decoded;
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
        req.customerUser = decoded;
      }
    } catch {
      // Invalid/expired customer cookie
    }
  }

  res.locals.adminUser = req.adminUser;
  res.locals.customerUser = req.customerUser;
  next();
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
  signCustomerSession,
  clearCustomerSession,
  attachAuthUsers,
  requireAdmin,
  requireCustomer
};
