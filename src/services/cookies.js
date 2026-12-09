/**
 * Central cookie naming & attributes.
 *
 * In production every security cookie uses the `__Host-` prefix. Browsers only accept such a cookie when it is
 * Secure, has Path=/ and NO Domain attribute, so it can never be set or overwritten by a sibling sub-domain
 * (cookie tossing) or over plain HTTP. Locally (http://localhost) the prefix is dropped because the Secure flag
 * cannot be honoured there.
 */
function isProduction() {
  return process.env.NODE_ENV === 'production';
}

function cookieName(base) {
  return isProduction() ? `__Host-${base}` : base;
}

function cookieOptions({ maxAge, httpOnly = true, sameSite = 'lax' } = {}) {
  const opts = { httpOnly, sameSite, secure: isProduction(), path: '/' };
  if (maxAge !== undefined) opts.maxAge = maxAge;
  return opts;
}

// Deletion must repeat the same Secure/Path attributes or browsers ignore it for __Host- cookies
function clearCookie(res, base, { httpOnly = true, sameSite = 'lax' } = {}) {
  res.clearCookie(cookieName(base), cookieOptions({ httpOnly, sameSite }));
}

function readCookie(req, base) {
  return (req && req.cookies && req.cookies[cookieName(base)]) || undefined;
}

const COOKIE = {
  ADMIN: 'hv_node_admin',
  ADMIN_2FA: 'hv_node_admin_2fa',
  CUSTOMER: 'hv_node_customer',
  CUSTOMER_2FA: 'hv_node_customer_2fa',
  CSRF: 'hv_csrf',
  bookingAccess: (bookingId) => `hv_bk_${bookingId}`
};

module.exports = { COOKIE, cookieName, cookieOptions, clearCookie, readCookie, isProduction };
