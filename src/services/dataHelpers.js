const crypto = require('crypto');
const xss = require('xss');
const { getSecret } = require('./secrets');
const { COOKIE, cookieName, cookieOptions } = require('./cookies');

const FALLBACK_IMAGES = [
  'https://images.unsplash.com/photo-1589394815804-964ed0be2eb5?auto=format&fit=crop&w=1080&q=80',
  'https://images.unsplash.com/photo-1528127269322-539801943592?auto=format&fit=crop&w=1080&q=80',
  'https://images.unsplash.com/photo-1559592413-7cec4d0cae2b?auto=format&fit=crop&w=1080&q=80',
  'https://images.unsplash.com/photo-1528181304800-259b08848526?auto=format&fit=crop&w=1080&q=80',
  'https://images.unsplash.com/photo-1507525428034-b723cf961d3e?auto=format&fit=crop&w=1080&q=80',
  'https://images.unsplash.com/photo-1506744038136-46273834b3fb?auto=format&fit=crop&w=1080&q=80',
  'https://images.unsplash.com/photo-1557750255-c76072a7aad1?auto=format&fit=crop&w=1080&q=80',
  'https://images.unsplash.com/photo-1540541338287-41700207dee6?auto=format&fit=crop&w=1080&q=80'
];

function toNumber(val, fallback = 0) {
  if (val === null || val === undefined) return fallback;
  if (typeof val === 'number') return Number.isFinite(val) ? val : fallback;
  if (typeof val === 'object' && typeof val.toString === 'function') {
    const parsed = Number(val.toString());
    return Number.isFinite(parsed) ? parsed : fallback;
  }
  const parsed = Number(val);
  return Number.isFinite(parsed) ? parsed : fallback;
}

function formatVnd(amount) {
  const num = Math.round(toNumber(amount, 0));
  return `${new Intl.NumberFormat('vi-VN').format(num)} ₫`;
}

function formatDate(dateVal, withTime = false) {
  if (!dateVal) return 'Đang cập nhật';
  const d = dateVal instanceof Date ? dateVal : new Date(dateVal);
  if (Number.isNaN(d.getTime())) return 'Đang cập nhật';
  const dd = String(d.getDate()).padStart(2, '0');
  const mm = String(d.getMonth() + 1).padStart(2, '0');
  const yyyy = d.getFullYear();
  if (!withTime) return `${dd}/${mm}/${yyyy}`;
  const hh = String(d.getHours()).padStart(2, '0');
  const min = String(d.getMinutes()).padStart(2, '0');
  return `${dd}/${mm}/${yyyy} ${hh}:${min}`;
}

const richHtmlFilter = new xss.FilterXSS({
  whiteList: {
    p: [],
    br: [],
    strong: [],
    b: [],
    em: [],
    i: [],
    u: [],
    ul: [],
    ol: [],
    li: [],
    h2: [],
    h3: [],
    h4: [],
    blockquote: [],
    span: [],
    a: ['href', 'target', 'rel']
  },
  stripIgnoreTag: true,
  stripIgnoreTagBody: ['script', 'style', 'iframe', 'object'],
  onTagAttr(tag, name, value) {
    if (tag === 'a' && name === 'href') {
      const clean = String(value || '').trim();
      if (!/^(https?:|mailto:|\/)/i.test(clean)) return '';
      return `href="${xss.escapeAttrValue(clean)}" rel="noopener noreferrer"`;
    }
    return undefined;
  }
});

function sanitizeRichHtml(raw) {
  if (!raw || typeof raw !== 'string') return '';
  return richHtmlFilter.process(raw);
}

function stripHtml(raw, maxLength = 150) {
  if (!raw || typeof raw !== 'string') return '';
  const clean = raw.replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ').trim();
  if (maxLength > 0 && clean.length > maxLength) {
    return `${clean.slice(0, maxLength - 1).trim()}…`;
  }
  return clean;
}

function safeImageUrl(url, seedIndex = 0) {
  if (!url || typeof url !== 'string' || /cdn\.hvtravel\.vn/i.test(url)) {
    return FALLBACK_IMAGES[Math.abs(seedIndex) % FALLBACK_IMAGES.length];
  }
  const trimmed = url.trim();
  if (/^https:\/\//i.test(trimmed)) return trimmed;
  // Upgrade legacy http:// URLs to https:// to eliminate mixed content warnings
  if (/^http:\/\//i.test(trimmed)) return trimmed.replace(/^http:\/\//i, 'https://');
  return FALLBACK_IMAGES[Math.abs(seedIndex) % FALLBACK_IMAGES.length];
}

function getTourCover(tour, index = 0) {
  const first = Array.isArray(tour?.images) ? tour.images[0] : null;
  return safeImageUrl(first, index);
}

function getTourStartingPrice(tour) {
  const deps = Array.isArray(tour?.departures) ? tour.departures : [];
  const upcoming = deps
    .filter((d) => d && d.startDate && new Date(d.startDate) >= new Date(Date.now() - 86400000))
    .sort((a, b) => new Date(a.startDate) - new Date(b.startDate));
  const chosen = upcoming[0] || deps[0];
  const depPrice = chosen ? toNumber(chosen.adultPrice, 0) : 0;
  return depPrice > 0 ? depPrice : toNumber(tour?.price?.adult, 0);
}

function getTourDiscount(tour) {
  const deps = Array.isArray(tour?.departures) ? tour.departures : [];
  const d = deps[0];
  const depDiscount = d ? toNumber(d.discountPercentage, 0) : 0;
  return depDiscount > 0 ? depDiscount : toNumber(tour?.price?.discount, 0);
}

function getTourRemainingSpots(tour) {
  const max = toNumber(tour?.maxParticipants, 20);
  const curr = toNumber(tour?.currentParticipants, 0);
  return Math.max(0, max - curr);
}

function getTourDurationText(tour) {
  if (tour?.duration?.days > 0 && tour?.duration?.nights >= 0) {
    return `${tour.duration.days}N${tour.duration.nights}Đ`;
  }
  return tour?.duration?.text || '3N2Đ';
}

function bookingStatusVi(status) {
  const map = {
    pending: 'Chờ xử lý',
    paid: 'Đã thanh toán',
    confirmed: 'Đã xác nhận',
    completed: 'Hoàn thành',
    cancelled: 'Đã hủy',
    refunded: 'Đã hoàn tiền'
  };
  return map[String(status || '').toLowerCase()] || status || 'Chờ xử lý';
}

function paymentStatusVi(status) {
  const map = {
    unpaid: 'Chưa thanh toán',
    partial: 'Đặt cọc',
    full: 'Đã thanh toán',
    paid: 'Đã thanh toán',
    refunded: 'Đã hoàn tiền',
    success: 'Thành công',
    pending: 'Chờ đối soát',
    failed: 'Thất bại'
  };
  return map[String(status || '').toLowerCase()] || status || 'Chưa thanh toán';
}

function tourStatusVi(status) {
  const map = {
    active: 'Mở bán',
    comingsoon: 'Sắp mở bán',
    soldout: 'Hết chỗ',
    draft: 'Bản nháp',
    hidden: 'Đang ẩn',
    deleted: 'Đã xóa'
  };
  return map[String(status || '').toLowerCase()] || status || 'Mở bán';
}

function joinModeVi(mode) {
  const map = {
    joinguaranteed: 'Đoàn đã đủ khách — Chắc chắn khởi hành',
    groupjoin: 'Ghép đoàn linh hoạt theo ngày',
    privaterequest: 'Yêu cầu khởi hành đoàn riêng'
  };
  return map[String(mode || '').toLowerCase()] || 'Ghép đoàn linh hoạt theo ngày';
}

function generateBookingCode() {
  const now = new Date();
  const stamp = [
    now.getFullYear(),
    String(now.getMonth() + 1).padStart(2, '0'),
    String(now.getDate()).padStart(2, '0'),
    String(now.getHours()).padStart(2, '0'),
    String(now.getMinutes()).padStart(2, '0')
  ].join('');
  const rand = crypto.randomInt(1000, 9999);
  return `HV${stamp}${rand}`;
}

const BOOKING_TOKEN_TTL_MS = 4 * 60 * 60 * 1000;

function bookingTokenSignature(bookingId, expSec) {
  return crypto.createHmac('sha256', getSecret('booking-token'))
    .update(`${String(bookingId)}|${expSec}`)
    .digest('hex')
    .slice(0, 32);
}

/**
 * Guest proof-of-access token for e-ticket / invoice / payment pages: "<expiry-unix-seconds>.<hmac>".
 * The expiry is inside the signed data, so a leaked token stops working after 4h (old tokens never expired).
 */
function signBookingAccessToken(bookingId, ttlMs = BOOKING_TOKEN_TTL_MS) {
  const expSec = Math.floor((Date.now() + ttlMs) / 1000);
  return `${expSec}.${bookingTokenSignature(bookingId, expSec)}`;
}

// Sets the guest proof-of-access cookie; the signed token expires together with the cookie
function issueBookingAccessCookie(res, bookingId, ttlMs = BOOKING_TOKEN_TTL_MS) {
  const id = String(bookingId);
  res.cookie(cookieName(COOKIE.bookingAccess(id)), signBookingAccessToken(id, ttlMs), cookieOptions({ maxAge: ttlMs }));
}

function verifyBookingAccessToken(bookingId, token) {
  if (!bookingId || !token || typeof token !== 'string') return false;
  const [expRaw, sig] = token.split('.');
  const expSec = Number(expRaw);
  if (!Number.isInteger(expSec) || !sig || expSec * 1000 < Date.now()) return false;
  const expected = Buffer.from(bookingTokenSignature(bookingId, expSec));
  const given = Buffer.from(sig);
  return expected.length === given.length && crypto.timingSafeEqual(expected, given);
}

function normalizeSearchText(str) {
  return String(str || '')
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/đ/g, 'd')
    .replace(/Đ/g, 'D')
    .toLowerCase()
    .replace(/\s+/g, ' ')
    .trim();
}

function computeCustomerTier(lifetimeSpend) {
  const spend = Math.max(0, toNumber(lifetimeSpend, 0));
  if (spend >= 100000000) return { tier: 'Platinum', segment: 'VIP' };
  if (spend >= 40000000) return { tier: 'Gold', segment: 'VIP' };
  if (spend >= 15000000) return { tier: 'Silver', segment: 'Loyal' };
  return { tier: 'Member', segment: 'Standard' };
}

function slugify(str) {
  return String(str || '')
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/đ/g, 'd')
    .replace(/Đ/g, 'D')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 80);
}

module.exports = {
  FALLBACK_IMAGES,
  toNumber,
  formatVnd,
  formatDate,
  sanitizeRichHtml,
  stripHtml,
  safeImageUrl,
  getTourCover,
  getTourStartingPrice,
  getTourDiscount,
  getTourRemainingSpots,
  getTourDurationText,
  bookingStatusVi,
  paymentStatusVi,
  tourStatusVi,
  joinModeVi,
  generateBookingCode,
  signBookingAccessToken,
  issueBookingAccessCookie,
  verifyBookingAccessToken,
  normalizeSearchText,
  computeCustomerTier,
  slugify
};
