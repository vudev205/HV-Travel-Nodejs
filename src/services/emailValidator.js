const dns = require('dns');

// Seed list of high-volume disposable / temporary mailbox providers.
// The full community list (~100k domains) can be pulled with `npm run email:update-blocklist`,
// which writes src/data/disposable-domains.json; it is merged with this seed on startup.
const SEED_DISPOSABLE_DOMAINS = [
  '0-mail.com', '10minutemail.com', '10minutemail.net', '10minutemail.co.uk', '20minutemail.com',
  '33mail.com', 'anonaddy.me', 'anonbox.net', 'burnermail.io', 'byom.de', 'chacuo.net',
  'clrmail.com', 'cs.email', 'deadaddress.com', 'discard.email', 'discardmail.com',
  'disposablemail.com', 'dispostable.com', 'dropmail.me', 'emailfake.com', 'emailondeck.com',
  'emailtemporanea.com', 'emltmp.com', 'fakeinbox.com', 'fakemail.net', 'fakemailgenerator.com',
  'getairmail.com', 'getnada.com', 'grr.la', 'guerrillamail.biz', 'guerrillamail.com',
  'guerrillamail.de', 'guerrillamail.info', 'guerrillamail.net', 'guerrillamail.org',
  'guerrillamailblock.com', 'harakirimail.com', 'inboxbear.com', 'inboxkitten.com',
  'incognitomail.org', 'jetable.org', 'kasmail.com', 'linshiyouxiang.net', 'mail-temp.com',
  'mail.tm', 'mail7.io', 'mailcatch.com', 'maildrop.cc', 'mailinator.com', 'mailinator.net',
  'mailinator2.com', 'mailnesia.com', 'mailnull.com', 'mailpoof.com', 'mailsac.com',
  'mintemail.com', 'moakt.com', 'mohmal.com', 'mytemp.email', 'mytrashmail.com', 'nada.email',
  'nwytg.net', 'one-time.email', 'owlymail.com', 'pokemail.net', 'sharklasers.com',
  'smailpro.com', 'spam4.me', 'spambog.com', 'spambox.us', 'spamgourmet.com', 'spamex.com',
  'tempail.com', 'tempmail.com', 'tempmail.net', 'tempmail.plus', 'tempmail.dev',
  'temp-mail.io', 'temp-mail.org', 'tempmailo.com', 'tempinbox.com', 'tempr.email',
  'throwawaymail.com', 'tmail.ws', 'tmailor.com', 'tmpmail.net', 'tmpmail.org', 'trash-mail.com',
  'trashmail.com', 'trashmail.de', 'trashmail.net', 'trbvm.com', 'vomoto.com', 'wegwerfmail.de',
  'yopmail.com', 'yopmail.fr', 'yopmail.net', 'cool.fr.nf', 'jetable.fr.nf', 'nospam.ze.tc',
  'nomail.xl.cx', 'mega.zik.dj', 'speed.1s.fr', 'courriel.fr.nf', 'moncourrier.fr.nf',
  'monemail.fr.nf', 'monmail.fr.nf', 'zetmail.com', 'zippymail.info', 'emailnax.com',
  'fexpost.com', 'fextemp.com', 'rteet.com', 'dcctb.com', 'bheps.com', 'yzcalo.com',
  'mailto.plus', 'fexbox.org', 'merepost.com', 'any.pink', 'tempmailbox.net', 'luxusmail.org',
  'minuteinbox.com', 'mailforspam.com', 'mail1a.de', 'spamdecoy.net', 'tempemail.co',
  'instantemailaddress.com', 'bupmail.com', 'eyepaste.com', 'mailmetrash.com', 'thankyou2010.com'
];

function loadDisposableDomains() {
  const set = new Set(SEED_DISPOSABLE_DOMAINS);
  let list = null;
  try {
    // Static require path so Vercel's file tracer bundles the JSON when it exists
    list = require('../data/disposable-domains.json');
  } catch (err) {
    if (err && err.code !== 'MODULE_NOT_FOUND') {
      console.error('[HV-Travel] Could not parse disposable-domains.json, using seed list only:', err.message);
    }
  }
  if (Array.isArray(list)) {
    for (const d of list) {
      if (typeof d === 'string' && d) set.add(d.trim().toLowerCase());
    }
  }
  return set;
}

const DISPOSABLE_DOMAINS = loadDisposableDomains();

// Pragmatic RFC 5322 subset, validated piecewise so no regex has nested repetition (ReDoS-safe by construction):
// printable local part (1-64), domain 4-253 chars made of DNS labels (1-63, no edge hyphen), alphabetic TLD.
const EMAIL_LOCAL_REGEX = /^[a-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}$/;
const TLD_REGEX = /^[a-z]{2,24}$/;

function isDnsLabel(label) {
  return label.length >= 1 && label.length <= 63 && /^[a-z0-9-]+$/.test(label) && !label.startsWith('-') && !label.endsWith('-');
}

function isValidEmailSyntax(email) {
  const at = email.lastIndexOf('@');
  if (at <= 0 || email.indexOf('@') !== at) return false;
  const local = email.slice(0, at);
  const domain = email.slice(at + 1);
  if (!EMAIL_LOCAL_REGEX.test(local) || domain.length < 4 || domain.length > 253) return false;
  const labels = domain.split('.');
  if (labels.length < 2) return false;
  const tld = labels[labels.length - 1];
  return TLD_REGEX.test(tld) && labels.every(isDnsLabel);
}

function normalizeEmail(raw) {
  return String(raw || '').trim().toLowerCase();
}

// Canonical mailbox used for duplicate-account detection:
// strips "+tag" sub-addressing for all providers and dots for Gmail (a.b.c@gmail.com === abc@gmail.com)
function canonicalizeEmail(raw) {
  const email = normalizeEmail(raw);
  const at = email.lastIndexOf('@');
  if (at <= 0) return email;
  let local = email.slice(0, at);
  let domain = email.slice(at + 1);
  if (domain === 'googlemail.com') domain = 'gmail.com';
  const plus = local.indexOf('+');
  if (plus > 0) local = local.slice(0, plus);
  if (domain === 'gmail.com') local = local.replace(/\./g, '');
  return `${local}@${domain}`;
}

function getEmailDomain(email) {
  const at = String(email || '').lastIndexOf('@');
  return at > 0 ? String(email).slice(at + 1).toLowerCase() : '';
}

// Matches the domain itself and every parent domain (x.y.mailinator.com -> mailinator.com)
function isDisposableDomain(domain) {
  const parts = String(domain || '').toLowerCase().split('.').filter(Boolean);
  for (let i = 0; i < parts.length - 1; i++) {
    if (DISPOSABLE_DOMAINS.has(parts.slice(i).join('.'))) return true;
  }
  return false;
}

// ---------------------------------------------------------------------------
// MX lookup with a bounded TTL cache (Node core dns.promises, no dependency)
// ---------------------------------------------------------------------------
const MX_CACHE_MAX = 2000;
const MX_CACHE_TTL_MS = 6 * 60 * 60 * 1000;
const MX_NEGATIVE_TTL_MS = 30 * 60 * 1000;
const mxCache = new Map();

let mxResolver = (domain) => dns.promises.resolveMx(domain);

// Test hook: inject a fake resolver so unit tests never depend on live DNS
function setMxResolver(fn) {
  mxResolver = typeof fn === 'function' ? fn : (domain) => dns.promises.resolveMx(domain);
  mxCache.clear();
}

function cacheMx(domain, value, ttlMs) {
  if (mxCache.size >= MX_CACHE_MAX) {
    const oldest = mxCache.keys().next().value;
    mxCache.delete(oldest);
  }
  mxCache.set(domain, { value, expiresAt: Date.now() + ttlMs });
}

function withTimeout(promise, ms) {
  let timer;
  return Promise.race([
    promise,
    new Promise((_, reject) => {
      timer = setTimeout(() => reject(Object.assign(new Error('DNS timeout'), { code: 'ETIMEOUT' })), ms);
    })
  ]).finally(() => clearTimeout(timer));
}

/**
 * Returns true when the domain can receive mail, false when DNS says it cannot.
 * Transient resolver failures (timeouts, SERVFAIL) fail open so a DNS hiccup never blocks real customers.
 */
async function domainAcceptsMail(domain) {
  const key = String(domain || '').toLowerCase();
  if (!key) return false;
  const cached = mxCache.get(key);
  if (cached && cached.expiresAt > Date.now()) return cached.value;

  try {
    const records = await withTimeout(Promise.resolve(mxResolver(key)), 3000);
    // RFC 7505 "null MX" (single record with exchange ".") explicitly means "no mail accepted"
    const usable = Array.isArray(records) && records.some((r) => r && r.exchange && r.exchange !== '.');
    cacheMx(key, usable, usable ? MX_CACHE_TTL_MS : MX_NEGATIVE_TTL_MS);
    return usable;
  } catch (err) {
    const code = err && err.code;
    if (code === 'ENOTFOUND' || code === 'ENODATA' || code === 'NXDOMAIN') {
      cacheMx(key, false, MX_NEGATIVE_TTL_MS);
      return false;
    }
    return true;
  }
}

// ---------------------------------------------------------------------------
// Optional strict allowlist (EMAIL_DOMAIN_POLICY=strict) — e.g. switched on during a spam-signup wave.
// Default "open" policy = blocklist + MX + OTP, which does not turn away corporate / school / ISP mailboxes.
// ---------------------------------------------------------------------------
const MAJOR_MAIL_PROVIDERS = new Set([
  'gmail.com', 'googlemail.com',
  'outlook.com', 'outlook.com.vn', 'hotmail.com', 'hotmail.com.vn', 'live.com', 'msn.com',
  'yahoo.com', 'yahoo.com.vn', 'ymail.com', 'rocketmail.com',
  'icloud.com', 'me.com', 'mac.com',
  'proton.me', 'protonmail.com', 'pm.me', 'tuta.com', 'tutanota.com',
  'aol.com', 'zoho.com', 'gmx.com', 'gmx.de', 'gmx.net', 'web.de', 'mail.com',
  'yandex.com', 'yandex.ru', 'mail.ru', 'naver.com', 'daum.net', 'kakao.com',
  'qq.com', '163.com', '126.com', 'yahoo.co.jp', 'hanmail.net',
  'vnn.vn', 'fpt.vn', 'fpt.com.vn', 'vnpt.vn', 'viettel.com.vn'
]);
// Institutional suffixes accepted in strict mode (Vietnamese universities, schools and government)
const DEFAULT_ALLOWED_SUFFIXES = ['.edu.vn', '.gov.vn'];

function getEmailDomainPolicy() {
  return String(process.env.EMAIL_DOMAIN_POLICY || 'open').trim().toLowerCase() === 'strict' ? 'strict' : 'open';
}

// EMAIL_ALLOWED_DOMAINS="hvtravel.vn,partner.com,.edu" — entries starting with "." are suffix matches
function getCustomAllowedDomains() {
  return String(process.env.EMAIL_ALLOWED_DOMAINS || '')
    .split(',')
    .map((d) => d.trim().toLowerCase())
    .filter(Boolean);
}

function isAllowlistedDomain(domain) {
  const d = String(domain || '').toLowerCase();
  if (!d) return false;
  if (MAJOR_MAIL_PROVIDERS.has(d)) return true;
  const entries = [...DEFAULT_ALLOWED_SUFFIXES, ...getCustomAllowedDomains()];
  return entries.some((entry) => (entry.startsWith('.') ? d.endsWith(entry) : d === entry));
}

function isMxCheckEnabled() {
  return process.env.EMAIL_MX_CHECK !== 'false';
}

/**
 * Full sign-up gate: format -> disposable provider -> MX record.
 * @returns {Promise<{ok:boolean, reason?:string, message?:string, email:string, canonical:string}>}
 */
async function validateSignupEmail(rawEmail) {
  const email = normalizeEmail(rawEmail);
  const canonical = canonicalizeEmail(email);
  const fail = (reason, message) => ({ ok: false, reason, message, email, canonical });

  if (!email || email.length > 254 || !isValidEmailSyntax(email) || email.includes('..')) {
    return fail('invalid_format', 'Địa chỉ email không đúng định dạng.');
  }
  const domain = getEmailDomain(email);
  if (isDisposableDomain(domain)) {
    return fail('disposable', 'Hệ thống không chấp nhận email tạm thời / dùng một lần. Vui lòng dùng hộp thư cá nhân (Gmail, Outlook, email công ty...).');
  }
  if (getEmailDomainPolicy() === 'strict' && !isAllowlistedDomain(domain)) {
    return fail('not_allowed', 'Hiện hệ thống chỉ nhận đăng ký bằng email từ các nhà cung cấp phổ biến (Gmail, Outlook, Yahoo, iCloud...) hoặc email trường học / cơ quan nhà nước. Vui lòng dùng địa chỉ khác hoặc liên hệ hotline 1900 1808.');
  }
  if (isMxCheckEnabled() && !(await domainAcceptsMail(domain))) {
    return fail('no_mx', 'Tên miền email này không có máy chủ nhận thư (MX). Vui lòng kiểm tra lại địa chỉ email.');
  }
  return { ok: true, email, canonical };
}

const COMMON_DOMAIN_TYPOS = {
  'gmial.com': 'gmail.com',
  'gamil.com': 'gmail.com',
  'gnail.com': 'gmail.com',
  'gmai.com': 'gmail.com',
  'gmaill.com': 'gmail.com',
  'gmal.com': 'gmail.com',
  'gimail.com': 'gmail.com',
  'gmail.con': 'gmail.com',
  'gmail.co': 'gmail.com',
  'gmail.cm': 'gmail.com',
  'gmail.om': 'gmail.com',
  'gmail.vn': 'gmail.com',
  'gmail.com.vn': 'gmail.com',
  'yaho.com': 'yahoo.com',
  'yahoo.con': 'yahoo.com',
  'yahooo.com': 'yahoo.com',
  'hotmial.com': 'hotmail.com',
  'hotmal.com': 'hotmail.com',
  'hotmail.con': 'hotmail.com',
  'outlok.com': 'outlook.com',
  'outllok.com': 'outlook.com',
  'outlook.con': 'outlook.com',
  'iclod.com': 'icloud.com',
  'icloud.con': 'icloud.com'
};

function getSuggestedEmailTypo(rawEmail) {
  const email = normalizeEmail(rawEmail);
  const at = email.lastIndexOf('@');
  if (at <= 0) return null;
  const local = email.slice(0, at);
  const domain = email.slice(at + 1);
  const fixed = COMMON_DOMAIN_TYPOS[domain];
  if (!fixed) return null;
  return { domain, suggestedDomain: fixed, suggestion: `${local}@${fixed}` };
}

/**
 * Contact email gate for bookings: format -> common domain typo -> disposable -> MX record.
 */
async function validateBookingEmail(rawEmail, { checkMx = true } = {}) {
  const email = normalizeEmail(rawEmail);
  const canonical = canonicalizeEmail(email);
  const fail = (reason, message, extra = {}) => ({ ok: false, reason, message, email, canonical, ...extra });

  if (!email || email.length > 254 || !isValidEmailSyntax(email) || email.includes('..')) {
    return fail('invalid_format', 'Địa chỉ email nhận vé không đúng định dạng (ví dụ: tenban@gmail.com).');
  }
  const typo = getSuggestedEmailTypo(email);
  if (typo) {
    return fail(
      'typo_domain',
      `Có thể bạn gõ nhầm đuôi email "@${typo.domain}". Ý bạn là ${typo.suggestion} phải không? Vui lòng kiểm tra lại để nhận Vé điện tử chính xác.`,
      { suggestion: typo.suggestion }
    );
  }
  const domain = getEmailDomain(email);
  if (isDisposableDomain(domain)) {
    return fail('disposable', 'Không nên dùng email tạm thời / dùng một lần để nhận Vé điện tử. Vui lòng nhập email cá nhân đang sử dụng (Gmail, Outlook...).');
  }
  if (checkMx && isMxCheckEnabled() && !(await domainAcceptsMail(domain))) {
    return fail('no_mx', `Tên miền email "@${domain}" không tồn tại máy chủ nhận thư (MX). Vui lòng kiểm tra lại chính tả email.`);
  }
  return { ok: true, email, canonical };
}

/**
 * Validates Vietnamese mobile (10 digits: 03/05/07/08/09), landline (02x, 10-11 digits)
 * or international E.164 phone numbers (+[country][number], 9-15 digits).
 */
function validateBookingPhone(rawPhone) {
  const raw = String(rawPhone || '').trim();
  const compact = raw.replace(/[\s().-]/g, '');
  if (!compact) {
    return { ok: false, phone: '', message: 'Vui lòng nhập số điện thoại liên hệ.' };
  }

  let normalized = compact;
  if (/^\+84\d{9,10}$/.test(compact)) {
    normalized = `0${compact.slice(3)}`;
  } else if (/^84[235789]\d{8,9}$/.test(compact)) {
    normalized = `0${compact.slice(2)}`;
  }

  const isVnMobile = /^0[35789]\d{8}$/.test(normalized);
  const isVnLandline = /^02\d{8,9}$/.test(normalized);
  const isIntl = /^\+[1-9]\d{8,14}$/.test(normalized);
  const digitsOnly = normalized.replace(/\D/g, '');
  const allSameDigit = digitsOnly.length > 0 && /^(\d)\1+$/.test(digitsOnly);

  if ((!isVnMobile && !isVnLandline && !isIntl) || allSameDigit) {
    return {
      ok: false,
      phone: normalized,
      message: 'Số điện thoại không đúng định dạng (di động Việt Nam gồm 10 chữ số bắt đầu bằng 03, 05, 07, 08, 09 hoặc số quốc tế +...).'
    };
  }
  return { ok: true, phone: normalized };
}

module.exports = {
  normalizeEmail,
  canonicalizeEmail,
  getEmailDomain,
  isDisposableDomain,
  isAllowlistedDomain,
  getEmailDomainPolicy,
  domainAcceptsMail,
  validateSignupEmail,
  getSuggestedEmailTypo,
  validateBookingEmail,
  validateBookingPhone,
  setMxResolver,
  DISPOSABLE_DOMAIN_COUNT: DISPOSABLE_DOMAINS.size
};
