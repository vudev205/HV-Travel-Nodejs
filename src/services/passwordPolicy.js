const bcrypt = require('bcryptjs');

const ADMIN_MIN_PASSWORD_LENGTH = 13; // Strictly greater than 12 characters
const PASSWORD_ROTATION_DAYS = 90;
const PASSWORD_HISTORY_LIMIT = 5;

const COMMON_WEAK_SUBSTRINGS = [
  'password',
  '123456',
  'qwerty',
  'hvtravel',
  'admin123',
  'letmein',
  'welcome',
  'iloveyou'
];

function validateAdminPasswordStrength(password, { email = '', fullName = '' } = {}) {
  const pw = String(password || '');
  const errors = [];

  if (pw.length < ADMIN_MIN_PASSWORD_LENGTH) {
    errors.push(`Mật khẩu quản trị phải dài hơn 12 ký tự (tối thiểu ${ADMIN_MIN_PASSWORD_LENGTH} ký tự).`);
  }
  if (!/[A-Z]/.test(pw)) {
    errors.push('Mật khẩu phải chứa ít nhất 1 chữ cái viết hoa (A-Z).');
  }
  if (!/[a-z]/.test(pw)) {
    errors.push('Mật khẩu phải chứa ít nhất 1 chữ cái viết thường (a-z).');
  }
  if (!/[0-9]/.test(pw)) {
    errors.push('Mật khẩu phải chứa ít nhất 1 chữ số (0-9).');
  }
  if (!/[^A-Za-z0-9\s]/.test(pw)) {
    errors.push('Mật khẩu phải chứa ít nhất 1 ký tự đặc biệt (ví dụ: !@#$%^&*).');
  }

  const lower = pw.toLowerCase();
  const normalizedLeet = lower
    .replace(/@/g, 'a')
    .replace(/0/g, 'o')
    .replace(/[1!]/g, 'i')
    .replace(/3/g, 'e')
    .replace(/\$/g, 's');
  for (const weak of COMMON_WEAK_SUBSTRINGS) {
    if (lower.includes(weak) || normalizedLeet.includes(weak)) {
      errors.push('Mật khẩu không được chứa từ khóa phổ biến dễ đoán.');
      break;
    }
  }

  const emailLocal = String(email || '').split('@')[0].trim().toLowerCase();
  if (emailLocal && emailLocal.length >= 4 && lower.includes(emailLocal)) {
    errors.push('Mật khẩu không được chứa tên tài khoản email của bạn.');
  }

  const nameTokens = String(fullName || '').toLowerCase().split(/\s+/).filter((t) => t.length >= 4);
  if (nameTokens.some((tok) => lower.includes(tok))) {
    errors.push('Mật khẩu không được chứa họ tên của bạn.');
  }

  return {
    valid: errors.length === 0,
    errors
  };
}

// ---------------------------------------------------------------------------
// Customer password policy (OWASP ASVS V2.1 / NIST SP 800-63B aligned)
// ---------------------------------------------------------------------------
const CUSTOMER_MIN_PASSWORD_LENGTH = 8;
const CUSTOMER_MAX_PASSWORD_LENGTH = 64;
const BCRYPT_MAX_BYTES = 72; // bcrypt silently ignores everything after byte 72

// Top leaked / guessable fragments (global + Vietnamese). Matched as substrings after leet normalisation.
const CUSTOMER_WEAK_SUBSTRINGS = [
  ...COMMON_WEAK_SUBSTRINGS,
  '12345', '54321', '11111', '00000', '696969', 'abc123', 'abcdef', 'qwert', 'asdfgh', 'zxcvb',
  '1qaz2wsx', 'passw0rd', 'pass123', 'monkey', 'dragon', 'master', 'sunshine', 'princess',
  'football', 'baseball', 'superman', 'batman', 'trustno1', 'starwars', 'whatever', 'shadow',
  'matkhau', 'anhyeuem', 'emyeuanh', 'yeuem', 'iloveu', 'vietnam', 'saigon', 'hanoi',
  'travel', 'hvtravel'
];

const CUSTOMER_PASSWORD_RULES_VI = [
  `Từ ${CUSTOMER_MIN_PASSWORD_LENGTH} đến ${CUSTOMER_MAX_PASSWORD_LENGTH} ký tự`,
  'Có chữ hoa (A-Z) và chữ thường (a-z)',
  'Có ít nhất 1 chữ số (0-9)',
  'Có ít nhất 1 ký tự đặc biệt (!@#$%^&*...)',
  'Không chứa mật khẩu phổ biến, email hoặc họ tên của bạn',
  'Không lặp 1 ký tự quá 3 lần liên tiếp'
];

function normalizeLeet(str) {
  return str
    .replace(/@/g, 'a')
    .replace(/4/g, 'a')
    .replace(/0/g, 'o')
    .replace(/[1!|]/g, 'i')
    .replace(/3/g, 'e')
    .replace(/5/g, 's')
    .replace(/\$/g, 's')
    .replace(/7/g, 't');
}

function stripVietnameseDiacritics(str) {
  return String(str || '')
    .normalize('NFD')
    .replace(/[̀-ͯ]/g, '')
    .replace(/đ/g, 'd')
    .replace(/Đ/g, 'D');
}

/**
 * @returns {{ valid: boolean, errors: string[] }}
 */
function validateCustomerPasswordStrength(password, { email = '', fullName = '' } = {}) {
  const pw = String(password || '');
  const errors = [];

  if (pw.length < CUSTOMER_MIN_PASSWORD_LENGTH) {
    errors.push(`Mật khẩu phải có tối thiểu ${CUSTOMER_MIN_PASSWORD_LENGTH} ký tự.`);
  }
  if (pw.length > CUSTOMER_MAX_PASSWORD_LENGTH || Buffer.byteLength(pw, 'utf8') > BCRYPT_MAX_BYTES) {
    errors.push(`Mật khẩu tối đa ${CUSTOMER_MAX_PASSWORD_LENGTH} ký tự (không dấu).`);
  }
  if (!/[A-Z]/.test(pw)) errors.push('Mật khẩu phải chứa ít nhất 1 chữ cái viết hoa (A-Z).');
  if (!/[a-z]/.test(pw)) errors.push('Mật khẩu phải chứa ít nhất 1 chữ cái viết thường (a-z).');
  if (!/[0-9]/.test(pw)) errors.push('Mật khẩu phải chứa ít nhất 1 chữ số (0-9).');
  if (!/[^A-Za-z0-9\s]/.test(pw)) errors.push('Mật khẩu phải chứa ít nhất 1 ký tự đặc biệt (ví dụ: !@#$%^&*).');
  if (/(.)\1{3,}/.test(pw)) errors.push('Mật khẩu không được lặp lại 1 ký tự quá 3 lần liên tiếp.');

  const lower = stripVietnameseDiacritics(pw).toLowerCase();
  const leet = normalizeLeet(lower);
  if (CUSTOMER_WEAK_SUBSTRINGS.some((weak) => lower.includes(weak) || leet.includes(weak))) {
    errors.push('Mật khẩu chứa cụm từ phổ biến, dễ đoán (ví dụ: 123456, password, matkhau...).');
  }

  const emailLocal = String(email || '').split('@')[0].trim().toLowerCase().replace(/[^a-z0-9]/g, '');
  const pwAlnum = lower.replace(/[^a-z0-9]/g, '');
  if (emailLocal.length >= 4 && pwAlnum.includes(emailLocal)) {
    errors.push('Mật khẩu không được chứa tên tài khoản email của bạn.');
  }

  const nameTokens = stripVietnameseDiacritics(fullName).toLowerCase().split(/\s+/).filter((t) => t.length >= 4);
  if (nameTokens.some((tok) => lower.includes(tok) || leet.includes(tok))) {
    errors.push('Mật khẩu không được chứa họ tên của bạn.');
  }

  return { valid: errors.length === 0, errors };
}

function isPasswordReused(candidatePassword, currentHash, passwordHistory = []) {
  const pw = String(candidatePassword || '');
  if (!pw) return false;
  const hashes = [];
  if (currentHash && typeof currentHash === 'string') hashes.push(currentHash);
  if (Array.isArray(passwordHistory)) {
    for (const h of passwordHistory) {
      if (typeof h === 'string' && h && !hashes.includes(h)) hashes.push(h);
    }
  }
  return hashes.some((hash) => {
    try {
      return bcrypt.compareSync(pw, hash);
    } catch {
      return false;
    }
  });
}

// Non-blocking variant for request handlers: bcrypt work runs on libuv's thread pool, not the event loop
async function isPasswordReusedAsync(candidatePassword, currentHash, passwordHistory = []) {
  const pw = String(candidatePassword || '');
  if (!pw) return false;
  const hashes = Array.from(new Set(
    [currentHash, ...(Array.isArray(passwordHistory) ? passwordHistory : [])]
      .filter((h) => typeof h === 'string' && h)
  ));
  const results = await Promise.all(hashes.map((hash) => bcrypt.compare(pw, hash).catch(() => false)));
  return results.some(Boolean);
}

function buildUpdatedPasswordHistory(currentHash, existingHistory = []) {
  const out = [];
  if (currentHash && typeof currentHash === 'string') out.push(currentHash);
  if (Array.isArray(existingHistory)) {
    for (const h of existingHistory) {
      if (typeof h === 'string' && h && !out.includes(h)) out.push(h);
    }
  }
  return out.slice(0, PASSWORD_HISTORY_LIMIT);
}

function getPasswordRotationStatus(user, nowMs = Date.now()) {
  if (!user) {
    return {
      hasTrackedChangeDate: false,
      daysSinceChange: null,
      daysRemaining: PASSWORD_ROTATION_DAYS,
      isExpired: false,
      mustRotate: false,
      needsInitialUpgrade: true
    };
  }

  const changedAt = user.passwordChangedAt ? new Date(user.passwordChangedAt) : null;
  const hasTrackedChangeDate = Boolean(changedAt && !Number.isNaN(changedAt.getTime()));
  const daysSinceChange = hasTrackedChangeDate
    ? Math.floor((nowMs - changedAt.getTime()) / (24 * 60 * 60 * 1000))
    : null;
  const daysRemaining = hasTrackedChangeDate
    ? Math.max(0, PASSWORD_ROTATION_DAYS - daysSinceChange)
    : PASSWORD_ROTATION_DAYS;
  const isExpired = hasTrackedChangeDate && daysSinceChange >= PASSWORD_ROTATION_DAYS;
  const mustRotate = Boolean(user.mustChangePassword) || isExpired;

  return {
    hasTrackedChangeDate,
    passwordChangedAt: hasTrackedChangeDate ? changedAt : null,
    daysSinceChange,
    daysRemaining,
    isExpired,
    mustRotate,
    needsInitialUpgrade: !hasTrackedChangeDate
  };
}

module.exports = {
  ADMIN_MIN_PASSWORD_LENGTH,
  PASSWORD_ROTATION_DAYS,
  PASSWORD_HISTORY_LIMIT,
  validateAdminPasswordStrength,
  CUSTOMER_MIN_PASSWORD_LENGTH,
  CUSTOMER_MAX_PASSWORD_LENGTH,
  CUSTOMER_PASSWORD_RULES_VI,
  validateCustomerPasswordStrength,
  isPasswordReused,
  isPasswordReusedAsync,
  buildUpdatedPasswordHistory,
  getPasswordRotationStatus
};
