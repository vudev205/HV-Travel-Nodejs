const { getClientIp } = require('../middlewares/security');

const RECAPTCHA_VERIFY_URL = 'https://www.google.com/recaptcha/api/siteverify';

function getRecaptchaConfig() {
  const siteKey = String(process.env.RECAPTCHA_SITE_KEY || '').trim();
  const secretKey = String(process.env.RECAPTCHA_SECRET_KEY || '').trim();
  const disabledInTest = process.env.NODE_ENV === 'test' && process.env.FORCE_RECAPTCHA !== 'true';
  const enabled = Boolean(siteKey && secretKey && !disabledInTest);
  return { enabled, siteKey, secretKey };
}

function isRecaptchaEnabled() {
  return getRecaptchaConfig().enabled;
}

function isRecaptchaActiveForRequest(req) {
  const cfg = getRecaptchaConfig();
  if (!cfg.enabled) return false;
  if (process.env.FORCE_RECAPTCHA === 'true') return true;
  const host = String(req?.hostname || (typeof req?.get === 'function' ? req.get('host') : '') || '').toLowerCase();
  const isLocal = host === 'localhost' || host.startsWith('localhost:') || host === '127.0.0.1' || host.startsWith('127.0.0.1:') || host === '::1';
  if (isLocal && process.env.NODE_ENV !== 'production') {
    return false;
  }
  return true;
}

async function verifyRecaptchaResponse(req, tokenOverride = null) {
  const cfg = getRecaptchaConfig();
  if (!cfg.enabled || !isRecaptchaActiveForRequest(req)) {
    return { ok: true, bypassed: true, reason: 'not_applicable' };
  }

  const token = String(
    tokenOverride !== null
      ? tokenOverride
      : (req?.body && req.body['g-recaptcha-response']) || ''
  ).trim();

  if (!token) {
    return {
      ok: false,
      bypassed: false,
      reason: 'missing_token',
      message: 'Vui lòng xác nhận "Tôi không phải người máy" (reCAPTCHA) trước khi tiếp tục.'
    };
  }

  try {
    const body = new URLSearchParams({
      secret: cfg.secretKey,
      response: token
    });
    const remoteIp = getClientIp(req);
    if (remoteIp && remoteIp !== 'unknown' && remoteIp !== '127.0.0.1' && remoteIp !== '::1') {
      body.set('remoteip', remoteIp);
    }

    const resp = await fetch(RECAPTCHA_VERIFY_URL, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: body.toString(),
      signal: AbortSignal.timeout(5000)
    });

    if (!resp.ok) {
      return {
        ok: false,
        bypassed: false,
        reason: `http_${resp.status}`,
        message: 'Không thể xác minh reCAPTCHA lúc này. Vui lòng thử lại.'
      };
    }

    const data = await resp.json();
    if (data && data.success === true) {
      return {
        ok: true,
        bypassed: false,
        hostname: data.hostname || null,
        challengeTs: data.challenge_ts || null
      };
    }

    const codes = Array.isArray(data?.['error-codes']) ? data['error-codes'].join(', ') : 'verification_failed';
    return {
      ok: false,
      bypassed: false,
      reason: codes,
      message: 'Xác minh reCAPTCHA không hợp lệ hoặc đã hết hạn. Vui lòng tích lại ô xác nhận.'
    };
  } catch (err) {
    return {
      ok: false,
      bypassed: false,
      reason: err?.message || 'network_error',
      message: 'Lỗi kết nối máy chủ xác minh reCAPTCHA. Vui lòng thử lại.'
    };
  }
}

module.exports = {
  getRecaptchaConfig,
  isRecaptchaEnabled,
  isRecaptchaActiveForRequest,
  verifyRecaptchaResponse
};
