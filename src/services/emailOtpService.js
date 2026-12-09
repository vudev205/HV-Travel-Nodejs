// Shared e-mail OTP issuing for sign-up verification, mailbox-ownership verification and 2FA recovery.
const { generateOtpCode, hashOtp, sendSignupVerificationOtp } = require('./emailService');

const OTP_TYPE_SIGNUP = 'signup';
const OTP_TYPE_VERIFY = 'email_verify';
const OTP_TYPE_2FA_RESET = 'twofa_reset';
const EMAIL_OTP_TYPES = [OTP_TYPE_SIGNUP, OTP_TYPE_VERIFY, OTP_TYPE_2FA_RESET];

const EMAIL_OTP_TTL_MS = 10 * 60 * 1000;
const OTP_RESEND_COOLDOWN_MS = 60 * 1000;
const OTP_DAILY_CAP_PER_EMAIL = 5;
const OTP_MAX_ATTEMPTS = 5;

const PURPOSE_BY_TYPE = {
  [OTP_TYPE_SIGNUP]: 'signup',
  [OTP_TYPE_VERIFY]: 'verify',
  [OTP_TYPE_2FA_RESET]: 'twofa_reset'
};

let ttlIndexEnsured = false;

/**
 * Issues (or, inside the resend cooldown, re-uses) a 6-digit e-mail OTP.
 * Enforces a 60s resend cooldown and a 5-per-24h cap per mailbox (all OTP kinds combined)
 * to stop SMTP abuse / inbox bombing. Only an HMAC of the code is stored.
 */
async function issueEmailOtp(db, { type, email, canonical, fullName, payload = null, customerId = null, ip = '' }) {
  const coll = db.collection('otp_verifications');
  const now = Date.now();

  const latest = await coll.findOne({ email, type }, { sort: { createdAt: -1 } });
  if (latest && !latest.isUsed && now - new Date(latest.createdAt).getTime() < OTP_RESEND_COOLDOWN_MS) {
    return { ok: true, reused: true };
  }

  const sentToday = await coll.countDocuments({
    email,
    type: { $in: EMAIL_OTP_TYPES },
    createdAt: { $gt: new Date(now - 24 * 60 * 60 * 1000) }
  });
  if (sentToday >= OTP_DAILY_CAP_PER_EMAIL) {
    return { ok: false, message: 'Địa chỉ email này đã yêu cầu quá nhiều mã xác minh trong 24 giờ. Vui lòng thử lại vào ngày mai hoặc liên hệ hotline 1900 1808.' };
  }

  await coll.updateMany({ email, type, isUsed: false }, { $set: { isUsed: true }, $unset: { payload: '' } });

  if (!ttlIndexEnsured) {
    ttlIndexEnsured = true;
    coll.createIndex({ purgeAt: 1 }, { expireAfterSeconds: 0 }).catch(() => {});
  }

  const otp = generateOtpCode();
  const insertRes = await coll.insertOne({
    // MongoDB TTL purges the record (and any pending password hash) 24h after issue
    purgeAt: new Date(now + 24 * 60 * 60 * 1000),
    email,
    canonical,
    type,
    otp: hashOtp(email, otp),
    expiresAt: new Date(now + EMAIL_OTP_TTL_MS),
    isUsed: false,
    attempts: 0,
    fullName: fullName || '',
    payload,
    customerId,
    requestIp: ip,
    createdAt: new Date(now)
  });

  try {
    await sendSignupVerificationOtp({ email, fullName, otp, purpose: PURPOSE_BY_TYPE[type] || 'signup' });
  } catch (mailErr) {
    console.error('[HV-Travel SMTP Error]', mailErr);
    await coll.updateOne({ _id: insertRes.insertedId }, { $set: { isUsed: true }, $unset: { payload: '' } });
    return { ok: false, message: 'Không thể gửi email xác minh lúc này. Vui lòng thử lại sau ít phút.' };
  }
  return { ok: true, reused: false };
}

module.exports = {
  OTP_TYPE_SIGNUP,
  OTP_TYPE_VERIFY,
  OTP_TYPE_2FA_RESET,
  EMAIL_OTP_TTL_MS,
  OTP_RESEND_COOLDOWN_MS,
  OTP_DAILY_CAP_PER_EMAIL,
  OTP_MAX_ATTEMPTS,
  issueEmailOtp
};
