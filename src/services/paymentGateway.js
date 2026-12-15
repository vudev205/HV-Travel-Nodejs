const crypto = require('crypto');
const cache = require('./cache');
const { toNumber } = require('./dataHelpers');
const { writeAuditLog } = require('../middlewares/security');
const { creditCustomerStatsOnPayment, computeBalanceDueDate } = require('./bookingLifecycle');
const { confirmDepartureReservation } = require('./departureService');
const { updateInteractionOnline } = require('./svdRecommender');
const { deliverBookingEmail } = require('./emailService');

// Official VNPAY v2.1.0 & MoMo v2 Sandbox endpoints (OWASP A10 SSRF allowlist)
const ALLOWED_VNPAY_HOSTS = new Set(['sandbox.vnpayment.vn', 'pay.vnpay.vn']);
const ALLOWED_MOMO_HOSTS = new Set(['test-payment.momo.vn', 'payment.momo.vn']);

const DEFAULT_VNPAY_URL = 'https://sandbox.vnpayment.vn/paymentv2/vpcpay.html';
const DEFAULT_MOMO_ENDPOINT = 'https://test-payment.momo.vn/v2/gateway/api/create';

// Official public MoMo Sandbox test credentials from developers.momo.vn (override via env vars for custom partner)
const PUBLIC_MOMO_SANDBOX = {
  partnerCode: 'MOMO',
  accessKey: 'F8BBA842ECF85',
  secretKey: 'K951B6PE1waDMi640xX08PD3vg6EkVlz'
};

function timingSafeHexEqual(a, b) {
  const s1 = String(a || '').toLowerCase();
  const s2 = String(b || '').toLowerCase();
  if (!s1 || s1.length !== s2.length) return false;
  return crypto.timingSafeEqual(Buffer.from(s1), Buffer.from(s2));
}

function getAppBaseUrl(req) {
  const configured = String(process.env.APP_BASE_URL || '').trim().replace(/\/+$/, '');
  if (configured && /^https?:\/\//i.test(configured)) return configured;
  const protoHeader = String(req.get('x-forwarded-proto') || '').split(',')[0].trim();
  const proto = protoHeader || req.protocol || 'http';
  const host = req.get('x-forwarded-host') || req.get('host') || 'localhost:3000';
  return `${proto}://${host}`;
}

function formatVietnamTimestamp(dateObj = new Date()) {
  // VNPAY requires GMT+7 yyyyMMddHHmmss regardless of Vercel UTC server timezone
  const vn = new Date(dateObj.getTime() + 7 * 60 * 60 * 1000);
  const pad = (n) => String(n).padStart(2, '0');
  return [
    vn.getUTCFullYear(),
    pad(vn.getUTCMonth() + 1),
    pad(vn.getUTCDate()),
    pad(vn.getUTCHours()),
    pad(vn.getUTCMinutes()),
    pad(vn.getUTCSeconds())
  ].join('');
}

function isVnpayLiveSandboxConfigured() {
  return Boolean(String(process.env.VNPAY_TMN_CODE || '').trim() && String(process.env.VNPAY_HASH_SECRET || '').trim());
}

function getVnpayConfig() {
  const tmnCode = String(process.env.VNPAY_TMN_CODE || '').trim() || 'HVT_SANDBOX';
  const hashSecret = String(process.env.VNPAY_HASH_SECRET || '').trim() || (process.env.JWT_SECRET || 'hv-travel-vnpay-sandbox-secret');
  const rawUrl = String(process.env.VNPAY_URL || DEFAULT_VNPAY_URL).trim();
  let payUrl = DEFAULT_VNPAY_URL;
  try {
    const u = new URL(rawUrl);
    if (u.protocol === 'https:' && ALLOWED_VNPAY_HOSTS.has(u.hostname.toLowerCase())) {
      payUrl = rawUrl;
    }
  } catch {
    payUrl = DEFAULT_VNPAY_URL;
  }
  return {
    tmnCode,
    hashSecret,
    payUrl,
    isLiveSandbox: isVnpayLiveSandboxConfigured()
  };
}

function sortAndEncodeVnpParams(obj) {
  const sortedKeys = Object.keys(obj)
    .filter((k) => obj[k] !== undefined && obj[k] !== null && String(obj[k]) !== '')
    .sort();
  const pairs = [];
  for (const key of sortedKeys) {
    const encodedKey = encodeURIComponent(key);
    const encodedVal = encodeURIComponent(String(obj[key])).replace(/%20/g, '+');
    pairs.push(`${encodedKey}=${encodedVal}`);
  }
  return pairs.join('&');
}

function signVnpayHmac512(signData, secret) {
  return crypto.createHmac('sha512', secret).update(Buffer.from(signData, 'utf-8')).digest('hex');
}

function buildVnpayPaymentUrl({ txnRef, amountVnd, orderInfo, ipAddr = '127.0.0.1', returnUrl, bankCode = '' }) {
  const cfg = getVnpayConfig();
  const now = new Date();
  const expire = new Date(now.getTime() + 15 * 60 * 1000);
  const cleanIp = String(ipAddr || '127.0.0.1').replace(/^::ffff:/, '').replace(/[^0-9a-fA-F.:]/g, '') || '127.0.0.1';
  const safeOrderInfo = String(orderInfo || `Thanh toan don ${txnRef}`)
    .normalize('NFD').replace(/[\u0300-\u036f]/g, '').replace(/đ/g, 'd').replace(/Đ/g, 'D')
    .replace(/[^a-zA-Z0-9\s-]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 120);

  const params = {
    vnp_Version: '2.1.0',
    vnp_Command: 'pay',
    vnp_TmnCode: cfg.tmnCode,
    vnp_Locale: 'vn',
    vnp_CurrCode: 'VND',
    vnp_TxnRef: String(txnRef),
    vnp_OrderInfo: safeOrderInfo,
    vnp_OrderType: 'other',
    vnp_Amount: Math.round(Number(amountVnd) || 0) * 100,
    vnp_ReturnUrl: returnUrl,
    vnp_IpAddr: cleanIp === '::1' ? '127.0.0.1' : cleanIp,
    vnp_CreateDate: formatVietnamTimestamp(now),
    vnp_ExpireDate: formatVietnamTimestamp(expire)
  };
  if (bankCode) params.vnp_BankCode = bankCode;

  const signData = sortAndEncodeVnpParams(params);
  const secureHash = signVnpayHmac512(signData, cfg.hashSecret);
  const fullUrl = `${cfg.payUrl}?${signData}&vnp_SecureHash=${secureHash}`;

  return {
    payUrl: fullUrl,
    params,
    secureHash,
    isLiveSandbox: cfg.isLiveSandbox
  };
}

function buildSignedVnpayReturnQuery({ txnRef, amountVnd, responseCode = '00', bankCode = 'NCB', transactionNo = '' }) {
  const cfg = getVnpayConfig();
  const params = {
    vnp_Amount: Math.round(Number(amountVnd) || 0) * 100,
    vnp_BankCode: bankCode,
    vnp_CardType: 'ATM',
    vnp_OrderInfo: `Thanh toan don ${txnRef}`,
    vnp_PayDate: formatVietnamTimestamp(new Date()),
    vnp_ResponseCode: String(responseCode),
    vnp_TmnCode: cfg.tmnCode,
    vnp_TransactionNo: transactionNo || String(Date.now()).slice(-8),
    vnp_TransactionStatus: String(responseCode),
    vnp_TxnRef: String(txnRef)
  };
  const signData = sortAndEncodeVnpParams(params);
  const secureHash = signVnpayHmac512(signData, cfg.hashSecret);
  return `${signData}&vnp_SecureHash=${secureHash}`;
}

function verifyVnpayCallback(queryObj = {}) {
  const cfg = getVnpayConfig();
  const receivedHash = String(queryObj.vnp_SecureHash || '');
  const clone = { ...queryObj };
  delete clone.vnp_SecureHash;
  delete clone.vnp_SecureHashType;

  const signData = sortAndEncodeVnpParams(clone);
  const expectedHash = signVnpayHmac512(signData, cfg.hashSecret);
  const validSignature = timingSafeHexEqual(receivedHash, expectedHash);
  const responseCode = String(queryObj.vnp_ResponseCode || '');
  const txStatus = String(queryObj.vnp_TransactionStatus || responseCode);

  return {
    validSignature,
    txnRef: String(queryObj.vnp_TxnRef || ''),
    amountVnd: Math.round((Number(queryObj.vnp_Amount) || 0) / 100),
    responseCode,
    transactionStatus: txStatus,
    gatewayTxNo: String(queryObj.vnp_TransactionNo || ''),
    bankCode: String(queryObj.vnp_BankCode || 'VNPAY'),
    isSuccess: validSignature && responseCode === '00' && txStatus === '00'
  };
}

function getMomoConfig() {
  const partnerCode = String(process.env.MOMO_PARTNER_CODE || '').trim() || PUBLIC_MOMO_SANDBOX.partnerCode;
  const accessKey = String(process.env.MOMO_ACCESS_KEY || '').trim() || PUBLIC_MOMO_SANDBOX.accessKey;
  const secretKey = String(process.env.MOMO_SECRET_KEY || '').trim() || PUBLIC_MOMO_SANDBOX.secretKey;
  const rawEndpoint = String(process.env.MOMO_ENDPOINT || DEFAULT_MOMO_ENDPOINT).trim();
  let endpoint = DEFAULT_MOMO_ENDPOINT;
  try {
    const u = new URL(rawEndpoint);
    if (u.protocol === 'https:' && ALLOWED_MOMO_HOSTS.has(u.hostname.toLowerCase())) {
      endpoint = rawEndpoint;
    }
  } catch {
    endpoint = DEFAULT_MOMO_ENDPOINT;
  }
  return { partnerCode, accessKey, secretKey, endpoint };
}

function signMomoHmac256(rawStr, secretKey) {
  return crypto.createHmac('sha256', secretKey).update(rawStr).digest('hex');
}

async function createMomoSandboxPayment({ orderId, amountVnd, orderInfo, redirectUrl, ipnUrl, extraData = '' }) {
  const cfg = getMomoConfig();
  const safeAmount = Math.round(Number(amountVnd) || 0);
  // MoMo Sandbox accepts 1,000 VND to 50,000,000 VND
  if (safeAmount < 1000 || safeAmount > 50000000) {
    return {
      ok: false,
      message: 'Số tiền vượt hạn mức cổng MoMo Sandbox (1.000₫ – 50.000.000₫).'
    };
  }

  const requestId = `${orderId}-${Date.now().toString().slice(-4)}`;
  const requestType = 'captureWallet';
  const cleanInfo = String(orderInfo || `Thanh toan HV Travel ${orderId}`).slice(0, 140);

  const rawSignature = [
    `accessKey=${cfg.accessKey}`,
    `amount=${safeAmount}`,
    `extraData=${extraData}`,
    `ipnUrl=${ipnUrl}`,
    `orderId=${orderId}`,
    `orderInfo=${cleanInfo}`,
    `partnerCode=${cfg.partnerCode}`,
    `redirectUrl=${redirectUrl}`,
    `requestId=${requestId}`,
    `requestType=${requestType}`
  ].join('&');

  const signature = signMomoHmac256(rawSignature, cfg.secretKey);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 10000);

  try {
    const res = await fetch(cfg.endpoint, {
      method: 'POST',
      signal: controller.signal,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        partnerCode: cfg.partnerCode,
        accessKey: cfg.accessKey,
        requestId,
        amount: String(safeAmount),
        orderId,
        orderInfo: cleanInfo,
        redirectUrl,
        ipnUrl,
        extraData,
        requestType,
        lang: 'vi',
        signature
      })
    });
    const data = await res.json().catch(() => ({}));
    if (res.ok && Number(data.resultCode) === 0 && data.payUrl) {
      return {
        ok: true,
        payUrl: data.payUrl,
        // Raw string to render as an on-site QR (scanned by the MoMo app); falls back to the pay page URL
        qrPayload: data.qrCodeUrl || data.payUrl,
        deeplink: data.deeplink || '',
        orderId,
        requestId,
        resultCode: 0,
        message: data.message || 'Thành công'
      };
    }
    return {
      ok: false,
      resultCode: data.resultCode,
      message: data.message || `MoMo Sandbox trả mã lỗi ${data.resultCode || res.status}`
    };
  } catch (err) {
    return {
      ok: false,
      message: `Không kết nối được MoMo Sandbox (${err.message})`
    };
  } finally {
    clearTimeout(timer);
  }
}

function verifyMomoCallback(params = {}) {
  const cfg = getMomoConfig();
  const receivedSig = String(params.signature || '');
  const rawSignature = [
    `accessKey=${cfg.accessKey}`,
    `amount=${params.amount ?? ''}`,
    `extraData=${params.extraData ?? ''}`,
    `message=${params.message ?? ''}`,
    `orderId=${params.orderId ?? ''}`,
    `orderInfo=${params.orderInfo ?? ''}`,
    `orderType=${params.orderType ?? ''}`,
    `partnerCode=${params.partnerCode ?? ''}`,
    `payType=${params.payType ?? ''}`,
    `requestId=${params.requestId ?? ''}`,
    `responseTime=${params.responseTime ?? ''}`,
    `resultCode=${params.resultCode ?? ''}`,
    `transId=${params.transId ?? ''}`
  ].join('&');

  const expectedSig = signMomoHmac256(rawSignature, cfg.secretKey);
  const validSignature = timingSafeHexEqual(receivedSig, expectedSig);
  const resultCode = Number(params.resultCode);

  return {
    validSignature,
    txnRef: String(params.orderId || ''),
    amountVnd: Math.round(Number(params.amount) || 0),
    resultCode,
    gatewayTxNo: String(params.transId || ''),
    message: String(params.message || ''),
    isSuccess: validSignature && resultCode === 0
  };
}

/**
 * Shared atomic, idempotent settlement used by VNPAY Return/IPN, MoMo Return/IPN, and Sandbox Gateway.
 * Enforces OWASP A04 amount verification and prevents duplicate payment ledger entries.
 */
async function settleGatewayTransaction(db, {
  txnRef,
  provider,
  amountVnd,
  gatewayTxNo = '',
  bankCode = '',
  isSuccess = false,
  failureReason = '',
  actorIp = '',
  baseUrl = ''
}) {
  if (!txnRef) return { status: 'NOT_FOUND', booking: null };

  const booking = await db.collection('Bookings').findOne({
    'paymentTransactions.transactionId': txnRef
  });
  if (!booking) return { status: 'NOT_FOUND', booking: null };

  const txList = Array.isArray(booking.paymentTransactions) ? booking.paymentTransactions : [];
  const tx = txList.find((t) => t.transactionId === txnRef);
  if (!tx) return { status: 'NOT_FOUND', booking };

  const expectedAmount = Math.round(toNumber(tx.amount, booking.totalAmount));
  if (Math.round(Number(amountVnd) || 0) !== expectedAmount) {
    await writeAuditLog({
      action: 'PAYMENT_AMOUNT_TAMPERED',
      category: 'Payment',
      severity: 'Warning',
      actor: booking.contactInfo?.email || 'guest',
      ip: actorIp,
      details: `${provider} ${txnRef}: expected=${expectedAmount}, received=${amountVnd}`,
      success: false
    });
    return { status: 'AMOUNT_MISMATCH', booking };
  }

  // Idempotency: if IPN already confirmed this transaction, return cleanly without double-posting
  if (tx.status === 'Success') {
    return { status: 'ALREADY_CONFIRMED', booking };
  }

  const now = new Date();
  if (!isSuccess) {
    await db.collection('Bookings').updateOne(
      { _id: booking._id, 'paymentTransactions.transactionId': txnRef },
      {
        $set: {
          'paymentTransactions.$.status': 'Failed',
          'paymentTransactions.$.gatewayTxNo': gatewayTxNo,
          'paymentTransactions.$.processedAt': now,
          updatedAt: now
        },
        $push: {
          events: {
            type: 'PaymentFailed',
            title: `Giao dịch ${provider} chưa hoàn tất`,
            description: failureReason || `Mã tham chiếu ${txnRef}`,
            occurredAt: now,
            actor: booking.contactInfo?.email || 'customer',
            visibleToCustomer: true
          }
        }
      }
    );

    await writeAuditLog({
      action: 'PAYMENT_GATEWAY_FAILED',
      category: 'Payment',
      severity: 'Warning',
      actor: booking.contactInfo?.email || 'guest',
      ip: actorIp,
      details: `${booking.bookingCode} ${provider} ${txnRef}: ${failureReason || 'Cancelled/Failed'}`,
      success: false
    });
    return { status: 'FAILED', booking };
  }

  const paymentPlan = ['Deposit30', 'Balance', 'Full100'].includes(tx.paymentPlan) ? tx.paymentPlan : 'Full100';
  const totalAmount = toNumber(booking.totalAmount, expectedAmount);
  const prevPaid = toNumber(booking.paidAmount, 0);
  const newPaid = Math.min(totalAmount, prevPaid + expectedAmount);
  const balanceDue = Math.max(0, totalAmount - newPaid);
  const nextPaymentStatus = balanceDue <= 0 ? 'Full' : 'Partial';
  const planLabel = paymentPlan === 'Balance'
    ? 'Thanh toán phần còn lại (70%)'
    : (paymentPlan === 'Deposit30' ? 'Đặt cọc giữ chỗ 30%' : 'Thanh toán toàn bộ 100%');
  const balanceDueDate = balanceDue > 0
    ? (booking.balanceDueDate || computeBalanceDueDate(booking.tourSnapshot?.startDate, now))
    : null;

  await db.collection('Bookings').updateOne(
    { _id: booking._id, 'paymentTransactions.transactionId': txnRef },
    {
      $set: {
        status: 'Confirmed',
        paymentStatus: nextPaymentStatus,
        paymentPlan: balanceDue <= 0 ? 'Full100' : paymentPlan,
        paidAmount: newPaid,
        balanceDue,
        balanceDueDate,
        holdExpiresAt: null,
        confirmedAt: booking.confirmedAt || now,
        'paymentTransactions.$.status': 'Success',
        'paymentTransactions.$.gatewayTxNo': gatewayTxNo || txnRef,
        'paymentTransactions.$.bankCode': bankCode || provider,
        'paymentTransactions.$.processedAt': now,
        updatedAt: now
      },
      $push: {
        events: {
          type: 'PaymentConfirmed',
          title: `${planLabel} qua ${provider} thành công`,
          description: `Mã giao dịch cổng: ${gatewayTxNo || txnRef}`,
          occurredAt: now,
          actor: booking.contactInfo?.email || 'customer',
          visibleToCustomer: true
        }
      }
    }
  );

  await db.collection('Payments').updateOne(
    { transactionId: txnRef },
    {
      $set: {
        bookingId: String(booking._id),
        amount: expectedAmount,
        paymentPlan,
        paymentMethod: provider,
        gatewayTxNo: gatewayTxNo || txnRef,
        bankCode: bankCode || provider,
        paymentDate: now,
        status: 'Success'
      }
    },
    { upsert: true }
  );

  // Lock in seat reservation permanently (no longer expires after 24h hold)
  await confirmDepartureReservation(db, booking).catch(() => {});

  // Credit customer lifetimeSpend, tripCount, loyaltyPoints & tier automatically
  await creditCustomerStatsOnPayment(db, booking, expectedAmount).catch(() => {});

  // Update SVD latent preference (paid booking = 4.8 strong positive signal) & auto-retrain on threshold
  await updateInteractionOnline({
    userKey: booking.customerId || booking.contactInfo?.email,
    tourId: booking.tourId,
    score: 4.8
  }).catch(() => null);

  cache.invalidatePrefix('admin:');
  await writeAuditLog({
    action: 'PAYMENT_GATEWAY_CONFIRMED',
    category: 'Payment',
    actor: booking.contactInfo?.email || 'guest',
    ip: actorIp,
    details: `${booking.bookingCode} via ${provider} (${paymentPlan}, ${expectedAmount} VND, ref=${gatewayTxNo || txnRef})`
  });

  const updated = await db.collection('Bookings').findOne({ _id: booking._id });
  const mailRes = await deliverBookingEmail(db, {
    booking: updated || booking,
    stage: 'paid',
    baseUrl
  });
  if (mailRes.status === 'sent' || mailRes.status === 'failed') {
    await writeAuditLog({
      action: mailRes.status === 'sent' ? 'BOOKING_EMAIL_SENT' : 'BOOKING_EMAIL_FAILED',
      category: 'Booking',
      severity: mailRes.status === 'failed' ? 'Warning' : 'Info',
      actor: booking.contactInfo?.email || 'guest',
      ip: actorIp,
      details: `${booking.bookingCode} stage=paid to=${mailRes.to}${mailRes.error ? ` err=${mailRes.error}` : ''}`,
      success: mailRes.status === 'sent'
    });
  }
  const latest = await db.collection('Bookings').findOne({ _id: booking._id });
  return { status: 'CONFIRMED', booking: latest || updated || booking, emailDelivery: mailRes };
}

module.exports = {
  getAppBaseUrl,
  isVnpayLiveSandboxConfigured,
  getVnpayConfig,
  buildVnpayPaymentUrl,
  buildSignedVnpayReturnQuery,
  verifyVnpayCallback,
  getMomoConfig,
  createMomoSandboxPayment,
  verifyMomoCallback,
  settleGatewayTransaction
};
