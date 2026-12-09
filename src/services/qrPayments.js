/**
 * QR payment rails (sandbox): ZaloPay v2, MoMo v2 status query, and NAPAS VietQR (EMVCo) bank-transfer QR.
 *
 * Security properties shared by every rail:
 *  - Outbound calls only to an allow-list of official gateway hosts (OWASP A10 SSRF).
 *  - Every request is HMAC-signed; every callback / redirect is HMAC-verified in constant time.
 *  - A paid status is never trusted from the browser: the server re-queries the gateway (server-to-server)
 *    and settleGatewayTransaction() re-checks the amount against the booking before confirming (OWASP A04/A08).
 */
const crypto = require('crypto');
const { getMomoConfig } = require('./paymentGateway');

// ---------------------------------------------------------------------------
// ZaloPay v2 (sandbox). Public test merchant from docs.zalopay.vn; override with env for a real merchant.
// ---------------------------------------------------------------------------
const ALLOWED_ZALOPAY_HOSTS = new Set(['sb-openapi.zalopay.vn', 'openapi.zalopay.vn']);
// Sandbox merchant 2554 returns a hosted web checkout (qcgateway.zalopay.vn) payable with sandbox test cards,
// so the flow can be demoed without the ZaloPay sandbox mobile app. (Merchant 553 returns a native EMVCo QR only.)
const PUBLIC_ZALOPAY_SANDBOX = {
  appId: '2554',
  key1: 'sdngKKJmqEMzvh5QQcdD2A9XBSKUNaYn',
  key2: 'trMrHtvjo6myautxDUiAcYsVtaeQ8nhf'
};
const ALLOWED_CHECKOUT_HOSTS = new Set([
  'qcgateway.zalopay.vn', 'sbgateway.zalopay.vn', 'gateway.zalopay.vn',
  'test-payment.momo.vn', 'payment.momo.vn'
]);

/** Only https URLs on official gateway hosts may be used as checkout links (defence against tampered responses). */
function isTrustedCheckoutUrl(raw) {
  try {
    const u = new URL(String(raw || ''));
    return u.protocol === 'https:' && ALLOWED_CHECKOUT_HOSTS.has(u.hostname.toLowerCase());
  } catch {
    return false;
  }
}
const DEFAULT_ZALOPAY_BASE = 'https://sb-openapi.zalopay.vn/v2';

function hmacHex(key, data, algo = 'sha256') {
  return crypto.createHmac(algo, key).update(String(data)).digest('hex');
}

function safeHexEqual(a, b) {
  const x = String(a || '').toLowerCase();
  const y = String(b || '').toLowerCase();
  return x.length > 0 && x.length === y.length && crypto.timingSafeEqual(Buffer.from(x), Buffer.from(y));
}

function getZalopayConfig() {
  const appId = String(process.env.ZALOPAY_APP_ID || '').trim() || PUBLIC_ZALOPAY_SANDBOX.appId;
  const key1 = String(process.env.ZALOPAY_KEY1 || '').trim() || PUBLIC_ZALOPAY_SANDBOX.key1;
  const key2 = String(process.env.ZALOPAY_KEY2 || '').trim() || PUBLIC_ZALOPAY_SANDBOX.key2;
  let base = DEFAULT_ZALOPAY_BASE;
  try {
    const u = new URL(String(process.env.ZALOPAY_ENDPOINT || DEFAULT_ZALOPAY_BASE));
    if (u.protocol === 'https:' && ALLOWED_ZALOPAY_HOSTS.has(u.hostname.toLowerCase())) base = u.toString().replace(/\/+$/, '');
  } catch {
    base = DEFAULT_ZALOPAY_BASE;
  }
  return { appId, key1, key2, base };
}

// ZaloPay requires app_trans_id = yyMMdd (Vietnam time) + "_" + merchant reference
function vnDatePrefix(date = new Date()) {
  const vn = new Date(date.getTime() + 7 * 60 * 60 * 1000);
  const pad = (n) => String(n).padStart(2, '0');
  return `${String(vn.getUTCFullYear()).slice(2)}${pad(vn.getUTCMonth() + 1)}${pad(vn.getUTCDate())}`;
}

function zalopayAppTransId(txRef) {
  return `${vnDatePrefix()}_${txRef}`.slice(0, 40);
}

function txRefFromAppTransId(appTransId) {
  const s = String(appTransId || '');
  const i = s.indexOf('_');
  return i > 0 ? s.slice(i + 1) : s;
}

async function postForm(url, fields, timeoutMs = 10000) {
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams(fields).toString(),
    signal: AbortSignal.timeout(timeoutMs)
  });
  return res.json().catch(() => ({}));
}

async function createZalopayOrder({ txRef, amountVnd, description, redirectUrl, callbackUrl, appUser = 'hvtravel_guest' }) {
  const cfg = getZalopayConfig();
  const amount = Math.round(Number(amountVnd) || 0);
  if (amount < 1000 || amount > 50000000) {
    return { ok: false, message: 'Số tiền vượt hạn mức ZaloPay Sandbox (1.000₫ – 50.000.000₫).' };
  }
  const appTransId = zalopayAppTransId(txRef);
  const appTime = Date.now();
  const embedData = JSON.stringify({ redirecturl: redirectUrl, preferred_payment_method: [] });
  const item = '[]';
  const order = {
    app_id: cfg.appId,
    app_user: String(appUser).slice(0, 50),
    app_trans_id: appTransId,
    app_time: String(appTime),
    amount: String(amount),
    item,
    embed_data: embedData,
    description: String(description || `HV Travel - Thanh toan don ${txRef}`).slice(0, 256),
    bank_code: '',
    callback_url: callbackUrl
  };
  order.mac = hmacHex(cfg.key1, [order.app_id, order.app_trans_id, order.app_user, order.amount, order.app_time, order.embed_data, order.item].join('|'));
  try {
    const data = await postForm(`${cfg.base}/create`, order);
    if (Number(data.return_code) === 1 && data.order_url) {
      return {
        ok: true,
        appTransId,
        payUrl: isTrustedCheckoutUrl(data.order_url) ? data.order_url : '',
        qrPayload: data.qr_code || data.order_url,
        zpTransToken: data.zp_trans_token || '',
        message: data.return_message || 'Thành công'
      };
    }
    return { ok: false, message: data.sub_return_message || data.return_message || 'ZaloPay Sandbox từ chối tạo đơn.' };
  } catch (err) {
    return { ok: false, message: `Không kết nối được ZaloPay Sandbox (${err.message})` };
  }
}

/** Server-to-server status query. status: 'paid' | 'pending' | 'failed' */
async function queryZalopayOrder(appTransId) {
  const cfg = getZalopayConfig();
  const mac = hmacHex(cfg.key1, `${cfg.appId}|${appTransId}|${cfg.key1}`);
  try {
    const data = await postForm(`${cfg.base}/query`, { app_id: cfg.appId, app_trans_id: appTransId, mac });
    const code = Number(data.return_code);
    return {
      status: code === 1 ? 'paid' : (code === 3 ? 'pending' : 'failed'),
      amountVnd: Math.round(Number(data.amount) || 0),
      gatewayTxNo: String(data.zp_trans_id || ''),
      message: data.sub_return_message || data.return_message || ''
    };
  } catch (err) {
    return { status: 'pending', message: `Tạm thời không tra cứu được ZaloPay (${err.message})` };
  }
}

/** Callback (IPN) body: { data: '<json string>', mac, type }. mac = HMAC-SHA256(key2, data). */
function verifyZalopayCallback(body = {}) {
  const cfg = getZalopayConfig();
  const dataStr = String(body.data || '');
  const validSignature = safeHexEqual(body.mac, hmacHex(cfg.key2, dataStr));
  let data = {};
  try {
    data = JSON.parse(dataStr);
  } catch {
    data = {};
  }
  return {
    validSignature,
    txnRef: txRefFromAppTransId(data.app_trans_id),
    appTransId: String(data.app_trans_id || ''),
    amountVnd: Math.round(Number(data.amount) || 0),
    gatewayTxNo: String(data.zp_trans_id || '')
  };
}

/** Browser redirect query: checksum = HMAC-SHA256(key2, appid|apptransid|pmcid|bankcode|amount|discountamount|status). */
function verifyZalopayRedirect(q = {}) {
  const cfg = getZalopayConfig();
  const raw = [q.appid, q.apptransid, q.pmcid, q.bankcode, q.amount, q.discountamount, q.status].map((v) => String(v ?? '')).join('|');
  return {
    validSignature: safeHexEqual(q.checksum, hmacHex(cfg.key2, raw)),
    appTransId: String(q.apptransid || ''),
    txnRef: txRefFromAppTransId(q.apptransid),
    status: String(q.status || '')
  };
}

// ---------------------------------------------------------------------------
// MoMo v2 status query (server-to-server confirmation for the QR flow)
// ---------------------------------------------------------------------------
async function queryMomoOrder(orderId) {
  const cfg = getMomoConfig();
  const requestId = `${orderId}-q${Date.now().toString().slice(-5)}`;
  const signature = hmacHex(cfg.secretKey, `accessKey=${cfg.accessKey}&orderId=${orderId}&partnerCode=${cfg.partnerCode}&requestId=${requestId}`);
  const endpoint = cfg.endpoint.replace(/\/create$/, '/query');
  try {
    const res = await fetch(endpoint, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ partnerCode: cfg.partnerCode, requestId, orderId, lang: 'vi', signature }),
      signal: AbortSignal.timeout(10000)
    });
    const data = await res.json().catch(() => ({}));
    const code = Number(data.resultCode);
    // 0 = success; 1000 = initiated, awaiting user; 7000/7002 = processing
    const pendingCodes = new Set([1000, 7000, 7002, 9000]);
    return {
      status: code === 0 ? 'paid' : (pendingCodes.has(code) ? 'pending' : 'failed'),
      amountVnd: Math.round(Number(data.amount) || 0),
      gatewayTxNo: String(data.transId || ''),
      message: data.message || ''
    };
  } catch (err) {
    return { status: 'pending', message: `Tạm thời không tra cứu được MoMo (${err.message})` };
  }
}

// ---------------------------------------------------------------------------
// VietQR (NAPAS 247 / EMVCo merchant-presented QR) — scanned by every Vietnamese banking app
// ---------------------------------------------------------------------------
function tlv(id, value) {
  const v = String(value);
  return `${id}${String(v.length).padStart(2, '0')}${v}`;
}

function crc16ccitt(str) {
  let crc = 0xffff;
  for (const byte of Buffer.from(str, 'utf8')) {
    crc ^= byte << 8;
    for (let i = 0; i < 8; i++) crc = crc & 0x8000 ? ((crc << 1) ^ 0x1021) & 0xffff : (crc << 1) & 0xffff;
  }
  return crc.toString(16).toUpperCase().padStart(4, '0');
}

function getVietQrConfig() {
  return {
    bankBin: String(process.env.VIETQR_BANK_BIN || '970436').trim(), // 970436 = Vietcombank
    bankName: String(process.env.VIETQR_BANK_NAME || 'Vietcombank').trim(),
    accountNo: String(process.env.VIETQR_ACCOUNT_NO || '0071001234567').trim(),
    accountName: String(process.env.VIETQR_ACCOUNT_NAME || 'CONG TY TNHH LU HANH HV TRAVEL').trim()
  };
}

/** Builds a dynamic VietQR payload with fixed amount and transfer note (so the bank app cannot alter them silently). */
function buildVietQrPayload({ amountVnd, note }) {
  const cfg = getVietQrConfig();
  const safeNote = String(note || '').normalize('NFD').replace(/[̀-ͯ]/g, '').replace(/[^A-Za-z0-9 -]/g, '').slice(0, 50);
  const beneficiary = tlv('00', cfg.bankBin) + tlv('01', cfg.accountNo);
  const merchantInfo = tlv('00', 'A000000727') + tlv('01', beneficiary) + tlv('02', 'QRIBFTTA');
  let payload = tlv('00', '01')
    + tlv('01', '12') // 12 = dynamic QR (single use, fixed amount)
    + tlv('38', merchantInfo)
    + tlv('53', '704') // VND
    + tlv('54', String(Math.round(Number(amountVnd) || 0)))
    + tlv('58', 'VN')
    + tlv('62', tlv('08', safeNote));
  payload += '6304';
  return { payload: payload + crc16ccitt(payload), ...cfg, note: safeNote };
}

module.exports = {
  getZalopayConfig,
  isTrustedCheckoutUrl,
  zalopayAppTransId,
  txRefFromAppTransId,
  createZalopayOrder,
  queryZalopayOrder,
  verifyZalopayCallback,
  verifyZalopayRedirect,
  queryMomoOrder,
  buildVietQrPayload,
  crc16ccitt,
  hmacHex
};
