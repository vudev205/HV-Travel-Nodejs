const crypto = require('crypto');
const nodemailer = require('nodemailer');
const QRCode = require('qrcode');
const { getSecret } = require('./secrets');
const { signEticketPayload } = require('./eticketService');

function getSmtpConfig() {
  const user = (process.env.EMAIL_USER || process.env.SMTP_USER || '').trim();
  const pass = (process.env.EMAIL_PASSWORD || process.env.SMTP_PASS || '').trim();
  const host = (process.env.SMTP_HOST || '').trim();
  const port = parseInt(process.env.SMTP_PORT, 10) || 587;
  const fromName = (process.env.EMAIL_FROM_NAME || 'HV Travel').trim();
  return { user, pass, host, port, fromName };
}

function isSmtpConfigured() {
  // Kill switch for automated tests / staging: behave exactly as if SMTP were not configured
  if (process.env.HV_DISABLE_EMAIL === 'true') return false;
  const cfg = getSmtpConfig();
  return Boolean(cfg.user && cfg.pass);
}

function createTransporter() {
  const cfg = getSmtpConfig();
  if (!cfg.user || !cfg.pass) {
    throw new Error('SMTP credentials (EMAIL_USER / EMAIL_PASSWORD) are not configured.');
  }

  if (cfg.host) {
    return nodemailer.createTransport({
      host: cfg.host,
      port: cfg.port,
      secure: cfg.port === 465,
      connectionTimeout: 5000,
      greetingTimeout: 5000,
      socketTimeout: 10000,
      auth: { user: cfg.user, pass: cfg.pass }
    });
  }

  // Default Gmail SMTP matching HV-Travel API (uses Gmail App Password)
  return nodemailer.createTransport({
    service: 'gmail',
    connectionTimeout: 5000,
    greetingTimeout: 5000,
    socketTimeout: 10000,
    auth: {
      user: cfg.user,
      pass: cfg.pass
    }
  });
}

function generateOtpCode() {
  return String(crypto.randomInt(100000, 1000000));
}

function hashOtp(email, otp) {
  return crypto
    .createHmac('sha256', getSecret('otp'))
    .update(`${String(email).trim().toLowerCase()}:${String(otp).trim()}`)
    .digest('hex');
}

function verifyOtpHash(email, otp, storedHash) {
  if (!storedHash || !otp) return false;
  const computed = hashOtp(email, otp);
  const a = Buffer.from(computed);
  const b = Buffer.from(String(storedHash));
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

const OTP_EMAIL_COPY = {
  reset: {
    banner: 'Xác thực bảo mật &amp; Đặt lại mật khẩu tài khoản',
    intro: 'Hệ thống HV Travel nhận được yêu cầu đặt lại mật khẩu cho tài khoản của bạn. Vui lòng nhập mã xác thực OTP gồm 6 chữ số bên dưới:',
    label: 'Mã OTP đặt lại mật khẩu',
    ttl: '5 phút',
    ignore: 'Nếu bạn không yêu cầu đặt lại mật khẩu, hãy bỏ qua email này.'
  },
  signup: {
    banner: 'Xác minh địa chỉ email tài khoản mới',
    intro: 'Cảm ơn bạn đã đăng ký tài khoản HV Travel. Để hoàn tất đăng ký và bảo vệ các đơn đặt tour gắn với email này, vui lòng nhập mã xác minh gồm 6 chữ số bên dưới:',
    label: 'Mã xác minh email',
    ttl: '10 phút',
    ignore: 'Nếu bạn không đăng ký tài khoản HV Travel, hãy bỏ qua email này — tài khoản sẽ không được tạo.'
  },
  twofa_reset: {
    banner: 'Khôi phục truy cập: tắt xác thực 2 lớp (2FA)',
    intro: 'Bạn vừa đăng nhập đúng mật khẩu và yêu cầu tắt xác thực 2 lớp vì không còn dùng được ứng dụng xác thực. Nhập mã dưới đây để tắt 2FA và đăng nhập:',
    label: 'Mã tắt 2FA',
    ttl: '10 phút',
    ignore: 'Nếu bạn KHÔNG thực hiện yêu cầu này, mật khẩu của bạn có thể đã bị lộ: hãy đổi mật khẩu ngay và KHÔNG chia sẻ mã cho bất kỳ ai.'
  },
  verify: {
    banner: 'Xác minh quyền sở hữu địa chỉ email',
    intro: 'Bạn vừa yêu cầu xác minh email cho tài khoản HV Travel. Sau khi xác minh, các đơn đặt tour dùng email này sẽ hiển thị trong cổng thành viên. Mã xác minh gồm 6 chữ số:',
    label: 'Mã xác minh email',
    ttl: '10 phút',
    ignore: 'Nếu bạn không thực hiện yêu cầu này, hãy bỏ qua email và đổi mật khẩu tài khoản.'
  }
};

function buildResetPasswordHtml({ fullName, otp, purpose = 'reset' }) {
  const copy = OTP_EMAIL_COPY[purpose] || OTP_EMAIL_COPY.reset;
  const safeName = String(fullName || 'Quý khách').replace(/[<>&"']/g, '');
  return `<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
</head>
<body style="margin:0;padding:0;background:#F5F7FA;font-family:Inter,-apple-system,BlinkMacSystemFont,'Segoe UI',Arial,sans-serif;color:#0A2540;">
  <div style="max-width:520px;margin:32px auto;background:#FFFFFF;border:1px solid #E3E8EE;border-radius:8px;overflow:hidden;">
    <div style="background:#0A2540;padding:24px 28px;color:#FFFFFF;">
      <div style="font-size:20px;font-weight:800;letter-spacing:-0.02em;">HV<span style="color:#38BDF8;">Travel</span></div>
      <div style="margin-top:4px;font-size:12px;color:#CBD5E1;">${copy.banner}</div>
    </div>
    <div style="padding:28px;">
      <p style="margin:0 0 12px;font-size:14px;line-height:1.6;">Xin chào <strong>${safeName}</strong>,</p>
      <p style="margin:0 0 20px;font-size:14px;line-height:1.6;color:#425466;">
        ${copy.intro}
      </p>
      <div style="background:#F8F9FB;border:1px solid #E3E8EE;border-radius:6px;padding:20px;text-align:center;margin:0 0 20px;">
        <div style="font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:1.2px;color:#697386;margin-bottom:8px;">${copy.label}</div>
        <div style="font-size:34px;font-weight:800;letter-spacing:10px;color:#0052CC;font-family:'Courier New',monospace;">${otp}</div>
      </div>
      <div style="background:#FFF8EB;border:1px solid #FDE68A;border-radius:6px;padding:12px 14px;font-size:12.5px;line-height:1.5;color:#92400E;">
        <strong>Lưu ý bảo mật:</strong> Mã có hiệu lực trong <strong>${copy.ttl}</strong> và tối đa 5 lần nhập sai. Tuyệt đối không chia sẻ mã này cho bất kỳ ai. ${copy.ignore}
      </div>
    </div>
    <div style="border-top:1px solid #E3E8EE;background:#F8F9FB;padding:16px 28px;font-size:11.5px;color:#697386;text-align:center;">
      Email tự động từ hệ thống HV Travel · Hotline hỗ trợ 24/7: 1900 1808
    </div>
  </div>
</body>
</html>`;
}

async function sendPasswordResetOtp({ email, fullName, otp }) {
  const cfg = getSmtpConfig();
  const transporter = createTransporter();
  const info = await transporter.sendMail({
    from: { name: cfg.fromName, address: cfg.user },
    to: email,
    subject: '[HV Travel] Mã OTP đặt lại mật khẩu tài khoản',
    text: `Mã OTP đặt lại mật khẩu HV Travel của bạn là: ${otp}. Mã có hiệu lực trong 5 phút.`,
    html: buildResetPasswordHtml({ fullName, otp })
  });
  return { success: true, messageId: info.messageId };
}

async function sendSignupVerificationOtp({ email, fullName, otp, purpose = 'signup' }) {
  const cfg = getSmtpConfig();
  const transporter = createTransporter();
  const info = await transporter.sendMail({
    from: { name: cfg.fromName, address: cfg.user },
    to: email,
    subject: {
      verify: '[HV Travel] Mã xác minh địa chỉ email tài khoản',
      twofa_reset: '[HV Travel] Mã tắt xác thực 2 lớp (2FA)'
    }[purpose] || '[HV Travel] Mã xác minh email đăng ký tài khoản',
    text: `Mã xác minh HV Travel của bạn là: ${otp}. Mã có hiệu lực trong 10 phút. Không chia sẻ mã này cho bất kỳ ai.`,
    html: buildResetPasswordHtml({ fullName, otp, purpose: OTP_EMAIL_COPY[purpose] ? purpose : 'signup' })
  });
  return { success: true, messageId: info.messageId };
}

// Sent instead of a sign-up OTP when the address already has an account, so the sign-up form never
// reveals which e-mails are registered (the visitor always sees the same "check your inbox" page)
async function sendExistingAccountNotice({ email, baseUrl = '' }) {
  const cfg = getSmtpConfig();
  const transporter = createTransporter();
  const safeBase = /^https?:\/\/[a-z0-9.:-]+$/i.test(baseUrl) ? baseUrl : '';
  const loginUrl = `${safeBase}/auth/login`;
  const resetUrl = `${safeBase}/auth/forgot-password`;
  const html = `<!DOCTYPE html><html lang="vi"><body style="margin:0;padding:0;background:#F5F7FA;font-family:Inter,Arial,sans-serif;color:#0A2540;">
  <div style="max-width:520px;margin:32px auto;background:#FFFFFF;border:1px solid #E3E8EE;border-radius:8px;overflow:hidden;">
    <div style="background:#0A2540;padding:24px 28px;color:#FFFFFF;">
      <div style="font-size:20px;font-weight:800;">HV<span style="color:#38BDF8;">Travel</span></div>
      <div style="margin-top:4px;font-size:12px;color:#CBD5E1;">Thông báo về yêu cầu đăng ký</div>
    </div>
    <div style="padding:28px;font-size:14px;line-height:1.6;">
      <p style="margin:0 0 12px;">Xin chào,</p>
      <p style="margin:0 0 16px;color:#425466;">Ai đó (có thể là bạn) vừa yêu cầu đăng ký tài khoản HV Travel bằng địa chỉ email này. Email này <strong>đã có tài khoản</strong>, nên không có tài khoản mới nào được tạo.</p>
      <p style="margin:0 0 8px;">• Đăng nhập: <a href="${loginUrl}" style="color:#0052CC;">${loginUrl}</a></p>
      <p style="margin:0 0 16px;">• Quên mật khẩu: <a href="${resetUrl}" style="color:#0052CC;">${resetUrl}</a></p>
      <p style="margin:0;font-size:12.5px;color:#92400E;">Nếu bạn không thực hiện yêu cầu này, bạn có thể bỏ qua email.</p>
    </div>
  </div></body></html>`;
  const info = await transporter.sendMail({
    from: { name: cfg.fromName, address: cfg.user },
    to: email,
    subject: '[HV Travel] Email của bạn đã có tài khoản',
    text: `Email này đã có tài khoản HV Travel. Đăng nhập: ${loginUrl} — Quên mật khẩu: ${resetUrl}. Nếu không phải bạn yêu cầu, hãy bỏ qua email này.`,
    html
  });
  return { success: true, messageId: info.messageId };
}

const ACCOUNT_SECURITY_EVENTS = {
  twofa_enabled: {
    subject: '[HV Travel] Đã bật xác thực 2 lớp (2FA)',
    body: 'Xác thực 2 lớp đã được <strong>BẬT</strong> cho tài khoản của bạn. Từ nay mỗi lần đăng nhập sẽ cần thêm mã 6 số từ ứng dụng xác thực.'
  },
  twofa_disabled: {
    subject: '[HV Travel] Đã tắt xác thực 2 lớp (2FA)',
    body: 'Xác thực 2 lớp đã được <strong>TẮT</strong> cho tài khoản của bạn.'
  },
  twofa_reset_via_email: {
    subject: '[HV Travel] 2FA đã bị tắt qua khôi phục email',
    body: 'Xác thực 2 lớp đã bị <strong>TẮT</strong> thông qua quy trình khôi phục bằng email (mất thiết bị xác thực).'
  },
  new_device_login: {
    subject: '[HV Travel] Đăng nhập từ thiết bị mới',
    body: 'Tài khoản của bạn vừa được <strong>đăng nhập từ một thiết bị / mạng mới</strong> mà chúng tôi chưa thấy trong 90 ngày qua.'
  },
  account_deletion_requested: {
    subject: '[HV Travel] Đã nhận yêu cầu xóa tài khoản',
    body: 'Chúng tôi đã nhận yêu cầu <strong>xóa tài khoản và dữ liệu cá nhân</strong>. Tài khoản sẽ được xử lý sau 30 ngày; bạn có thể hủy yêu cầu bất kỳ lúc nào trong thời gian này.'
  },
  recovery_codes_regenerated: {
    subject: '[HV Travel] Đã tạo lại mã dự phòng 2FA',
    body: 'Bộ mã dự phòng 2FA mới vừa được tạo; toàn bộ mã cũ đã <strong>hết hiệu lực</strong>.'
  }
};

// Out-of-band notice for every second-factor change, so an account takeover cannot silently strip 2FA
async function sendAccountSecurityNotice({ email, fullName, event, ip = '', extra = '' }) {
  const ev = ACCOUNT_SECURITY_EVENTS[event];
  if (!ev) return { success: false, reason: 'unknown_event' };
  const cfg = getSmtpConfig();
  const transporter = createTransporter();
  const safeName = String(fullName || 'Quý khách').replace(/[<>&"']/g, '');
  const safeIp = String(ip || '').replace(/[^0-9a-fA-F:.]/g, '');
  const when = new Date().toLocaleString('vi-VN', { timeZone: 'Asia/Ho_Chi_Minh' });
  const html = `<!DOCTYPE html><html lang="vi"><body style="margin:0;padding:0;background:#F5F7FA;font-family:Inter,Arial,sans-serif;color:#0A2540;">
  <div style="max-width:520px;margin:32px auto;background:#FFFFFF;border:1px solid #E3E8EE;border-radius:8px;overflow:hidden;">
    <div style="background:#0A2540;padding:24px 28px;color:#FFFFFF;">
      <div style="font-size:20px;font-weight:800;">HV<span style="color:#38BDF8;">Travel</span></div>
      <div style="margin-top:4px;font-size:12px;color:#CBD5E1;">Thông báo bảo mật tài khoản</div>
    </div>
    <div style="padding:28px;font-size:14px;line-height:1.6;">
      <p style="margin:0 0 12px;">Xin chào <strong>${safeName}</strong>,</p>
      <p style="margin:0 0 12px;color:#425466;">${ev.body}</p>
      <p style="margin:0 0 16px;font-size:12.5px;color:#697386;">Thời điểm: ${when}${safeIp ? ` · Địa chỉ IP: ${safeIp}` : ''}${extra ? ` · ${String(extra).replace(/[<>&"']/g, '')}` : ''}</p>
      <div style="background:#FFF8EB;border:1px solid #FDE68A;border-radius:6px;padding:12px 14px;font-size:12.5px;color:#92400E;">
        Nếu đây <strong>không phải</strong> bạn, hãy đổi mật khẩu ngay (Quên mật khẩu) và liên hệ Hotline 1900 1808.
      </div>
    </div>
  </div></body></html>`;
  const info = await transporter.sendMail({
    from: { name: cfg.fromName, address: cfg.user },
    to: email,
    subject: ev.subject,
    text: `${ev.body.replace(/<[^>]+>/g, '')} Thời điểm: ${when}. Nếu không phải bạn, hãy đổi mật khẩu ngay và liên hệ 1900 1808.`,
    html
  });
  return { success: true, messageId: info.messageId };
}

async function sendSecurityAlertEmail({ to, entry }) {
  const cfg = getSmtpConfig();
  const recipient = String(to || process.env.SECURITY_ALERT_EMAIL || cfg.user || '').trim();
  if (!recipient) return { success: false, reason: 'No security alert recipient configured' };
  const transporter = createTransporter();
  const safeAction = String(entry?.action || 'SECURITY_EVENT').replace(/[<>&"']/g, '');
  const safeSeverity = String(entry?.severity || 'Warning').replace(/[<>&"']/g, '');
  const safeActor = String(entry?.actorEmail || 'anonymous').replace(/[<>&"']/g, '');
  const safeIp = String(entry?.ipAddress || 'unknown').replace(/[<>&"']/g, '');
  const safeDetails = String(entry?.details || '').replace(/[<>&"']/g, '');
  const ts = entry?.timestamp ? new Date(entry.timestamp).toISOString() : new Date().toISOString();

  const html = `<!DOCTYPE html><html lang="vi"><body style="font-family:Inter,Arial,sans-serif;background:#F5F7FA;padding:24px;color:#0A2540;">
    <div style="max-width:560px;margin:0 auto;background:#FFF;border:1px solid #E3E8EE;border-radius:8px;overflow:hidden;">
      <div style="background:#991B1B;color:#FFF;padding:18px 24px;">
        <div style="font-size:16px;font-weight:800;">[CẢNH BÁO BẢO MẬT HV TRAVEL] ${safeAction}</div>
        <div style="font-size:12px;opacity:0.9;margin-top:4px;">Mức độ: ${safeSeverity} · Thời điểm: ${ts}</div>
      </div>
      <div style="padding:20px 24px;font-size:13.5px;line-height:1.6;">
        <p style="margin:0 0 8px;"><strong>Tác nhân:</strong> ${safeActor}</p>
        <p style="margin:0 0 8px;"><strong>Địa chỉ IP:</strong> ${safeIp}</p>
        <p style="margin:0 0 12px;"><strong>Chi tiết:</strong> ${safeDetails || 'Không có mô tả thêm.'}</p>
        <p style="margin:0;font-size:12px;color:#697386;">Vui lòng kiểm tra ngay Trung tâm Bảo mật (/admin/security) và nhật ký SIEM để xác minh và xử lý sự cố theo quy trình IRP.</p>
      </div>
    </div>
  </body></html>`;

  const info = await transporter.sendMail({
    from: { name: `${cfg.fromName} Security`, address: cfg.user },
    to: recipient,
    subject: `[HV Travel Security][${safeSeverity}] ${safeAction}`,
    text: `[HV Travel Security Alert]\nAction: ${safeAction}\nSeverity: ${safeSeverity}\nActor: ${safeActor}\nIP: ${safeIp}\nTime: ${ts}\nDetails: ${safeDetails}`,
    html
  });
  return { success: true, messageId: info.messageId };
}

function escapeMailText(val, fallback = '') {
  return String(val ?? fallback).replace(/[<>&"']/g, '');
}

function fmtMailVnd(n) {
  const num = Math.round(Number(n) || 0);
  return `${new Intl.NumberFormat('vi-VN').format(num)} ₫`;
}

async function sendBookingConfirmationEmail({ booking, stage = 'paid', baseUrl = '' }) {
  if (!isSmtpConfigured() || !booking?.contactInfo?.email) {
    return { success: false, reason: 'smtp_or_email_unavailable' };
  }
  const cfg = getSmtpConfig();
  const transporter = createTransporter();
  const email = String(booking.contactInfo.email).trim();
  const safeName = escapeMailText(booking.contactInfo.name, 'Quý khách');
  const safePhone = escapeMailText(booking.contactInfo.phone, '—');
  const code = escapeMailText(booking.bookingCode, 'HVT');
  const tourName = escapeMailText(booking.tourSnapshot?.name, 'Tour du lịch HV Travel');
  const startDate = booking.tourSnapshot?.startDate
    ? new Date(booking.tourSnapshot.startDate).toLocaleDateString('vi-VN')
    : 'Đang cập nhật';
  const pax = Number(booking.participantsCount || 1);
  const total = Number(booking.totalAmount || 0);
  const payLower = String(booking.paymentStatus || '').toLowerCase();
  const stLower = String(booking.status || '').toLowerCase();
  const isFullPaid = payLower === 'full' || payLower === 'paid' || stLower === 'paid' || stLower === 'completed';
  const isCancelled = stLower === 'cancelled' || stLower === 'refunded';
  const paid = Number(booking.paidAmount ?? (isFullPaid ? total : 0));
  const balance = Math.max(0, total - paid);
  const hasPaidSomething = !isCancelled && (isFullPaid || payLower === 'partial' || paid > 0);
  const includeEticketQr = (stage === 'paid' || stage === 'eticket') && hasPaidSomething;
  const cleanedBase = String(baseUrl || process.env.APP_BASE_URL || '').trim();
  let safeBase = '';
  if (cleanedBase) {
    try {
      const parsedBase = new URL(cleanedBase);
      if (parsedBase.protocol === 'http:' || parsedBase.protocol === 'https:') {
        safeBase = parsedBase.origin;
      }
    } catch {
      safeBase = '';
    }
  }
  const lookupLink = safeBase ? `${safeBase}/lookup?code=${encodeURIComponent(code)}` : '';
  const balanceDueStr = booking.balanceDueDate
    ? new Date(booking.balanceDueDate).toLocaleDateString('vi-VN')
    : 'trước ngày khởi hành 3 ngày';

  let signedTicket = null;
  const attachments = [];
  if (includeEticketQr) {
    signedTicket = signEticketPayload(booking);
    const qrPng = await QRCode.toBuffer(signedTicket.payload, {
      type: 'png',
      width: 220,
      margin: 1,
      errorCorrectionLevel: 'M'
    });
    attachments.push({
      filename: `hv-eticket-${code}.png`,
      content: qrPng,
      cid: 'hv-eticket-qr',
      contentDisposition: 'inline'
    });
  }

  const paxList = Array.isArray(booking.passengers) ? booking.passengers.slice(0, 25) : [];
  const paxTypeVi = { Adult: 'Người lớn', Child: 'Trẻ em', Infant: 'Em bé' };
  const paxRowsHtml = paxList.length > 0
    ? `<div style="margin:0 0 18px;">
        <div style="font-size:11.5px;font-weight:700;text-transform:uppercase;letter-spacing:0.6px;color:#64748B;margin-bottom:6px;">Danh sách hành khách (${paxList.length})</div>
        <table style="width:100%;border-collapse:collapse;border:1px solid #E2E8F0;font-size:12.5px;">
          <thead>
            <tr style="background:#F1F5F9;color:#475569;text-align:left;">
              <th style="padding:7px 10px;">#</th>
              <th style="padding:7px 10px;">Họ và tên</th>
              <th style="padding:7px 10px;">Loại khách</th>
              <th style="padding:7px 10px;">CCCD / Hộ chiếu</th>
            </tr>
          </thead>
          <tbody>
            ${paxList.map((p, idx) => `<tr>
              <td style="padding:7px 10px;border-top:1px solid #E2E8F0;color:#64748B;">${idx + 1}</td>
              <td style="padding:7px 10px;border-top:1px solid #E2E8F0;font-weight:600;color:#0A2540;">${escapeMailText(p.fullName, 'Hành khách')}</td>
              <td style="padding:7px 10px;border-top:1px solid #E2E8F0;color:#475569;">${paxTypeVi[p.type] || 'Người lớn'}</td>
              <td style="padding:7px 10px;border-top:1px solid #E2E8F0;font-family:'Courier New',monospace;color:#334155;">${escapeMailText(p.passportNumber, 'Bổ sung khi lên xe')}</td>
            </tr>`).join('')}
          </tbody>
        </table>
      </div>`
    : '';

  const eticketQrHtml = signedTicket
    ? `<div style="margin:0 0 18px;border:1px solid ${balance > 0 ? '#FCD34D' : '#A7F3D0'};background:${balance > 0 ? '#FFFBEB' : '#ECFDF5'};border-radius:8px;padding:18px;text-align:center;">
        <div style="font-size:11.5px;font-weight:800;text-transform:uppercase;letter-spacing:0.8px;color:${balance > 0 ? '#92400E' : '#065F46'};margin-bottom:10px;">
          ${balance > 0 ? 'VÉ ĐIỆN TỬ ĐÃ CỌC 30% · QUÉT QR KHI ĐỐI SOÁT' : 'VÉ ĐIỆN TỬ CHÍNH THỨC (E-TICKET QR)'}
        </div>
        <img src="cid:hv-eticket-qr" alt="Mã QR Vé điện tử #${code}" width="180" height="180" style="display:block;margin:0 auto;border:1px solid #CBD5E1;border-radius:8px;padding:6px;background:#FFFFFF;" />
        <div style="margin-top:10px;font-family:'Courier New',monospace;font-size:12px;font-weight:700;color:#0A2540;">
          Số phiếu: ${escapeMailText(booking.receiptNumber || booking.bookingCode)}
        </div>
        <div style="margin-top:4px;font-family:'Courier New',monospace;font-size:10.5px;color:#475569;word-break:break-all;">
          Chữ ký HMAC-SHA256: ${signedTicket.signature}
        </div>
        <div style="margin-top:6px;font-size:11.5px;color:#475569;">
          Xuất trình mã QR này cùng CCCD/Hộ chiếu cho hướng dẫn viên trước giờ khởi hành 30 phút.
        </div>
      </div>`
    : '';

  const copyByStage = {
    created: {
      subject: `[HV Travel] Xác nhận giữ chỗ đơn #${code} — ${tourName}`,
      banner: 'Xác nhận tiếp nhận đặt chỗ (Giữ chỗ 24h)',
      headline: 'Đơn đặt tour của bạn đã được tạo thành công!',
      note: 'Vui lòng hoàn tất đặt cọc 30% hoặc thanh toán toàn bộ trong vòng 24 giờ để hệ thống giữ suất chắc chắn và gửi Vé điện tử kèm mã QR check-in.'
    },
    paid: {
      subject: balance > 0
        ? `[HV Travel] Đặt cọc thành công đơn #${code} — Vé điện tử kèm QR`
        : `[HV Travel] Vé điện tử & Xác nhận thanh toán 100% đơn #${code}`,
      banner: balance > 0 ? 'Xác nhận đặt cọc 30% thành công' : 'Xác nhận thanh toán đầy đủ & Phát hành Vé điện tử',
      headline: balance > 0
        ? `Cảm ơn bạn đã đặt cọc ${fmtMailVnd(paid)} cho hành trình này!`
        : 'Thanh toán của bạn đã được xác nhận 100% — Vé điện tử đã sẵn sàng!',
      note: balance > 0
        ? `Số tiền còn lại ${fmtMailVnd(balance)} cần thanh toán chậm nhất ${balanceDueStr}. Bạn có thể thanh toán phần còn lại bất kỳ lúc nào tại Cổng thành viên hoặc trang Tra cứu đặt chỗ.`
        : 'Bạn có thể dùng trực tiếp mã QR Vé điện tử đính kèm trong email này để lên xe, hoặc mở bản in PDF & Hóa đơn VAT trên website.'
    },
    eticket: {
      subject: `[HV Travel] Gửi lại Vé điện tử đơn #${code} — ${tourName}`,
      banner: hasPaidSomething ? 'Vé điện tử HV Travel (Gửi theo yêu cầu)' : 'Thông tin giữ chỗ đơn đặt tour',
      headline: hasPaidSomething
        ? `Đây là bản Vé điện tử mới nhất cho đơn đặt chỗ #${code}.`
        : `Đơn đặt chỗ #${code} hiện chưa thanh toán — vui lòng hoàn tất thanh toán để kích hoạt mã QR lên xe.`,
      note: hasPaidSomething
        ? (balance > 0
          ? `Đơn đã đặt cọc ${fmtMailVnd(paid)}, còn lại ${fmtMailVnd(balance)} cần thanh toán trước khi khởi hành.`
          : 'Vé điện tử có mã QR ký số HMAC-SHA256 đã đính kèm trực tiếp bên trên.')
        : 'Hãy mở trang Tra cứu đặt chỗ để tiếp tục thanh toán bằng ZaloPay, MoMo, VNPAY hoặc VietQR.'
    },
    cancelled: {
      subject: `[HV Travel] Thông báo hủy đơn đặt tour #${code}`,
      banner: 'Xác nhận hủy đơn đặt tour',
      headline: `Đơn đặt tour #${code} đã được xác nhận hủy.`,
      note: 'Nếu đơn đã thanh toán hoặc đặt cọc, bộ phận kế toán HV Travel sẽ liên hệ hoàn tiền theo đúng chính sách hoàn hủy.'
    }
  };
  const copy = copyByStage[stage] || copyByStage.paid;

  const html = `<!DOCTYPE html><html lang="vi"><body style="margin:0;padding:0;background:#F5F7FA;font-family:Inter,-apple-system,BlinkMacSystemFont,'Segoe UI',Arial,sans-serif;color:#0A2540;">
  <div style="max-width:580px;margin:28px auto;background:#FFFFFF;border:1px solid #E3E8EE;border-radius:8px;overflow:hidden;">
    <div style="background:#0A2540;padding:22px 28px;color:#FFFFFF;">
      <div style="font-size:20px;font-weight:800;">HV<span style="color:#38BDF8;">Travel</span></div>
      <div style="margin-top:4px;font-size:12px;color:#CBD5E1;">${copy.banner}</div>
    </div>
    <div style="padding:26px 28px;font-size:14px;line-height:1.6;">
      <p style="margin:0 0 10px;">Xin chào <strong>${safeName}</strong>,</p>
      <p style="margin:0 0 18px;color:#334155;">${copy.headline}</p>
      ${eticketQrHtml}
      <table style="width:100%;border-collapse:collapse;background:#F8FAFC;border:1px solid #E2E8F0;border-radius:6px;font-size:13px;margin-bottom:18px;">
        <tr><td style="padding:9px 14px;color:#64748B;">Mã đặt chỗ</td><td style="padding:9px 14px;font-weight:700;text-align:right;">#${code}</td></tr>
        <tr><td style="padding:9px 14px;color:#64748B;border-top:1px solid #E2E8F0;">Chương trình tour</td><td style="padding:9px 14px;font-weight:600;text-align:right;border-top:1px solid #E2E8F0;">${tourName}</td></tr>
        <tr><td style="padding:9px 14px;color:#64748B;border-top:1px solid #E2E8F0;">Ngày khởi hành</td><td style="padding:9px 14px;font-weight:600;text-align:right;border-top:1px solid #E2E8F0;">${startDate} · ${pax} khách</td></tr>
        <tr><td style="padding:9px 14px;color:#64748B;border-top:1px solid #E2E8F0;">Liên hệ nhận vé</td><td style="padding:9px 14px;font-weight:600;text-align:right;border-top:1px solid #E2E8F0;">${safePhone} · ${escapeMailText(email)}</td></tr>
        <tr><td style="padding:9px 14px;color:#64748B;border-top:1px solid #E2E8F0;">Tổng giá trị đơn</td><td style="padding:9px 14px;font-weight:700;text-align:right;border-top:1px solid #E2E8F0;">${fmtMailVnd(total)}</td></tr>
        <tr><td style="padding:9px 14px;color:#64748B;border-top:1px solid #E2E8F0;">Đã thanh toán</td><td style="padding:9px 14px;font-weight:700;color:#047857;text-align:right;border-top:1px solid #E2E8F0;">${fmtMailVnd(paid)}</td></tr>
        ${balance > 0 ? `<tr><td style="padding:9px 14px;color:#64748B;border-top:1px solid #E2E8F0;">Còn lại</td><td style="padding:9px 14px;font-weight:700;color:#B45309;text-align:right;border-top:1px solid #E2E8F0;">${fmtMailVnd(balance)}</td></tr>` : ''}
      </table>
      ${paxRowsHtml}
      <p style="margin:0 0 18px;font-size:13px;color:#475569;">${copy.note}</p>
      ${lookupLink ? `<p style="margin:0 0 16px;"><a href="${lookupLink}" style="display:inline-block;background:#0064D2;color:#FFFFFF;text-decoration:none;font-weight:700;padding:11px 18px;border-radius:6px;font-size:13px;">Tra cứu đơn &amp; Mở bản in Vé điện tử / Hóa đơn VAT</a></p>` : ''}
    </div>
    <div style="border-top:1px solid #E3E8EE;background:#F8F9FB;padding:14px 28px;font-size:11.5px;color:#697386;text-align:center;">
      Email tự động từ hệ thống HV Travel · Hotline hỗ trợ 24/7: 1900 1808
    </div>
  </div></body></html>`;

  const info = await transporter.sendMail({
    from: { name: cfg.fromName, address: cfg.user },
    to: email,
    subject: copy.subject,
    text: `${copy.headline}\nMa don: #${code}\nTour: ${tourName}\nKhoi hanh: ${startDate} (${pax} khach)\nLien he: ${safePhone} / ${email}\nTong: ${fmtMailVnd(total)} | Da thanh toan: ${fmtMailVnd(paid)} | Con lai: ${fmtMailVnd(balance)}${signedTicket ? `\nMa QR ky so: ${signedTicket.payload}` : ''}\n${copy.note}${lookupLink ? `\nTra cuu: ${lookupLink}` : ''}`,
    html,
    attachments
  });
  return { success: true, messageId: info.messageId, to: email, includedQr: Boolean(signedTicket) };
}

/**
 * Reliable booking email dispatcher with timeout, explicit error logging (never silent),
 * and persisted Bookings.emailDelivery status so customers & admins can see whether the email went out.
 */
async function deliverBookingEmail(db, { booking, stage = 'paid', baseUrl = '' }) {
  const now = new Date();
  const to = String(booking?.contactInfo?.email || '').trim();
  let outcome = { success: false, status: 'skipped', to, reason: 'smtp_or_email_unavailable', error: null, messageId: null };

  if (!isSmtpConfigured() || !to) {
    outcome = { success: false, status: 'skipped', to, reason: 'smtp_or_email_unavailable', error: null, messageId: null };
  } else {
    let timer = null;
    try {
      const sendRes = await Promise.race([
        sendBookingConfirmationEmail({ booking, stage, baseUrl }),
        new Promise((_, reject) => {
          timer = setTimeout(() => reject(new Error('SMTP timeout (9s)')), 9000);
        })
      ]);
      if (sendRes && sendRes.success) {
        outcome = {
          success: true,
          status: 'sent',
          to,
          messageId: sendRes.messageId || null,
          includedQr: Boolean(sendRes.includedQr),
          error: null
        };
      } else {
        outcome = {
          success: false,
          status: 'skipped',
          to,
          reason: sendRes?.reason || 'unavailable',
          error: null,
          messageId: null
        };
      }
    } catch (err) {
      const msg = String(err?.message || err || 'SMTP delivery failed').slice(0, 240);
      console.error(`[HV-Travel Booking Email Error] code=${booking?.bookingCode || '?'} stage=${stage} to=${to}:`, msg);
      outcome = { success: false, status: 'failed', to, error: msg, messageId: null };
    } finally {
      if (timer) clearTimeout(timer);
    }
  }

  if (db && booking?._id) {
    await db.collection('Bookings').updateOne(
      { _id: booking._id },
      {
        $set: {
          emailDelivery: {
            status: outcome.status,
            stage,
            to,
            sentAt: outcome.success ? now : (booking.emailDelivery?.sentAt || null),
            attemptedAt: now,
            messageId: outcome.messageId || null,
            includedQr: Boolean(outcome.includedQr),
            error: outcome.error
          }
        }
      }
    ).catch(() => {});
  }

  return outcome;
}

module.exports = {
  isSmtpConfigured,
  generateOtpCode,
  hashOtp,
  verifyOtpHash,
  sendPasswordResetOtp,
  sendSignupVerificationOtp,
  sendExistingAccountNotice,
  sendAccountSecurityNotice,
  sendSecurityAlertEmail,
  sendBookingConfirmationEmail,
  deliverBookingEmail
};
