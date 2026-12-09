const crypto = require('crypto');
const nodemailer = require('nodemailer');
const { getSecret } = require('./secrets');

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
      auth: { user: cfg.user, pass: cfg.pass }
    });
  }

  // Default Gmail SMTP matching HV-Travel API (uses Gmail App Password)
  return nodemailer.createTransport({
    service: 'gmail',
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

module.exports = {
  isSmtpConfigured,
  generateOtpCode,
  hashOtp,
  verifyOtpHash,
  sendPasswordResetOtp,
  sendSignupVerificationOtp,
  sendExistingAccountNotice,
  sendAccountSecurityNotice,
  sendSecurityAlertEmail
};
