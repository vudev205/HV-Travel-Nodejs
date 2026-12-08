const crypto = require('crypto');
const nodemailer = require('nodemailer');

function getSmtpConfig() {
  const user = (process.env.EMAIL_USER || process.env.SMTP_USER || '').trim();
  const pass = (process.env.EMAIL_PASSWORD || process.env.SMTP_PASS || '').trim();
  const host = (process.env.SMTP_HOST || '').trim();
  const port = parseInt(process.env.SMTP_PORT, 10) || 587;
  const fromName = (process.env.EMAIL_FROM_NAME || 'HV Travel').trim();
  return { user, pass, host, port, fromName };
}

function isSmtpConfigured() {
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
  const secret = process.env.JWT_SECRET || 'hv-travel-otp-salt';
  return crypto
    .createHmac('sha256', secret)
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

function buildResetPasswordHtml({ fullName, otp }) {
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
      <div style="margin-top:4px;font-size:12px;color:#CBD5E1;">Xác thực bảo mật &amp; Đặt lại mật khẩu tài khoản</div>
    </div>
    <div style="padding:28px;">
      <p style="margin:0 0 12px;font-size:14px;line-height:1.6;">Xin chào <strong>${safeName}</strong>,</p>
      <p style="margin:0 0 20px;font-size:14px;line-height:1.6;color:#425466;">
        Hệ thống HV Travel nhận được yêu cầu đặt lại mật khẩu cho tài khoản của bạn. Vui lòng nhập mã xác thực OTP gồm 6 chữ số bên dưới:
      </p>
      <div style="background:#F8F9FB;border:1px solid #E3E8EE;border-radius:6px;padding:20px;text-align:center;margin:0 0 20px;">
        <div style="font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:1.2px;color:#697386;margin-bottom:8px;">Mã OTP đặt lại mật khẩu</div>
        <div style="font-size:34px;font-weight:800;letter-spacing:10px;color:#0052CC;font-family:'Courier New',monospace;">${otp}</div>
      </div>
      <div style="background:#FFF8EB;border:1px solid #FDE68A;border-radius:6px;padding:12px 14px;font-size:12.5px;line-height:1.5;color:#92400E;">
        <strong>Lưu ý bảo mật:</strong> Mã OTP có hiệu lực trong <strong>5 phút</strong> và tối đa 5 lần nhập sai. Tuyệt đối không chia sẻ mã này cho bất kỳ ai. Nếu bạn không yêu cầu đặt lại mật khẩu, hãy bỏ qua email này.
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

module.exports = {
  isSmtpConfigured,
  generateOtpCode,
  hashOtp,
  verifyOtpHash,
  sendPasswordResetOtp
};
