// Customer-facing account activity: recent sign-in history (from the tamper-evident audit log)
// and "new device" sign-in alerts.
const { getDb } = require('../config/db');
const { isSmtpConfigured, sendAccountSecurityNotice } = require('./emailService');

const ACTIVITY_LABELS = {
  CUSTOMER_LOGIN_SUCCESS: { vi: 'Đăng nhập thành công', tone: 'ok' },
  CUSTOMER_LOGIN_FAILED: { vi: 'Đăng nhập sai mật khẩu', tone: 'warn' },
  CUSTOMER_LOGIN_LOCKED: { vi: 'Đăng nhập bị chặn (tạm khóa)', tone: 'bad' },
  CUSTOMER_LOGIN_THROTTLED: { vi: 'Tạm khóa do sai nhiều lần', tone: 'bad' },
  CUSTOMER_2FA_CHALLENGE: { vi: 'Yêu cầu mã 2FA', tone: 'info' },
  CUSTOMER_2FA_FAILED: { vi: 'Nhập sai mã 2FA', tone: 'warn' },
  CUSTOMER_2FA_LOCKED: { vi: '2FA bị tạm khóa', tone: 'bad' },
  CUSTOMER_2FA_REPLAY_BLOCKED: { vi: 'Chặn mã 2FA dùng lại', tone: 'bad' },
  CUSTOMER_2FA_ENABLED: { vi: 'Bật xác thực 2 lớp', tone: 'ok' },
  CUSTOMER_2FA_DISABLED: { vi: 'Tắt xác thực 2 lớp', tone: 'warn' },
  CUSTOMER_2FA_RESET_VIA_EMAIL: { vi: 'Tắt 2FA qua khôi phục email', tone: 'warn' },
  CUSTOMER_2FA_RECOVERY_REGENERATED: { vi: 'Tạo lại mã dự phòng', tone: 'info' },
  CUSTOMER_PASSWORD_CHANGED: { vi: 'Đổi mật khẩu', tone: 'info' },
  PASSWORD_RESET_SUCCESS: { vi: 'Đặt lại mật khẩu qua email', tone: 'info' },
  CUSTOMER_SESSIONS_REVOKED: { vi: 'Đăng xuất mọi thiết bị', tone: 'info' },
  CUSTOMER_DATA_EXPORTED: { vi: 'Tải xuống dữ liệu cá nhân', tone: 'info' },
  CUSTOMER_DELETION_REQUESTED: { vi: 'Yêu cầu xóa tài khoản', tone: 'warn' },
  CUSTOMER_LOGOUT: { vi: 'Đăng xuất', tone: 'info' }
};

/** "Chrome trên Windows", "Safari trên iPhone"... (coarse, never shown raw to avoid fingerprint leakage) */
function describeUserAgent(ua) {
  const s = String(ua || '');
  if (!s) return 'Thiết bị không xác định';
  const browser = /Edg\//.test(s) ? 'Edge'
    : /OPR\//.test(s) ? 'Opera'
      : /Firefox\//.test(s) ? 'Firefox'
        : /Chrome\//.test(s) ? 'Chrome'
          : /Safari\//.test(s) ? 'Safari'
            : /node|undici|curl|python|axios/i.test(s) ? 'Công cụ tự động' : 'Trình duyệt khác';
  const os = /iPhone/.test(s) ? 'iPhone'
    : /iPad/.test(s) ? 'iPad'
      : /Android/.test(s) ? 'Android'
        : /Windows/.test(s) ? 'Windows'
          : /Mac OS X|Macintosh/.test(s) ? 'macOS'
            : /Linux/.test(s) ? 'Linux' : 'hệ điều hành khác';
  return `${browser} trên ${os}`;
}

function maskIp(ip) {
  const s = String(ip || '');
  if (/^\d+\.\d+\.\d+\.\d+$/.test(s)) return s.replace(/\.\d+$/, '.xxx');
  if (s.includes(':')) return `${s.split(':').slice(0, 3).join(':')}:…`;
  return s || '—';
}

async function getRecentActivity(email, limit = 12) {
  if (!email) return [];
  try {
    const db = await getDb();
    const rows = await db.collection('AuditLogs')
      .find({ actorEmail: String(email), action: { $in: Object.keys(ACTIVITY_LABELS) } })
      .sort({ timestamp: -1 })
      .limit(limit)
      .toArray();
    return rows.map((r) => ({
      at: r.timestamp,
      label: ACTIVITY_LABELS[r.action]?.vi || r.action,
      tone: ACTIVITY_LABELS[r.action]?.tone || 'info',
      ip: maskIp(r.ipAddress),
      device: describeUserAgent(r.userAgent)
    }));
  } catch {
    return [];
  }
}

/**
 * Sends a "new sign-in" e-mail when a successful login comes from a device/IP never seen in the last 90 days.
 * The very first login of an account never alerts (nothing to compare with).
 */
async function alertIfNewDevice(customer, { ip, userAgent }) {
  try {
    if (!customer?.email || !isSmtpConfigured()) return false;
    const db = await getDb();
    const since = new Date(Date.now() - 90 * 24 * 60 * 60 * 1000);
    const history = await db.collection('AuditLogs')
      .find({ actorEmail: customer.email, action: 'CUSTOMER_LOGIN_SUCCESS', timestamp: { $gt: since } })
      .project({ ipAddress: 1, userAgent: 1 })
      .sort({ timestamp: -1 })
      .limit(50)
      .toArray();
    // Ignore the entry just written for this very login
    const previous = history.slice(1);
    if (previous.length === 0) return false;
    const device = describeUserAgent(userAgent);
    const seen = previous.some((h) => h.ipAddress === ip || describeUserAgent(h.userAgent) === device);
    if (seen) return false;
    await sendAccountSecurityNotice({
      email: customer.email,
      fullName: customer.fullName,
      event: 'new_device_login',
      ip,
      extra: `Thiết bị: ${device}`
    });
    return true;
  } catch (err) {
    console.error('[HV-Travel new-device alert]', err.message);
    return false;
  }
}

module.exports = { describeUserAgent, maskIp, getRecentActivity, alertIfNewDevice, ACTIVITY_LABELS };
