// E-Ticket Cryptographic Verification & Anti-Reuse Boarding Check-in (Admin / Manager / Staff)
const express = require('express');
const { getDb, tryObjectId } = require('../../config/db');
const { requireRole } = require('../../middlewares/auth');
const { getClientIp, writeAuditLog } = require('../../middlewares/security');
const { signEticketPayload, verifyEticketPayload } = require('../../services/eticketService');

const router = express.Router();

async function loadRecentTickets(db) {
  const bookings = await db.collection('Bookings')
    .find({ isDeleted: { $ne: true } })
    .sort({ createdAt: -1 })
    .limit(6)
    .project({
      bookingCode: 1,
      receiptNumber: 1,
      participantsCount: 1,
      status: 1,
      paymentStatus: 1,
      'tourSnapshot.name': 1,
      'tourSnapshot.startDate': 1,
      'contactInfo.name': 1,
      eticketCheckedInAt: 1,
      eticketCheckedInBy: 1
    })
    .toArray();
  return bookings.map((b) => ({
    ...b,
    signedPayload: signEticketPayload(b).payload
  }));
}

router.get('/verify-ticket', requireRole('admin', 'manager', 'staff'), async (req, res, next) => {
  try {
    const db = await getDb();
    const recentTickets = await loadRecentTickets(db);
    return res.render('admin/verify-ticket', {
      title: 'Soát vé & Xác minh chữ ký E-Ticket',
      adminSection: 'verify-ticket',
      recentTickets,
      inputPayload: '',
      result: null,
      notice: req.query.msg || null
    });
  } catch (err) {
    next(err);
  }
});

router.post('/verify-ticket', requireRole('admin', 'manager', 'staff'), async (req, res, next) => {
  try {
    const db = await getDb();
    const inputPayload = String(req.body.qrPayload || '').trim();
    const recentTickets = await loadRecentTickets(db);
    const check = verifyEticketPayload(inputPayload);

    let result;
    if (!check.valid) {
      await writeAuditLog({
        action: 'ETICKET_FORGERY_DETECTED',
        category: 'Security',
        severity: check.reason === 'forged_signature' ? 'Critical' : 'Warning',
        actor: req.adminUser.email,
        ip: getClientIp(req),
        userAgent: req.get('user-agent'),
        details: `E-Ticket verification failed (${check.reason}): ${inputPayload.slice(0, 100)}`,
        success: false
      });
      result = {
        status: 'forged',
        title: check.reason === 'forged_signature'
          ? 'CẢNH BÁO VÉ GIẢ MẠO — CHỮ KÝ SỐ HMAC-SHA256 KHÔNG HỢP LỆ'
          : 'MÃ VÉ KHÔNG ĐÚNG ĐỊNH DẠNG CHỮ KÝ SỐ (HVET1)',
        detail: check.reason === 'forged_signature'
          ? 'Nội dung trong mã QR (mã đơn, số hành khách hoặc ngày đi) đã bị chỉnh sửa sau khi phát hành hoặc được tạo trái phép không có khóa bí mật của máy chủ.'
          : 'Chuỗi QR không đúng chuẩn HVET1 đã ký số. Không cho phép hành khách lên xe bằng mã không có chữ ký xác thực.',
        parsed: check.data || null,
        booking: null
      };
    } else {
      const booking = await db.collection('Bookings').findOne({
        bookingCode: check.data.bookingCode,
        isDeleted: { $ne: true }
      });

      if (!booking) {
        result = {
          status: 'forged',
          title: 'KHÔNG TÌM THẤY ĐƠN ĐẶT TOUR TRONG CƠ SỞ DỮ LIỆU',
          detail: `Chữ ký hợp lệ về cấu trúc nhưng mã đơn #${check.data.bookingCode} không tồn tại hoặc đã bị xóa.`,
          parsed: check.data,
          booking: null
        };
      } else {
        const expected = signEticketPayload(booking);
        const dbMatches = expected.payload === inputPayload;
        const isCancelled = ['Cancelled', 'Refunded'].includes(String(booking.status || ''));
        const alreadyCheckedIn = Boolean(booking.eticketCheckedInAt);

        if (!dbMatches) {
          await writeAuditLog({
            action: 'ETICKET_STATE_MISMATCH',
            category: 'Security',
            severity: 'Warning',
            actor: req.adminUser.email,
            ip: getClientIp(req),
            userAgent: req.get('user-agent'),
            details: `Signed QR for #${booking.bookingCode} is outdated compared to DB record`,
            success: false
          });
          result = {
            status: 'warn',
            title: 'VÉ ĐÃ CŨ — THÔNG TIN ĐƠN ĐÃ THAY ĐỔI SAU KHI XUẤT VÉ',
            detail: 'Chữ ký gốc hợp lệ nhưng số lượng khách hoặc ngày khởi hành trong hệ thống đã được cập nhật. Yêu cầu khách xuất lại vé điện tử mới nhất.',
            parsed: check.data,
            booking
          };
        } else if (isCancelled) {
          result = {
            status: 'forged',
            title: 'VÉ KHÔNG CÒN HIỆU LỰC — ĐƠN ĐÃ HỦY / HOÀN TIỀN',
            detail: `Đơn #${booking.bookingCode} hiện ở trạng thái "${booking.status}". Từ chối check-in.`,
            parsed: check.data,
            booking
          };
        } else if (alreadyCheckedIn) {
          await writeAuditLog({
            action: 'ETICKET_DUPLICATE_CHECKIN_BLOCKED',
            category: 'Security',
            severity: 'Warning',
            actor: req.adminUser.email,
            ip: getClientIp(req),
            userAgent: req.get('user-agent'),
            details: `Duplicate boarding scan blocked for #${booking.bookingCode}`,
            success: false
          });
          result = {
            status: 'used',
            title: 'CẢNH BÁO: VÉ ĐÃ ĐƯỢC CHECK-IN TRƯỚC ĐÓ (CHỐNG QUÉT LẶP)',
            detail: `Vé #${booking.bookingCode} đã được xác nhận lên xe bởi ${booking.eticketCheckedInBy || 'nhân viên'}. Kiểm tra CCCD/Hộ chiếu để tránh dùng vé sao chép.`,
            parsed: check.data,
            booking
          };
        } else {
          await writeAuditLog({
            action: 'ETICKET_VERIFIED',
            category: 'Operations',
            actor: req.adminUser.email,
            ip: getClientIp(req),
            userAgent: req.get('user-agent'),
            details: `Verified signed E-Ticket #${booking.bookingCode} (${check.data.paxCount} pax)`
          });
          result = {
            status: 'valid',
            title: 'VÉ ĐIỆN TỬ HỢP LỆ — CHỮ KÝ SỐ HMAC-SHA256 KHỚP 100%',
            detail: `Đơn #${booking.bookingCode} xác thực toàn vẹn với cơ sở dữ liệu (${check.data.paxCount} hành khách · Thanh toán: ${booking.paymentStatus || 'Pending'}). Sẵn sàng check-in lên xe.`,
            parsed: check.data,
            booking
          };
        }
      }
    }

    return res.render('admin/verify-ticket', {
      title: 'Soát vé & Xác minh chữ ký E-Ticket',
      adminSection: 'verify-ticket',
      recentTickets,
      inputPayload,
      result,
      notice: null
    });
  } catch (err) {
    next(err);
  }
});

router.post('/verify-ticket/checkin/:id', requireRole('admin', 'manager', 'staff'), async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.params.id);
    if (!oid) return res.redirect('/admin/verify-ticket?msg=not_found');

    const now = new Date();
    // Atomic check-in: only succeeds once to prevent concurrent double-boarding
    const updated = await db.collection('Bookings').findOneAndUpdate(
      { _id: oid, isDeleted: { $ne: true }, eticketCheckedInAt: { $exists: false } },
      { $set: { eticketCheckedInAt: now, eticketCheckedInBy: req.adminUser.email, updatedAt: now } },
      { returnDocument: 'after' }
    );
    const booking = updated && (updated.value !== undefined ? updated.value : updated);
    if (!booking) {
      return res.redirect('/admin/verify-ticket?msg=already_checked_in');
    }

    await writeAuditLog({
      action: 'ETICKET_CHECKIN_CONFIRMED',
      category: 'Operations',
      actor: req.adminUser.email,
      ip: getClientIp(req),
      userAgent: req.get('user-agent'),
      details: `Confirmed boarding check-in for #${booking.bookingCode}`
    });
    return res.redirect(`/admin/verify-ticket?msg=checked_in`);
  } catch (err) {
    next(err);
  }
});

module.exports = router;
