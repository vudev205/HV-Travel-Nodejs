// E-Ticket Cryptographic Verification & Anti-Reuse Boarding Check-in (Admin / Manager / Staff)
const express = require('express');
const { getDb, tryObjectId } = require('../../config/db');
const { requireRole } = require('../../middlewares/auth');
const { getClientIp, writeAuditLog } = require('../../middlewares/security');
const { signEticketPayload, verifyEticketPayload } = require('../../services/eticketService');
const { toNumber, formatVnd } = require('../../services/dataHelpers');
const { syncBookingPaidWithPayments } = require('../../services/bookingLifecycle');
const { clearAllCaches } = require('./helpers');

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
        const bkSt = String(booking.status || '').toLowerCase();
        const paySt = String(booking.paymentStatus || '').toLowerCase();
        const isCancelled = bkSt === 'cancelled' || bkSt === 'refunded';
        const totalAmt = toNumber(booking.totalAmount, 0);
        const paidAmt = Math.max(0, toNumber(booking.paidAmount, (paySt === 'full' || paySt === 'paid' || bkSt === 'paid' || bkSt === 'completed') ? totalAmt : 0));
        const balanceDue = Math.max(0, totalAmt - paidAmt);
        const isUnpaid = !isCancelled && paySt === 'unpaid' && !['paid', 'completed'].includes(bkSt);
        const isPartial = !isCancelled && !isUnpaid && paySt === 'partial' && balanceDue > 0;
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
        } else if (isUnpaid) {
          await writeAuditLog({
            action: 'ETICKET_UNPAID_CHECKIN_BLOCKED',
            category: 'Security',
            severity: 'Warning',
            actor: req.adminUser.email,
            ip: getClientIp(req),
            userAgent: req.get('user-agent'),
            details: `Blocked unpaid E-Ticket #${booking.bookingCode} (${booking.status}/${booking.paymentStatus})`,
            success: false
          });
          result = {
            status: 'forged',
            title: 'TỪ CHỐI CHECK-IN — ĐƠN HÀNG CHƯA THANH TOÁN',
            detail: `Chữ ký QR đúng nhưng đơn #${booking.bookingCode} đang ở trạng thái "Chưa thanh toán" (0 ₫ / ${formatVnd(totalAmt)}). Không được phép cho hành khách lên xe cho tới khi hoàn tất thanh toán.`,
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
        } else if (isPartial) {
          await writeAuditLog({
            action: 'ETICKET_PARTIAL_BALANCE_WARNING',
            category: 'Operations',
            severity: 'Warning',
            actor: req.adminUser.email,
            ip: getClientIp(req),
            userAgent: req.get('user-agent'),
            details: `Partial deposit E-Ticket #${booking.bookingCode} owes ${balanceDue} VND`
          });
          result = {
            status: 'partial',
            title: `CẢNH BÁO: MỚI ĐẶT CỌC 30% — CÒN THIẾU ${formatVnd(balanceDue)}`,
            detail: `Vé #${booking.bookingCode} có chữ ký số hợp lệ nhưng khách mới đặt cọc ${formatVnd(paidAmt)}. Yêu cầu khách thanh toán nốt ${formatVnd(balanceDue)} trước khi xác nhận check-in lên xe.`,
            balanceDue,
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
            detail: `Đơn #${booking.bookingCode} xác thực toàn vẹn với cơ sở dữ liệu (${check.data.paxCount} hành khách · Đã thanh toán đầy đủ). Sẵn sàng check-in lên xe.`,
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

    const existing = await db.collection('Bookings').findOne({ _id: oid, isDeleted: { $ne: true } });
    if (!existing) return res.redirect('/admin/verify-ticket?msg=not_found');
    if (existing.eticketCheckedInAt) return res.redirect('/admin/verify-ticket?msg=already_checked_in');

    const bkSt = String(existing.status || '').toLowerCase();
    const paySt = String(existing.paymentStatus || '').toLowerCase();
    if (bkSt === 'cancelled' || bkSt === 'refunded') {
      return res.redirect('/admin/verify-ticket?msg=cancelled_blocked');
    }
    if (paySt === 'unpaid' && !['paid', 'completed'].includes(bkSt)) {
      return res.redirect('/admin/verify-ticket?msg=unpaid_blocked');
    }

    const totalAmt = toNumber(existing.totalAmount, 0);
    const paidAmt = Math.max(0, toNumber(existing.paidAmount, (paySt === 'full' || paySt === 'paid' || bkSt === 'paid' || bkSt === 'completed') ? totalAmt : 0));
    const balanceDue = Math.max(0, totalAmt - paidAmt);
    if (paySt === 'partial' && balanceDue > 0) {
      if (req.body.balanceCollected !== 'yes') {
        return res.redirect('/admin/verify-ticket?msg=balance_required');
      }
      await syncBookingPaidWithPayments(db, existing, {
        actorEmail: req.adminUser.email,
        note: `Thu đủ phần còn lại (${formatVnd(balanceDue)}) tại điểm đón khi check-in`,
        nextStatus: 'Confirmed'
      });
      clearAllCaches();
    }

    const now = new Date();
    // Atomic check-in: only succeeds once to prevent concurrent double-boarding
    const updated = await db.collection('Bookings').findOneAndUpdate(
      {
        _id: oid,
        isDeleted: { $ne: true },
        status: { $nin: ['Cancelled', 'Refunded'] },
        eticketCheckedInAt: { $exists: false }
      },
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
