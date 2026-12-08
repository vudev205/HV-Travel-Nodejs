const { getDb, tryObjectId } = require('../config/db');
const cache = require('./cache');
const {
  toNumber,
  formatVnd,
  formatDate,
  stripHtml,
  getTourStartingPrice,
  getTourDiscount,
  getTourRemainingSpots,
  getTourDurationText
} = require('./dataHelpers');

const DEFAULT_BASE_URL = 'https://api.groq.com/openai/v1';
const DEFAULT_MODEL = 'openai/gpt-oss-120b';
const FALLBACK_MODELS = ['openai/gpt-oss-120b', 'openai/gpt-oss-20b', 'qwen/qwen3.8-27b'];

async function getLiveCatalogSnapshot() {
  return cache.getOrSet('ai:catalog_snapshot', 60000, async () => {
    const db = await getDb();
    const [tours, promos] = await Promise.all([
      db.collection('Tours')
        .find({ status: { $ne: 'Deleted' } })
        .sort({ rating: -1, reviewCount: -1 })
        .limit(24)
        .toArray(),
      db.collection('Promotions')
        .find({ isActive: true })
        .sort({ priority: 1, validTo: -1 })
        .limit(10)
        .toArray()
    ]);

    const tourLines = tours.map((t) => {
      const price = getTourStartingPrice(t);
      const disc = getTourDiscount(t);
      const spots = getTourRemainingSpots(t);
      const city = t.destination?.city || 'Việt Nam';
      const region = t.destination?.region || '';
      const dur = getTourDurationText(t);
      const slug = t.slug || String(t._id);
      const cancel = t.cancellationPolicy?.isFreeCancellation ? 'Hủy miễn phí 48h' : 'Theo chính sách tour';
      return `- ${t.name} | Điểm đến: ${city} (${region}) | Thời lượng: ${dur} | Giá người lớn: ${formatVnd(price)}${disc > 0 ? ` (giảm ${disc}%)` : ''} | Còn ${spots} chỗ | ${cancel} | Đường dẫn: /tours/${slug}`;
    });

    const promoLines = promos.map((p) => {
      const pct = toNumber(p.discountPercentage, 0);
      const flat = toNumber(p.discountValue, 0);
      const benefit = pct > 0 ? `Giảm ${pct}%` : (flat > 0 ? `Giảm ${formatVnd(flat)}` : 'Ưu đãi đặc biệt');
      const minSpend = toNumber(p.minimumSpend, 0);
      return `- Mã ${p.code}: ${p.title || p.name || benefit} (${benefit}${minSpend > 0 ? `, đơn tối thiểu ${formatVnd(minSpend)}` : ''}, hạn đến ${formatDate(p.validTo)})`;
    });

    return { tours, promos, tourLines, promoLines };
  });
}

async function resolveCurrentTourContext(currentPath) {
  if (!currentPath || typeof currentPath !== 'string') return '';
  const match = currentPath.match(/^\/tours\/([^/?#]+)/i);
  if (!match) return '';

  const slugOrId = decodeURIComponent(match[1]);
  const tour = await cache.getOrSet(`ai:tour:${slugOrId}`, 60000, async () => {
    const db = await getDb();
    const oid = tryObjectId(slugOrId);
    return (oid && await db.collection('Tours').findOne({ _id: oid }))
      || await db.collection('Tours').findOne({ slug: slugOrId });
  });
  if (!tour) return '';

  const adultPrice = getTourStartingPrice(tour);
  const childPrice = toNumber(tour.price?.child, Math.round(adultPrice * 0.7));
  const infantPrice = toNumber(tour.price?.infant, Math.round(adultPrice * 0.2));
  const highlights = Array.isArray(tour.highlights) ? tour.highlights.slice(0, 8).join('; ') : '';
  const inclusions = Array.isArray(tour.generatedInclusions) ? tour.generatedInclusions.slice(0, 10).join('; ') : '';
  const exclusions = Array.isArray(tour.generatedExclusions) ? tour.generatedExclusions.slice(0, 10).join('; ') : '';
  const scheduleLines = Array.isArray(tour.schedule)
    ? tour.schedule.slice(0, 10).map((s) => `  + Ngày ${s.day || 1} (${s.title || ''}): ${stripHtml(s.description || '', 260)}`).join('\n')
    : '';
  const departureDates = Array.isArray(tour.departures)
    ? tour.departures
      .filter((d) => d && d.startDate)
      .slice(0, 5)
      .map((d) => `${formatDate(d.startDate)} (${formatVnd(toNumber(d.adultPrice, adultPrice))})`)
      .join(', ')
    : '';

  return [
    `\n[CHI TIẾT ĐẦY ĐỦ CỦA TOUR KHÁCH ĐANG XEM HIỆN TẠI — ƯU TIÊN TRẢ LỜI DỰA TRÊN DỮ LIỆU NÀY KHI KHÁCH HỎI "TOUR NÀY"]`,
    `Tên tour: ${tour.name}`,
    `Mã tour: ${tour.code || '—'} | Thành phố: ${tour.destination?.city || '—'} (${tour.destination?.region || 'Việt Nam'}) | Thời lượng: ${getTourDurationText(tour)}`,
    `Đánh giá: ${toNumber(tour.rating, 4.8).toFixed(1)}/5 (${toNumber(tour.reviewCount, 0)} lượt đánh giá)`,
    `Giá người lớn: ${formatVnd(adultPrice)} | Giá trẻ em (2–11 tuổi): ${formatVnd(childPrice)} | Em bé (< 2 tuổi): ${formatVnd(infantPrice)}`,
    departureDates ? `Lịch khởi hành gần nhất: ${departureDates}` : '',
    `Số chỗ còn trống: ${getTourRemainingSpots(tour)} / ${toNumber(tour.maxParticipants, 20)} chỗ | Xác nhận: ${tour.confirmationType || 'Instant'}`,
    `Chính sách hủy: ${tour.cancellationPolicy?.summary || 'Miễn phí hủy hoặc đổi ngày trước 48 giờ so với giờ khởi hành.'}`,
    `Mô tả tổng quan: ${stripHtml(tour.description || tour.shortDescription || '', 450)}`,
    highlights ? `Điểm nổi bật: ${highlights}` : '',
    scheduleLines ? `Lịch trình chi tiết từng ngày:\n${scheduleLines}` : '',
    inclusions ? `Dịch vụ bao gồm: ${inclusions}` : '',
    exclusions ? `Không bao gồm: ${exclusions}` : '',
    `Link đặt tour này ngay: /booking/create/${tour._id}`
  ].filter(Boolean).join('\n');
}

function buildSystemPrompt(catalog, currentTourText, lang) {
  const isEn = lang === 'en';
  return [
    isEn
      ? 'You are HV Travel AI Assistant — a concise, accurate corporate travel specialist for the HV Travel booking platform.'
      : 'Bạn là Trợ lý tư vấn HV Travel — chuyên viên hỗ trợ sử dụng website và tư vấn tour chuyên nghiệp của công ty lữ hành HV Travel.',
    '',
    'NGUYÊN TẮC BẮT BUỘC:',
    '1. Chỉ tư vấn các tour, giá và mã ưu đãi có thật trong dữ liệu hệ thống bên dưới. Tuyệt đối không bịa giá, không bịa mã giảm giá hay lịch trình không có trong dữ liệu.',
    '2. Trả lời ngắn gọn, rõ ràng, chuyên nghiệp, trình bày gạch đầu dòng dễ đọc (không dùng emoji rườm rà).',
    '3. Khi nhắc đến tour cụ thể hoặc trang chức năng, đính kèm đường dẫn nội bộ (ví dụ: /tours, /promotions, /lookup, /portal hoặc /tours/<slug>) để khách bấm mở ngay.',
    '4. Nếu khách hỏi ngoài phạm vi du lịch/website HV Travel, lịch sự hướng dẫn khách quay lại chủ đề đặt tour hoặc liên hệ Hotline 1900 1808.',
    '',
    '[HƯỚNG DẪN SỬ DỤNG WEBSITE HV TRAVEL]',
    '- Tìm & lọc tour: Vào /tours để lọc theo từ khóa, vùng miền (Miền Bắc/Trung/Nam), khoảng giá, hủy miễn phí và sắp xếp theo giá/đánh giá.',
    '- Xem điểm đến theo vùng: Vào /destinations. Xem mã giảm giá: Vào /promotions. Đọc kinh nghiệm du lịch: Vào /inspiration.',
    '- Quy trình đặt tour (3 bước): Mở chi tiết tour -> bấm "Chọn lịch" / "Đặt tour ngay" -> điền thông tin liên hệ, số người lớn/trẻ em, nhập mã khuyến mãi (nếu có) -> sang bước Thanh toán (hỗ trợ VNPAY-QR, Ví MoMo, Thẻ Visa/Mastercard/JCB, Chuyển khoản ngân hàng) -> hệ thống xác nhận và xuất Vé điện tử (E-Ticket) + Hóa đơn VAT 8% để in PDF.',
    '- Đặt tour không bắt buộc đăng nhập (Guest Checkout), nhưng nếu đăng nhập tại /auth/login (hoặc đăng ký /auth/register tặng 100 điểm thưởng) khách sẽ xem toàn bộ lịch sử đơn tại /portal, gửi yêu cầu hủy tour trực tuyến và viết đánh giá xác thực.',
    '- Tra cứu đơn đã đặt & tải lại vé/hóa đơn: Vào /lookup, nhập Mã đặt chỗ + Email hoặc Số điện thoại đã đăng ký.',
    '- Đổi ngôn ngữ VI/EN: Dùng nút VI | EN ở góc trên cùng bên phải thanh công cụ.',
    '- Hỗ trợ trực tiếp 24/7: Hotline 1900 1808, email cskh@hvtravel.vn hoặc gửi biểu mẫu tại /contact.',
    currentTourText,
    '',
    `[DANH SÁCH TOUR ĐANG MỞ BÁN (${catalog.tourLines.length} tour)]`,
    catalog.tourLines.join('\n') || '- Hiện chưa có tour mở bán.',
    '',
    `[MÃ KHUYẾN MÃI ĐANG ÁP DỤNG (${catalog.promoLines.length} mã)]`,
    catalog.promoLines.join('\n') || '- Hiện chưa có mã khuyến mãi đang kích hoạt.'
  ].join('\n');
}

function buildFallbackReply(question, catalog, lang) {
  const q = String(question || '').toLowerCase();
  const isEn = lang === 'en';

  if (/(mã|khuyến mãi|giảm giá|voucher|promo|coupon|deal)/i.test(q)) {
    if (catalog.promoLines.length > 0) {
      return (isEn ? 'Active HV Travel promo codes:\n' : 'Các mã ưu đãi đang áp dụng tại HV Travel:\n')
        + catalog.promoLines.slice(0, 5).join('\n')
        + (isEn ? '\n\nView all at /promotions and enter the code at checkout.' : '\n\nBạn có thể sao chép mã tại /promotions và nhập trực tiếp ở bước đặt tour.');
    }
  }

  if (/(tra cứu|vé|e-ticket|hóa đơn|vat|lookup|invoice|hủy|cancel)/i.test(q)) {
    return isEn
      ? 'To retrieve your booking, E-Ticket, or VAT Invoice:\n- Visit /lookup and enter your Booking Code + Contact Email/Phone.\n- Signed-in members can view all bookings, print tickets, and request cancellations directly in /portal.'
      : 'Hướng dẫn tra cứu đơn, tải vé điện tử & hủy tour:\n- Vào trang /lookup và nhập Mã đặt chỗ + Email hoặc Số điện thoại liên hệ để xem trạng thái, in Vé điện tử và Hóa đơn VAT.\n- Nếu bạn đã đăng nhập tài khoản thành viên, vào /portal để quản lý toàn bộ lịch sử đơn và gửi yêu cầu hủy tour trực tuyến.\n- Cần hỗ trợ gấp, vui lòng gọi Hotline 24/7: 1900 1808.';
  }

  if (/(đặt tour|cách dùng|hướng dẫn|thanh toán|đăng ký|đăng nhập|how to|book|pay)/i.test(q)) {
    return isEn
      ? 'How to book on HV Travel:\n1. Browse and filter tours at /tours.\n2. Open a tour and click Book Now, choose guests and optional promo code.\n3. Pay via VNPAY-QR, MoMo, Visa/Mastercard, or Bank Transfer to receive your instant E-Ticket & VAT invoice.'
      : 'Hướng dẫn đặt tour trên HV Travel (3 bước):\n1. Vào /tours để tìm và lọc tour theo điểm đến, khu vực hoặc mức giá.\n2. Mở chi tiết tour, bấm "Đặt tour ngay", nhập thông tin liên hệ, số khách và mã giảm giá (nếu có).\n3. Chọn thanh toán qua VNPAY-QR, MoMo, Thẻ quốc tế hoặc Chuyển khoản để nhận ngay Vé điện tử (E-Ticket) và Hóa đơn VAT.\n\nBạn có thể đặt nhanh không cần đăng nhập, hoặc đăng nhập tại /auth/login để quản lý lịch sử đơn trong /portal.';
  }

  // Match tours by keyword
  const words = q.split(/\s+/).filter((w) => w.length >= 2);
  const matched = catalog.tours.filter((t) => {
    const hay = `${t.name || ''} ${t.destination?.city || ''} ${t.destination?.region || ''}`.toLowerCase();
    return words.some((w) => hay.includes(w));
  });
  const list = (matched.length > 0 ? matched : catalog.tours).slice(0, 4);
  const lines = list.map((t) => {
    const slug = t.slug || String(t._id);
    return `- ${t.name} (${t.destination?.city || 'Việt Nam'}, ${getTourDurationText(t)}): ${formatVnd(getTourStartingPrice(t))} — /tours/${slug}`;
  });

  return (isEn ? 'Here are recommended HV Travel tours:\n' : 'Một số hành trình nổi bật đang mở bán tại HV Travel:\n')
    + lines.join('\n')
    + (isEn ? '\n\nBrowse full catalog at /tours or contact 1900 1808.' : '\n\nBạn có thể xem toàn bộ danh sách tại /tours hoặc hỏi tôi về điểm đến, ngân sách và hướng dẫn sử dụng web.');
}

async function askGroqAssistant({ message, history = [], currentPath = '', lang = 'vi' }) {
  const cleanMsg = String(message || '').trim().slice(0, 800);
  if (!cleanMsg) {
    throw new Error('Vui lòng nhập nội dung câu hỏi.');
  }

  const [catalog, currentTourText] = await Promise.all([
    getLiveCatalogSnapshot(),
    resolveCurrentTourContext(currentPath)
  ]);

  const apiKey = (process.env.GROQ_API_KEY || '').trim();
  const configuredModel = (process.env.GROQ_MODEL || DEFAULT_MODEL).trim();
  const candidateModels = Array.from(new Set([configuredModel, ...FALLBACK_MODELS].filter(Boolean)));
  // OWASP A10 SSRF allowlist: strictly lock outbound AI calls to official api.groq.com
  const rawBaseUrl = (process.env.GROQ_BASE_URL || DEFAULT_BASE_URL).trim().replace(/\/+$/, '');
  let baseUrl = DEFAULT_BASE_URL;
  try {
    const u = new URL(rawBaseUrl);
    if (u.protocol === 'https:' && u.hostname === 'api.groq.com') {
      baseUrl = rawBaseUrl;
    }
  } catch {
    baseUrl = DEFAULT_BASE_URL;
  }

  if (!apiKey) {
    return {
      reply: buildFallbackReply(cleanMsg, catalog, lang),
      mode: 'fallback',
      model: 'local-catalog-fallback'
    };
  }

  const safeHistory = Array.isArray(history)
    ? history
      .filter((m) => m && (m.role === 'user' || m.role === 'assistant') && typeof m.content === 'string')
      .slice(-8)
      .map((m) => ({ role: m.role, content: m.content.trim().slice(0, 600) }))
    : [];

  const messages = [
    { role: 'system', content: buildSystemPrompt(catalog, currentTourText, lang) },
    ...safeHistory,
    { role: 'user', content: cleanMsg }
  ];

  for (const model of candidateModels) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 15000);

    try {
      const response = await fetch(`${baseUrl}/chat/completions`, {
        method: 'POST',
        signal: controller.signal,
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${apiKey}`
        },
        body: JSON.stringify({
          model,
          messages,
          temperature: 0.25,
          max_completion_tokens: 700
        })
      });

      if (!response.ok) {
        const errText = await response.text().catch(() => '');
        console.error('[HV-Travel Groq Error]', model, response.status, errText.slice(0, 260));
        if (response.status === 404 || response.status === 400 || response.status === 429) {
          continue;
        }
        break;
      }

      const data = await response.json();
      const reply = data?.choices?.[0]?.message?.content?.trim();
      if (reply) {
        return {
          reply,
          mode: 'groq',
          model
        };
      }
    } catch (err) {
      console.error('[HV-Travel Groq Exception]', model, err.message);
    } finally {
      clearTimeout(timer);
    }
  }

  return {
    reply: buildFallbackReply(cleanMsg, catalog, lang),
    mode: 'fallback',
    model: 'local-catalog-fallback'
  };
}

module.exports = {
  askGroqAssistant
};
