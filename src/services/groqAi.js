const { getDb, tryObjectId } = require('../config/db');
const cache = require('./cache');
const { recordAiTokens } = require('../middlewares/security');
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

function toIsoDate(d) {
  const dt = d ? new Date(d) : new Date(Date.now() + 7 * 86400000);
  if (Number.isNaN(dt.getTime())) {
    return new Date(Date.now() + 7 * 86400000).toISOString().slice(0, 10);
  }
  return dt.toISOString().slice(0, 10);
}

function getUpcomingIsoDates(tour) {
  const now = Date.now();
  const out = [];
  if (Array.isArray(tour?.departures)) {
    for (const dep of tour.departures) {
      if (!dep || !dep.startDate) continue;
      const dt = new Date(dep.startDate);
      if (!Number.isNaN(dt.getTime()) && dt.getTime() >= now - 86400000) {
        out.push(dt.toISOString().slice(0, 10));
      }
    }
  }
  const unique = Array.from(new Set(out)).sort();
  if (unique.length >= 3) return unique.slice(0, 4);

  // Fill with upcoming Saturday/Wednesday departures if tour has few stored dates
  let cursor = new Date(now + 4 * 86400000);
  while (unique.length < 4) {
    const iso = cursor.toISOString().slice(0, 10);
    if (!unique.includes(iso)) unique.push(iso);
    cursor = new Date(cursor.getTime() + 5 * 86400000);
  }
  return unique.slice(0, 4);
}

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
      return `- [ID:${t._id}] ${t.name} | Điểm đến: ${city} (${region}) | Thời lượng: ${dur} | Giá người lớn: ${formatVnd(price)}${disc > 0 ? ` (giảm ${disc}%)` : ''} | Còn ${spots} chỗ | ${cancel} | Đường dẫn: /tours/${slug}`;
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
  if (!currentPath || typeof currentPath !== 'string') return { tour: null, text: '' };
  const match = currentPath.match(/^\/tours\/([^/?#]+)/i);
  if (!match) return { tour: null, text: '' };

  const slugOrId = decodeURIComponent(match[1]);
  const tour = await cache.getOrSet(`ai:tour:${slugOrId}`, 60000, async () => {
    const db = await getDb();
    const oid = tryObjectId(slugOrId);
    return (oid && await db.collection('Tours').findOne({ _id: oid }))
      || await db.collection('Tours').findOne({ slug: slugOrId });
  });
  if (!tour) return { tour: null, text: '' };

  const adultPrice = getTourStartingPrice(tour);
  const childPrice = toNumber(tour.price?.child, Math.round(adultPrice * 0.7));
  const infantPrice = toNumber(tour.price?.infant, Math.round(adultPrice * 0.2));
  const highlights = Array.isArray(tour.highlights) ? tour.highlights.slice(0, 8).join('; ') : '';
  const inclusions = Array.isArray(tour.generatedInclusions) ? tour.generatedInclusions.slice(0, 10).join('; ') : '';
  const exclusions = Array.isArray(tour.generatedExclusions) ? tour.generatedExclusions.slice(0, 10).join('; ') : '';
  const scheduleLines = Array.isArray(tour.schedule)
    ? tour.schedule.slice(0, 10).map((s) => `  + Ngày ${s.day || 1} (${s.title || ''}): ${stripHtml(s.description || '', 260)}`).join('\n')
    : '';
  const departureDates = getUpcomingIsoDates(tour).join(', ');

  const text = [
    '\n[CHI TIẾT ĐẦY ĐỦ CỦA TOUR KHÁCH ĐANG XEM HIỆN TẠI — ƯU TIÊN DÙNG TOUR NÀY KHI KHÁCH HỎI HOẶC ĐẶT "TOUR NÀY"]',
    `ID tour: ${tour._id}`,
    `Tên tour: ${tour.name}`,
    `Mã tour: ${tour.code || '—'} | Thành phố: ${tour.destination?.city || '—'} (${tour.destination?.region || 'Việt Nam'}) | Thời lượng: ${getTourDurationText(tour)}`,
    `Đánh giá: ${toNumber(tour.rating, 4.8).toFixed(1)}/5 (${toNumber(tour.reviewCount, 0)} lượt đánh giá)`,
    `Giá người lớn: ${formatVnd(adultPrice)} | Giá trẻ em (2–11 tuổi): ${formatVnd(childPrice)} | Em bé (< 2 tuổi): ${formatVnd(infantPrice)}`,
    `Lịch khởi hành gần nhất: ${departureDates}`,
    `Số chỗ còn trống: ${getTourRemainingSpots(tour)} / ${toNumber(tour.maxParticipants, 20)} chỗ`,
    `Chính sách hủy: ${tour.cancellationPolicy?.summary || 'Miễn phí hủy hoặc đổi ngày trước 48 giờ so với giờ khởi hành.'}`,
    `Mô tả tổng quan: ${stripHtml(tour.description || tour.shortDescription || '', 450)}`,
    highlights ? `Điểm nổi bật: ${highlights}` : '',
    scheduleLines ? `Lịch trình chi tiết từng ngày:\n${scheduleLines}` : '',
    inclusions ? `Dịch vụ bao gồm: ${inclusions}` : '',
    exclusions ? `Không bao gồm: ${exclusions}` : '',
    `Link đặt tour này ngay: /booking/create/${tour._id}`
  ].filter(Boolean).join('\n');

  return { tour, text };
}

function buildSystemPrompt(catalog, currentTourText, lang) {
  const isEn = lang === 'en';
  return [
    isEn
      ? 'You are HV Travel Virtual Assistant — a concise, accurate travel booking specialist for HV Travel.'
      : 'Bạn là Trợ lý tư vấn & đặt tour của HV Travel — chuyên viên hỗ trợ khách hàng tìm tour, giải đáp thủ tục khởi hành và tạo đơn đặt chỗ trực tiếp ngay trên khung chat.',
    '',
    'NGUYÊN TẮC BẮT BUỘC:',
    '1. Chỉ tư vấn các tour, giá và mã ưu đãi có thật trong dữ liệu bên dưới. Tuyệt đối không bịa giá, không bịa mã giảm giá hay lịch trình.',
    '2. Trả lời ngắn gọn, rõ ràng, chuyên nghiệp, trình bày gạch đầu dòng dễ đọc (không dùng emoji, không nhắc tên công nghệ nội bộ).',
    '3. Khi nhắc đến tour cụ thể hoặc trang chức năng, đính kèm đường dẫn nội bộ (ví dụ: /tours, /promotions, /lookup, /portal hoặc /tours/<slug>) để khách bấm mở ngay.',
    '4. ĐẶT TOUR TRỰC TIẾP TRONG CHAT: Khi khách có ý định đặt tour, giữ chỗ hoặc yêu cầu đặt giúp (ví dụ: "đặt tour này", "đặt giúp tôi 2 người lớn đi Đà Nẵng", "giữ chỗ ngày ..."), hãy xác nhận ngắn gọn thông tin tour và BẮT BUỘC thêm khối JSON sau vào cuối câu trả lời (không đặt trong code fence markdown):',
    '<<<BOOKING_DRAFT>>>',
    '{"tourId":"<ID tour thật từ danh sách>","adults":2,"children":0,"infants":0,"startDate":"YYYY-MM-DD","couponCode":"","contactName":"","contactEmail":"","contactPhone":"","joinMode":"GroupJoin"}',
    '<<<END_BOOKING_DRAFT>>>',
    'Trong đó joinMode là một trong: "GroupJoin" (ghép đoàn linh hoạt), "JoinGuaranteed" (ưu tiên đoàn đã đủ khách), hoặc "PrivateRequest" (đoàn riêng). Chỉ chèn khối <<<BOOKING_DRAFT>>> khi khách thực sự muốn đặt hoặc mở phiếu đặt chỗ.',
    '5. Nếu khách hỏi ngoài phạm vi du lịch/website HV Travel, lịch sự hướng dẫn khách quay lại chủ đề đặt tour hoặc liên hệ Hotline 1900 1808.',
    '',
    '[HƯỚNG DẪN SỬ DỤNG WEBSITE & THỦ TỤC KHỞI HÀNH]',
    '- Đặt trực tiếp qua trợ lý hoặc vào /tours -> chọn tour -> chọn ngày khởi hành (hỗ trợ ghép đoàn nếu ngày ít khách hoặc chọn ngày đã đủ đoàn chắc chắn khởi hành) -> điền thông tin -> chọn cọc 30% giữ chỗ hoặc thanh toán 100% -> nhận Vé điện tử (E-Ticket) và Hóa đơn VAT.',
    '- Tra cứu đơn & tải lại vé: Vào /lookup, nhập Mã đặt chỗ + Email/Số điện thoại. Thành viên đăng nhập tại /auth/login xem toàn bộ chuyến đi và lịch trình chuẩn bị tại /portal.',
    '- Hỗ trợ trực tiếp 24/7: Hotline 1900 1808, email cskh@hvtravel.vn hoặc /contact.',
    currentTourText,
    '',
    `[DANH SÁCH TOUR ĐANG MỞ BÁN (${catalog.tourLines.length} tour)]`,
    catalog.tourLines.join('\n') || '- Hiện chưa có tour mở bán.',
    '',
    `[MÃ KHUYẾN MÃI ĐANG ÁP DỤNG (${catalog.promoLines.length} mã)]`,
    catalog.promoLines.join('\n') || '- Hiện chưa có mã khuyến mãi đang kích hoạt.'
  ].join('\n');
}

function hydrateBookingDraft(rawDraft, catalog, currentTour, customerUser) {
  let tour = null;
  if (rawDraft?.tourId) {
    tour = catalog.tours.find((t) => String(t._id) === String(rawDraft.tourId)) || null;
  }
  if (!tour && currentTour && (!rawDraft?.tourId || String(currentTour._id) === String(rawDraft.tourId))) {
    tour = currentTour;
  }
  if (!tour && currentTour) {
    tour = currentTour;
  }
  if (!tour && catalog.tours.length > 0) {
    tour = catalog.tours[0];
  }
  if (!tour) return null;

  const adultPrice = getTourStartingPrice(tour);
  const childPrice = toNumber(tour.price?.child, Math.round(adultPrice * 0.7));
  const infantPrice = toNumber(tour.price?.infant, Math.round(adultPrice * 0.2));
  const adults = Math.max(1, Math.min(30, parseInt(rawDraft?.adults, 10) || 2));
  const children = Math.max(0, Math.min(20, parseInt(rawDraft?.children, 10) || 0));
  const infants = Math.max(0, Math.min(10, parseInt(rawDraft?.infants, 10) || 0));
  const upcomingDates = getUpcomingIsoDates(tour);
  const startDate = rawDraft?.startDate && /^\d{4}-\d{2}-\d{2}$/.test(String(rawDraft.startDate))
    ? String(rawDraft.startDate)
    : upcomingDates[0];
  const joinMode = ['GroupJoin', 'JoinGuaranteed', 'PrivateRequest'].includes(rawDraft?.joinMode)
    ? rawDraft.joinMode
    : 'GroupJoin';

  const estimatedSubtotal = adults * adultPrice + children * childPrice + infants * infantPrice;

  return {
    tourId: String(tour._id),
    tourName: tour.name,
    tourSlug: tour.slug || String(tour._id),
    city: tour.destination?.city || 'Việt Nam',
    duration: getTourDurationText(tour),
    adultPrice,
    childPrice,
    infantPrice,
    adults,
    children,
    infants,
    startDate,
    upcomingDates,
    joinMode,
    couponCode: String(rawDraft?.couponCode || '').trim().toUpperCase().slice(0, 32),
    contactName: String(rawDraft?.contactName || customerUser?.fullName || '').trim().slice(0, 80),
    contactEmail: String(rawDraft?.contactEmail || customerUser?.email || '').trim().slice(0, 120),
    contactPhone: String(rawDraft?.contactPhone || '').trim().slice(0, 24),
    estimatedSubtotal
  };
}

function detectLocalBookingIntent(question, catalog, currentTour, customerUser) {
  const q = String(question || '');
  if (!/(đặt tour|đặt ngay|đặt giúp|đặt chỗ|giữ chỗ|đăng ký tour|tạo đơn|book tour|book this|book now)/i.test(q)) {
    return null;
  }

  let matchedTour = currentTour || null;
  const lower = q.toLowerCase();
  const words = lower.split(/\s+/).filter((w) => w.length >= 2);
  const byKeyword = catalog.tours.find((t) => {
    const city = String(t.destination?.city || '').toLowerCase();
    const name = String(t.name || '').toLowerCase();
    return (city && lower.includes(city)) || words.filter((w) => name.includes(w)).length >= 2;
  });
  if (byKeyword) matchedTour = byKeyword;
  if (!matchedTour && catalog.tours.length > 0) matchedTour = catalog.tours[0];
  if (!matchedTour) return null;

  const adultMatch = q.match(/(\d+)\s*(người lớn|khách|người|adult)/i);
  const childMatch = q.match(/(\d+)\s*(trẻ em|bé|child)/i);
  const infantMatch = q.match(/(\d+)\s*(em bé|sơ sinh|infant)/i);
  const isoDateMatch = q.match(/(\d{4}-\d{2}-\d{2})/);
  let startDate = isoDateMatch ? isoDateMatch[1] : '';
  if (!startDate) {
    const vnDate = q.match(/(\d{1,2})[/-](\d{1,2})[/-](\d{4})/);
    if (vnDate) {
      startDate = `${vnDate[3]}-${vnDate[2].padStart(2, '0')}-${vnDate[1].padStart(2, '0')}`;
    }
  }
  const promoMatch = catalog.promos.find((p) => p.code && lower.includes(String(p.code).toLowerCase()));
  const joinMode = /(đoàn riêng|riêng tư|private)/i.test(lower)
    ? 'PrivateRequest'
    : (/(đủ đoàn|chắc chắn khởi hành)/i.test(lower) ? 'JoinGuaranteed' : 'GroupJoin');

  return hydrateBookingDraft({
    tourId: String(matchedTour._id),
    adults: adultMatch ? parseInt(adultMatch[1], 10) : 2,
    children: childMatch ? parseInt(childMatch[1], 10) : 0,
    infants: infantMatch ? parseInt(infantMatch[1], 10) : 0,
    startDate,
    couponCode: promoMatch ? promoMatch.code : '',
    joinMode
  }, catalog, matchedTour, customerUser);
}

function parseDraftFromReply(rawReply, cleanMsg, catalog, currentTour, customerUser) {
  const regex = /<<<BOOKING_DRAFT>>>([\s\S]*?)<<<END_BOOKING_DRAFT>>>/;
  const match = String(rawReply || '').match(regex);
  if (match) {
    const cleanReply = String(rawReply).replace(regex, '').trim();
    try {
      const parsed = JSON.parse(match[1].trim());
      const draft = hydrateBookingDraft(parsed, catalog, currentTour, customerUser);
      return { reply: cleanReply, bookingDraft: draft };
    } catch {
      return { reply: cleanReply, bookingDraft: detectLocalBookingIntent(cleanMsg, catalog, currentTour, customerUser) };
    }
  }
  return {
    reply: String(rawReply || '').trim(),
    bookingDraft: detectLocalBookingIntent(cleanMsg, catalog, currentTour, customerUser)
  };
}

function buildFallbackReply(question, catalog, currentTour, customerUser, lang) {
  const q = String(question || '').toLowerCase();
  const isEn = lang === 'en';
  const localDraft = detectLocalBookingIntent(question, catalog, currentTour, customerUser);

  if (localDraft) {
    return {
      reply: isEn
        ? `I have prepared a quick booking form for **${localDraft.tourName}** below. Please verify your departure date, guest count, and contact details, then click Confirm to proceed to payment.`
        : `Tôi đã chuẩn bị sẵn phiếu đặt chỗ cho hành trình **${localDraft.tourName}** ngay bên dưới. Bạn hãy kiểm tra ngày khởi hành, số lượng khách, điền thông tin liên hệ và bấm "Xác nhận tạo đơn & Thanh toán" để hoàn tất ngay.`,
      bookingDraft: localDraft
    };
  }

  if (/(mã|khuyến mãi|giảm giá|voucher|promo|coupon|deal)/i.test(q)) {
    if (catalog.promoLines.length > 0) {
      return {
        reply: (isEn ? 'Active HV Travel promo codes:\n' : 'Các mã ưu đãi đang áp dụng tại HV Travel:\n')
          + catalog.promoLines.slice(0, 5).join('\n')
          + (isEn ? '\n\nView all at /promotions and enter the code at checkout.' : '\n\nBạn có thể sao chép mã tại /promotions và nhập trực tiếp ở bước đặt tour.'),
        bookingDraft: null
      };
    }
  }

  if (/(tra cứu|vé|e-ticket|hóa đơn|vat|lookup|invoice|hủy|cancel)/i.test(q)) {
    return {
      reply: isEn
        ? 'To retrieve your booking, E-Ticket, or VAT Invoice:\n- Visit /lookup and enter your Booking Code + Contact Email/Phone.\n- Signed-in members can view all bookings, print tickets, and request cancellations directly in /portal.'
        : 'Hướng dẫn tra cứu đơn, tải vé điện tử & hủy tour:\n- Vào trang /lookup và nhập Mã đặt chỗ + Email hoặc Số điện thoại liên hệ để xem trạng thái, in Vé điện tử và Hóa đơn VAT.\n- Nếu bạn đã đăng nhập tài khoản thành viên, vào /portal để quản lý toàn bộ lịch sử đơn và gửi yêu cầu hủy tour trực tuyến.\n- Cần hỗ trợ gấp, vui lòng gọi Hotline 24/7: 1900 1808.',
      bookingDraft: null
    };
  }

  if (/(cách dùng|hướng dẫn|thanh toán|đăng ký|đăng nhập|how to|pay)/i.test(q)) {
    return {
      reply: isEn
        ? 'How to book on HV Travel:\n1. Tell me which tour you want to book right here, or browse at /tours.\n2. Choose your departure date (group-join or guaranteed departure), guest counts, and optional promo code.\n3. Pay 30% deposit or 100% via VNPAY-QR, MoMo, Card, or Bank Transfer to receive your E-Ticket & VAT invoice.'
        : 'Hướng dẫn đặt tour trên HV Travel:\n1. Bạn có thể nhắn trực tiếp "Đặt tour [tên điểm đến] cho 2 người lớn" ngay tại khung chat này, hoặc chọn tour tại /tours.\n2. Chọn ngày khởi hành (hỗ trợ ghép đoàn linh hoạt hoặc chọn ngày đã đủ đoàn), điền thông tin khách và mã giảm giá (nếu có).\n3. Thanh toán cọc 30% giữ chỗ hoặc thanh toán 100% qua VNPAY-QR, MoMo, Thẻ quốc tế hoặc Chuyển khoản để nhận ngay Vé điện tử và Hóa đơn VAT.',
      bookingDraft: null
    };
  }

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

  return {
    reply: (isEn ? 'Here are recommended HV Travel tours:\n' : 'Một số hành trình nổi bật đang mở bán tại HV Travel:\n')
      + lines.join('\n')
      + (isEn ? '\n\nTell me "Book [tour name] for 2 adults" to create a reservation right here, or browse /tours.' : '\n\nBạn có thể nhắn "Đặt tour [điểm đến] cho 2 người lớn" để tạo đơn ngay tại đây, hoặc xem thêm tại /tours.'),
    bookingDraft: null
  };
}

async function askGroqAssistant({ message, history = [], currentPath = '', lang = 'vi', budgetExceeded = false, customerUser = null }) {
  const cleanMsg = String(message || '').trim().slice(0, 500);
  if (!cleanMsg) {
    throw new Error('Vui lòng nhập nội dung câu hỏi.');
  }

  const [catalog, currentTourCtx] = await Promise.all([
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

  // If daily AI token budget is exhausted or key is absent, gracefully serve from local live catalog without burning external tokens
  if (!apiKey || budgetExceeded) {
    const fb = buildFallbackReply(cleanMsg, catalog, currentTourCtx.tour, customerUser, lang);
    return {
      reply: fb.reply,
      bookingDraft: fb.bookingDraft,
      mode: budgetExceeded ? 'budget-fallback' : 'fallback'
    };
  }

  const safeHistory = Array.isArray(history)
    ? history
      .filter((m) => m && (m.role === 'user' || m.role === 'assistant') && typeof m.content === 'string')
      .slice(-6)
      .map((m) => ({ role: m.role, content: m.content.trim().slice(0, 450) }))
    : [];

  const messages = [
    { role: 'system', content: buildSystemPrompt(catalog, currentTourCtx.text, lang) },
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
          max_completion_tokens: 650
        })
      });

      if (!response.ok) {
        const errText = await response.text().catch(() => '');
        console.error('[HV-Travel AI Upstream Error]', model, response.status, errText.slice(0, 260));
        if (response.status === 404 || response.status === 400 || response.status === 429) {
          continue;
        }
        break;
      }

      const data = await response.json();
      const totalTokens = Number(data?.usage?.total_tokens) || 650;
      recordAiTokens(totalTokens);

      const rawReply = data?.choices?.[0]?.message?.content?.trim();
      if (rawReply) {
        const parsed = parseDraftFromReply(rawReply, cleanMsg, catalog, currentTourCtx.tour, customerUser);
        return {
          reply: parsed.reply,
          bookingDraft: parsed.bookingDraft,
          mode: 'assistant'
        };
      }
    } catch (err) {
      console.error('[HV-Travel AI Exception]', model, err.message);
    } finally {
      clearTimeout(timer);
    }
  }

  const fb = buildFallbackReply(cleanMsg, catalog, currentTourCtx.tour, customerUser, lang);
  return {
    reply: fb.reply,
    bookingDraft: fb.bookingDraft,
    mode: 'fallback'
  };
}

module.exports = {
  askGroqAssistant,
  toIsoDate
};
