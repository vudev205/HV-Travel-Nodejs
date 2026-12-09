const { getDb, tryObjectId } = require('../config/db');
const cache = require('./cache');
const { recordAiTokens } = require('../middlewares/security');
const {
  getTourDepartures,
  getLiveOperationsSummary,
  findNearestGuaranteedDeparture,
  calculateBookingPricing
} = require('./departureService');
const {
  toNumber,
  slugify,
  formatVnd,
  formatDate,
  stripHtml,
  getTourStartingPrice,
  getTourDurationText
} = require('./dataHelpers');

const DEFAULT_BASE_URL = 'https://api.groq.com/openai/v1';
const DEFAULT_MODEL = 'openai/gpt-oss-120b';
const FALLBACK_MODELS = ['openai/gpt-oss-120b', 'openai/gpt-oss-20b', 'qwen/qwen3.8-27b'];
const WEEKDAYS_VI = ['Chủ nhật', 'Thứ 2', 'Thứ 3', 'Thứ 4', 'Thứ 5', 'Thứ 6', 'Thứ 7'];

function toIsoDate(d) {
  const dt = d ? new Date(d) : new Date(Date.now() + 7 * 86400000);
  if (Number.isNaN(dt.getTime())) {
    return new Date(Date.now() + 7 * 86400000).toISOString().slice(0, 10);
  }
  return dt.toISOString().slice(0, 10);
}

function makeCustomNoGroupDeparture(tour, dateIso) {
  if (!tour || !/^\d{4}-\d{2}-\d{2}$/.test(String(dateIso || ''))) return null;
  const dt = new Date(`${dateIso}T00:00:00Z`);
  if (Number.isNaN(dt.getTime())) return null;
  const adultPrice = getTourStartingPrice(tour);
  const childPrice = toNumber(tour.price?.child, Math.round(adultPrice * 0.7));
  const infantPrice = toNumber(tour.price?.infant, Math.round(adultPrice * 0.2));
  const singleSupplement = toNumber(tour.price?.singleSupplement, Math.round(adultPrice * 0.25));
  const maxSeats = Math.max(8, toNumber(tour.maxParticipants, 20));
  const minGroupSize = Math.max(4, Math.min(maxSeats, toNumber(tour.minGroupSize, 6)));
  return {
    dateIso,
    dateDisplay: formatDate(dt),
    weekdayVi: WEEKDAYS_VI[dt.getUTCDay()] || '',
    departureCode: '',
    guideName: '',
    adultPrice,
    childPrice,
    infantPrice,
    singleSupplement,
    minGroupSize,
    maxSeats,
    enrolledCount: 0,
    remainingSeats: maxSeats,
    neededForGuarantee: minGroupSize,
    poolStatus: 'NoGroup'
  };
}

function formatDepartureSummary(dep) {
  if (!dep) return '';
  if (dep.poolStatus === 'SoldOut') {
    return `${dep.dateDisplay} (${dep.weekdayVi}): Hết chỗ`;
  }
  if (dep.poolStatus === 'Guaranteed') {
    return `${dep.dateDisplay} (${dep.weekdayVi}): ĐÃ ĐỦ ĐOÀN - Chắc chắn khởi hành (${dep.enrolledCount}/${dep.maxSeats} khách, còn ${dep.remainingSeats} chỗ, ${formatVnd(dep.adultPrice)})`;
  }
  return `${dep.dateDisplay} (${dep.weekdayVi}): ĐANG MỞ GHÉP ĐOÀN - hiện có ${dep.enrolledCount}/${dep.minGroupSize} khách (cần thêm ${dep.neededForGuarantee} khách để đủ đoàn, còn ${dep.remainingSeats} chỗ, ${formatVnd(dep.adultPrice)})`;
}

function cleanAssistantReply(rawText) {
  let text = String(rawText || '');
  // Strip any incomplete or dangling internal markers
  text = text.replace(/<<<(?:BOOKING_DRAFT|DEPARTURE_CHECK)[\s\S]*$/g, '');
  // Normalize special Unicode whitespace & non-breaking hyphens emitted by LLMs
  text = text.replace(/[\u00A0\u202F]/g, ' ').replace(/\u2011/g, '-');
  // Normalize HTML line breaks before line splitting
  text = text.replace(/<br\s*\/?>/gi, ' · ');
  // Strip stray HTML tags cleanly
  text = text.replace(/<\/?[a-z][^>]*>/gi, '');
  // Convert single-asterisk italics (*Lưu ý:*) into bold (**Lưu ý:**) so raw * never shows
  text = text.replace(/(^|[^*])\*([^*\n]+)\*(?!\*)/g, '$1**$2**');

  const rawLines = text.split(/\r?\n/);
  const outLines = [];

  for (const rawLine of rawLines) {
    const trimmed = rawLine.trim();
    // Skip Markdown table separator lines (|---|---|)
    // Character-class check instead of a nested-quantifier regex (ReDoS-safe)
    if (/^[|:\s-]+$/.test(trimmed) && trimmed.includes('|') && trimmed.includes('-')) {
      continue;
    }
    // Convert Markdown pipe table rows into clean bullet lines
    if (trimmed.startsWith('|') && trimmed.includes('|', 1)) {
      const cells = trimmed
        .replace(/^\|/, '')
        .replace(/\|$/, '')
        .split('|')
        .map((c) => c.trim())
        .filter((c) => c && !/^[0-9a-f]{24}$/i.test(c) && !/^T\d{1,3}$/i.test(c));
      if (cells.length === 0) continue;
      // Drop table header row (e.g. "Tour ID | Tên tour | Giá | Lịch khởi hành")
      const headerHit = cells.filter((c) => /^(tour id|mã tour|tên tour|giá|lịch khởi hành|trạng thái|điểm đến|thời lượng)$/i.test(c)).length;
      if (headerHit >= 2) continue;
      outLines.push(`- ${cells.join(' · ')}`);
      continue;
    }
    // Strip any accidental 24-char MongoDB hex IDs or raw ref labels (both [T1] and bare "- T1 ")
    const cleaned = rawLine
      .replace(/\b[0-9a-f]{24}\b/gi, '')
      .replace(/\[(?:Ref:|ID:)?T\d{1,3}\]\s*/gi, '')
      .replace(/^(\s*-\s*)T\d{1,2}\s+/i, '$1')
      .replace(/\s{2,}/g, ' ')
      .trimEnd();
    outLines.push(cleaned);
  }

  return outLines
    .join('\n')
    .replace(/\n{3,}/g, '\n\n')
    .replace(/·\s*·/g, '·')
    .trim();
}

async function getLiveCatalogSnapshot() {
  return cache.getOrSet('ai:catalog_snapshot_v7', 45000, async () => {
    const db = await getDb();
    const [rawTours, promos] = await Promise.all([
      db.collection('Tours')
        .find({ status: { $nin: ['Deleted', 'Hidden', 'Draft'] } })
        .sort({ rating: -1, reviewCount: -1 })
        .limit(36)
        .toArray(),
      db.collection('Promotions')
        .find({ isActive: true, validTo: { $gte: new Date() } })
        .sort({ priority: 1, validTo: -1 })
        .limit(10)
        .toArray()
    ]);

    // Deduplicate tours by normalized name so identical seed records never repeat in AI replies
    const seenNames = new Set();
    const tours = [];
    for (const t of rawTours) {
      const norm = slugify(t.name || '');
      if (norm && seenNames.has(norm)) continue;
      if (norm) seenNames.add(norm);
      tours.push(t);
      if (tours.length >= 16) break;
    }

    const departuresByTourId = new Map();
    const refToTour = new Map();
    const depLists = await Promise.all(tours.map((t) => getTourDepartures(t).catch(() => [])));
    tours.forEach((t, idx) => {
      departuresByTourId.set(String(t._id), depLists[idx] || []);
      refToTour.set(`T${idx + 1}`, t);
    });

    const tourLinesBrowse = tours.map((t, idx) => {
      const ref = `T${idx + 1}`;
      const adult = getTourStartingPrice(t);
      const child = toNumber(t.price?.child, Math.round(adult * 0.7));
      const infant = toNumber(t.price?.infant, Math.round(adult * 0.2));
      const city = t.destination?.city || 'VN';
      const dur = getTourDurationText(t);
      const slug = t.slug || String(t._id);
      return `- [Ref:${ref}] ${t.name} | ${city} (${dur}) | NL: ${formatVnd(adult)}, TE(2-11t): ${formatVnd(child)}, Em bé(<2t): ${formatVnd(infant)} | /tours/${slug}`;
    });

    const tourLinesWithSchedule = tours.map((t, idx) => {
      const ref = `T${idx + 1}`;
      const adult = getTourStartingPrice(t);
      const child = toNumber(t.price?.child, Math.round(adult * 0.7));
      const infant = toNumber(t.price?.infant, Math.round(adult * 0.2));
      const city = t.destination?.city || 'VN';
      const dur = getTourDurationText(t);
      const slug = t.slug || String(t._id);
      const deps = depLists[idx] || [];
      const depBrief = deps.map((d) => (
        d.poolStatus === 'SoldOut'
          ? `${d.dateDisplay}(Hết chỗ)`
          : (d.poolStatus === 'Guaranteed'
            ? `${d.dateDisplay}(Đủ đoàn ${d.enrolledCount}k, còn ${d.remainingSeats} chỗ)`
            : `${d.dateDisplay}(Đang ghép ${d.enrolledCount}/${d.minGroupSize}k, cần thêm ${d.neededForGuarantee}k đủ đoàn, còn ${d.remainingSeats} chỗ)`)
      )).join('; ');
      return `- [${ref}] ${t.name} | ${city} (${dur}) | NL:${formatVnd(adult)}, TE(2-11t):${formatVnd(child)}, Bé(<2t):${formatVnd(infant)} | Lịch: ${depBrief || 'Chưa mở'} | /tours/${slug}`;
    });

    const poolingDigestLines = tours.map((t) => {
      const deps = (departuresByTourId.get(String(t._id)) || []).filter((d) => d.poolStatus === 'Pooling');
      if (deps.length === 0) return '';
      const shortDates = deps.map((d) => `${d.dateDisplay} (${d.enrolledCount}/${d.minGroupSize}k, thiếu ${d.neededForGuarantee})`).join('; ');
      const shortName = String(t.name || '').split('–')[0].trim() || t.name;
      const city = t.destination?.city || '';
      return `- ${shortName}${city && !shortName.toLowerCase().includes(city.toLowerCase()) ? ` (${city})` : ''}: ${shortDates}`;
    }).filter(Boolean);

    const promoLines = promos.map((p) => {
      const pct = toNumber(p.discountPercentage, 0);
      const flat = toNumber(p.discountValue, 0);
      const benefit = pct > 0 ? `Giảm ${pct}%` : (flat > 0 ? `Giảm ${formatVnd(flat)}` : 'Ưu đãi đặc biệt');
      const minSpend = toNumber(p.minimumSpend, 0);
      return `- Mã ${p.code}: ${benefit}${minSpend > 0 ? ` (đơn từ ${formatVnd(minSpend)})` : ''}, đến ${formatDate(p.validTo)}`;
    });

    return {
      tours,
      promos,
      tourLines: tourLinesWithSchedule,
      tourLinesBrowse,
      poolingDigestLines,
      promoLines,
      departuresByTourId,
      refToTour
    };
  });
}

async function resolveCurrentTourContext(currentPath) {
  if (!currentPath || typeof currentPath !== 'string') return { tour: null, departures: [], text: '' };
  const match = currentPath.match(/^\/tours\/([^/?#]+)/i);
  if (!match) return { tour: null, departures: [], text: '' };

  const slugOrId = decodeURIComponent(match[1]);
  const tour = await cache.getOrSet(`ai:tour:${slugOrId}`, 45000, async () => {
    const db = await getDb();
    const oid = tryObjectId(slugOrId);
    return (oid && await db.collection('Tours').findOne({ _id: oid }))
      || await db.collection('Tours').findOne({ slug: slugOrId });
  });
  if (!tour) return { tour: null, departures: [], text: '' };

  const departures = await getTourDepartures(tour).catch(() => []);
  const adultPrice = getTourStartingPrice(tour);
  const childPrice = toNumber(tour.price?.child, Math.round(adultPrice * 0.7));
  const infantPrice = toNumber(tour.price?.infant, Math.round(adultPrice * 0.2));
  const singleSupplement = toNumber(tour.price?.singleSupplement, Math.round(adultPrice * 0.25));
  const highlights = Array.isArray(tour.highlights) ? tour.highlights.slice(0, 8).join('; ') : '';
  const inclusions = Array.isArray(tour.generatedInclusions) ? tour.generatedInclusions.slice(0, 10).join('; ') : '';
  const exclusions = Array.isArray(tour.generatedExclusions) ? tour.generatedExclusions.slice(0, 10).join('; ') : '';
  const scheduleLines = Array.isArray(tour.schedule)
    ? tour.schedule.slice(0, 10).map((s) => `  + Ngày ${s.day || 1} (${s.title || ''}): ${stripHtml(s.description || '', 240)}`).join('\n')
    : '';
  const departureLines = departures.slice(0, 6).map((d) => `  + [${d.dateIso}] ${formatDepartureSummary(d)}`).join('\n');

  const text = [
    '\n[CHI TIẾT TOUR KHÁCH ĐANG XEM — Ref: TCUR]',
    `Tên tour: ${tour.name}`,
    `Điểm đến: ${tour.destination?.city || '—'} (${tour.destination?.region || 'Việt Nam'}) | Thời lượng: ${getTourDurationText(tour)}`,
    `Đánh giá: ${toNumber(tour.rating, 4.8).toFixed(1)}/5 (${toNumber(tour.reviewCount, 0)} đánh giá)`,
    `Giá người lớn: ${formatVnd(adultPrice)} | Trẻ em (2–11t): ${formatVnd(childPrice)} | Em bé (<2t): ${formatVnd(infantPrice)} | Phụ thu phòng đơn: ${formatVnd(singleSupplement)}`,
    `Lịch khởi hành & trạng thái ghép đoàn thực tế:\n${departureLines}`,
    `Chính sách hủy: ${tour.cancellationPolicy?.summary || 'Miễn phí hủy hoặc đổi ngày trước 48 giờ so với giờ khởi hành.'}`,
    `Tổng quan: ${stripHtml(tour.description || tour.shortDescription || '', 360)}`,
    highlights ? `Điểm nổi bật: ${highlights}` : '',
    scheduleLines ? `Lịch trình từng ngày:\n${scheduleLines}` : '',
    inclusions ? `Bao gồm: ${inclusions}` : '',
    exclusions ? `Không bao gồm: ${exclusions}` : '',
    `Đường dẫn tour: /tours/${tour.slug || tour._id}`
  ].filter(Boolean).join('\n');

  return { tour, departures, text };
}

function formatLiveOpsBulletin(opsSummary) {
  if (!opsSummary) return '';
  const ongoingLines = (opsSummary.ongoingGroups || []).slice(0, 6).map((g) => (
    `- ${g.tourName} (${g.city}): Ngày ${g.currentDay}/${g.totalDays} (${g.startDateDisplay}–${g.endDateDisplay}), ${g.enrolledCount} khách, HDV ${g.guideName}`
  ));
  const up = opsSummary.upcomingSummary || {};
  return [
    `[VẬN HÀNH ĐOÀN THỜI GIAN THỰC NGÀY ${opsSummary.asOfDate}]`,
    `Tổng tuyến mở bán: ${opsSummary.activeTourCount} tuyến | Đang diễn ra hôm nay: ${opsSummary.ongoingGroupCount} đoàn (${opsSummary.ongoingGuestCount} khách)`,
    `Sắp khởi hành 30 ngày tới: ${up.totalDepartures || 0} chuyến (${up.guaranteedCount || 0} đoàn đã đủ khách, ${up.poolingCount || 0} đoàn đang mở ghép, ${up.bookedGuests || 0} khách đã đặt chỗ)`,
    ongoingLines.length ? `Các đoàn đang đi hôm nay:\n${ongoingLines.join('\n')}` : ''
  ].filter(Boolean).join('\n');
}

const STOP_WORDS_VI = new Set([
  'tour', 'nao', 'co', 'di', 'khong', 'cho', 'toi', 'hoi', 'xem', 'goi', 'du', 'lich',
  'thang', 'ngay', 'nam', 'khach', 'nguoi', 'doan', 'nhung', 'cac', 'cua', 'vao', 'thi',
  'la', 'va', 've', 'gia', 'bao', 'nhieu', 'dat', 'muon', 'con', 'them', 'thieu', 'ghep',
  'rieng', 'em', 'be', 'tre', 'lon', 'nho', 'tuoi', 'hai', 'mot', 'bon', 'sau', 'dinh',
  'gia', 'dinh', 'gom', 'vo', 'chong', 'dua', 'free', 'mien', 'phi', 'cuoi', 'dau', 'giua',
  'chi', 'dang', 'nay', 'kia', 'gio', 'hien', 'sao', 'nhu', 'the', 'day', 'moi', 'thoi'
]);

function normalizeText(str) {
  return slugify(String(str || '')).replace(/-/g, ' ').trim();
}

function matchTourInText(rawText, catalog) {
  const norm = normalizeText(rawText);
  if (!norm) return null;
  const words = norm.split(/\s+/).filter((w) => w.length >= 2 && !STOP_WORDS_VI.has(w));
  if (words.length === 0) return null;

  let bestTour = null;
  let bestScore = 0;

  for (const t of catalog.tours) {
    const cityNorm = normalizeText(t.destination?.city || '');
    const regionNorm = normalizeText(t.destination?.region || '');
    const nameNorm = normalizeText(t.name || '');
    const hay = `${nameNorm} ${cityNorm} ${regionNorm}`;
    let score = 0;

    if (cityNorm && cityNorm.length >= 3 && norm.includes(cityNorm)) {
      score += 10;
    }

    // Match 2-word Vietnamese landmarks cleanly (e.g. "trang an", "hoi an", "ha long", "tam coc", "hang mua", "ba na", "hon mun")
    const nameWords = nameNorm.split(/\s+/).filter((w) => w.length >= 2 && !STOP_WORDS_VI.has(w));
    for (let i = 0; i < nameWords.length - 1; i++) {
      const bigram = `${nameWords[i]} ${nameWords[i + 1]}`;
      if (norm.includes(bigram)) score += 8;
    }

    // Match distinctive single tokens (e.g. "fansipan", "sapa", "vinwonders", "hue")
    let tokenHits = 0;
    for (const w of words) {
      if (w.length >= 3 && nameWords.includes(w)) {
        tokenHits += 1;
      }
    }
    if (tokenHits >= 2) score += tokenHits * 3;
    else if (tokenHits === 1 && words.some((w) => ['sapa', 'fansipan', 'hue', 'vinwonders', 'sunset'].includes(w) && hay.includes(w))) {
      score += 6;
    }

    if (score > bestScore) {
      bestScore = score;
      bestTour = t;
    }
  }

  return bestScore >= 6 ? bestTour : null;
}

function buildSystemPrompt(catalog, currentTourText, opsSummary, lang, cleanMsg = '', promptCtx = {}) {
  const isEn = lang === 'en';
  const now = new Date();
  const todayDisplay = formatDate(now);
  const todayWeekday = WEEKDAYS_VI[now.getDay()] || '';
  const todayYear = now.getFullYear();

  const showScheduleData = Boolean(promptCtx.showScheduleData);
  const isAllToursPool = Boolean(promptCtx.isAllToursPool);
  const matchedTour = promptCtx.matchedTour || null;
  const includePromos = Boolean(promptCtx.includePromos);

  // Token-efficient scoped tour feed: stays under ~900 prompt tokens so multi-turn chats NEVER hit Groq 8k TPM!
  let tourBlock = '';
  if (isAllToursPool) {
    tourBlock = `[CÁC ĐOÀN ĐANG THIẾU KHÁCH TOÀN HỆ THỐNG (CHƯA ĐỦ 6 KHÁCH)]\n${(catalog.poolingDigestLines || []).join('\n') || '- Hiện tất cả đoàn đã đủ khách.'}`;
  } else if (matchedTour) {
    const idx = catalog.tours.findIndex((t) => String(t._id) === String(matchedTour._id));
    const sourceLines = showScheduleData ? catalog.tourLines : (catalog.tourLinesBrowse || catalog.tourLines);
    const focused = idx >= 0 ? [sourceLines[idx]] : sourceLines.slice(0, 3);
    tourBlock = `[TOUR ĐANG TRAO ĐỔI]\n${focused.join('\n')}`;
  } else {
    const sourceLines = showScheduleData ? catalog.tourLines : (catalog.tourLinesBrowse || catalog.tourLines);
    const qNorm = normalizeText(cleanMsg);
    const qWords = qNorm.split(/\s+/).filter((w) => w.length >= 2 && !STOP_WORDS_VI.has(w));
    const matched = [];
    const rest = [];
    catalog.tours.forEach((t, i) => {
      const hay = normalizeText(`${t.name || ''} ${t.destination?.city || ''} ${t.destination?.region || ''}`);
      if (qWords.some((w) => hay.includes(w))) matched.push(sourceLines[i]);
      else rest.push(sourceLines[i]);
    });
    const selected = (matched.length > 0 ? matched.slice(0, 4) : rest.slice(0, 6));
    tourBlock = `[TOUR MỞ BÁN]\n${selected.join('\n') || '- Chưa có tour.'}`;
  }

  const opsBulletin = promptCtx.asksOngoingStats ? formatLiveOpsBulletin(opsSummary) : '';
  const promoBlock = includePromos
    ? `[MÃ ƯU ĐÃI]\n${catalog.promoLines.slice(0, 5).join('\n') || '- Chưa có mã.'}`
    : '';

  return [
    isEn
      ? `TODAY: ${todayDisplay} (${todayYear}). You are HV Travel Assistant.`
      : `HÔM NAY: ${todayWeekday}, ngày ${todayDisplay} (năm ${todayYear}). Bạn là Trợ lý tư vấn & đặt tour HV Travel.`,
    `TRUNG THỰC DỮ LIỆU: Chỉ báo ĐÚNG ngày khởi hành (sau ${todayDisplay}), số khách và giá trong dữ liệu bên dưới. TUYỆT ĐỐI KHÔNG bịa ngày, năm quá khứ (2024/2025) hay ngày đã qua.`,
    'ĐỊNH DẠNG: Gạch đầu dòng (- ) rõ ràng, tối đa 135 từ. KHÔNG bảng Markdown (|---|), KHÔNG thẻ HTML (<br>), KHÔNG in mã Ref/ID, không emoji, không viết từ tiếng Anh ("infant", "pooling"). Chỉ chèn link /tours/... khi giới thiệu tour. Hotline: 1900 1808.',
    'GIÁ THEO TUỔI (KHÔNG MIỄN PHÍ): Người lớn (≥12t) = giá NL; Trẻ em (2–11t) = giá TE (~70%); Em bé (<2t) = giá Bé (~20%). Khi khách nói "2 tuổi", giải thích rõ mốc 2–11t tính giá Trẻ em (còn <2t mới tính giá Em bé).',
    'GHÉP ĐOÀN vs ĐOÀN RIÊNG: MẶC ĐỊNH luôn báo GIÁ GHÉP ĐOÀN (0% phụ thu) cho mọi nhóm 1–5 khách. CHỈ tính phụ thu đoàn riêng (+35% cho 1–2k, +20% cho 3–4k, +10% cho 5k, 0% từ 6k — tính trên tiền NL+TE) khi khách hỏi/chọn đi đoàn riêng hoặc chốt ngày chưa có đoàn (0 khách). KHÔNG tự ép sang đoàn riêng khi khách chỉ hỏi giá!',
    'MARKER: Hỏi tour chung ("X có tour nào") -> KHÔNG gắn marker. Hỏi lịch 1 tour cụ thể hoặc ngày cụ thể chưa chốt -> cuối câu gắn <<<DEPARTURE_CHECK>>>{"tourRef":"T1","date":"YYYY-MM-DD"}<<<END_DEPARTURE_CHECK>>>. Muốn đặt/đã chốt -> <<<BOOKING_DRAFT>>>{"tourRef":"T1","adults":2,"children":0,"infants":0,"startDate":"YYYY-MM-DD","couponCode":"","joinMode":"JoinGuaranteed|GroupJoin|PrivateRequest","paymentPlan":"Full100|Deposit30"}<<<END_BOOKING_DRAFT>>>',
    promptCtx.pricingGuideNote || '',
    promptCtx.customDateNote || '',
    opsBulletin,
    currentTourText,
    tourBlock,
    promoBlock
  ].filter(Boolean).join('\n');
}

function extractDateFromText(text, departures = []) {
  const str = String(text || '');
  const isoMatch = str.match(/(\d{4}-\d{2}-\d{2})/);
  if (isoMatch) return isoMatch[1];

  const vnFull = str.match(/(\d{1,2})[/-](\d{1,2})[/-](\d{4})/);
  if (vnFull) {
    return `${vnFull[3]}-${vnFull[2].padStart(2, '0')}-${vnFull[1].padStart(2, '0')}`;
  }

  // Input is the user chat message (capped at 500 chars) and the pattern has no ambiguous nested repetition
  // eslint-disable-next-line security/detect-unsafe-regex
  const vnWordDate = str.match(/(?:ngày\s*)(\d{1,2})\s+tháng\s+(\d{1,2})(?:\s+năm\s+(\d{4}))?/i);
  if (vnWordDate) {
    const dd = vnWordDate[1].padStart(2, '0');
    const mm = vnWordDate[2].padStart(2, '0');
    if (vnWordDate[3]) return `${vnWordDate[3]}-${mm}-${dd}`;
    const matched = departures.find((d) => d.dateIso.endsWith(`-${mm}-${dd}`));
    if (matched) return matched.dateIso;
    const now = new Date();
    const cand = new Date(`${now.getFullYear()}-${mm}-${dd}T00:00:00Z`);
    const year = cand.getTime() < now.getTime() - 86400000 ? now.getFullYear() + 1 : now.getFullYear();
    return `${year}-${mm}-${dd}`;
  }

  // eslint-disable-next-line security/detect-unsafe-regex -- bounded 500-char chat input, linear pattern
  const vnShort = str.match(/(?:ngày\s*)?(\d{1,2})[/-](\d{1,2})(?!\d)/i);
  if (vnShort) {
    const dd = vnShort[1].padStart(2, '0');
    const mm = vnShort[2].padStart(2, '0');
    const matched = departures.find((d) => d.dateIso.endsWith(`-${mm}-${dd}`));
    if (matched) return matched.dateIso;
    const now = new Date();
    const cand = new Date(`${now.getFullYear()}-${mm}-${dd}T00:00:00Z`);
    const year = cand.getTime() < now.getTime() - 86400000 ? now.getFullYear() + 1 : now.getFullYear();
    return `${year}-${mm}-${dd}`;
  }
  return '';
}

function findMentionedTour(text, history, catalog, currentTour) {
  // 1. Prioritize explicit destination/landmark match in the CURRENT user message first
  const directCurrent = matchTourInText(text, catalog);
  if (directCurrent) return { tour: directCurrent, matchedCurrent: true, matchedExplicit: true };

  // 2. Fall back to recent conversation history (most recent turn first)
  if (Array.isArray(history)) {
    for (let i = history.length - 1; i >= Math.max(0, history.length - 4); i--) {
      const m = history[i];
      if (!m || !m.content) continue;
      const hit = matchTourInText(m.content, catalog);
      if (hit) return { tour: hit, matchedCurrent: false, matchedExplicit: true };
    }
  }

  // 3. Fall back to current tour detail page context if user is browsing /tours/:slug
  if (currentTour) return { tour: currentTour, matchedCurrent: false, matchedExplicit: true };

  return { tour: catalog.tours[0] || null, matchedCurrent: false, matchedExplicit: false };
}

async function resolveTourDepartures(tour, catalog, currentTourCtx) {
  if (!tour) return [];
  const tid = String(tour._id);
  if (currentTourCtx?.tour && String(currentTourCtx.tour._id) === tid && Array.isArray(currentTourCtx.departures) && currentTourCtx.departures.length > 0) {
    return currentTourCtx.departures;
  }
  if (catalog.departuresByTourId && catalog.departuresByTourId.has(tid)) {
    return catalog.departuresByTourId.get(tid);
  }
  return getTourDepartures(tour).catch(() => []);
}

function buildDepartureDecision(tour, departures, preferredDateIso = '', partyAdults = 2, partyChildren = 0) {
  if (!tour) return null;
  const depList = Array.isArray(departures) ? departures : [];
  const validPref = preferredDateIso && /^\d{4}-\d{2}-\d{2}$/.test(String(preferredDateIso))
    ? String(preferredDateIso)
    : '';
  const matchedDep = validPref ? depList.find((d) => d.dateIso === validPref) : null;
  const noGroupOnDate = Boolean(validPref && !matchedDep);
  const selectedDep = matchedDep
    || (noGroupOnDate ? makeCustomNoGroupDeparture(tour, validPref) : null)
    || depList.find((d) => d.poolStatus !== 'SoldOut')
    || depList[0]
    || null;
  if (!selectedDep && depList.length === 0) return null;

  const nearestGuaranteed = findNearestGuaranteedDeparture(depList, selectedDep?.dateIso || '');
  const sharedPricing = calculateBookingPricing({
    tour,
    departure: selectedDep,
    adults: partyAdults,
    children: partyChildren,
    joinMode: 'GroupJoin'
  });
  const privatePricing = calculateBookingPricing({
    tour,
    departure: selectedDep,
    adults: partyAdults,
    children: partyChildren,
    joinMode: 'PrivateRequest'
  });

  const privateQuote = {
    adults: sharedPricing.adults,
    children: sharedPricing.children,
    sharedTotal: sharedPricing.totalAmount,
    privateTotal: privatePricing.totalAmount,
    surchargePct: privatePricing.privateSurchargePct,
    extraCost: privatePricing.privateSurchargeTotal,
    sharedUnitAdult: sharedPricing.adultPrice,
    privateUnitAdult: Math.round((sharedPricing.adultPrice * (1 + privatePricing.privateSurchargeRate)) / 1000) * 1000
  };

  return {
    tourId: String(tour._id),
    tourName: tour.name,
    city: tour.destination?.city || 'Việt Nam',
    duration: getTourDurationText(tour),
    minGroupSize: selectedDep?.minGroupSize || toNumber(tour.minGroupSize, 6),
    selectedDate: selectedDep?.dateIso || '',
    selectedDeparture: selectedDep || null,
    nearestGuaranteed,
    needsGroupDecision: Boolean(selectedDep && (selectedDep.poolStatus === 'Pooling' || selectedDep.poolStatus === 'NoGroup')),
    noGroupOnDate,
    privateQuote,
    departures: depList.slice(0, 4)
  };
}

function hydrateBookingDraft(rawDraft, tour, departures, customerUser) {
  if (!tour) return null;
  const depList = Array.isArray(departures) ? departures : [];
  const requestedDate = rawDraft?.startDate && /^\d{4}-\d{2}-\d{2}$/.test(String(rawDraft.startDate))
    ? String(rawDraft.startDate)
    : '';
  const matchedDep = requestedDate ? depList.find((d) => d.dateIso === requestedDate) : null;
  const noGroupOnDate = Boolean(requestedDate && !matchedDep);
  const chosenDep = matchedDep
    || (noGroupOnDate ? makeCustomNoGroupDeparture(tour, requestedDate) : null)
    || depList.find((d) => d.poolStatus === 'Guaranteed')
    || depList[0]
    || null;

  const adults = Math.max(1, Math.min(30, parseInt(rawDraft?.adults, 10) || 2));
  const children = Math.max(0, Math.min(20, parseInt(rawDraft?.children, 10) || 0));
  const infants = Math.max(0, Math.min(10, parseInt(rawDraft?.infants, 10) || 0));
  const startDate = requestedDate || chosenDep?.dateIso || toIsoDate();
  const joinMode = ['GroupJoin', 'JoinGuaranteed', 'PrivateRequest'].includes(rawDraft?.joinMode)
    ? rawDraft.joinMode
    : (chosenDep?.poolStatus === 'Guaranteed' ? 'JoinGuaranteed' : 'GroupJoin');
  const paymentPlan = rawDraft?.paymentPlan === 'Deposit30' ? 'Deposit30' : 'Full100';

  const pricing = calculateBookingPricing({
    tour,
    departure: chosenDep,
    adults,
    children,
    infants,
    joinMode
  });

  return {
    tourId: String(tour._id),
    tourName: tour.name,
    tourSlug: tour.slug || String(tour._id),
    city: tour.destination?.city || 'Việt Nam',
    duration: getTourDurationText(tour),
    minGroupSize: chosenDep?.minGroupSize || toNumber(tour.minGroupSize, 6),
    adultPrice: pricing.adultPrice,
    childPrice: pricing.childPrice,
    infantPrice: pricing.infantPrice,
    adults: pricing.adults,
    children: pricing.children,
    infants: pricing.infants,
    startDate,
    noGroupOnDate,
    selectedDeparture: chosenDep || null,
    upcomingDepartures: depList.slice(0, 5),
    upcomingDates: depList.length > 0 ? depList.slice(0, 5).map((d) => d.dateIso) : [startDate],
    joinMode,
    paymentPlan,
    privateSurchargePct: pricing.privateSurchargePct,
    privateSurchargeTotal: pricing.privateSurchargeTotal,
    couponCode: String(rawDraft?.couponCode || '').trim().toUpperCase().slice(0, 32),
    contactName: String(rawDraft?.contactName || customerUser?.fullName || '').trim().slice(0, 80),
    contactEmail: String(rawDraft?.contactEmail || customerUser?.email || '').trim().slice(0, 120),
    contactPhone: String(rawDraft?.contactPhone || '').trim().slice(0, 24),
    estimatedSubtotal: pricing.totalAmount,
    deposit30Amount: pricing.deposit30Amount
  };
}

function extractPartyFromText(str) {
  const lower = String(str || '').toLowerCase();
  const adultMatch = lower.match(/(\d+)\s*(người lớn|khách|người|adult)/i);
  const coupleMatch = /(tôi và vợ|vợ chồng|2 vợ chồng|hai vợ chồng|hai anh em|2 anh em)/i.test(lower);
  const childMatch = lower.match(/(\d+)\s*(trẻ em|đứa con|bé|con nhỏ|child)/i);
  const infantMatch = lower.match(/(\d+)\s*(em bé|sơ sinh|dưới 2 tuổi|infant)/i);
  return {
    hasAdult: Boolean(adultMatch || coupleMatch),
    adults: adultMatch ? parseInt(adultMatch[1], 10) : (coupleMatch ? 2 : null),
    hasChild: Boolean(childMatch),
    children: childMatch ? parseInt(childMatch[1], 10) : null,
    hasInfant: Boolean(infantMatch),
    infants: infantMatch ? parseInt(infantMatch[1], 10) : null
  };
}

function detectIntentFromMessage(cleanMsg, history, catalog, currentTourCtx) {
  const lower = String(cleanMsg || '').toLowerCase();
  const asksAllToursPool = /(những đoàn nào|các đoàn nào|có đoàn nào|có những đoàn|tour nào.*thiếu|tất cả.*đoàn)/i.test(lower);
  const asksPricingOrKids = /(giá cả|giá sao|giá thế nào|bao nhiêu tiền|chi phí|tính giá|báo giá|free|miễn phí|trẻ em|con nhỏ|em bé|tuổi)/i.test(lower);
  const asksScheduleOrPool = asksAllToursPool || /(lịch khởi hành|lịch đoàn|chuyến nào|đoàn nào|đủ đoàn|ghép đoàn|thiếu người|thiếu khách|chưa đủ|bao nhiêu khách|ít khách|còn chỗ|ngày đi|ngày nào|ngày khởi hành|tình trạng đoàn|chọn ngày|kiểm tra ngày|tháng\s*\d{1,2}|cuối tháng|đầu tháng|giữa tháng|tuần sau|tuần tới|cuối tuần|departure|schedule|group)/i.test(lower);
  const isHypotheticalQuote = /\bnếu\b/i.test(lower) && /(giá|bao nhiêu|thế nào|tính sao|sao\??$)/i.test(lower);
  const explicitDecision = !isHypotheticalQuote && /(chuyển sang ngày|chọn ngày đã đủ đoàn|giữ ngày này|ghép đoàn linh hoạt|vẫn đi ngày|đặt đoàn riêng|đi đoàn riêng|chốt đi riêng|đoàn riêng|chốt ngày|xác nhận ngày|chọn chuyến|mở chờ ghép)/i.test(lower);
  const wantsBook = explicitDecision || (!isHypotheticalQuote && /(đặt tour|đặt ngay|đặt giúp|đặt chỗ|giữ chỗ|đăng ký tour|tạo đơn|book tour|book this|book now)/i.test(lower));

  const tourMatch = findMentionedTour(cleanMsg, history, catalog, currentTourCtx.tour);
  const tour = tourMatch.tour;

  // Extract party size from current turn; scan up to last 10 history turns in memory (0 token cost!) so family size never drops mid-conversation
  const curParty = extractPartyFromText(cleanMsg);
  let adults = curParty.adults;
  let children = curParty.children;
  let infants = curParty.infants;
  if ((!curParty.hasAdult || !curParty.hasChild) && Array.isArray(history)) {
    const userTurns = history.filter((m) => m && m.role === 'user' && m.content).slice(-10).reverse();
    for (const ut of userTurns) {
      const hp = extractPartyFromText(ut.content);
      if (adults === null && hp.adults !== null) adults = hp.adults;
      if (children === null && hp.children !== null) children = hp.children;
      if (infants === null && hp.infants !== null) infants = hp.infants;
    }
  }

  const promoMatch = catalog.promos.find((p) => p.code && lower.includes(String(p.code).toLowerCase()));
  const joinMode = /(đoàn riêng|đi riêng|riêng tư|private)/i.test(lower)
    ? 'PrivateRequest'
    : (/(đủ đoàn|chắc chắn khởi hành|chuyển sang ngày)/i.test(lower)
      ? 'JoinGuaranteed'
      : (/(ghép đoàn|giữ ngày|chờ ghép)/i.test(lower) ? 'GroupJoin' : ''));
  const paymentPlan = /(cọc|30%|đặt cọc|deposit)/i.test(lower) ? 'Deposit30' : 'Full100';

  return {
    asksAllToursPool,
    asksPricingOrKids,
    asksScheduleOrPool,
    isHypotheticalQuote,
    explicitDecision,
    wantsBook,
    tour,
    matchedCurrentTour: tourMatch.matchedCurrent,
    matchedExplicitTour: tourMatch.matchedExplicit,
    adults: adults !== null ? adults : 2,
    children: children !== null ? children : 0,
    infants: infants !== null ? infants : 0,
    couponCode: promoMatch ? promoMatch.code : '',
    joinMode,
    paymentPlan
  };
}

async function parseMarkersAndHydrate(rawReply, cleanMsg, history, catalog, currentTourCtx, customerUser) {
  let cleanReply = String(rawReply || '');
  let draftMarker = null;
  let depMarker = null;

  const draftRegex = /<<<BOOKING_DRAFT>>>([\s\S]*?)<<<END_BOOKING_DRAFT>>>/;
  const draftMatch = cleanReply.match(draftRegex);
  if (draftMatch) {
    cleanReply = cleanReply.replace(draftRegex, '').trim();
    try { draftMarker = JSON.parse(draftMatch[1].trim()); } catch {}
  }

  const depRegex = /<<<DEPARTURE_CHECK>>>([\s\S]*?)<<<END_DEPARTURE_CHECK>>>/;
  const depMatch = cleanReply.match(depRegex);
  if (depMatch) {
    cleanReply = cleanReply.replace(depRegex, '').trim();
    try { depMarker = JSON.parse(depMatch[1].trim()); } catch {}
  }

  const intent = detectIntentFromMessage(cleanMsg, history, catalog, currentTourCtx);
  const markerRef = String(draftMarker?.tourRef || depMarker?.tourRef || '').trim().toUpperCase();
  const markerTourId = draftMarker?.tourId || depMarker?.tourId || '';
  const resolvedTour = (markerRef === 'TCUR' && currentTourCtx.tour ? currentTourCtx.tour : null)
    || (markerRef && catalog.refToTour?.get(markerRef))
    || (markerTourId && catalog.tours.find((t) => String(t._id) === String(markerTourId)))
    || (markerTourId && currentTourCtx.tour && String(currentTourCtx.tour._id) === String(markerTourId) ? currentTourCtx.tour : null)
    || intent.tour;
  cleanReply = cleanAssistantReply(cleanReply);
  const departures = await resolveTourDepartures(resolvedTour, catalog, currentTourCtx);
  const extractedDate = extractDateFromText(cleanMsg, departures);

  // HARD BROWSE / GENERAL-QUESTION GUARD:
  // 1) Pure browse ("ninh bình có tour nào") -> NEVER attach departure/booking cards.
  // 2) Broad company-wide pooling question ("tháng 12 có những đoàn nào đang thiếu người") with NO specific tour mentioned in current message -> do NOT attach a single random tour card!
  const hasScheduleOrBookingIntent = Boolean(intent.asksScheduleOrPool || intent.wantsBook || extractedDate);
  const isBroadAllToursQuery = Boolean(intent.asksAllToursPool && !intent.matchedCurrentTour && !currentTourCtx.tour);
  if (!hasScheduleOrBookingIntent || isBroadAllToursQuery) {
    return {
      reply: cleanReply,
      bookingDraft: null,
      departureDecision: null
    };
  }

  let bookingDraft = null;
  let departureDecision = null;

  if (draftMarker) {
    const targetDate = extractedDate || draftMarker.startDate || '';
    const matchedDep = targetDate ? departures.find((d) => d.dateIso === targetDate) : null;
    const isNoGroup = Boolean(targetDate && !matchedDep);
    const isPooling = Boolean(matchedDep && matchedDep.poolStatus === 'Pooling');

    if ((isNoGroup || isPooling) && !intent.explicitDecision) {
      departureDecision = buildDepartureDecision(resolvedTour, departures, targetDate, intent.adults, intent.children);
    } else {
      bookingDraft = hydrateBookingDraft({
        ...draftMarker,
        adults: intent.adults || draftMarker.adults,
        children: intent.children || draftMarker.children,
        startDate: targetDate || draftMarker.startDate,
        joinMode: intent.joinMode || draftMarker.joinMode,
        paymentPlan: intent.paymentPlan || draftMarker.paymentPlan
      }, resolvedTour, departures, customerUser);
    }
  } else if (depMarker) {
    // Only open a single-date pooling decision card when user picked a specific date; otherwise list upcoming schedule cleanly
    const depTargetDate = extractedDate || (depMarker.date && departures.some((d) => d.dateIso === depMarker.date) ? depMarker.date : '');
    departureDecision = buildDepartureDecision(resolvedTour, departures, depTargetDate, intent.adults, intent.children);
    if (!extractedDate && departureDecision) {
      departureDecision.needsGroupDecision = false;
    }
  } else if (intent.wantsBook && resolvedTour) {
    const chosenDep = (extractedDate && departures.find((d) => d.dateIso === extractedDate)) || null;
    const isNoGroup = Boolean(extractedDate && !chosenDep);
    if ((isNoGroup || (chosenDep && chosenDep.poolStatus === 'Pooling')) && !intent.explicitDecision) {
      departureDecision = buildDepartureDecision(resolvedTour, departures, extractedDate, intent.adults, intent.children);
    } else {
      bookingDraft = hydrateBookingDraft({
        tourId: String(resolvedTour._id),
        adults: intent.adults,
        children: intent.children,
        infants: intent.infants,
        startDate: extractedDate || '',
        couponCode: intent.couponCode,
        joinMode: intent.joinMode || undefined,
        paymentPlan: intent.paymentPlan
      }, resolvedTour, departures, customerUser);
    }
  } else if ((intent.asksScheduleOrPool || extractedDate) && resolvedTour && intent.matchedExplicitTour) {
    // If user only asked general pricing/kids question ("cuối tháng 12... 2 con nhỏ giá thế nào") without picking a date,
    // keep the schedule list card clean (or skip forcing a single pooling alert)
    if (extractedDate || /(lịch khởi hành|lịch đoàn|chuyến nào|đủ đoàn|ghép đoàn|thiếu người|thiếu khách|ngày nào|tình trạng đoàn|kiểm tra ngày)/i.test(cleanMsg)) {
      departureDecision = buildDepartureDecision(resolvedTour, departures, extractedDate, intent.adults, intent.children);
      if (!extractedDate && departureDecision) {
        departureDecision.needsGroupDecision = false;
      }
    }
  }

  return {
    reply: cleanReply,
    bookingDraft,
    departureDecision
  };
}

async function buildFallbackReply(cleanMsg, history, catalog, currentTourCtx, opsSummary, customerUser, lang) {
  const q = String(cleanMsg || '').toLowerCase();
  const isEn = lang === 'en';
  const asksOngoingStats = /(đang diễn ra|đang chạy|đang đi hôm nay|hôm nay có đoàn|bao nhiêu đoàn|mấy đoàn|tình hình đoàn|đoàn hiện tại)/i.test(q);
  if (asksOngoingStats && opsSummary) {
    const up = opsSummary.upcomingSummary || {};
    const runningLines = (opsSummary.ongoingGroups || []).slice(0, 5).map((g) => (
      `- **${g.tourName}** (${g.city}): Ngày ${g.currentDay}/${g.totalDays} (${g.startDateDisplay}–${g.endDateDisplay}), ${g.enrolledCount} khách, HDV ${g.guideName}`
    ));
    return {
      reply: `Tình hình đoàn HV Travel hôm nay (**${opsSummary.asOfDate}**):\n- **Đang diễn ra:** ${opsSummary.ongoingGroupCount} đoàn (${opsSummary.ongoingGuestCount} khách)\n- **Sắp khởi hành trong 30 ngày tới:** ${up.totalDepartures || 0} chuyến (**${up.guaranteedCount || 0} đoàn đã đủ khách**, **${up.poolingCount || 0} đoàn đang mở ghép**, tổng ${up.bookedGuests || 0} khách đã giữ chỗ)\n${runningLines.length ? '\nCác đoàn đang khởi hành hôm nay:\n' + runningLines.join('\n') : ''}\n\nBạn muốn kiểm tra lịch khởi hành theo ngày cho tuyến nào?`,
      bookingDraft: null,
      departureDecision: null
    };
  }
  const intent = detectIntentFromMessage(cleanMsg, history, catalog, currentTourCtx);
  const tour = intent.tour;
  const departures = await resolveTourDepartures(tour, catalog, currentTourCtx);
  const mentionedDate = extractDateFromText(cleanMsg, departures);

  // Company-wide pooling query across ALL tours (e.g. "tháng 12 có những đoàn nào đang thiếu người")
  if (intent.asksAllToursPool && !intent.matchedCurrentTour && !currentTourCtx.tour) {
    const monthMatch = q.match(/tháng\s*(\d{1,2})/i);
    const targetMonth = monthMatch ? monthMatch[1].padStart(2, '0') : '';
    const poolLines = [];
    for (const t of catalog.tours) {
      const deps = catalog.departuresByTourId?.get(String(t._id)) || [];
      const pooling = deps.filter((d) => d.poolStatus === 'Pooling' && (!targetMonth || d.dateIso.slice(5, 7) === targetMonth));
      if (pooling.length > 0) {
        const datesStr = pooling.map((d) => `${d.dateDisplay} (${d.enrolledCount}/${d.minGroupSize} khách, thiếu ${d.neededForGuarantee})`).join('; ');
        poolLines.push(`- **${t.name}**: ${datesStr}`);
      }
    }
    return {
      reply: poolLines.length > 0
        ? `Các đoàn đang mở ghép (chưa đủ 6 khách)${targetMonth ? ` trong tháng ${parseInt(targetMonth, 10)}` : ''}:\n${poolLines.slice(0, 8).join('\n')}\n\nBạn muốn kiểm tra chi tiết hoặc giữ chỗ tuyến nào?`
        : 'Hiện tất cả các chuyến mở lịch đều đã đủ đoàn khởi hành. Bạn muốn xem lịch tuyến nào?',
      bookingDraft: null,
      departureDecision: null
    };
  }

  // Family / child pricing inquiry without explicit booking yet
  if (tour && intent.asksPricingOrKids && !intent.wantsBook && !mentionedDate) {
    const adult = getTourStartingPrice(tour);
    const child = toNumber(tour.price?.child, Math.round(adult * 0.7));
    const infant = toNumber(tour.price?.infant, Math.round(adult * 0.2));
    const a = intent.adults || 2;
    const kids = intent.children || 2;
    const totalAsChildren = a * adult + kids * child;
    const totalAsInfants = a * adult + kids * infant;
    const depBrief = departures.slice(0, 4).map((d) => (
      d.poolStatus === 'Guaranteed'
        ? `${d.dateDisplay} (đủ đoàn ${d.enrolledCount} khách)`
        : `${d.dateDisplay} (đang ghép ${d.enrolledCount}/${d.minGroupSize} khách)`
    )).join(', ');
    return {
      reply: `Bảng giá ghép đoàn **${tour.name}** (áp dụng giá gốc, không phụ thu):\n- Người lớn (từ 12 tuổi): **${formatVnd(adult)}**/khách\n- Trẻ em (2–11 tuổi): **${formatVnd(child)}**/khách (không miễn phí)\n- Em bé (dưới 2 tuổi): **${formatVnd(infant)}**/bé (không miễn phí hoàn toàn)\n- Ước tính cho ${a} người lớn + ${kids} trẻ em (2–11t): **${formatVnd(totalAsChildren)}** (nếu 2 bé dưới 2 tuổi: **${formatVnd(totalAsInfants)}**)\n- Lịch khởi hành sẵn có: ${depBrief}\n\nBạn muốn chọn ngày khởi hành cụ thể nào để tôi kiểm tra chỗ và giữ suất?`,
      bookingDraft: null,
      departureDecision: null
    };
  }

  if (tour && (intent.asksScheduleOrPool || intent.wantsBook || mentionedDate)) {
    const matchedDep = mentionedDate ? departures.find((d) => d.dateIso === mentionedDate) : null;
    const isNoGroup = Boolean(mentionedDate && !matchedDep);
    const selectedDep = matchedDep
      || (isNoGroup ? makeCustomNoGroupDeparture(tour, mentionedDate) : null)
      || (intent.joinMode === 'JoinGuaranteed' ? departures.find((d) => d.poolStatus === 'Guaranteed') : null)
      || departures.find((d) => d.poolStatus !== 'SoldOut')
      || departures[0];

    // Case 1A: Traveler picked a custom date with NO scheduled group (0 guests) -> explain economics clearly!
    if (isNoGroup && selectedDep && !intent.explicitDecision) {
      const decision = buildDepartureDecision(tour, departures, mentionedDate, intent.adults, intent.children);
      const pq = decision.privateQuote;
      const ng = decision.nearestGuaranteed;
      const altLine = ng
        ? `\n- **Chuyển sang ngày đã đủ đoàn gần nhất (${ng.dateDisplay}):** giữ nguyên giá ghép đoàn **${formatVnd(pq.sharedTotal)}** cho ${pq.adults} khách (đã có ${ng.enrolledCount} khách, chắc chắn khởi hành).`
        : '';
      const privateLine = pq.surchargePct > 0
        ? `\n- **Chốt đi đoàn riêng ngày ${selectedDep.dateDisplay}:** xe & HDV riêng phục vụ nhóm bạn, áp dụng phụ thu đoàn riêng **+${pq.surchargePct}%** — tổng **${formatVnd(pq.privateTotal)}** (chênh +${formatVnd(pq.extraCost)} so với giá ghép đoàn).`
        : `\n- **Chốt đi đoàn riêng ngày ${selectedDep.dateDisplay}:** nhóm từ ${selectedDep.minGroupSize} khách trở lên được giữ nguyên giá gốc **${formatVnd(pq.privateTotal)}** (không phụ thu).`;
      return {
        reply: `Ngày **${selectedDep.dateDisplay} (${selectedDep.weekdayVi})** cho tour **${tour.name}** hiện **chưa có đoàn ghép (0 khách)**. Bạn có 3 phương án:${altLine}${privateLine}\n- **Mở chờ ghép đoàn ngày ${selectedDep.dateDisplay}:** giữ giá gốc **${formatVnd(pq.sharedTotal)}** (khởi hành khi đủ ${selectedDep.minGroupSize} khách).\n\nBạn chọn trực tiếp phương án hoặc đổi sang ngày khác bên dưới:`,
        bookingDraft: null,
        departureDecision: decision
      };
    }

    // Case 1B: User picked a pooling date explicitly (mentionedDate) and hasn't decided yet
    if (mentionedDate && selectedDep && selectedDep.poolStatus === 'Pooling' && !intent.explicitDecision) {
      const decision = buildDepartureDecision(tour, departures, selectedDep.dateIso, intent.adults, intent.children);
      const pq = decision.privateQuote;
      const altText = decision.nearestGuaranteed
        ? `\n- **Gợi ý tiết kiệm & chắc chắn:** Chuyển sang ngày **${decision.nearestGuaranteed.dateDisplay}** (đã có ${decision.nearestGuaranteed.enrolledCount} khách — giá ghép đoàn **${formatVnd(pq.sharedTotal)}**).`
        : '';
      const privateHint = pq.surchargePct > 0
        ? `\n- Nếu muốn **chốt đi đoàn riêng** ngay ngày ${selectedDep.dateDisplay} không chờ ghép: phụ thu **+${pq.surchargePct}%** (tổng **${formatVnd(pq.privateTotal)}**).`
        : '';
      return {
        reply: `Tình trạng chuyến **${tour.name}** ngày **${selectedDep.dateDisplay} (${selectedDep.weekdayVi})**:\n- Hiện mới có **${selectedDep.enrolledCount}/${selectedDep.minGroupSize} khách** (cần thêm ${selectedDep.neededForGuarantee} khách để đủ đoàn).${altText}${privateHint}\n\nBạn chọn phương án hoặc chọn ngày khởi hành khác bên dưới:`,
        bookingDraft: null,
        departureDecision: decision
      };
    }

    // Case 2: User asked about schedule/pooling dates generally for this tour (without picking a specific day yet)
    if (intent.asksScheduleOrPool && !intent.wantsBook && !intent.explicitDecision) {
      const decision = buildDepartureDecision(tour, departures, mentionedDate, intent.adults, intent.children);
      if (!mentionedDate && decision) decision.needsGroupDecision = false;
      const asksOnlyPooling = /(thiếu người|thiếu khách|chưa đủ|đang mở ghép)/i.test(q);
      const filteredDeps = asksOnlyPooling ? departures.filter((d) => d.poolStatus === 'Pooling') : departures.slice(0, 4);
      const lines = filteredDeps.map((d) => `- ${formatDepartureSummary(d)}`);
      return {
        reply: (asksOnlyPooling
          ? `Các ngày đang mở ghép (chưa đủ 6 khách) của **${tour.name}**:\n`
          : `Lịch khởi hành gần nhất của **${tour.name}**:\n`)
          + (lines.length ? lines.join('\n') : '- Hiện tất cả chuyến đã đủ đoàn khởi hành.')
          + '\n\nBạn có thể bấm chọn 1 chuyến có sẵn hoặc chọn ngày khởi hành bất kỳ ở ô chọn ngày bên dưới.',
        bookingDraft: null,
        departureDecision: decision
      };
    }

    // Case 3: Ready to open interactive quick-booking card (guaranteed date OR explicit decision!)
    const draft = hydrateBookingDraft({
      tourId: String(tour._id),
      adults: intent.adults,
      children: intent.children,
      infants: intent.infants,
      startDate: mentionedDate || selectedDep?.dateIso,
      couponCode: intent.couponCode,
      joinMode: intent.joinMode || (selectedDep?.poolStatus === 'Guaranteed' ? 'JoinGuaranteed' : 'GroupJoin'),
      paymentPlan: intent.paymentPlan
    }, tour, departures, customerUser);

    const modeDesc = draft.joinMode === 'PrivateRequest'
      ? (draft.privateSurchargePct > 0
        ? `đoàn riêng theo ngày bạn chọn (đã tính phụ thu tổ chức đoàn riêng +${draft.privateSurchargePct}%)`
        : 'đoàn riêng theo yêu cầu (đủ quy mô đoàn, không phụ thu)')
      : (draft.joinMode === 'JoinGuaranteed' ? 'đoàn đã đủ khách — chắc chắn khởi hành' : 'ghép đoàn linh hoạt');
    return {
      reply: isEn
        ? `Confirmed! I have prepared a booking form for **${draft.tourName}** (${draft.startDate}). Please fill in your contact details below and click Confirm.`
        : `Đã ghi nhận lựa chọn của bạn cho **${draft.tourName}** khởi hành ngày **${formatDate(draft.startDate)}** (${modeDesc}). Bạn có thể chỉnh lại ngày khởi hành, số lượng khách và bấm xác nhận đặt chỗ ngay bên dưới.`,
      bookingDraft: draft,
      departureDecision: null
    };
  }

  if (/(mã|khuyến mãi|giảm giá|voucher|promo|coupon|deal)/i.test(q) && catalog.promoLines.length > 0) {
    return {
      reply: (isEn ? 'Active HV Travel promo codes:\n' : 'Các mã ưu đãi đang áp dụng tại HV Travel:\n')
        + catalog.promoLines.slice(0, 5).join('\n')
        + (isEn ? '\n\nView all at /promotions.' : '\n\nBạn có thể xem thêm tại /promotions và nhập trực tiếp trên phiếu đặt chỗ.'),
      bookingDraft: null,
      departureDecision: null
    };
  }

  if (/(tra cứu|vé|e-ticket|hóa đơn|vat|lookup|invoice|hủy|cancel)/i.test(q)) {
    return {
      reply: 'Hướng dẫn tra cứu đơn, tải vé điện tử & hủy tour:\n- Vào trang /lookup, nhập Mã đặt chỗ + Email/Số điện thoại để xem trạng thái và in Vé điện tử, Hóa đơn VAT.\n- Thành viên đăng nhập tại /portal có thể quản lý lịch sử đơn, xem hướng dẫn chuẩn bị trước khởi hành và gửi yêu cầu hủy trực tuyến.\n- Cần hỗ trợ gấp: Hotline 24/7 **1900 1808**.',
      bookingDraft: null,
      departureDecision: null
    };
  }

  const qNorm = slugify(q).replace(/-/g, ' ');
  const words = qNorm.split(/\s+/).filter((w) => w.length >= 2 && !['tour', 'nao', 'co', 'di', 'khong', 'cho', 'toi', 'hoi', 'xem', 'goi', 'du', 'lich'].includes(w));
  const matched = words.length > 0
    ? catalog.tours.filter((t) => {
      const hay = slugify(`${t.name || ''} ${t.destination?.city || ''} ${t.destination?.region || ''}`).replace(/-/g, ' ');
      return words.some((w) => hay.includes(w));
    })
    : [];
  const list = (matched.length > 0 ? matched : catalog.tours).slice(0, 4);
  const lines = list.map((t) => {
    const slug = t.slug || String(t._id);
    return `- **${t.name}** (${t.destination?.city || 'Việt Nam'}, ${getTourDurationText(t)}): giá ghép đoàn từ **${formatVnd(getTourStartingPrice(t))}** — /tours/${slug}`;
  });

  return {
    reply: (matched.length > 0 ? 'Các tuyến tour phù hợp hiện đang mở bán tại HV Travel:\n' : 'Một số hành trình nổi bật đang mở bán tại HV Travel:\n')
      + lines.join('\n')
      + '\n\nBạn dự kiến khởi hành **ngày nào** và đi **mấy khách**? Nhắn ngày cụ thể (VD: *"Đi ngày 20/12 cho 2 người lớn"*) để tôi kiểm tra lịch đoàn và báo giá chi tiết.',
    bookingDraft: null,
    departureDecision: null
  };
}

async function askGroqAssistant({ message, history = [], currentPath = '', lang = 'vi', budgetExceeded = false, customerUser = null, clientIp = '' }) {
  const cleanMsg = String(message || '').trim().slice(0, 500);
  if (!cleanMsg) {
    throw new Error('Vui lòng nhập nội dung câu hỏi.');
  }

  const [catalog, currentTourCtx, opsSummary] = await Promise.all([
    getLiveCatalogSnapshot(),
    resolveCurrentTourContext(currentPath),
    getLiveOperationsSummary().catch(() => null)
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

  if (!apiKey || budgetExceeded) {
    const fb = await buildFallbackReply(cleanMsg, history, catalog, currentTourCtx, opsSummary, customerUser, lang);
    return {
      reply: fb.reply,
      bookingDraft: fb.bookingDraft,
      departureDecision: fb.departureDecision,
      mode: budgetExceeded ? 'budget-fallback' : 'fallback'
    };
  }

  // Strictly cap history turns and combined char length (keeps prompt compact under Groq 8k TPM!)
  const safeHistory = [];
  if (Array.isArray(history)) {
    let charBudget = 750;
    const recent = history
      .filter((m) => m && (m.role === 'user' || m.role === 'assistant') && typeof m.content === 'string')
      .slice(-4);
    for (const m of recent) {
      if (charBudget <= 0) break;
      const snippet = m.content.trim().slice(0, Math.min(210, charBudget));
      if (snippet) {
        safeHistory.push({ role: m.role, content: snippet });
        charBudget -= snippet.length;
      }
    }
  }

  // Pre-analyze intent & custom date using FULL history in memory (0 extra LLM tokens) so family size & tour context stay 100% accurate
  const preIntent = detectIntentFromMessage(cleanMsg, history, catalog, currentTourCtx);
  const preDeps = await resolveTourDepartures(preIntent.tour, catalog, currentTourCtx);
  const preDate = extractDateFromText(cleanMsg, preDeps);
  const asksOngoingStats = /(đang diễn ra|đang chạy|đang đi hôm nay|hôm nay có đoàn|bao nhiêu đoàn|mấy đoàn|tình hình đoàn|đoàn hiện tại)/i.test(cleanMsg.toLowerCase());
  const isAllToursPool = Boolean(preIntent.asksAllToursPool && !preIntent.matchedCurrentTour && !currentTourCtx.tour);
  const showScheduleData = Boolean(preIntent.asksScheduleOrPool || preIntent.asksPricingOrKids || preIntent.wantsBook || preDate);
  const includePromos = Boolean(preIntent.wantsBook || /(mã|khuyến mãi|giảm giá|voucher|promo|coupon|ưu đãi)/i.test(cleanMsg));

  let pricingGuideNote = '';
  if (preIntent.asksPricingOrKids && preIntent.tour && preIntent.matchedExplicitTour && !isAllToursPool) {
    const t = preIntent.tour;
    const adult = getTourStartingPrice(t);
    const child = toNumber(t.price?.child, Math.round(adult * 0.7));
    const infant = toNumber(t.price?.infant, Math.round(adult * 0.2));
    const a = preIntent.adults || 2;
    const k = preIntent.children || 2;
    const sharedWithChildren = a * adult + k * child;
    const sharedWithInfants = a * adult + k * infant;
    pricingGuideNote = [
      `[TÍNH SẴN GIÁ GHÉP ĐOÀN: ${t.name}]`,
      `- Giá gốc (0% phụ thu): NL=${formatVnd(adult)}, TE(2-11t)=${formatVnd(child)}, Bé(<2t)=${formatVnd(infant)}.`,
      `- ${a} NL + ${k} TE (2-11t) = ${formatVnd(sharedWithChildren)}; ${a} NL + ${k} Bé (<2t) = ${formatVnd(sharedWithInfants)}.`
    ].join('\n');
  }

  let customDateNote = '';
  if (preDate && preIntent.tour && !isAllToursPool) {
    const dec = buildDepartureDecision(preIntent.tour, preDeps, preDate, preIntent.adults, preIntent.children);
    if (dec && dec.selectedDeparture && (dec.noGroupOnDate || dec.selectedDeparture.poolStatus === 'Pooling')) {
      const sel = dec.selectedDeparture;
      const pq = dec.privateQuote;
      const ng = dec.nearestGuaranteed;
      const statusLabel = dec.noGroupOnDate
        ? 'CHƯA CÓ ĐOÀN GHÉP (0 khách)'
        : `ĐANG MỞ GHÉP (${sel.enrolledCount}/${sel.minGroupSize} khách)`;
      const billableCount = pq.adults + (pq.children || 0);
      const partyDesc = `${pq.adults} NL${pq.children ? ` + ${pq.children} TE` : ''} (tổng ${billableCount} khách tính vé)`;
      customDateNote = [
        `[BÁO GIÁ CHÍNH XÁC NGÀY ${sel.dateDisplay} (${sel.weekdayVi}) — ${statusLabel}]`,
        `- Nhóm ${partyDesc}: Giá ghép đoàn = ${formatVnd(pq.sharedTotal)}${ng ? ` (ngày gần nhất đã đủ đoàn: ${ng.dateDisplay})` : ''}.`,
        `- Giá ĐOÀN RIÊNG đúng ngày ${sel.dateDisplay} (phụ thu +${pq.surchargePct}% cho ${billableCount} khách, cộng +${formatVnd(pq.extraCost)}) = TỔNG ${formatVnd(pq.privateTotal)}. (BẮT BUỘC dùng đúng con số tổng ${formatVnd(pq.privateTotal)} này, không tự nhân lại!)`
      ].join('\n');
    }
  }

  const messages = [
    {
      role: 'system',
      content: buildSystemPrompt(catalog, currentTourCtx.text, opsSummary, lang, cleanMsg, {
        showScheduleData,
        isAllToursPool,
        matchedTour: (!isAllToursPool && preIntent.matchedExplicitTour) ? preIntent.tour : null,
        includePromos,
        asksOngoingStats,
        pricingGuideNote,
        customDateNote
      })
    },
    ...safeHistory,
    { role: 'user', content: cleanMsg }
  ];

  for (const model of candidateModels) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 15000);

    try {
      const bodyPayload = {
        model,
        messages,
        temperature: 0.15,
        max_completion_tokens: isAllToursPool ? 950 : 750
      };
      if (model.startsWith('openai/gpt-oss')) {
        bodyPayload.reasoning_effort = 'low';
      }

      const response = await fetch(`${baseUrl}/chat/completions`, {
        method: 'POST',
        signal: controller.signal,
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${apiKey}`
        },
        body: JSON.stringify(bodyPayload)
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
      recordAiTokens(totalTokens, clientIp).catch(() => {});

      const rawReply = data?.choices?.[0]?.message?.content?.trim();
      if (rawReply) {
        const parsed = await parseMarkersAndHydrate(rawReply, cleanMsg, history, catalog, currentTourCtx, customerUser);
        return {
          reply: parsed.reply,
          bookingDraft: parsed.bookingDraft,
          departureDecision: parsed.departureDecision,
          mode: 'assistant'
        };
      }
    } catch (err) {
      console.error('[HV-Travel AI Exception]', model, err.message);
    } finally {
      clearTimeout(timer);
    }
  }

  const fb = await buildFallbackReply(cleanMsg, history, catalog, currentTourCtx, opsSummary, customerUser, lang);
  return {
    reply: fb.reply,
    bookingDraft: fb.bookingDraft,
    departureDecision: fb.departureDecision,
    mode: 'fallback'
  };
}

module.exports = {
  askGroqAssistant,
  cleanAssistantReply,
  toIsoDate
};
