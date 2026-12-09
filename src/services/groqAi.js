const { getDb, tryObjectId } = require('../config/db');
const cache = require('./cache');
const { recordAiTokens } = require('../middlewares/security');
const { getTourDepartures, getLiveOperationsSummary, findNearestGuaranteedDeparture } = require('./departureService');
const {
  toNumber,
  slugify,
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
  // Normalize HTML line breaks before line splitting
  text = text.replace(/<br\s*\/?>/gi, ' · ');
  // Strip stray HTML tags cleanly
  text = text.replace(/<\/?[a-z][^>]*>/gi, '');

  const rawLines = text.split(/\r?\n/);
  const outLines = [];

  for (const rawLine of rawLines) {
    const trimmed = rawLine.trim();
    // Skip Markdown table separator lines (|---|---|)
    if (/^\|?[\s:-]+(?:\|[\s:-]+)+\|?$/.test(trimmed)) {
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
    // Strip any accidental 24-char MongoDB hex IDs or raw ref labels
    const cleaned = rawLine
      .replace(/\b[0-9a-f]{24}\b/gi, '')
      .replace(/\[(?:ID:)?T\d{1,3}\]\s*/g, '')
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
  return cache.getOrSet('ai:catalog_snapshot_v3', 45000, async () => {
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

    const tourLines = tours.map((t, idx) => {
      const ref = `T${idx + 1}`;
      const price = getTourStartingPrice(t);
      const city = t.destination?.city || 'VN';
      const dur = getTourDurationText(t);
      const slug = t.slug || String(t._id);
      const deps = (depLists[idx] || []).slice(0, 2);
      const depBrief = deps.map((d) => (
        d.poolStatus === 'Guaranteed'
          ? `${d.dateDisplay} (Đủ đoàn: ${d.enrolledCount} khách)`
          : `${d.dateDisplay} (Ghép đoàn: ${d.enrolledCount}/${d.minGroupSize} khách)`
      )).join('; ');
      return `- [Ref:${ref}] ${t.name} | ${city} (${dur}) | ${formatVnd(price)} | Lịch: ${depBrief} | /tours/${slug}`;
    });

    const promoLines = promos.map((p) => {
      const pct = toNumber(p.discountPercentage, 0);
      const flat = toNumber(p.discountValue, 0);
      const benefit = pct > 0 ? `Giảm ${pct}%` : (flat > 0 ? `Giảm ${formatVnd(flat)}` : 'Ưu đãi đặc biệt');
      const minSpend = toNumber(p.minimumSpend, 0);
      return `- Mã ${p.code}: ${p.title || p.name || benefit} (${benefit}${minSpend > 0 ? `, đơn tối thiểu ${formatVnd(minSpend)}` : ''}, hạn đến ${formatDate(p.validTo)})`;
    });

    return { tours, promos, tourLines, promoLines, departuresByTourId, refToTour };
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

function buildSystemPrompt(catalog, currentTourText, opsSummary, lang, cleanMsg = '') {
  const isEn = lang === 'en';
  const qWords = String(cleanMsg || '').toLowerCase().split(/\s+/).filter((w) => w.length >= 2);
  let selectedTourLines = catalog.tourLines;
  if (selectedTourLines.length > 10) {
    const matched = [];
    const rest = [];
    catalog.tours.forEach((t, i) => {
      const hay = `${t.name || ''} ${t.destination?.city || ''} ${t.destination?.region || ''}`.toLowerCase();
      if (qWords.some((w) => hay.includes(w))) matched.push(catalog.tourLines[i]);
      else rest.push(catalog.tourLines[i]);
    });
    selectedTourLines = [...matched, ...rest].slice(0, 10);
  }
  const selectedPromos = catalog.promoLines.slice(0, 5);
  const opsBulletin = formatLiveOpsBulletin(opsSummary);

  return [
    isEn
      ? 'You are HV Travel Virtual Assistant — concise travel booking specialist with real-time departure & group-join knowledge.'
      : 'Bạn là Trợ lý tư vấn & đặt tour HV Travel — nắm số liệu vận hành thực tế gồm các đoàn đang đi hôm nay, lịch khởi hành và số khách ghép đoàn từng chuyến, hỗ trợ khách chốt ngày/ghép đoàn và tạo đơn ngay trên khung chat.',
    'ĐỊNH DẠNG BẮT BUỘC: Chỉ trả lời bằng văn xuôi ngắn và gạch đầu dòng (- ), tối đa 130 từ. TUYỆT ĐỐI KHÔNG kẻ bảng Markdown (|---|), KHÔNG dùng thẻ HTML (<br>), KHÔNG in mã nội bộ (Ref/ID), không emoji, không nhắc công nghệ. Hotline: 1900 1808. Trang: /tours, /promotions, /lookup, /portal.',
    'GHÉP ĐOÀN: Nếu khách hỏi lịch đoàn hoặc chọn ngày đang mở ghép đoàn (chưa đủ khách) mà chưa chốt phương án, báo rõ số khách hiện có, gợi ý ngày gần nhất đã đủ đoàn và mời khách chọn trực tiếp bên dưới; kèm marker ẩn cuối câu: <<<DEPARTURE_CHECK>>>{"tourRef":"T1","date":"YYYY-MM-DD"}<<<END_DEPARTURE_CHECK>>>',
    'ĐẶT TOUR: Khi khách muốn đặt hoặc đã chốt phương án, xác nhận gọn và kèm marker ẩn cuối câu (không code fence): <<<BOOKING_DRAFT>>>{"tourRef":"T1","adults":2,"children":0,"infants":0,"startDate":"YYYY-MM-DD","couponCode":"","joinMode":"JoinGuaranteed|GroupJoin|PrivateRequest","paymentPlan":"Full100|Deposit30"}<<<END_BOOKING_DRAFT>>>',
    opsBulletin,
    currentTourText,
    `[TOUR MỞ BÁN]\n${selectedTourLines.join('\n') || '- Chưa có tour.'}`,
    `[MÃ ƯU ĐÃI]\n${selectedPromos.join('\n') || '- Chưa có mã.'}`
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

  const vnShort = str.match(/(?:ngày\s*)?(\d{1,2})[/-](\d{1,2})(?!\d)/i);
  if (vnShort) {
    const dd = vnShort[1].padStart(2, '0');
    const mm = vnShort[2].padStart(2, '0');
    const matched = departures.find((d) => d.dateIso.endsWith(`-${mm}-${dd}`));
    if (matched) return matched.dateIso;
    const year = new Date().getFullYear();
    return `${year}-${mm}-${dd}`;
  }
  return '';
}

function findMentionedTour(text, history, catalog, currentTour) {
  const combined = `${text || ''} ${(Array.isArray(history) ? history.slice(-4).map((m) => m.content || '').join(' ') : '')}`.toLowerCase();
  const byCityOrName = catalog.tours.find((t) => {
    const city = String(t.destination?.city || '').toLowerCase();
    const name = String(t.name || '').toLowerCase();
    if (city && city.length >= 3 && combined.includes(city)) return true;
    const tokens = name.split(/\s+/).filter((w) => w.length >= 3);
    return tokens.filter((w) => combined.includes(w)).length >= 2;
  });
  return byCityOrName || currentTour || catalog.tours[0] || null;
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

function buildDepartureDecision(tour, departures, preferredDateIso = '') {
  if (!tour || !Array.isArray(departures) || departures.length === 0) return null;
  const selectedDep = (preferredDateIso && departures.find((d) => d.dateIso === preferredDateIso))
    || departures.find((d) => d.poolStatus !== 'SoldOut')
    || departures[0];
  const nearestGuaranteed = findNearestGuaranteedDeparture(departures, selectedDep?.dateIso || '');

  return {
    tourId: String(tour._id),
    tourName: tour.name,
    city: tour.destination?.city || 'Việt Nam',
    duration: getTourDurationText(tour),
    selectedDate: selectedDep?.dateIso || '',
    selectedDeparture: selectedDep || null,
    nearestGuaranteed,
    needsGroupDecision: Boolean(selectedDep && selectedDep.poolStatus === 'Pooling'),
    departures: departures.slice(0, 4)
  };
}

function hydrateBookingDraft(rawDraft, tour, departures, customerUser) {
  if (!tour) return null;
  const depList = Array.isArray(departures) ? departures : [];
  const requestedDate = rawDraft?.startDate && /^\d{4}-\d{2}-\d{2}$/.test(String(rawDraft.startDate))
    ? String(rawDraft.startDate)
    : '';
  const chosenDep = (requestedDate && depList.find((d) => d.dateIso === requestedDate))
    || depList.find((d) => d.poolStatus === 'Guaranteed')
    || depList[0]
    || null;

  const adultPrice = chosenDep ? chosenDep.adultPrice : getTourStartingPrice(tour);
  const childPrice = chosenDep ? chosenDep.childPrice : toNumber(tour.price?.child, Math.round(adultPrice * 0.7));
  const infantPrice = chosenDep ? chosenDep.infantPrice : toNumber(tour.price?.infant, Math.round(adultPrice * 0.2));
  const adults = Math.max(1, Math.min(30, parseInt(rawDraft?.adults, 10) || 2));
  const children = Math.max(0, Math.min(20, parseInt(rawDraft?.children, 10) || 0));
  const infants = Math.max(0, Math.min(10, parseInt(rawDraft?.infants, 10) || 0));
  const startDate = requestedDate || chosenDep?.dateIso || toIsoDate();
  const joinMode = ['GroupJoin', 'JoinGuaranteed', 'PrivateRequest'].includes(rawDraft?.joinMode)
    ? rawDraft.joinMode
    : (chosenDep?.poolStatus === 'Guaranteed' ? 'JoinGuaranteed' : 'GroupJoin');
  const paymentPlan = rawDraft?.paymentPlan === 'Deposit30' ? 'Deposit30' : 'Full100';

  const estimatedSubtotal = adults * adultPrice + children * childPrice + infants * infantPrice;
  const deposit30Amount = Math.round((estimatedSubtotal * 0.3) / 1000) * 1000;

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
    selectedDeparture: chosenDep || null,
    upcomingDepartures: depList.slice(0, 5),
    upcomingDates: depList.length > 0 ? depList.slice(0, 5).map((d) => d.dateIso) : [startDate],
    joinMode,
    paymentPlan,
    couponCode: String(rawDraft?.couponCode || '').trim().toUpperCase().slice(0, 32),
    contactName: String(rawDraft?.contactName || customerUser?.fullName || '').trim().slice(0, 80),
    contactEmail: String(rawDraft?.contactEmail || customerUser?.email || '').trim().slice(0, 120),
    contactPhone: String(rawDraft?.contactPhone || '').trim().slice(0, 24),
    estimatedSubtotal,
    deposit30Amount
  };
}

function detectIntentFromMessage(cleanMsg, history, catalog, currentTourCtx) {
  const lower = String(cleanMsg || '').toLowerCase();
  const asksScheduleOrPool = /(lịch khởi hành|chuyến nào|đủ đoàn|ghép đoàn|bao nhiêu khách|ít khách|còn chỗ|ngày đi|tình trạng đoàn|departure|schedule|group)/i.test(lower);
  const explicitDecision = /(chuyển sang ngày|chọn ngày đã đủ đoàn|giữ ngày này|ghép đoàn linh hoạt|vẫn đi ngày|đặt đoàn riêng|đi đoàn riêng|đoàn riêng|chốt ngày|xác nhận ngày|chọn chuyến)/i.test(lower);
  const wantsBook = explicitDecision || /(đặt tour|đặt ngay|đặt giúp|đặt chỗ|giữ chỗ|đăng ký tour|tạo đơn|book tour|book this|book now)/i.test(lower);
  const tour = findMentionedTour(cleanMsg, history, catalog, currentTourCtx.tour);

  const adultMatch = lower.match(/(\d+)\s*(người lớn|khách|người|adult)/i);
  const childMatch = lower.match(/(\d+)\s*(trẻ em|bé|child)/i);
  const infantMatch = lower.match(/(\d+)\s*(em bé|sơ sinh|infant)/i);
  const promoMatch = catalog.promos.find((p) => p.code && lower.includes(String(p.code).toLowerCase()));
  const joinMode = /(đoàn riêng|riêng tư|private)/i.test(lower)
    ? 'PrivateRequest'
    : (/(đủ đoàn|chắc chắn khởi hành|chuyển sang ngày)/i.test(lower)
      ? 'JoinGuaranteed'
      : (/(ghép đoàn|giữ ngày)/i.test(lower) ? 'GroupJoin' : ''));
  const paymentPlan = /(cọc|30%|đặt cọc|deposit)/i.test(lower) ? 'Deposit30' : 'Full100';

  return {
    asksScheduleOrPool,
    explicitDecision,
    wantsBook,
    tour,
    adults: adultMatch ? parseInt(adultMatch[1], 10) : 2,
    children: childMatch ? parseInt(childMatch[1], 10) : 0,
    infants: infantMatch ? parseInt(infantMatch[1], 10) : 0,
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

  let bookingDraft = null;
  let departureDecision = null;

  if (draftMarker) {
    const targetDate = draftMarker.startDate || extractedDate;
    const matchedDep = targetDate ? departures.find((d) => d.dateIso === targetDate) : null;
    // If user explicitly picked a pooling date WITHOUT confirming their group-join decision yet, attach interactive decision buttons alongside!
    if (matchedDep && matchedDep.poolStatus === 'Pooling' && !intent.explicitDecision) {
      departureDecision = buildDepartureDecision(resolvedTour, departures, matchedDep.dateIso);
    }
    bookingDraft = hydrateBookingDraft({
      ...draftMarker,
      startDate: targetDate || draftMarker.startDate,
      joinMode: intent.joinMode || draftMarker.joinMode,
      paymentPlan: intent.paymentPlan || draftMarker.paymentPlan
    }, resolvedTour, departures, customerUser);
  } else if (depMarker) {
    departureDecision = buildDepartureDecision(resolvedTour, departures, depMarker.date || extractedDate);
  } else if (intent.wantsBook && resolvedTour) {
    const chosenDep = (extractedDate && departures.find((d) => d.dateIso === extractedDate)) || null;
    if (chosenDep && chosenDep.poolStatus === 'Pooling' && !intent.explicitDecision) {
      departureDecision = buildDepartureDecision(resolvedTour, departures, chosenDep.dateIso);
    }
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
  } else if (intent.asksScheduleOrPool && resolvedTour) {
    departureDecision = buildDepartureDecision(resolvedTour, departures, extractedDate);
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
      reply: `Tình hình đoàn HV Travel hôm nay (**${opsSummary.asOfDate}**):\n- **Đang diễn ra:** ${opsSummary.ongoingGroupCount} đoàn (${opsSummary.ongoingGuestCount} khách)\n- **Sắp khởi hành trong 30 ngày tới:** ${up.totalDepartures || 0} chuyến (**${up.guaranteedCount || 0} đoàn đã đủ khách**, **${up.poolingCount || 0} đoàn đang mở ghép**, tổng ${up.bookedGuests || 0} khách đã giữ chỗ)\n${runningLines.length ? '\nCác đoàn đang khởi hành hôm nay:\n' + runningLines.join('\n') : ''}\n\nBạn muốn kiểm tra lịch ghép đoàn hoặc đặt chỗ cho tuyến nào?`,
      bookingDraft: null,
      departureDecision: null
    };
  }
  const intent = detectIntentFromMessage(cleanMsg, history, catalog, currentTourCtx);
  const tour = intent.tour;
  const departures = await resolveTourDepartures(tour, catalog, currentTourCtx);
  const mentionedDate = extractDateFromText(cleanMsg, departures);

  if (tour && (intent.asksScheduleOrPool || intent.wantsBook)) {
    const selectedDep = (mentionedDate && departures.find((d) => d.dateIso === mentionedDate))
      || (intent.joinMode === 'JoinGuaranteed' ? departures.find((d) => d.poolStatus === 'Guaranteed') : null)
      || departures.find((d) => d.poolStatus !== 'SoldOut')
      || departures[0];

    // Case 1: User picked a pooling date and hasn't decided how to handle low enrollment yet -> show live interactive options!
    if (selectedDep && selectedDep.poolStatus === 'Pooling' && !intent.explicitDecision) {
      const decision = buildDepartureDecision(tour, departures, selectedDep.dateIso);
      const altText = decision.nearestGuaranteed
        ? `\n- Gợi ý chắc chắn nhất: Chuyển sang ngày **${decision.nearestGuaranteed.dateDisplay}** (đã có ${decision.nearestGuaranteed.enrolledCount} khách — **Chắc chắn khởi hành**).`
        : '';
      return {
        reply: `Tình trạng chuyến **${tour.name}** ngày **${selectedDep.dateDisplay} (${selectedDep.weekdayVi})**:\n- Hiện mới có **${selectedDep.enrolledCount}/${selectedDep.minGroupSize} khách** (đang mở ghép đoàn, cần thêm ${selectedDep.neededForGuarantee} khách để đủ đoàn).${altText}\n\nBạn chọn phương án nào bên dưới để tôi mở phiếu đặt chỗ đúng theo quyết định của bạn?`,
        bookingDraft: null,
        departureDecision: decision
      };
    }

    // Case 2: User is asking about schedule/departures generally (without booking intent yet)
    if (intent.asksScheduleOrPool && !intent.wantsBook) {
      const decision = buildDepartureDecision(tour, departures, mentionedDate);
      const lines = departures.slice(0, 4).map((d) => `- ${formatDepartureSummary(d)}`);
      return {
        reply: `Lịch khởi hành & tình trạng ghép đoàn gần nhất của **${tour.name}**:\n${lines.join('\n')}\n\nBạn hãy bấm chọn trực tiếp 1 chuyến bên dưới để chốt ngày đi hoặc đặt chỗ ngay.`,
        bookingDraft: null,
        departureDecision: decision
      };
    }

    // Case 3: Ready to open interactive quick-booking card (either guaranteed date or explicit decision!)
    const draft = hydrateBookingDraft({
      tourId: String(tour._id),
      adults: intent.adults,
      children: intent.children,
      infants: intent.infants,
      startDate: selectedDep?.dateIso || mentionedDate,
      couponCode: intent.couponCode,
      joinMode: intent.joinMode || (selectedDep?.poolStatus === 'Guaranteed' ? 'JoinGuaranteed' : 'GroupJoin'),
      paymentPlan: intent.paymentPlan
    }, tour, departures, customerUser);

    const modeDesc = draft.joinMode === 'PrivateRequest'
      ? 'khởi hành đoàn riêng theo yêu cầu'
      : (draft.joinMode === 'JoinGuaranteed' ? 'đoàn đã đủ khách — chắc chắn khởi hành' : 'ghép đoàn linh hoạt');
    return {
      reply: isEn
        ? `Confirmed! I have prepared a booking form for **${draft.tourName}** (${draft.startDate}). Please fill in your contact details below and click Confirm.`
        : `Đã ghi nhận lựa chọn của bạn cho **${draft.tourName}** khởi hành ngày **${formatDate(draft.startDate)}** (${modeDesc}). Bạn hãy kiểm tra thông tin, chọn thanh toán 100% hoặc cọc 30% giữ chỗ và bấm xác nhận ngay bên dưới.`,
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
    reply: 'Một số hành trình nổi bật đang mở bán tại HV Travel:\n'
      + lines.join('\n')
      + '\n\nBạn có thể hỏi **"Lịch khởi hành và tình trạng đoàn tour [tên điểm đến]"** hoặc nhắn **"Đặt tour [điểm đến] cho 2 người lớn"** để tương tác chốt chuyến ngay tại đây.',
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

  // Strictly cap history turns and combined char length (prevents multi-conversation history-stuffing token burn)
  const safeHistory = [];
  if (Array.isArray(history)) {
    let charBudget = 800;
    const recent = history
      .filter((m) => m && (m.role === 'user' || m.role === 'assistant') && typeof m.content === 'string')
      .slice(-4);
    for (const m of recent) {
      if (charBudget <= 0) break;
      const snippet = m.content.trim().slice(0, Math.min(220, charBudget));
      if (snippet) {
        safeHistory.push({ role: m.role, content: snippet });
        charBudget -= snippet.length;
      }
    }
  }

  const messages = [
    { role: 'system', content: buildSystemPrompt(catalog, currentTourCtx.text, opsSummary, lang, cleanMsg) },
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
          temperature: 0.2,
          max_completion_tokens: 1200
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
      recordAiTokens(totalTokens, clientIp).catch(() => {});

      const rawReply = data?.choices?.[0]?.message?.content?.trim();
      if (rawReply) {
        const parsed = await parseMarkersAndHydrate(rawReply, cleanMsg, safeHistory, catalog, currentTourCtx, customerUser);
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
