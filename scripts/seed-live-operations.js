require('dotenv').config();
const { getDb, closeDb } = require('../src/config/db');
const { toNumber, slugify, getTourDurationText } = require('../src/services/dataHelpers');
const { trainSvdModel } = require('../src/services/svdRecommender');

const SEED_TAG = 'live_ops_v1';

const GUIDES = [
  'Nguyễn Minh Quân',
  'Trần Thảo Vy',
  'Lê Quốc Bảo',
  'Phạm Hoàng Nam',
  'Võ Thanh Tùng',
  'Đặng Ngọc Linh',
  'Bùi Gia Huy',
  'Ngô Khánh Chi'
];

const NEW_TOURS = [
  {
    code: 'TOUR-LIVE-SP01',
    slug: 'sapa-san-may-fansipan-cat-cat-3n2d',
    name: 'Sapa Mùa Săn Mây – Đỉnh Fansipan & Bản Cát Cát 3N2Đ',
    shortDescription: 'Chinh phục nóc nhà Đông Dương bằng cáp treo Sun World, săn mây cầu kính Rồng Mây và khám phá văn hóa bản Cát Cát.',
    description: '<p>Hành trình <strong>Sapa 3 ngày 2 đêm</strong> đưa du khách chạm tay vào đỉnh Fansipan 3.143m, thưởng thức lẩu cá hồi – thắng cố chuẩn vị Tây Bắc và nghỉ dưỡng khách sạn 4 sao view thung lũng Mường Hoa.</p>',
    destination: { city: 'Lào Cai', region: 'Miền Bắc', country: 'Việt Nam' },
    price: { adult: 4650000, child: 3250000, infant: 950000, singleSupplement: 1100000, currency: 'VND', discount: 10 },
    duration: { days: 3, nights: 2, text: '3N2Đ' },
    images: ['https://images.unsplash.com/photo-1528181304800-259b08848526?auto=format&fit=crop&w=1080&q=80'],
    maxParticipants: 20,
    minGroupSize: 6,
    rating: 4.9,
    reviewCount: 94,
    confirmationType: 'Instant',
    cancellationPolicy: { summary: 'Miễn phí hủy hoặc đổi ngày trước 48 giờ so với giờ khởi hành.', isFreeCancellation: true, freeCancellationBeforeHours: 48 },
    highlights: [
      'Cáp treo 3 dây lên đỉnh Fansipan 3.143m',
      'Tham quan bản Cát Cát & thác Tiên Sa',
      'Khách sạn 4 sao trung tâm thị xã Sapa',
      'Thưởng thức lẩu cá hồi & đặc sản núi rừng Tây Bắc'
    ],
    schedule: [
      { day: 1, title: 'Hà Nội – Sapa – Bản Cát Cát', description: '<p>Khởi hành theo cao tốc Nội Bài – Lào Cai, nhận phòng khách sạn 4 sao, tham quan bản Cát Cát và chợ đêm Sapa.</p>', activities: [] },
      { day: 2, title: 'Chinh phục đỉnh Fansipan – Thung lũng Mường Hoa', description: '<p>Đi tàu hỏa leo núi Mường Hoa & cáp treo Fansipan, săn mây trên đỉnh 3.143m, tự do khám phá nhà thờ Đá buổi tối.</p>', activities: [] },
      { day: 3, title: 'Núi Hàm Rồng – Mua đặc sản – Về Hà Nội', description: '<p>Tham quan vườn hoa Hàm Rồng, mua quà Tây Bắc và khởi hành về điểm hẹn ban đầu.</p>', activities: [] }
    ],
    generatedInclusions: ['Xe giường nằm VIP / Limousine khứ hồi', 'Khách sạn 4 sao tiêu chuẩn 2 khách/phòng', '05 bữa ăn chính & 02 bữa sáng buffet', 'Vé tham quan bản Cát Cát & bảo hiểm du lịch'],
    generatedExclusions: ['Vé cáp treo Fansipan khứ hồi', 'Chi phí cá nhân & phụ thu phòng đơn'],
    status: 'Active'
  },
  {
    code: 'TOUR-LIVE-NB02',
    slug: 'ninh-binh-trang-an-hang-mua-tam-coc-2n1d',
    name: 'Ninh Bình Di Sản – Tràng An, Hang Múa & Tam Cốc 2N1Đ',
    shortDescription: 'Ngồi đò khám phá Quần thể Danh thắng Tràng An UNESCO, chinh phục đỉnh Ngọa Long Hang Múa và nghỉ bungalow Tam Cốc.',
    description: '<p>Trải nghiệm trọn vẹn <strong>Cố đô Hoa Lư – Tràng An – Hang Múa – Bái Đính</strong> trong 2 ngày 1 đêm với nhịp độ thư thái, phù hợp cho gia đình và nhóm bạn cuối tuần.</p>',
    destination: { city: 'Ninh Bình', region: 'Miền Bắc', country: 'Việt Nam' },
    price: { adult: 2890000, child: 2050000, infant: 580000, singleSupplement: 750000, currency: 'VND', discount: 8 },
    duration: { days: 2, nights: 1, text: '2N1Đ' },
    images: ['https://images.unsplash.com/photo-1557750255-c76072a7aad1?auto=format&fit=crop&w=1080&q=80'],
    maxParticipants: 20,
    minGroupSize: 6,
    rating: 4.8,
    reviewCount: 78,
    confirmationType: 'Instant',
    cancellationPolicy: { summary: 'Miễn phí hủy hoặc đổi ngày trước 48 giờ so với giờ khởi hành.', isFreeCancellation: true, freeCancellationBeforeHours: 48 },
    highlights: [
      'Đi đò xuyên 9 hang động tại Tràng An Di sản UNESCO',
      'Check-in đỉnh Ngọa Long Hang Múa ngắm toàn cảnh Tam Cốc',
      'Tham quan Chùa Bái Đính & Cố đô Hoa Lư',
      'Thưởng thức cơm cháy dê núi Ninh Bình'
    ],
    schedule: [
      { day: 1, title: 'Cố đô Hoa Lư – Tràng An – Hang Múa', description: '<p>Viếng đền Vua Đinh – Vua Lê, ngồi thuyền khám phá Tràng An, chiều leo Hang Múa đón hoàng hôn.</p>', activities: [] },
      { day: 2, title: 'Chùa Bái Đính – Đạp xe Tam Cốc – Trở về', description: '<p>Đạp xe quanh cánh đồng Tam Cốc buổi sáng, tham quan Chùa Bái Đính và ăn trưa đặc sản trước khi về.</p>', activities: [] }
    ],
    generatedInclusions: ['Xe du lịch đời mới máy lạnh', 'Resort / Bungalow 4 sao Tam Cốc', 'Vé đò Tràng An & vé vào cổng các điểm tham quan', 'Các bữa ăn theo chương trình & bảo hiểm du lịch'],
    generatedExclusions: ['Xe điện Chùa Bái Đính', 'Đồ uống trong bữa ăn & chi phí cá nhân'],
    status: 'Active'
  },
  {
    code: 'TOUR-LIVE-CT03',
    slug: 'mien-tay-cho-noi-cai-rang-tra-su-3n2d',
    name: 'Miền Tây Sông Nước – Chợ Nổi Cái Răng & Rừng Tràm Trà Sư 3N2Đ',
    shortDescription: 'Trải nghiệm bình minh chợ nổi Cái Răng, xuồng ba lá xuyên rừng tràm Trà Sư và thưởng thức đờn ca tài tử miệt vườn.',
    description: '<p>Hành trình <strong>Cần Thơ – An Giang – Châu Đốc 3N2Đ</strong> đậm chất phương Nam: đi chợ nổi sáng sớm, thăm nhà cổ Bình Thủy, xuồng chèo rừng tràm Trà Sư và viếng Miếu Bà Chúa Xứ núi Sam.</p>',
    destination: { city: 'Cần Thơ', region: 'Miền Nam', country: 'Việt Nam' },
    price: { adult: 3450000, child: 2420000, infant: 690000, singleSupplement: 850000, currency: 'VND', discount: 12 },
    duration: { days: 3, nights: 2, text: '3N2Đ' },
    images: ['https://images.unsplash.com/photo-1540541338287-41700207dee6?auto=format&fit=crop&w=1080&q=80'],
    maxParticipants: 22,
    minGroupSize: 6,
    rating: 4.9,
    reviewCount: 86,
    confirmationType: 'Instant',
    cancellationPolicy: { summary: 'Miễn phí hủy hoặc đổi ngày trước 48 giờ so với giờ khởi hành.', isFreeCancellation: true, freeCancellationBeforeHours: 48 },
    highlights: [
      'Đón bình minh và ăn sáng hủ tiếu ngay trên Chợ nổi Cái Răng',
      'Xuồng ba lá xuyên thảm bèo xanh tại Rừng Tràm Trà Sư',
      'Viếng Miếu Bà Chúa Xứ & ngắm hoàng hôn bến Ninh Kiều',
      'Thưởng thức đờn ca tài tử và trái cây miệt vườn'
    ],
    schedule: [
      { day: 1, title: 'TP.HCM – Mỹ Tho – Bến Ninh Kiều Cần Thơ', description: '<p>Tham quan cù lao Thới Sơn, nghe đờn ca tài tử, tối du thuyền ăn tối trên sông Hậu.</p>', activities: [] },
      { day: 2, title: 'Chợ nổi Cái Răng – Rừng Tràm Trà Sư – Châu Đốc', description: '<p>Khởi hành sớm đi chợ nổi Cái Răng, di chuyển sang An Giang đi xuồng xuyên Rừng Tràm Trà Sư.</p>', activities: [] },
      { day: 3, title: 'Miếu Bà Chúa Xứ – Chợ Châu Đốc – Về TP.HCM', description: '<p>Viếng Miếu Bà, mua đặc sản mắm & thốt nốt Châu Đốc, khởi hành về TP.HCM.</p>', activities: [] }
    ],
    generatedInclusions: ['Xe du lịch 29 chỗ đời mới', 'Khách sạn 4 sao Cần Thơ & Châu Đốc', 'Tàu tham quan chợ nổi & xuồng Rừng Tràm Trà Sư', '05 bữa chính, 02 bữa sáng & hướng dẫn viên bản địa'],
    generatedExclusions: ['Chi phí cá nhân & VAT theo yêu cầu'],
    status: 'Active'
  }
];

const EXTRA_PROMOS = [
  {
    code: 'WINTER2026',
    title: 'Ưu đãi Du lịch Cuối năm 2026 — Giảm 15%',
    name: 'Ưu đãi Du lịch Cuối năm 2026',
    description: 'Giảm 15% (tối đa 900.000₫) cho mọi tour khởi hành từ tháng 12/2026 đến giữa 2027.',
    discountPercentage: 15,
    discountValue: 900000,
    minimumSpend: 2500000,
    usageLimit: 500,
    priority: 1,
    isActive: true
  },
  {
    code: 'NOEL500',
    title: 'Quà tặng Lễ Hội — Giảm thẳng 500.000₫',
    name: 'Quà tặng Lễ Hội Giảm 500K',
    description: 'Áp dụng cho đơn đặt tour từ 5.000.000₫ trở lên khi đặt trực tuyến hoặc qua trợ lý tư vấn.',
    discountPercentage: 0,
    discountValue: 500000,
    minimumSpend: 5000000,
    usageLimit: 300,
    priority: 2,
    isActive: true
  },
  {
    code: 'HVNEW10',
    title: 'Chào bạn mới — Giảm 10% đơn đầu tiên',
    name: 'Ưu đãi Thành viên mới 10%',
    description: 'Giảm ngay 10% (tối đa 600.000₫) cho khách đặt tour lần đầu tại HV Travel.',
    discountPercentage: 10,
    discountValue: 600000,
    minimumSpend: 2000000,
    usageLimit: 1000,
    priority: 3,
    isActive: true
  }
];

function startOfDayUtcOffset(daysOffset) {
  const d = new Date();
  d.setHours(7, 0, 0, 0);
  d.setDate(d.getDate() + daysOffset);
  return d;
}

function isoDate(d) {
  return d.toISOString().slice(0, 10);
}

async function run() {
  const db = await getDb();
  const now = new Date();

  // 1. Deduplicate existing tours: keep the single highest-review Active document per normalized tour name; soft-hide duplicates
  const existingTours = await db.collection('Tours').find({ status: { $ne: 'Deleted' } }).toArray();
  const grouped = new Map();
  for (const t of existingTours) {
    const key = slugify(t.name || '');
    if (!grouped.has(key)) grouped.set(key, []);
    grouped.get(key).push(t);
  }

  let hiddenCount = 0;
  const canonicalExisting = [];
  for (const [, list] of grouped.entries()) {
    list.sort((a, b) => {
      const aAct = String(a.status || '').toLowerCase() === 'active' ? 1 : 0;
      const bAct = String(b.status || '').toLowerCase() === 'active' ? 1 : 0;
      if (aAct !== bAct) return bAct - aAct;
      return toNumber(b.reviewCount, 0) - toNumber(a.reviewCount, 0);
    });
    const winner = list[0];
    if (winner.status !== 'Active') {
      await db.collection('Tours').updateOne({ _id: winner._id }, { $set: { status: 'Active', updatedAt: now } });
      winner.status = 'Active';
    }
    canonicalExisting.push(winner);

    for (let i = 1; i < list.length; i++) {
      if (list[i].status !== 'Hidden') {
        await db.collection('Tours').updateOne({ _id: list[i]._id }, { $set: { status: 'Hidden', updatedAt: now } });
        hiddenCount += 1;
      }
    }
  }

  // 2. Upsert the 3 brand-new diverse routes (Sapa, Ninh Bình, Miền Tây)
  for (const nt of NEW_TOURS) {
    const exists = await db.collection('Tours').findOne({ code: nt.code });
    if (!exists) {
      await db.collection('Tours').insertOne({
        ...nt,
        currentParticipants: 0,
        departures: [],
        createdAt: now,
        updatedAt: now
      });
    } else if (exists.status !== 'Active') {
      await db.collection('Tours').updateOne({ _id: exists._id }, { $set: { status: 'Active', updatedAt: now } });
    }
  }

  // Reload the clean active tour catalog (10 distinct tours)
  const activeTours = await db.collection('Tours')
    .find({ status: { $nin: ['Deleted', 'Hidden', 'Draft'] } })
    .sort({ rating: -1, reviewCount: -1 })
    .toArray();

  // 3. Clean out any previous live_ops_v1 synthetic bookings/payments (100% idempotent)
  await Promise.all([
    db.collection('Bookings').deleteMany({ seedTag: SEED_TAG }),
    db.collection('Payments').deleteMany({ seedTag: SEED_TAG })
  ]);

  // Load real existing customers from MongoDB
  const customers = await db.collection('Customers')
    .find({}, { projection: { _id: 1, fullName: 1, email: 1, phoneNumber: 1 } })
    .limit(120)
    .toArray();

  if (customers.length === 0) {
    throw new Error('No customers found in Customers collection.');
  }

  let custCursor = 0;
  function nextCustomer() {
    const c = customers[custCursor % customers.length];
    custCursor += 1;
    return c;
  }

  const bookingDocs = [];
  const paymentDocs = [];
  let totalOngoingGroups = 0;
  let totalGuaranteedUpcoming = 0;
  let totalPoolingUpcoming = 0;

  // 4. For each of the 10 active tours, build REAL ongoing & upcoming departures + REAL Bookings matching exact enrolled counts
  for (let tIdx = 0; tIdx < activeTours.length; tIdx++) {
    const tour = activeTours[tIdx];
    const days = Math.max(2, toNumber(tour.duration?.days, 3));
    const baseAdult = toNumber(tour.price?.adult, 3900000) || 3900000;
    const baseChild = toNumber(tour.price?.child, Math.round(baseAdult * 0.7));
    const baseInfant = toNumber(tour.price?.infant, Math.round(baseAdult * 0.2));
    const singleSupplement = toNumber(tour.price?.singleSupplement, Math.round(baseAdult * 0.25));
    const maxSeats = Math.max(16, toNumber(tour.maxParticipants, 20));
    const minGroupSize = 6;

    const departures = [];
    let tourTotalActivePax = 0;

    // A) Half of the tours (5 routes) have a live group CURRENTLY IN PROGRESS TODAY!
    if (tIdx < 5) {
      const offsetStart = tIdx % 2 === 0 ? -1 : -2; // started yesterday or 2 days ago
      const startDt = startOfDayUtcOffset(offsetStart);
      const endDt = startOfDayUtcOffset(offsetStart + days - 1);
      const targetGroupPax = 8 + (tIdx * 2); // 8, 10, 12, 14, 16 guests currently on tour
      const guideName = GUIDES[tIdx % GUIDES.length];
      const depCode = `DOAN-${String(tour.code || 'HVT').slice(-4)}-${isoDate(startDt).replace(/-/g, '').slice(4)}`;

      let enrolled = 0;
      let bSeq = 1;
      while (enrolled < targetGroupPax) {
        const cust = nextCustomer();
        const adults = Math.min(targetGroupPax - enrolled, 2 + (bSeq % 2));
        const children = (targetGroupPax - enrolled - adults >= 1 && bSeq % 3 === 0) ? 1 : 0;
        const pax = adults + children;
        const subtotal = adults * baseAdult + children * baseChild;
        const bCode = `HVL${isoDate(startDt).replace(/-/g, '').slice(2)}${String(tIdx + 1).padStart(2, '0')}${String(bSeq).padStart(2, '0')}`;
        const bookedAt = startOfDayUtcOffset(offsetStart - 8 - bSeq);

        const bkId = new (require('mongodb').ObjectId)();
        bookingDocs.push({
          _id: bkId,
          seedTag: SEED_TAG,
          bookingCode: bCode,
          tourId: String(tour._id),
          tourSnapshot: {
            code: tour.code || '',
            name: tour.name,
            startDate: startDt,
            duration: getTourDurationText(tour)
          },
          customerId: String(cust._id),
          bookingDate: bookedAt,
          totalAmount: subtotal,
          subtotalAmount: subtotal,
          discountAmount: 0,
          couponCode: null,
          paidAmount: subtotal,
          balanceDue: 0,
          paymentPlan: 'Full100',
          joinMode: 'JoinGuaranteed',
          status: 'Confirmed',
          paymentStatus: 'Full',
          participantsCount: pax,
          paxBreakdown: { adults, children, infants: 0 },
          singleRoomCount: 0,
          singleSupplementTotal: 0,
          passengers: Array.from({ length: pax }, (_, pi) => ({
            fullName: pi === 0 ? (cust.fullName || 'Khách hàng') : `${cust.fullName || 'Khách'} (Người đi cùng ${pi})`,
            type: pi < adults ? 'Adult' : 'Child',
            gender: pi % 2 === 0 ? 'Male' : 'Female',
            passportNumber: ''
          })),
          contactInfo: {
            name: cust.fullName || 'Khách hàng',
            email: cust.email || 'guest@hvtravel.vn',
            phone: cust.phoneNumber || '0909123456'
          },
          notes: `Đoàn đang khởi hành (${depCode}) · HDV: ${guideName}`,
          receiptNumber: `HVT-${bCode}`,
          publicLookupEnabled: true,
          historyLog: [{ action: 'Confirmed', timestamp: bookedAt, user: 'operations@hvtravel.vn', note: `Xác nhận lên xe đoàn ${depCode}` }],
          events: [{ type: 'PaymentConfirmed', title: 'Hoàn tất thanh toán & xuất vé', description: `Đoàn ${depCode} đang khởi hành`, occurredAt: bookedAt, actor: cust.email || 'customer', visibleToCustomer: true }],
          paymentTransactions: [{ provider: 'VNPay', method: 'VNPay', paymentPlan: 'Full100', transactionId: `PAY-${bCode}`, reference: bCode, amount: subtotal, status: 'Success', createdAt: bookedAt, processedAt: bookedAt }],
          isDeleted: false,
          createdAt: bookedAt,
          updatedAt: now
        });

        paymentDocs.push({
          seedTag: SEED_TAG,
          bookingId: String(bkId),
          amount: subtotal,
          paymentPlan: 'Full100',
          paymentMethod: bSeq % 2 === 0 ? 'MoMo' : 'VNPay',
          transactionId: `PAY-${bCode}`,
          paymentDate: bookedAt,
          status: 'Success'
        });

        enrolled += pax;
        bSeq += 1;
      }

      departures.push({
        departureCode: depCode,
        startDate: startDt,
        endDate: endDt,
        adultPrice: baseAdult,
        childPrice: baseChild,
        infantPrice: baseInfant,
        singleSupplement,
        minGroupSize,
        maxSeats,
        enrolledCount: enrolled,
        guideName,
        status: 'InProgress'
      });
      totalOngoingGroups += 1;
    }

    // B) All 10 tours get 4 REAL upcoming departures over next 22 days (Guaranteed & Pooling mix)
    const upcomingSpecs = [
      { offset: 3 + (tIdx % 2), targetPax: 8 + (tIdx % 5), kind: 'Guaranteed' },  // e.g. 8–12 guests -> Guaranteed
      { offset: 7 + (tIdx % 2), targetPax: 3 + (tIdx % 3), kind: 'Pooling' },     // e.g. 3–5 guests  -> Pooling (needs 1–3 more!)
      { offset: 12 + (tIdx % 2), targetPax: 7 + (tIdx % 4), kind: 'Guaranteed' }, // e.g. 7–10 guests -> Guaranteed
      { offset: 18 + (tIdx % 2), targetPax: 2 + (tIdx % 3), kind: 'Pooling' }     // e.g. 2–4 guests  -> Pooling (needs 2–4 more!)
    ];

    for (let uIdx = 0; uIdx < upcomingSpecs.length; uIdx++) {
      const spec = upcomingSpecs[uIdx];
      const startDt = startOfDayUtcOffset(spec.offset);
      const endDt = startOfDayUtcOffset(spec.offset + days - 1);
      const guideName = GUIDES[(tIdx + uIdx + 2) % GUIDES.length];
      const depCode = `DOAN-${String(tour.code || 'HVT').slice(-4)}-${isoDate(startDt).replace(/-/g, '').slice(4)}`;

      let enrolled = 0;
      let bSeq = 1;
      while (enrolled < spec.targetPax) {
        const cust = nextCustomer();
        const remainingNeed = spec.targetPax - enrolled;
        const adults = Math.min(remainingNeed, remainingNeed >= 3 ? 2 : remainingNeed);
        const children = (remainingNeed - adults >= 1 && bSeq === 1 && spec.kind === 'Guaranteed') ? 1 : 0;
        const pax = adults + children;
        const subtotal = adults * baseAdult + children * baseChild;
        const isDeposit = uIdx % 2 === 1;
        const paidAmount = isDeposit ? Math.round((subtotal * 0.3) / 1000) * 1000 : subtotal;
        const balanceDue = Math.max(0, subtotal - paidAmount);
        const bCode = `HVU${isoDate(startDt).replace(/-/g, '').slice(2)}${String(tIdx + 1).padStart(2, '0')}${uIdx}${bSeq}`;
        const bookedAt = startOfDayUtcOffset(-Math.min(5, bSeq + uIdx));

        const bkId = new (require('mongodb').ObjectId)();
        bookingDocs.push({
          _id: bkId,
          seedTag: SEED_TAG,
          bookingCode: bCode,
          tourId: String(tour._id),
          tourSnapshot: {
            code: tour.code || '',
            name: tour.name,
            startDate: startDt,
            duration: getTourDurationText(tour)
          },
          customerId: String(cust._id),
          bookingDate: bookedAt,
          totalAmount: subtotal,
          subtotalAmount: subtotal,
          discountAmount: 0,
          couponCode: null,
          paidAmount,
          balanceDue,
          paymentPlan: isDeposit ? 'Deposit30' : 'Full100',
          joinMode: spec.kind === 'Guaranteed' ? 'JoinGuaranteed' : 'GroupJoin',
          status: 'Confirmed',
          paymentStatus: isDeposit ? 'Partial' : 'Full',
          participantsCount: pax,
          paxBreakdown: { adults, children, infants: 0 },
          singleRoomCount: 0,
          singleSupplementTotal: 0,
          passengers: Array.from({ length: pax }, (_, pi) => ({
            fullName: pi === 0 ? (cust.fullName || 'Khách hàng') : `${cust.fullName || 'Khách'} (Người đi cùng ${pi})`,
            type: pi < adults ? 'Adult' : 'Child',
            gender: pi % 2 === 0 ? 'Female' : 'Male',
            passportNumber: ''
          })),
          contactInfo: {
            name: cust.fullName || 'Khách hàng',
            email: cust.email || 'guest@hvtravel.vn',
            phone: cust.phoneNumber || '0909123456'
          },
          notes: spec.kind === 'Guaranteed' ? `Đoàn ${depCode} đã đủ khách` : `Đăng ký ghép đoàn linh hoạt (${depCode})`,
          receiptNumber: `HVT-${bCode}`,
          publicLookupEnabled: true,
          historyLog: [{ action: 'Confirmed', timestamp: bookedAt, user: cust.email || 'customer', note: `Đặt chỗ trực tuyến đoàn ${depCode}` }],
          events: [{ type: 'PaymentConfirmed', title: isDeposit ? 'Đã đặt cọc giữ chỗ 30%' : 'Hoàn tất thanh toán 100%', description: `Đoàn ${depCode}`, occurredAt: bookedAt, actor: cust.email || 'customer', visibleToCustomer: true }],
          paymentTransactions: [{ provider: isDeposit ? 'MoMo' : 'VNPay', method: isDeposit ? 'MoMo' : 'VNPay', paymentPlan: isDeposit ? 'Deposit30' : 'Full100', transactionId: `PAY-${bCode}`, reference: bCode, amount: paidAmount, status: 'Success', createdAt: bookedAt, processedAt: bookedAt }],
          isDeleted: false,
          createdAt: bookedAt,
          updatedAt: now
        });

        paymentDocs.push({
          seedTag: SEED_TAG,
          bookingId: String(bkId),
          amount: paidAmount,
          paymentPlan: isDeposit ? 'Deposit30' : 'Full100',
          paymentMethod: isDeposit ? 'MoMo' : 'VNPay',
          transactionId: `PAY-${bCode}`,
          paymentDate: bookedAt,
          status: 'Success'
        });

        enrolled += pax;
        bSeq += 1;
      }

      departures.push({
        departureCode: depCode,
        startDate: startDt,
        endDate: endDt,
        adultPrice: baseAdult,
        childPrice: baseChild,
        infantPrice: baseInfant,
        singleSupplement,
        minGroupSize,
        maxSeats,
        enrolledCount: enrolled,
        guideName,
        status: enrolled >= minGroupSize ? 'Guaranteed' : 'Pooling'
      });

      tourTotalActivePax += enrolled;
      if (enrolled >= minGroupSize) totalGuaranteedUpcoming += 1;
      else totalPoolingUpcoming += 1;
    }

    await db.collection('Tours').updateOne(
      { _id: tour._id },
      {
        $set: {
          departures,
          minGroupSize,
          currentParticipants: Math.min(maxSeats - 2, departures.find((d) => d.status !== 'InProgress')?.enrolledCount || 0),
          updatedAt: now
        }
      }
    );
  }

  if (bookingDocs.length > 0) {
    await db.collection('Bookings').insertMany(bookingDocs);
  }
  if (paymentDocs.length > 0) {
    await db.collection('Payments').insertMany(paymentDocs);
  }

  // 5. Upsert fresh active promotions valid through mid-2027
  const validFrom = startOfDayUtcOffset(-5);
  const validTo = startOfDayUtcOffset(200);
  for (const promo of EXTRA_PROMOS) {
    await db.collection('Promotions').updateOne(
      { code: promo.code },
      {
        $set: {
          ...promo,
          validFrom,
          validTo,
          updatedAt: now
        },
        $setOnInsert: { usageCount: 12, createdAt: now }
      },
      { upsert: true }
    );
  }

  // 6. Retrain Biased SVD ML model so all 10 unique tours + new live bookings are immediately integrated
  const mlModel = await trainSvdModel();

  console.log(JSON.stringify({
    ok: true,
    activeUniqueTours: activeTours.length,
    duplicateToursHidden: hiddenCount,
    ongoingGroupsToday: totalOngoingGroups,
    upcomingDepartures: {
      total: totalGuaranteedUpcoming + totalPoolingUpcoming,
      guaranteed: totalGuaranteedUpcoming,
      pooling: totalPoolingUpcoming
    },
    liveBookingsInserted: bookingDocs.length,
    livePaymentsInserted: paymentDocs.length,
    svdRetrainedMs: mlModel.trainDurationMs,
    svdValRmse: mlModel.metrics.valRmse
  }, null, 2));

  await closeDb();
}

run().catch(async (err) => {
  console.error('[seed-live-operations ERROR]', err);
  await closeDb().catch(() => {});
  process.exit(1);
});
