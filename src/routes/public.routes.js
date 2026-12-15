const express = require('express');
const { getDb, tryObjectId } = require('../config/db');
const {
  isSafeLocalUrl,
  paymentRateLimiter,
  contactRateLimiter,
  searchRateLimitWhenQueried,
  isFormHoneypotTripped,
  getClientIp,
  writeAuditLog
} = require('../middlewares/security');
const { verifyRecaptchaResponse } = require('../services/recaptchaService');
const cache = require('../services/cache');
const {
  toNumber,
  getTourStartingPrice,
  issueBookingAccessCookie,
  normalizeSearchText
} = require('../services/dataHelpers');
const { getTourDepartures } = require('../services/departureService');

const router = express.Router();

router.get('/lang/:code', (req, res) => {
  const code = String(req.params.code || 'vi').toLowerCase() === 'en' ? 'en' : 'vi';
  res.cookie('hv_lang', code, {
    httpOnly: false,
    sameSite: 'lax',
    secure: process.env.NODE_ENV === 'production',
    maxAge: 1000 * 60 * 60 * 24 * 180
  });
  const returnUrl = req.query.returnUrl;
  return res.redirect(isSafeLocalUrl(returnUrl) ? returnUrl : '/');
});

router.get('/', async (req, res, next) => {
  try {
    const data = await cache.getOrSet('public:home', 45000, async () => {
      const db = await getDb();
      const [tours, articles, promos] = await Promise.all([
        db.collection('Tours').find({ status: { $nin: ['Deleted', 'Hidden', 'Draft'] } }).sort({ rating: -1, createdAt: -1 }).limit(24).toArray(),
        db.collection('TravelArticles').find({ isPublished: { $ne: false } }).sort({ publishedAt: -1 }).limit(4).toArray(),
        db.collection('Promotions').find({ isActive: true }).sort({ priority: 1 }).limit(6).toArray()
      ]);

      const featuredTours = tours.slice(0, 12);
      const regionCounts = {};
      const provinceMap = new Map();
      for (const t of tours) {
        const reg = t.destination?.region || 'Việt Nam';
        regionCounts[reg] = (regionCounts[reg] || 0) + 1;
        const city = String(t.destination?.city || '').trim();
        if (city) {
          const prev = provinceMap.get(city) || { city, region: reg, count: 0 };
          prev.count += 1;
          provinceMap.set(city, prev);
        }
      }
      const provinces = Array.from(provinceMap.values()).sort((a, b) => a.city.localeCompare(b.city, 'vi'));
      return { featuredTours, provinces, articles, promos, regionCounts };
    });

    cache.setPublicPageCache(req, res, 30, 120);
    res.render('public/home', {
      title: res.locals.t('Trang chủ', 'Home'),
      activePage: 'home',
      ...data
    });
  } catch (err) {
    next(err);
  }
});

router.get('/tours', searchRateLimitWhenQueried, async (req, res, next) => {
  try {
    const search = String(req.query.search || '').trim().slice(0, 100);
    const region = String(req.query.region || '').trim();
    const city = String(req.query.city || '').trim();
    const sort = String(req.query.sort || '').trim();
    const minPrice = toNumber(req.query.minPrice, 0);
    const maxPrice = toNumber(req.query.maxPrice, 0);
    const freeCancel = req.query.freeCancel === '1' || req.query.freeCancel === 'true';
    const page = Math.max(1, parseInt(req.query.page, 10) || 1);
    const pageSize = 9;

    const allTours = await cache.getOrSet('public:tours_all', 45000, async () => {
      const db = await getDb();
      return db.collection('Tours').find({ status: { $nin: ['Deleted', 'Hidden', 'Draft'] } }).toArray();
    });

    const regionsSet = new Set();
    const citiesSet = new Set();
    allTours.forEach((t) => {
      if (t.destination?.region) regionsSet.add(t.destination.region);
      if (t.destination?.city) citiesSet.add(t.destination.city);
    });

    const normSearch = normalizeSearchText(search);
    let filtered = allTours.filter((t) => {
      if (normSearch) {
        const hay = normalizeSearchText(`${t.name || ''} ${t.destination?.city || ''} ${t.destination?.region || ''} ${t.code || ''}`);
        if (!hay.includes(normSearch)) return false;
      }
      if (region && String(t.destination?.region || '').toLowerCase() !== region.toLowerCase()) {
        return false;
      }
      if (city && String(t.destination?.city || '').toLowerCase() !== city.toLowerCase()) {
        return false;
      }
      const price = getTourStartingPrice(t);
      if (minPrice > 0 && price < minPrice) return false;
      if (maxPrice > 0 && price > maxPrice) return false;
      if (freeCancel && !t.cancellationPolicy?.isFreeCancellation) return false;
      return true;
    });

    switch (sort) {
      case 'price_asc':
        filtered.sort((a, b) => getTourStartingPrice(a) - getTourStartingPrice(b));
        break;
      case 'price_desc':
        filtered.sort((a, b) => getTourStartingPrice(b) - getTourStartingPrice(a));
        break;
      case 'rating_desc':
        filtered.sort((a, b) => toNumber(b.rating, 0) - toNumber(a.rating, 0));
        break;
      default:
        filtered.sort((a, b) => toNumber(b.reviewCount, 0) - toNumber(a.reviewCount, 0));
    }

    const totalItems = filtered.length;
    const totalPages = Math.max(1, Math.ceil(totalItems / pageSize));
    const safePage = Math.min(page, totalPages);
    const items = filtered.slice((safePage - 1) * pageSize, safePage * pageSize);

    cache.setPublicPageCache(req, res, 25, 90);
    res.render('public/tours', {
      title: res.locals.t('Tour du lịch', 'Tours'),
      activePage: 'tours',
      tours: items,
      totalItems,
      page: safePage,
      totalPages,
      regions: Array.from(regionsSet).sort(),
      cities: Array.from(citiesSet).sort((a, b) => a.localeCompare(b, 'vi')),
      filters: { search, region, city, sort, minPrice: req.query.minPrice || '', maxPrice: req.query.maxPrice || '', freeCancel }
    });
  } catch (err) {
    next(err);
  }
});

router.get('/tours/:idOrSlug', async (req, res, next) => {
  try {
    const db = await getDb();
    const raw = String(req.params.idOrSlug || '').trim();
    const oid = tryObjectId(raw);

    let tour = null;
    if (oid) {
      tour = await db.collection('Tours').findOne({ _id: oid });
    }
    if (!tour) {
      tour = await db.collection('Tours').findOne({ slug: raw });
    }
    if (!tour) {
      return res.status(404).render('public/not-found', { title: 'Không tìm thấy tour', activePage: 'tours' });
    }

    const tourIdStr = String(tour._id);
    const [reviews, relatedTours, departures] = await Promise.all([
      db.collection('Reviews').find({
        $and: [
          { $or: [{ tourId: tourIdStr }, { tourId: tour._id }] },
          {
            $or: [
              { moderationStatus: 'Approved' },
              { isApproved: true, moderationStatus: { $ne: 'Rejected' } }
            ]
          }
        ]
      }).sort({ createdAt: -1 }).limit(12).toArray(),
      db.collection('Tours').find({
        _id: { $ne: tour._id },
        status: { $nin: ['Deleted', 'Hidden', 'Draft'] }
      }).limit(4).toArray(),
      getTourDepartures(tour)
    ]);

    res.render('public/tour-detail', {
      title: tour.name || 'Chi tiết tour',
      activePage: 'tours',
      tour,
      reviews,
      relatedTours,
      departures
    });
  } catch (err) {
    next(err);
  }
});

router.get('/destinations', async (req, res, next) => {
  try {
    const tours = await cache.getOrSet('public:tours_all', 45000, async () => {
      const db = await getDb();
      return db.collection('Tours').find({ status: { $nin: ['Deleted', 'Hidden', 'Draft'] } }).toArray();
    });
    const byRegion = new Map();
    for (const t of tours) {
      const reg = t.destination?.region || 'Việt Nam';
      if (!byRegion.has(reg)) byRegion.set(reg, []);
      byRegion.get(reg).push(t);
    }

    const regions = Array.from(byRegion.entries()).map(([name, list]) => ({
      name,
      tours: list
    }));

    cache.setPublicPageCache(req, res, 45, 180);
    res.render('public/destinations', {
      title: res.locals.t('Điểm đến', 'Destinations'),
      activePage: 'destinations',
      regions
    });
  } catch (err) {
    next(err);
  }
});

router.get('/promotions', async (req, res, next) => {
  try {
    const promos = await cache.getOrSet('public:promos', 60000, async () => {
      const db = await getDb();
      const now = new Date();
      return db.collection('Promotions')
        .find({
          isActive: true,
          $and: [
            { $or: [{ validFrom: null }, { validFrom: { $exists: false } }, { validFrom: { $lte: now } }] },
            { $or: [{ validTo: null }, { validTo: { $exists: false } }, { validTo: { $gte: now } }] },
            { $expr: { $lt: [{ $ifNull: ['$usageCount', 0] }, { $ifNull: ['$usageLimit', 999999] }] } }
          ]
        })
        .sort({ priority: 1, validTo: 1 })
        .limit(24)
        .toArray();
    });

    cache.setPublicPageCache(req, res, 45, 180);
    res.render('public/promotions', {
      title: res.locals.t('Khuyến mãi', 'Deals & Vouchers'),
      activePage: 'promotions',
      promos
    });
  } catch (err) {
    next(err);
  }
});

router.get('/inspiration', async (req, res, next) => {
  try {
    const category = String(req.query.category || '').trim();
    const allArticles = await cache.getOrSet('public:articles', 60000, async () => {
      const db = await getDb();
      return db.collection('TravelArticles').find({ isPublished: { $ne: false } }).sort({ publishedAt: -1 }).limit(30).toArray();
    });

    const articles = category ? allArticles.filter((a) => a.category === category) : allArticles;
    const categories = Array.from(new Set(allArticles.map((a) => a.category).filter(Boolean)));

    cache.setPublicPageCache(req, res, 45, 180);
    res.render('public/inspiration', {
      title: res.locals.t('Cẩm nang du lịch', 'Travel Guide'),
      activePage: 'inspiration',
      articles,
      categories,
      selectedCategory: category
    });
  } catch (err) {
    next(err);
  }
});

router.get('/inspiration/:slug', async (req, res, next) => {
  try {
    const db = await getDb();
    const slug = String(req.params.slug || '').trim();
    const oid = tryObjectId(slug);
    const article = await db.collection('TravelArticles').findOne(
      oid ? { $or: [{ _id: oid }, { slug }] } : { slug }
    );
    if (!article) {
      return res.status(404).render('public/not-found', { title: 'Không tìm thấy bài viết', activePage: 'inspiration' });
    }

    const related = await db.collection('TravelArticles')
      .find({ _id: { $ne: article._id }, isPublished: { $ne: false } })
      .sort({ publishedAt: -1 })
      .limit(3)
      .toArray();

    res.render('public/article-detail', {
      title: article.title,
      activePage: 'inspiration',
      article,
      related
    });
  } catch (err) {
    next(err);
  }
});

router.get('/lookup', (req, res) => {
  res.render('public/lookup', {
    title: res.locals.t('Tra cứu đặt chỗ', 'Booking Lookup'),
    activePage: 'lookup',
    booking: null,
    error: null,
    bookingCode: req.query.code || '',
    contact: ''
  });
});

router.post('/lookup', paymentRateLimiter, async (req, res, next) => {
  try {
    const db = await getDb();
    const bookingCode = String(req.body.bookingCode || '').trim();
    const contact = String(req.body.contact || '').trim().toLowerCase();

    if (!bookingCode || !contact) {
      return res.render('public/lookup', {
        title: 'Tra cứu đặt chỗ',
        activePage: 'lookup',
        booking: null,
        error: 'Vui lòng nhập đầy đủ mã đặt chỗ và email hoặc số điện thoại liên hệ.',
        bookingCode,
        contact: req.body.contact || ''
      });
    }

    const booking = await db.collection('Bookings').findOne({
      bookingCode: { $regex: `^${bookingCode.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`, $options: 'i' },
      isDeleted: { $ne: true }
    });

    const emailMatch = booking && String(booking.contactInfo?.email || '').trim().toLowerCase() === contact;
    const phoneMatch = booking && String(booking.contactInfo?.phone || '').replace(/\s+/g, '') === contact.replace(/\s+/g, '');

    if (!booking || (!emailMatch && !phoneMatch)) {
      return res.render('public/lookup', {
        title: 'Tra cứu đặt chỗ',
        activePage: 'lookup',
        booking: null,
        error: 'Không tìm thấy đơn đặt chỗ khớp với thông tin đã nhập.',
        bookingCode,
        contact: req.body.contact || ''
      });
    }

    // Issue HMAC proof cookie so the verified guest can open E-Ticket / Invoice safely (anti-IDOR)
    issueBookingAccessCookie(res, booking._id, 1000 * 60 * 60 * 4);

    return res.render('public/lookup', {
      title: `Đơn #${booking.bookingCode}`,
      activePage: 'lookup',
      booking,
      error: null,
      bookingCode,
      contact: req.body.contact || ''
    });
  } catch (err) {
    next(err);
  }
});

router.get('/about', (req, res) => {
  res.render('public/about', {
    title: res.locals.t('Về HV Travel', 'About HV Travel'),
    activePage: 'about'
  });
});

router.get(['/privacy-security', '/security-policy'], (req, res) => {
  res.render('public/privacy-security', {
    title: res.locals.t('Chính sách Bảo mật & An toàn Thông tin', 'Security & Privacy Policy'),
    activePage: 'privacy-security'
  });
});

router.get('/contact', (req, res) => {
  res.render('public/contact', {
    title: res.locals.t('Liên hệ & Hỗ trợ', 'Contact & Support'),
    activePage: 'contact',
    success: req.query.sent === '1',
    error: null
  });
});

router.post('/contact', contactRateLimiter, async (req, res, next) => {
  try {
    // Bot filled the invisible field: pretend success so it learns nothing, store nothing
    if (isFormHoneypotTripped(req)) {
      await writeAuditLog({ action: 'HONEYPOT_FORM_TRIPPED', category: 'Security', severity: 'Warning', actor: 'bot', ip: getClientIp(req), details: 'Contact form honeypot field filled', success: false });
      return res.redirect('/contact?sent=1');
    }
    const captchaCheck = await verifyRecaptchaResponse(req);
    if (!captchaCheck.ok) {
      await writeAuditLog({ action: 'RECAPTCHA_FAILED', category: 'Security', severity: 'Warning', actor: 'anonymous', ip: getClientIp(req), details: `Contact reCAPTCHA failed (${captchaCheck.reason})`, success: false });
      return res.render('public/contact', {
        title: 'Liên hệ & Hỗ trợ',
        activePage: 'contact',
        success: false,
        error: captchaCheck.message
      });
    }

    const fullName = String(req.body.fullName || '').trim().slice(0, 100);
    const email = String(req.body.email || '').trim().toLowerCase().slice(0, 140);
    const phoneNumber = String(req.body.phoneNumber || '').trim().slice(0, 24);
    const subject = String(req.body.subject || 'Tư vấn tour du lịch').trim().slice(0, 120);
    const message = String(req.body.message || '').trim().slice(0, 2000);

    if (!fullName || fullName.length < 2 || !email || !message || message.length < 5) {
      return res.render('public/contact', {
        title: 'Liên hệ & Hỗ trợ',
        activePage: 'contact',
        success: false,
        error: 'Vui lòng điền đầy đủ Họ tên (tối thiểu 2 ký tự), Email và Nội dung yêu cầu (tối thiểu 5 ký tự).'
      });
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email)) {
      return res.render('public/contact', {
        title: 'Liên hệ & Hỗ trợ',
        activePage: 'contact',
        success: false,
        error: 'Địa chỉ email không đúng định dạng.'
      });
    }
    if (phoneNumber && phoneNumber.replace(/\D/g, '').length < 8) {
      return res.render('public/contact', {
        title: 'Liên hệ & Hỗ trợ',
        activePage: 'contact',
        success: false,
        error: 'Số điện thoại không hợp lệ (cần tối thiểu 8 chữ số).'
      });
    }

    const db = await getDb();
    await db.collection('ContactMessages').insertOne({
      fullName,
      email,
      phoneNumber,
      subject,
      message,
      status: 'New',
      source: 'NodeJS-Web',
      createdAt: new Date()
    });

    await writeAuditLog({
      action: 'CONTACT_SUBMITTED',
      category: 'Public',
      actor: email,
      ip: req.ip,
      details: `Subject: ${subject}`
    });

    return res.redirect('/contact?sent=1');
  } catch (err) {
    next(err);
  }
});

module.exports = router;
