const express = require('express');
const { getDb, tryObjectId } = require('../config/db');
const { isSafeLocalUrl, paymentRateLimiter, writeAuditLog } = require('../middlewares/security');
const cache = require('../services/cache');
const {
  toNumber,
  getTourStartingPrice,
  getTourCover,
  getTourRemainingSpots,
  signBookingAccessToken
} = require('../services/dataHelpers');
const { getTourDepartures } = require('../services/departureService');

const router = express.Router();

router.get('/lang/:code', (req, res) => {
  const code = String(req.params.code || 'vi').toLowerCase() === 'en' ? 'en' : 'vi';
  res.cookie('hv_lang', code, {
    httpOnly: false,
    sameSite: 'lax',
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

      const featuredTours = tours.slice(0, 8);
      const regionCounts = {};
      for (const t of tours) {
        const reg = t.destination?.region || 'Việt Nam';
        regionCounts[reg] = (regionCounts[reg] || 0) + 1;
      }
      return { featuredTours, articles, promos, regionCounts };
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

router.get('/tours', async (req, res, next) => {
  try {
    const search = String(req.query.search || '').trim();
    const region = String(req.query.region || '').trim();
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
    allTours.forEach((t) => {
      if (t.destination?.region) regionsSet.add(t.destination.region);
    });

    let filtered = allTours.filter((t) => {
      if (search) {
        const q = search.toLowerCase();
        const hay = `${t.name || ''} ${t.destination?.city || ''} ${t.destination?.region || ''} ${t.code || ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      if (region && String(t.destination?.region || '').toLowerCase() !== region.toLowerCase()) {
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
      filters: { search, region, sort, minPrice: req.query.minPrice || '', maxPrice: req.query.maxPrice || '', freeCancel }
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
        $or: [{ tourId: tourIdStr }, { tourId: tour._id }],
        moderationStatus: { $ne: 'Rejected' }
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
      return db.collection('Promotions')
        .find({ isActive: true })
        .sort({ priority: 1, validTo: -1 })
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
    const token = signBookingAccessToken(booking._id);
    res.cookie(`hv_bk_${booking._id}`, token, {
      httpOnly: true,
      sameSite: 'lax',
      secure: process.env.NODE_ENV === 'production',
      maxAge: 1000 * 60 * 60 * 4
    });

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

router.get('/contact', (req, res) => {
  res.render('public/contact', {
    title: res.locals.t('Liên hệ & Hỗ trợ', 'Contact & Support'),
    activePage: 'contact',
    success: req.query.sent === '1',
    error: null
  });
});

router.post('/contact', async (req, res, next) => {
  try {
    const fullName = String(req.body.fullName || '').trim();
    const email = String(req.body.email || '').trim();
    const phoneNumber = String(req.body.phoneNumber || '').trim();
    const subject = String(req.body.subject || 'Tư vấn tour du lịch').trim();
    const message = String(req.body.message || '').trim();

    if (!fullName || !email || !message) {
      return res.render('public/contact', {
        title: 'Liên hệ & Hỗ trợ',
        activePage: 'contact',
        success: false,
        error: 'Vui lòng điền đầy đủ Họ tên, Email và Nội dung yêu cầu.'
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
