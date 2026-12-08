const fs = require('fs');
const path = require('path');
const express = require('express');
const { getDb, tryObjectId } = require('../config/db');
const { requireAdmin } = require('../middlewares/auth');
const { apiRateLimiter, aiRateLimiter } = require('../middlewares/security');
const { toNumber, getTourStartingPrice, getTourCover, getTourDurationText } = require('../services/dataHelpers');
const cache = require('../services/cache');
const { askGroqAssistant } = require('../services/groqAi');
const { recommendTours, getOrTrainModel } = require('../services/svdRecommender');
const { isSmtpConfigured } = require('../services/emailService');

const router = express.Router();
router.use(apiRateLimiter);

router.get('/ping', (req, res) => {
  const viewsDir = req.app.get('views');
  res.json({
    ok: true,
    runtime: 'nodejs-express',
    nodeVersion: process.version,
    isVercel: Boolean(process.env.VERCEL),
    hasMongoUri: Boolean((process.env.MONGODB_URI || '').trim()),
    hasGroqKey: Boolean((process.env.GROQ_API_KEY || '').trim()),
    hasSmtpConfig: isSmtpConfigured(),
    dbName: (process.env.MONGODB_DB || 'HV-Travel').trim(),
    cache: cache.getStats(),
    viewsDirExists: Boolean(viewsDir && fs.existsSync(viewsDir)),
    homeViewExists: Boolean(viewsDir && fs.existsSync(path.join(viewsDir, 'public', 'home.ejs')))
  });
});

router.post('/ai/chat', aiRateLimiter, async (req, res) => {
  try {
    const message = String(req.body?.message || '').trim();
    if (!message) {
      return res.status(400).json({ error: 'Vui lòng nhập nội dung câu hỏi.' });
    }
    const result = await askGroqAssistant({
      message,
      history: req.body?.history,
      currentPath: req.body?.currentPath,
      lang: req.lang || 'vi'
    });
    return res.json(result);
  } catch (err) {
    console.error('[HV-Travel /api/ai/chat Error]', err);
    return res.status(500).json({ error: 'Trợ lý AI tạm thời gặp sự cố. Vui lòng thử lại sau.' });
  }
});

router.get('/ml/status', async (req, res, next) => {
  try {
    const model = await getOrTrainModel();
    cache.setPublicApiCache(res, 15, 60, 180);
    res.json({
      version: model.version,
      algorithm: model.algorithm,
      trainedAt: model.trainedAt,
      trainDurationMs: model.trainDurationMs,
      hyperparameters: model.hyperparameters,
      datasetStats: model.datasetStats,
      metrics: model.metrics
    });
  } catch (err) {
    next(err);
  }
});

router.post('/ml/recommend', async (req, res, next) => {
  try {
    const viewedTourIds = Array.isArray(req.body?.viewedTourIds) ? req.body.viewedTourIds.slice(0, 12) : [];
    const excludeTourId = req.body?.excludeTourId ? String(req.body.excludeTourId) : null;
    const limit = Math.min(8, Math.max(1, parseInt(req.body?.limit, 10) || 4));
    const result = await recommendTours({
      customerId: req.customerUser ? req.customerUser.sub : null,
      customerEmail: req.customerUser ? req.customerUser.email : null,
      viewedTourIds,
      excludeTourId,
      limit
    });
    res.json(result);
  } catch (err) {
    next(err);
  }
});

router.get('/health', async (req, res) => {
  try {
    const db = await getDb();
    await db.command({ ping: 1 });
    return res.json({ status: 'ok', runtime: 'nodejs-express', database: db.databaseName, timestamp: new Date().toISOString() });
  } catch (err) {
    return res.status(503).json({ status: 'error', message: err.message });
  }
});

router.get('/tours', async (req, res, next) => {
  try {
    const limit = Math.min(50, Math.max(1, parseInt(req.query.limit, 10) || 20));
    const items = await cache.getOrSet(`api:tours:${limit}`, 45000, async () => {
      const db = await getDb();
      const tours = await db.collection('Tours').find({ status: { $ne: 'Deleted' } }).sort({ rating: -1 }).limit(limit).toArray();
      return tours.map((t, idx) => ({
        id: String(t._id),
        code: t.code,
        slug: t.slug,
        name: t.name,
        city: t.destination?.city,
        region: t.destination?.region,
        duration: getTourDurationText(t),
        price: getTourStartingPrice(t),
        rating: toNumber(t.rating, 0),
        reviewCount: toNumber(t.reviewCount, 0),
        status: t.status,
        image: getTourCover(t, idx)
      }));
    });
    cache.setPublicApiCache(res, 15, 60, 300);
    res.json({ count: items.length, items });
  } catch (err) {
    next(err);
  }
});

router.get('/tours/:idOrSlug', async (req, res, next) => {
  try {
    const db = await getDb();
    const raw = String(req.params.idOrSlug || '').trim();
    const oid = tryObjectId(raw);
    const tour = (oid && await db.collection('Tours').findOne({ _id: oid }))
      || await db.collection('Tours').findOne({ slug: raw });

    if (!tour) return res.status(404).json({ error: 'Tour not found' });
    res.json(tour);
  } catch (err) {
    next(err);
  }
});

router.get('/dashboard/revenue', requireAdmin, async (req, res, next) => {
  try {
    const range = ['week', 'month', 'year'].includes(req.query.range) ? req.query.range : 'year';
    const payload = await cache.getOrSet(`admin:revenue:${range}`, 20000, async () => {
      const db = await getDb();
      const bookings = await db.collection('Bookings').find(
        {
          isDeleted: { $ne: true },
          $or: [
            { status: { $in: ['Paid', 'Completed', 'Confirmed'] } },
            { paymentStatus: { $in: ['Full', 'Paid'] } }
          ]
        },
        { projection: { totalAmount: 1, bookingDate: 1, createdAt: 1 } }
      ).toArray();

      const now = new Date();
      const year = now.getFullYear();
      const points = [];
      let totalRevenue = 0;
      let previousPeriodRevenue = 0;
      let periodLabel = '';
      let previousPeriodLabel = '';

      if (range === 'year') {
        periodLabel = `Năm ${year}`;
        previousPeriodLabel = `Năm ${year - 1}`;
        for (let m = 0; m < 12; m++) {
          points.push({ label: `Th${m + 1}`, value: 0 });
        }
        for (const b of bookings) {
          const d = new Date(b.bookingDate || b.createdAt);
          const amt = toNumber(b.totalAmount, 0);
          if (d.getFullYear() === year) {
            points[d.getMonth()].value += amt;
            totalRevenue += amt;
          } else if (d.getFullYear() === year - 1) {
            previousPeriodRevenue += amt;
          }
        }
      } else if (range === 'month') {
        const month = now.getMonth();
        periodLabel = `Tháng ${month + 1}/${year}`;
        previousPeriodLabel = `Tháng ${month === 0 ? 12 : month}/${month === 0 ? year - 1 : year}`;
        const daysInMonth = new Date(year, month + 1, 0).getDate();
        for (let d = 1; d <= daysInMonth; d++) points.push({ label: `${d}`, value: 0 });
        const prevMonth = month === 0 ? 11 : month - 1;
        const prevYear = month === 0 ? year - 1 : year;
        for (const b of bookings) {
          const dt = new Date(b.bookingDate || b.createdAt);
          const amt = toNumber(b.totalAmount, 0);
          if (dt.getFullYear() === year && dt.getMonth() === month) {
            points[dt.getDate() - 1].value += amt;
            totalRevenue += amt;
          } else if (dt.getFullYear() === prevYear && dt.getMonth() === prevMonth) {
            previousPeriodRevenue += amt;
          }
        }
      } else {
        const day = now.getDay();
        const diffToMonday = day === 0 ? -6 : 1 - day;
        const monday = new Date(now.getFullYear(), now.getMonth(), now.getDate() + diffToMonday);
        const prevMonday = new Date(monday.getTime() - 7 * 86400000);
        const labels = ['T2', 'T3', 'T4', 'T5', 'T6', 'T7', 'CN'];
        for (let i = 0; i < 7; i++) points.push({ label: labels[i], value: 0 });
        periodLabel = 'Tuần hiện tại';
        previousPeriodLabel = 'Tuần trước';

        for (const b of bookings) {
          const dt = new Date(b.bookingDate || b.createdAt);
          const amt = toNumber(b.totalAmount, 0);
          const diff = Math.floor((dt.getTime() - monday.getTime()) / 86400000);
          if (diff >= 0 && diff < 7) {
            points[diff].value += amt;
            totalRevenue += amt;
          } else {
            const prevDiff = Math.floor((dt.getTime() - prevMonday.getTime()) / 86400000);
            if (prevDiff >= 0 && prevDiff < 7) previousPeriodRevenue += amt;
          }
        }
      }

      const growthPercentage = previousPeriodRevenue > 0
        ? Math.round(((totalRevenue - previousPeriodRevenue) / previousPeriodRevenue) * 1000) / 10
        : (totalRevenue > 0 ? 100 : 0);

      return {
        rangeKey: range,
        periodLabel,
        previousPeriodLabel,
        totalRevenue,
        previousPeriodRevenue,
        growthPercentage,
        labels: points.map((p) => p.label),
        values: points.map((p) => p.value),
        points
      };
    });

    res.set('Cache-Control', 'private, max-age=15');
    res.json(payload);
  } catch (err) {
    next(err);
  }
});

module.exports = router;
