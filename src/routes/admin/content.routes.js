// Content & ML: CMS articles/sections/site settings and the recommender model console.
const {
  getDb,
  tryObjectId
} = require('../../config/db');
const {
  requireRole
} = require('../../middlewares/auth');
const {
  isSafeLocalUrl,
  isSafeExternalHttpsUrl,
  writeAuditLog
} = require('../../middlewares/security');
const {
  slugify,
  FALLBACK_IMAGES
} = require('../../services/dataHelpers');
const {
  getOrTrainModel,
  trainSvdModel,
  getLatentSimilarTours
} = require('../../services/svdRecommender');
const {
  CMS_PAGE_OPTIONS,
  DEFAULT_PAGE_SECTIONS,
  getSiteConfig
} = require('../../services/cmsService');
const express = require('express');
const cache = require('../../services/cache');
const { clearAllCaches, paginateList } = require('./helpers');

const router = express.Router();

// CMS Management (Admin/Manager/Editor for content; Admin-only for deletes & global siteSettings)
router.get('/cms', requireRole('admin', 'manager', 'editor'), async (req, res, next) => {
  try {
    const tab = ['articles', 'sections', 'settings', 'contacts'].includes(req.query.tab) ? req.query.tab : 'articles';
    const search = String(req.query.search || '').trim().toLowerCase();
    const pageFilter = String(req.query.pageKey || '').trim().toLowerCase();

    const [articles, sections, contacts, siteSettings] = await Promise.all([
      cache.getOrSet('admin:cms_articles', 20000, async () => {
        const db = await getDb();
        return db.collection('TravelArticles').find({}).sort({ publishedAt: -1, createdAt: -1 }).toArray();
      }),
      cache.getOrSet('admin:cms_sections', 20000, async () => {
        const db = await getDb();
        return db.collection('contentSections').find({}).sort({ pageKey: 1, displayOrder: 1 }).toArray();
      }),
      cache.getOrSet('admin:cms_contacts', 20000, async () => {
        const db = await getDb();
        return db.collection('ContactMessages').find({}).sort({ createdAt: -1 }).toArray();
      }),
      getSiteConfig()
    ]);

    let sourceList = articles;
    if (tab === 'sections') {
      sourceList = pageFilter
        ? sections.filter((s) => String(s.pageKey || '').toLowerCase() === pageFilter)
        : sections;
    }
    if (tab === 'contacts') sourceList = contacts;
    if (tab === 'settings') sourceList = [];

    const filtered = search && tab !== 'settings'
      ? sourceList.filter((item) => {
        const hay = `${item.title || ''} ${item.category || ''} ${item.pageKey || ''} ${item.sectionKey || ''} ${item.eyecatch || ''} ${item.fullName || ''} ${item.email || ''} ${item.subject || ''}`.toLowerCase();
        return hay.includes(search);
      })
      : sourceList;

    const pg = paginateList(filtered, req.query.page, 12);
    const qs = new URLSearchParams({ tab });
    if (req.query.search) qs.set('search', req.query.search);
    if (pageFilter && tab === 'sections') qs.set('pageKey', pageFilter);

    res.render('admin/cms', {
      title: 'Quản trị nội dung (CMS)',
      adminSection: 'cms',
      tab,
      items: pg.items,
      siteSettings,
      pageOptions: CMS_PAGE_OPTIONS,
      pageFilter,
      counts: {
        articles: articles.length,
        sections: sections.length,
        contacts: contacts.length
      },
      page: pg.page,
      pageSize: pg.pageSize,
      totalItems: pg.totalItems,
      totalPages: pg.totalPages,
      queryString: qs.toString(),
      search: req.query.search || '',
      notice: req.query.msg || null
    });
  } catch (err) {
    next(err);
  }
});

router.get('/cms/articles/create', requireRole('admin', 'manager', 'editor'), (req, res) => {
  res.render('admin/cms-article-form', {
    title: 'Tạo bài viết Cẩm nang mới',
    adminSection: 'cms',
    article: null,
    error: null
  });
});

router.post('/cms/articles/create', requireRole('admin', 'manager', 'editor'), async (req, res, next) => {
  try {
    const db = await getDb();
    const title = String(req.body.title || '').trim();
    const category = String(req.body.category || 'Kinh nghiệm').trim();
    const destination = String(req.body.destination || 'Việt Nam').trim();
    const summary = String(req.body.summary || '').trim();
    const body = String(req.body.body || '').trim();
    const rawHero = String(req.body.heroImageUrl || '').trim();
    const heroImageUrl = (rawHero && isSafeExternalHttpsUrl(rawHero)) ? rawHero : FALLBACK_IMAGES[2];
    const isPublished = req.body.isPublished === 'on' || req.body.isPublished === 'true';
    const featured = req.body.featured === 'on' || req.body.featured === 'true';

    if (!title || !body) {
      return res.render('admin/cms-article-form', {
        title: 'Tạo bài viết Cẩm nang mới',
        adminSection: 'cms',
        article: req.body,
        error: 'Vui lòng nhập đầy đủ Tiêu đề và Nội dung bài viết.'
      });
    }

    const now = new Date();
    const slug = `${slugify(title)}-${Date.now().toString().slice(-4)}`;
    await db.collection('TravelArticles').insertOne({
      slug,
      title,
      summary: summary || title,
      body,
      category,
      destination,
      heroImageUrl,
      tags: [category, destination].filter(Boolean),
      featured,
      isPublished,
      publishedAt: now,
      createdAt: now,
      updatedAt: now
    });

    clearAllCaches();
    await writeAuditLog({ action: 'CMS_ARTICLE_CREATED', category: 'CMS', actor: req.adminUser.email, ip: req.ip, details: title });
    return res.redirect('/admin/cms?tab=articles&msg=created');
  } catch (err) {
    next(err);
  }
});

router.get('/cms/articles/:id/edit', requireRole('admin', 'manager', 'editor'), async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.params.id);
    const article = oid ? await db.collection('TravelArticles').findOne({ _id: oid }) : null;
    if (!article) return res.redirect('/admin/cms?tab=articles');
    res.render('admin/cms-article-form', {
      title: `Chỉnh sửa bài viết — ${article.title}`,
      adminSection: 'cms',
      article,
      error: null
    });
  } catch (err) {
    next(err);
  }
});

router.post('/cms/articles/:id/edit', requireRole('admin', 'manager', 'editor'), async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.params.id);
    if (!oid) return res.redirect('/admin/cms?tab=articles');

    const title = String(req.body.title || '').trim();
    const category = String(req.body.category || 'Kinh nghiệm').trim();
    const destination = String(req.body.destination || 'Việt Nam').trim();
    const summary = String(req.body.summary || '').trim();
    const body = String(req.body.body || '').trim();
    const rawHero = String(req.body.heroImageUrl || '').trim();
    const heroImageUrl = (rawHero && isSafeExternalHttpsUrl(rawHero)) ? rawHero : '';
    const isPublished = req.body.isPublished === 'on' || req.body.isPublished === 'true';
    const featured = req.body.featured === 'on' || req.body.featured === 'true';

    const update = {
      title,
      category,
      destination,
      summary,
      body,
      isPublished,
      featured,
      updatedAt: new Date()
    };
    if (heroImageUrl) update.heroImageUrl = heroImageUrl;

    await db.collection('TravelArticles').updateOne({ _id: oid }, { $set: update });
    clearAllCaches();
    await writeAuditLog({ action: 'CMS_ARTICLE_UPDATED', category: 'CMS', actor: req.adminUser.email, ip: req.ip, details: title });
    return res.redirect('/admin/cms?tab=articles&msg=updated');
  } catch (err) {
    next(err);
  }
});

router.post('/cms/articles/:id/toggle', requireRole('admin', 'manager', 'editor'), async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.params.id);
    const art = oid ? await db.collection('TravelArticles').findOne({ _id: oid }) : null;
    if (art) {
      const nextPub = art.isPublished === false;
      await db.collection('TravelArticles').updateOne({ _id: oid }, { $set: { isPublished: nextPub, updatedAt: new Date() } });
      clearAllCaches();
      await writeAuditLog({ action: 'CMS_ARTICLE_TOGGLED', category: 'CMS', actor: req.adminUser.email, ip: req.ip, details: `${art.title} -> ${nextPub ? 'Published' : 'Hidden'}` });
    }
    return res.redirect('/admin/cms?tab=articles&msg=updated');
  } catch (err) {
    next(err);
  }
});

router.post('/cms/articles/:id/delete', requireRole('admin'), async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.params.id);
    if (oid) {
      await db.collection('TravelArticles').deleteOne({ _id: oid });
      clearAllCaches();
      await writeAuditLog({ action: 'CMS_ARTICLE_DELETED', category: 'CMS', severity: 'Warning', actor: req.adminUser.email, ip: req.ip, details: String(oid) });
    }
    return res.redirect('/admin/cms?tab=articles&msg=deleted');
  } catch (err) {
    next(err);
  }
});

router.post('/cms/sections/seed-defaults', requireRole('admin', 'manager'), async (req, res, next) => {
  try {
    const db = await getDb();
    const now = new Date();
    let createdCount = 0;
    for (const def of DEFAULT_PAGE_SECTIONS) {
      const existing = await db.collection('contentSections').findOne({
        pageKey: def.pageKey,
        sectionKey: def.sectionKey
      });
      if (!existing) {
        await db.collection('contentSections').insertOne({
          ...def,
          isPublished: true,
          isEnabled: true,
          createdAt: now,
          updatedAt: now
        });
        createdCount += 1;
      }
    }
    clearAllCaches();
    await writeAuditLog({ action: 'CMS_SECTIONS_SEEDED', category: 'CMS', actor: req.adminUser.email, ip: req.ip, details: `Seeded ${createdCount} default page section(s)` });
    return res.redirect('/admin/cms?tab=sections&msg=seeded');
  } catch (err) {
    next(err);
  }
});

router.post('/cms/sections/create', requireRole('admin', 'manager', 'editor'), async (req, res, next) => {
  try {
    const db = await getDb();
    const pageKey = String(req.body.pageKey || 'home').trim().toLowerCase().replace(/[^a-z0-9_-]/g, '') || 'home';
    const sectionKey = String(req.body.sectionKey || 'hero').trim().toLowerCase().replace(/[^a-z0-9_-]/g, '') || 'hero';
    const eyecatch = String(req.body.eyecatch || '').trim().slice(0, 120);
    const title = String(req.body.title || '').trim().slice(0, 220);
    const description = String(req.body.description || '').trim().slice(0, 600);
    const ctaLabel = String(req.body.ctaLabel || '').trim().slice(0, 80);
    const rawCtaUrl = String(req.body.ctaUrl || '').trim();
    const ctaUrl = isSafeLocalUrl(rawCtaUrl) ? rawCtaUrl : '';
    const rawHero = String(req.body.heroImageUrl || '').trim();
    const heroImageUrl = (rawHero && isSafeExternalHttpsUrl(rawHero)) ? rawHero : '';
    const isPublished = req.body.isPublished === 'true' || req.body.isPublished === 'on';
    const now = new Date();

    await db.collection('contentSections').updateOne(
      { pageKey, sectionKey },
      {
        $set: {
          pageKey,
          sectionKey,
          eyecatch,
          title,
          description,
          ctaLabel,
          ctaUrl,
          heroImageUrl,
          isPublished,
          isEnabled: isPublished,
          updatedAt: now
        },
        $setOnInsert: { displayOrder: 1, createdAt: now }
      },
      { upsert: true }
    );
    clearAllCaches();
    await writeAuditLog({ action: 'CMS_SECTION_SAVED', category: 'CMS', actor: req.adminUser.email, ip: req.ip, details: `${pageKey}:${sectionKey} (${title})` });
    return res.redirect(`/admin/cms?tab=sections&pageKey=${encodeURIComponent(pageKey)}&msg=updated`);
  } catch (err) {
    next(err);
  }
});

router.post('/cms/sections/:id/edit', requireRole('admin', 'manager', 'editor'), async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.params.id);
    if (oid) {
      const eyecatch = String(req.body.eyecatch || '').trim().slice(0, 120);
      const title = String(req.body.title || '').trim().slice(0, 220);
      const description = String(req.body.description || '').trim().slice(0, 600);
      const ctaLabel = String(req.body.ctaLabel || '').trim().slice(0, 80);
      const rawCtaUrl = String(req.body.ctaUrl || '').trim();
      const ctaUrl = isSafeLocalUrl(rawCtaUrl) ? rawCtaUrl : '';
      const rawHero = String(req.body.heroImageUrl || '').trim();
      const heroImageUrl = (rawHero && isSafeExternalHttpsUrl(rawHero)) ? rawHero : '';
      const isPublished = req.body.isPublished === 'true' || req.body.isPublished === 'on';
      await db.collection('contentSections').updateOne(
        { _id: oid },
        {
          $set: {
            eyecatch,
            title,
            description,
            ctaLabel,
            ctaUrl,
            heroImageUrl,
            isPublished,
            isEnabled: isPublished,
            updatedAt: new Date()
          }
        }
      );
      clearAllCaches();
      await writeAuditLog({ action: 'CMS_SECTION_UPDATED', category: 'CMS', actor: req.adminUser.email, ip: req.ip, details: `${oid} (${title})` });
    }
    const pageKey = String(req.body.returnPageKey || '').trim();
    return res.redirect(`/admin/cms?tab=sections${pageKey ? '&pageKey=' + encodeURIComponent(pageKey) : ''}&msg=updated`);
  } catch (err) {
    next(err);
  }
});

router.post('/cms/sections/:id/delete', requireRole('admin'), async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.params.id);
    if (oid) {
      await db.collection('contentSections').deleteOne({ _id: oid });
      clearAllCaches();
      await writeAuditLog({ action: 'CMS_SECTION_DELETED', category: 'CMS', severity: 'Warning', actor: req.adminUser.email, ip: req.ip, details: String(oid) });
    }
    return res.redirect('/admin/cms?tab=sections&msg=deleted');
  } catch (err) {
    next(err);
  }
});

router.post('/cms/settings', requireRole('admin'), async (req, res, next) => {
  try {
    const db = await getDb();
    const rawAnnUrl = String(req.body.announcementUrl || '').trim();
    const payload = {
      settingsKey: 'hv_node_global',
      brandName: String(req.body.brandName || 'HV Travel').trim().slice(0, 60),
      brandTagline: String(req.body.brandTagline || '').trim().slice(0, 80),
      hotline: String(req.body.hotline || '').trim().slice(0, 40),
      secondaryPhone: String(req.body.secondaryPhone || '').trim().slice(0, 40),
      supportEmail: String(req.body.supportEmail || '').trim().slice(0, 120),
      officeAddress: String(req.body.officeAddress || '').trim().slice(0, 240),
      businessHours: String(req.body.businessHours || '').trim().slice(0, 120),
      announcementBar: String(req.body.announcementBar || '').trim().slice(0, 240),
      announcementUrl: isSafeLocalUrl(rawAnnUrl) ? rawAnnUrl : '/promotions',
      footerAbout: String(req.body.footerAbout || '').trim().slice(0, 500),
      updatedAt: new Date()
    };

    await db.collection('siteSettings').updateOne(
      { settingsKey: 'hv_node_global' },
      { $set: payload, $setOnInsert: { createdAt: new Date() } },
      { upsert: true }
    );
    clearAllCaches();
    await writeAuditLog({ action: 'CMS_SITE_SETTINGS_UPDATED', category: 'CMS', actor: req.adminUser.email, ip: req.ip, details: `Hotline=${payload.hotline}, Announcement=${payload.announcementBar ? 'ON' : 'OFF'}` });
    return res.redirect('/admin/cms?tab=settings&msg=settings_saved');
  } catch (err) {
    next(err);
  }
});

router.post('/cms/contacts/:id/status', requireRole('admin', 'manager', 'editor'), async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.params.id);
    const nextStatus = ['New', 'InProgress', 'Resolved'].includes(req.body.status) ? req.body.status : 'Resolved';
    if (oid) {
      await db.collection('ContactMessages').updateOne(
        { _id: oid },
        {
          $set: {
            status: nextStatus,
            handledBy: req.adminUser.email,
            handledAt: new Date(),
            updatedAt: new Date()
          }
        }
      );
      clearAllCaches();
      await writeAuditLog({ action: 'CONTACT_STATUS_UPDATED', category: 'CMS', actor: req.adminUser.email, ip: req.ip, details: `${oid} -> ${nextStatus}` });
    }
    return res.redirect('/admin/cms?tab=contacts&msg=contact_updated');
  } catch (err) {
    next(err);
  }
});

router.post('/cms/contacts/:id/delete', requireRole('admin'), async (req, res, next) => {
  try {
    const db = await getDb();
    const oid = tryObjectId(req.params.id);
    if (oid) {
      await db.collection('ContactMessages').deleteOne({ _id: oid });
      clearAllCaches();
      await writeAuditLog({ action: 'CONTACT_DELETED', category: 'CMS', severity: 'Warning', actor: req.adminUser.email, ip: req.ip, details: String(oid) });
    }
    return res.redirect('/admin/cms?tab=contacts&msg=deleted');
  } catch (err) {
    next(err);
  }
});

router.get('/ml', requireRole('admin', 'manager'), async (req, res, next) => {
  try {
    const [model, tours] = await Promise.all([
      getOrTrainModel(),
      cache.getOrSet('admin:tours_all', 20000, async () => {
        const db = await getDb();
        return db.collection('Tours').find({ status: { $ne: 'Deleted' } }).sort({ updatedAt: -1 }).toArray();
      })
    ]);

    const toursById = new Map(tours.map((t) => [String(t._id), t]));
    const latentNeighbors = tours.slice(0, 8).map((t) => ({
      tour: t,
      neighbors: getLatentSimilarTours(model, String(t._id), toursById, 3)
    }));

    res.render('admin/ml', {
      title: 'Mô hình Gợi ý (Biased SVD ML)',
      adminSection: 'ml',
      model,
      latentNeighbors,
      retrained: req.query.retrained === '1'
    });
  } catch (err) {
    next(err);
  }
});

router.post('/ml/train', requireRole('admin'), async (req, res, next) => {
  try {
    const factors = parseInt(req.body.factors, 10) || 8;
    const epochs = parseInt(req.body.epochs, 10) || 60;
    const lr = parseFloat(req.body.lr) || 0.018;
    const reg = parseFloat(req.body.reg) || 0.08;

    const model = await trainSvdModel({ factors, epochs, lr, reg });
    await writeAuditLog({
      action: 'ML_SVD_RETRAINED',
      category: 'ML',
      actor: req.adminUser.email,
      ip: req.ip,
      details: `${model.version} | valRMSE=${model.metrics.valRmse} | hitRate@4=${model.metrics.hitRateAt4Pct}% (${model.trainDurationMs}ms)`
    });

    return res.redirect('/admin/ml?retrained=1');
  } catch (err) {
    next(err);
  }
});

module.exports = router;
