const { getDb } = require('../config/db');
const cache = require('./cache');
const { isSafeExternalHttpsUrl, isSafeLocalUrl } = require('../middlewares/security');

const DEFAULT_SITE_CONFIG = {
  brandName: 'HV Travel',
  brandTagline: 'Lữ hành & Vé trực tuyến',
  hotline: '1900 1808',
  secondaryPhone: '(028) 3822 8898',
  supportEmail: 'cskh@hvtravel.vn',
  officeAddress: '190 Nguyễn Thị Minh Khai, Quận 3, TP. Hồ Chí Minh',
  businessHours: 'Thứ 2 – Chủ nhật: 07:30 – 21:30',
  announcementBar: '',
  announcementUrl: '/promotions',
  footerAbout: 'Công ty Cổ phần Du lịch & Thương mại Điện tử HV Travel. Hệ thống đặt tour, vé tham quan và combo nghỉ dưỡng trực tuyến toàn quốc.'
};

const CMS_PAGE_OPTIONS = [
  { key: 'home', label: 'Trang chủ (home)' },
  { key: 'tours', label: 'Danh sách tour (tours)' },
  { key: 'destinations', label: 'Điểm đến (destinations)' },
  { key: 'promotions', label: 'Ưu đãi & Mã giảm giá (promotions)' },
  { key: 'inspiration', label: 'Cẩm nang du lịch (inspiration)' },
  { key: 'about', label: 'Giới thiệu (about)' },
  { key: 'contact', label: 'Liên hệ (contact)' }
];

const DEFAULT_PAGE_SECTIONS = [
  {
    pageKey: 'home',
    sectionKey: 'hero',
    eyecatch: 'Đặt tour trực tuyến toàn quốc',
    title: 'Khám phá Việt Nam theo cách của bạn',
    description: 'Giá trọn gói minh bạch, xác nhận tức thì, hỗ trợ ghép đoàn linh hoạt và tổng đài chăm sóc 24/7 trên toàn quốc.',
    ctaLabel: 'Tìm kiếm',
    ctaUrl: '/tours',
    heroImageUrl: 'https://images.unsplash.com/photo-1528127269322-539801943592?auto=format&fit=crop&w=1600&q=80',
    displayOrder: 1
  },
  {
    pageKey: 'tours',
    sectionKey: 'hero',
    eyecatch: 'Danh mục hành trình',
    title: 'Danh sách Tour du lịch Việt Nam',
    description: 'Lọc nhanh theo khu vực, ngân sách, trạng thái ghép đoàn và chính sách hoàn hủy linh hoạt.',
    ctaLabel: '',
    ctaUrl: '',
    heroImageUrl: '',
    displayOrder: 1
  },
  {
    pageKey: 'destinations',
    sectionKey: 'hero',
    eyecatch: 'Bản đồ điểm đến',
    title: 'Khám phá điểm đến theo vùng miền',
    description: 'Chọn vùng miền yêu thích để xem các hành trình khởi hành định kỳ hàng tuần cùng dịch vụ tiêu chuẩn 4–5 sao.',
    ctaLabel: '',
    ctaUrl: '',
    heroImageUrl: '',
    displayOrder: 1
  },
  {
    pageKey: 'promotions',
    sectionKey: 'hero',
    eyecatch: 'Chương trình ưu đãi',
    title: 'Mã giảm giá & Ưu đãi đặt tour trực tuyến',
    description: 'Sao chép mã ưu đãi bên dưới và nhập tại bước xác nhận đặt tour để được trừ trực tiếp vào tổng giá trị đơn.',
    ctaLabel: '',
    ctaUrl: '',
    heroImageUrl: '',
    displayOrder: 1
  },
  {
    pageKey: 'inspiration',
    sectionKey: 'hero',
    eyecatch: 'Tạp chí & Kinh nghiệm',
    title: 'Cẩm nang du lịch Việt Nam',
    description: 'Gợi ý lịch trình, thời điểm đẹp nhất, ẩm thực địa phương và kinh nghiệm tối ưu chi phí cho chuyến đi của bạn.',
    ctaLabel: '',
    ctaUrl: '',
    heroImageUrl: '',
    displayOrder: 1
  },
  {
    pageKey: 'about',
    sectionKey: 'hero',
    eyecatch: 'Hồ sơ năng lực',
    title: 'HV Travel — Nền tảng lữ hành chuẩn doanh nghiệp',
    description: 'Kết nối hệ sinh thái khách sạn 4–5 sao, hãng hàng không nội địa và đội ngũ hướng dẫn viên chuyên nghiệp tại 63 tỉnh thành Việt Nam.',
    ctaLabel: '',
    ctaUrl: '',
    heroImageUrl: '',
    displayOrder: 1
  },
  {
    pageKey: 'contact',
    sectionKey: 'hero',
    eyecatch: 'Trung tâm hỗ trợ khách hàng',
    title: 'Liên hệ tư vấn & Thiết kế tour đoàn',
    description: 'Đội ngũ chuyên viên HV Travel phản hồi trong vòng 30 phút đối với các yêu cầu báo giá tour đoàn, đổi lịch khởi hành hoặc hỗ trợ hóa đơn VAT.',
    ctaLabel: '',
    ctaUrl: '',
    heroImageUrl: '',
    displayOrder: 1
  }
];

async function getSiteConfig() {
  return cache.getOrSet('cms:site_config', 30000, async () => {
    try {
      const db = await getDb();
      const doc = (await db.collection('siteSettings').findOne({ settingsKey: 'hv_node_global' }))
        || (await db.collection('siteSettings').findOne({}));
      if (!doc) return { ...DEFAULT_SITE_CONFIG };
      return {
        brandName: String(doc.brandName || DEFAULT_SITE_CONFIG.brandName).trim(),
        brandTagline: String(doc.brandTagline || DEFAULT_SITE_CONFIG.brandTagline).trim(),
        hotline: String(doc.hotline || doc.contactPhone || DEFAULT_SITE_CONFIG.hotline).trim(),
        secondaryPhone: String(doc.secondaryPhone || DEFAULT_SITE_CONFIG.secondaryPhone).trim(),
        supportEmail: String(doc.supportEmail || doc.contactEmail || DEFAULT_SITE_CONFIG.supportEmail).trim(),
        officeAddress: String(doc.officeAddress || doc.address || DEFAULT_SITE_CONFIG.officeAddress).trim(),
        businessHours: String(doc.businessHours || DEFAULT_SITE_CONFIG.businessHours).trim(),
        announcementBar: String(doc.announcementBar || '').trim(),
        announcementUrl: isSafeLocalUrl(doc.announcementUrl) ? doc.announcementUrl : DEFAULT_SITE_CONFIG.announcementUrl,
        footerAbout: String(doc.footerAbout || DEFAULT_SITE_CONFIG.footerAbout).trim()
      };
    } catch {
      return { ...DEFAULT_SITE_CONFIG };
    }
  });
}

async function getPublishedSectionsMap() {
  return cache.getOrSet('cms:sections_map', 30000, async () => {
    const map = new Map();
    try {
      const db = await getDb();
      const rows = await db.collection('contentSections')
        .find({ isPublished: { $ne: false }, isEnabled: { $ne: false } })
        .toArray();
      for (const sec of rows) {
        const pk = String(sec.pageKey || 'global').trim().toLowerCase();
        const sk = String(sec.sectionKey || '').trim().toLowerCase();
        if (!sk) continue;
        map.set(`${pk}:${sk}`, sec);
      }
    } catch {
      // Fall back silently to template defaults if DB unavailable
    }
    return map;
  });
}

function cleanCmsPlainText(raw, fallback = '') {
  if (!raw || typeof raw !== 'string') return fallback;
  const decoded = raw
    .replace(/<[^>]*>/g, ' ')
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&aacute;/g, 'á').replace(/&agrave;/g, 'à').replace(/&atilde;/g, 'ã').replace(/&acirc;/g, 'â')
    .replace(/&eacute;/g, 'é').replace(/&egrave;/g, 'è').replace(/&ecirc;/g, 'ê')
    .replace(/&iacute;/g, 'í').replace(/&igrave;/g, 'ì')
    .replace(/&oacute;/g, 'ó').replace(/&ograve;/g, 'ò').replace(/&ocirc;/g, 'ô').replace(/&otilde;/g, 'õ')
    .replace(/&uacute;/g, 'ú').replace(/&ugrave;/g, 'ù')
    .replace(/\s+/g, ' ')
    .trim();
  // Guard against legacy ASP.NET placeholder labels such as "Hero trang chủ"
  if (!decoded || /^hero\s+/i.test(decoded)) {
    return fallback;
  }
  return decoded;
}

function makeCmsSectionAccessor(sectionsMap, isEn) {
  return function cmsSection(pageKey, sectionKey, fallback = {}) {
    const pk = String(pageKey || 'global').trim().toLowerCase();
    const sk = String(sectionKey || '').trim().toLowerCase();
    const found = !isEn && sectionsMap ? sectionsMap.get(`${pk}:${sk}`) : null;
    if (!found) {
      return {
        eyecatch: fallback.eyecatch || '',
        title: fallback.title || '',
        description: fallback.description || '',
        ctaLabel: fallback.ctaLabel || '',
        ctaUrl: fallback.ctaUrl || '',
        heroImageUrl: fallback.heroImageUrl || ''
      };
    }
    return {
      eyecatch: cleanCmsPlainText(found.eyecatch, fallback.eyecatch || ''),
      title: cleanCmsPlainText(found.title, fallback.title || ''),
      description: cleanCmsPlainText(found.description, fallback.description || ''),
      ctaLabel: cleanCmsPlainText(found.ctaLabel, fallback.ctaLabel || ''),
      ctaUrl: isSafeLocalUrl(found.ctaUrl) ? found.ctaUrl : (fallback.ctaUrl || ''),
      heroImageUrl: isSafeExternalHttpsUrl(found.heroImageUrl) ? found.heroImageUrl : (fallback.heroImageUrl || '')
    };
  };
}

async function attachCmsLocals(req, res, next) {
  if ((req.originalUrl || '').startsWith('/api')) {
    return next();
  }
  try {
    const [siteConfig, sectionsMap] = await Promise.all([
      getSiteConfig(),
      getPublishedSectionsMap()
    ]);
    res.locals.siteConfig = siteConfig;
    res.locals.cmsSection = makeCmsSectionAccessor(sectionsMap, Boolean(res.locals.isEn));
  } catch {
    res.locals.siteConfig = { ...DEFAULT_SITE_CONFIG };
    res.locals.cmsSection = makeCmsSectionAccessor(null, Boolean(res.locals.isEn));
  }
  return next();
}

module.exports = {
  DEFAULT_SITE_CONFIG,
  CMS_PAGE_OPTIONS,
  DEFAULT_PAGE_SECTIONS,
  getSiteConfig,
  getPublishedSectionsMap,
  makeCmsSectionAccessor,
  attachCmsLocals
};
