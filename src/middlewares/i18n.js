function i18nMiddleware(req, res, next) {
  const raw = (req.cookies && req.cookies.hv_lang) || 'vi';
  const lang = String(raw).toLowerCase() === 'en' ? 'en' : 'vi';
  const isEn = lang === 'en';

  const t = (vi, en) => (isEn ? en : vi);

  const mapRegion = (region) => {
    const r = String(region || '').trim().toLowerCase();
    if (isEn) {
      const enMap = {
        north: 'North Vietnam',
        'miền bắc': 'North Vietnam',
        central: 'Central Vietnam',
        'miền trung': 'Central Vietnam',
        south: 'South Vietnam',
        'miền nam': 'South Vietnam',
        highlands: 'Central Highlands',
        'tây nguyên': 'Central Highlands',
        islands: 'Islands',
        'biển đảo': 'Islands',
        international: 'International',
        'quốc tế': 'International'
      };
      return enMap[r] || region || 'Vietnam';
    }
    const viMap = {
      north: 'Miền Bắc',
      central: 'Miền Trung',
      south: 'Miền Nam',
      highlands: 'Tây Nguyên',
      islands: 'Biển Đảo',
      international: 'Quốc Tế'
    };
    return viMap[r] || region || 'Việt Nam';
  };

  req.lang = lang;
  res.locals.lang = lang;
  res.locals.isEn = isEn;
  res.locals.t = t;
  res.locals.mapRegion = mapRegion;
  res.locals.currentUrl = req.originalUrl || '/';
  next();
}

module.exports = { i18nMiddleware };
