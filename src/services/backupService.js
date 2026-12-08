const crypto = require('crypto');
const { getDb, DB_NAME } = require('../config/db');

const BACKUP_COLLECTIONS = [
  'Tours',
  'Bookings',
  'Customers',
  'Payments',
  'Promotions',
  'Reviews',
  'TravelArticles',
  'contentSections',
  'ContactMessages',
  'MlModels'
];

function sanitizeDocumentForBackup(collectionName, doc) {
  if (!doc || typeof doc !== 'object') return doc;
  if (collectionName === 'Customers' || collectionName === 'Users') {
    const clone = { ...doc };
    delete clone.password;
    delete clone.passwordHash;
    delete clone.resetTokenHash;
    return clone;
  }
  return doc;
}

function computeDataChecksum(dataObj) {
  const canonical = JSON.stringify(dataObj);
  return crypto.createHash('sha256').update(canonical, 'utf8').digest('hex');
}

async function exportBackupSnapshot({ actorEmail = 'admin' } = {}) {
  const db = await getDb();
  const results = await Promise.all(
    BACKUP_COLLECTIONS.map(async (name) => {
      const docs = await db.collection(name).find({}).toArray();
      return [name, docs.map((d) => sanitizeDocumentForBackup(name, d))];
    })
  );

  const data = {};
  const counts = {};
  let totalDocuments = 0;
  for (const [name, docs] of results) {
    data[name] = docs;
    counts[name] = docs.length;
    totalDocuments += docs.length;
  }

  const checksum = computeDataChecksum(data);
  const exportedAt = new Date().toISOString();

  return {
    metadata: {
      format: 'HV-Travel-DR-Snapshot-v1',
      database: DB_NAME,
      exportedAt,
      exportedBy: actorEmail,
      sanitizedCredentials: true,
      checksumAlgorithm: 'SHA-256',
      checksum,
      totalDocuments,
      counts
    },
    data
  };
}

function verifyBackupSnapshot(rawJsonText) {
  if (!rawJsonText || typeof rawJsonText !== 'string') {
    return { valid: false, reason: 'Tệp sao lưu trống hoặc không phải định dạng văn bản JSON.' };
  }
  let parsed;
  try {
    parsed = JSON.parse(rawJsonText);
  } catch {
    return { valid: false, reason: 'Không thể phân tích JSON — tệp sao lưu có thể đã bị hỏng cú pháp.' };
  }

  if (!parsed || typeof parsed !== 'object' || !parsed.metadata || !parsed.data) {
    return { valid: false, reason: 'Thiếu trường metadata hoặc data theo chuẩn HV-Travel-DR-Snapshot-v1.' };
  }

  const expected = String(parsed.metadata.checksum || '').trim().toLowerCase();
  if (!/^[a-f0-9]{64}$/.test(expected)) {
    return { valid: false, reason: 'Mã băm SHA-256 trong metadata không hợp lệ.' };
  }

  const actual = computeDataChecksum(parsed.data);
  const a = Buffer.from(expected);
  const b = Buffer.from(actual);
  const matches = a.length === b.length && crypto.timingSafeEqual(a, b);

  const collectionNames = Object.keys(parsed.data || {});
  const totalDocuments = collectionNames.reduce(
    (acc, k) => acc + (Array.isArray(parsed.data[k]) ? parsed.data[k].length : 0),
    0
  );

  return {
    valid: matches,
    reason: matches
      ? 'Toàn vẹn dữ liệu hợp lệ — mã băm SHA-256 khớp hoàn toàn, không có dấu hiệu bị chỉnh sửa.'
      : 'CẢNH BÁO: Mã băm SHA-256 không khớp! Tệp sao lưu đã bị thay đổi hoặc hỏng dữ liệu.',
    expectedChecksum: expected,
    actualChecksum: actual,
    exportedAt: parsed.metadata.exportedAt || null,
    exportedBy: parsed.metadata.exportedBy || null,
    totalDocuments,
    collectionsCount: collectionNames.length
  };
}

module.exports = {
  BACKUP_COLLECTIONS,
  exportBackupSnapshot,
  verifyBackupSnapshot
};
