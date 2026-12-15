const crypto = require('crypto');
const { getDb, tryObjectId, DB_NAME } = require('../config/db');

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
  'MlModels',
  'Users',
  'siteSettings',
  'AuditLogs',
  'BlockedIps'
];

// Collections safe to restore via web/CLI without clobbering live credential hashes
const RESTORABLE_COLLECTIONS = new Set([
  'Tours',
  'Bookings',
  'Payments',
  'Promotions',
  'Reviews',
  'TravelArticles',
  'contentSections',
  'ContactMessages',
  'MlModels',
  'siteSettings',
  'BlockedIps'
]);

const STRING_ID_COLLECTIONS = new Set(['MlModels', 'BlockedIps', 'AiQuotaUsage']);

function sanitizeDocumentForBackup(collectionName, doc) {
  if (!doc || typeof doc !== 'object') return doc;
  if (collectionName === 'Customers' || collectionName === 'Users') {
    const clone = { ...doc };
    delete clone.password;
    delete clone.passwordHash;
    delete clone.passwordHistory;
    delete clone.resetTokenHash;
    delete clone.twoFactorSecret;
    delete clone.twoFactorPendingSecret;
    delete clone.twoFactorRecoveryHashes;
    return clone;
  }
  return doc;
}

function computeDataChecksum(dataObj) {
  const canonical = JSON.stringify(dataObj);
  return crypto.createHash('sha256').update(canonical, 'utf8').digest('hex');
}

async function exportBackupSnapshot({ actorEmail = 'admin', tier = 'manual' } = {}) {
  const db = await getDb();
  const results = await Promise.all(
    BACKUP_COLLECTIONS.map(async (name) => {
      const query = name === 'AuditLogs'
        ? db.collection(name).find({}).sort({ timestamp: -1, createdAt: -1 }).limit(2000)
        : db.collection(name).find({});
      const docs = await query.toArray();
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
      format: 'HV-Travel-DR-Snapshot-v2',
      database: DB_NAME,
      tier,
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
    return { valid: false, reason: 'Thiếu trường metadata hoặc data theo chuẩn HV-Travel-DR-Snapshot.' };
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
    tier: parsed.metadata.tier || 'manual',
    totalDocuments,
    collectionsCount: collectionNames.length,
    parsed: matches ? parsed : null
  };
}

function normalizeRestoredId(collectionName, rawId) {
  if (rawId === undefined || rawId === null) return undefined;
  if (STRING_ID_COLLECTIONS.has(collectionName)) return String(rawId);
  if (typeof rawId === 'string') {
    const oid = tryObjectId(rawId);
    if (oid) return oid;
  }
  return rawId;
}

async function restoreBackupSnapshot(rawJsonText, { dryRun = true, collections = null } = {}) {
  const check = verifyBackupSnapshot(rawJsonText);
  if (!check.valid || !check.parsed) {
    return {
      ok: false,
      dryRun: Boolean(dryRun),
      reason: check.reason,
      checksumValid: false,
      summary: []
    };
  }

  const db = await getDb();
  const data = check.parsed.data || {};
  const allowedFilter = Array.isArray(collections) && collections.length > 0
    ? new Set(collections)
    : null;

  const summary = [];
  let totalChecked = 0;
  let totalUpserted = 0;
  let totalModified = 0;

  for (const [colName, docs] of Object.entries(data)) {
    if (!Array.isArray(docs)) continue;
    if (allowedFilter && !allowedFilter.has(colName)) continue;

    const restorable = RESTORABLE_COLLECTIONS.has(colName);
    if (!restorable) {
      summary.push({
        collection: colName,
        documents: docs.length,
        status: 'skipped_protected',
        note: 'Bỏ qua để bảo toàn mã băm mật khẩu / nhật ký kiểm toán trực tiếp'
      });
      continue;
    }

    const validDocs = [];
    for (const rawDoc of docs) {
      if (!rawDoc || typeof rawDoc !== 'object' || Array.isArray(rawDoc)) continue;
      const clone = { ...rawDoc };
      if (clone._id !== undefined) {
        clone._id = normalizeRestoredId(colName, clone._id);
      }
      validDocs.push(clone);
    }

    totalChecked += validDocs.length;

    if (dryRun) {
      const liveCount = await db.collection(colName).countDocuments();
      summary.push({
        collection: colName,
        documents: validDocs.length,
        liveCount,
        status: 'dry_run_ready',
        note: `Sẵn sàng phục hồi ${validDocs.length} bản ghi (hiện có ${liveCount} bản ghi trên DB)`
      });
      continue;
    }

    if (validDocs.length > 0) {
      const ops = validDocs.map((doc) => ({
        replaceOne: {
          filter: { _id: doc._id },
          replacement: doc,
          upsert: true
        }
      }));
      const res = await db.collection(colName).bulkWrite(ops, { ordered: false });
      totalUpserted += res.upsertedCount || 0;
      totalModified += res.modifiedCount || 0;
      summary.push({
        collection: colName,
        documents: validDocs.length,
        upserted: res.upsertedCount || 0,
        modified: res.modifiedCount || 0,
        status: 'restored',
        note: `Đã đồng bộ ${validDocs.length} bản ghi (${res.upsertedCount || 0} thêm mới, ${res.modifiedCount || 0} cập nhật)`
      });
    } else {
      summary.push({
        collection: colName,
        documents: 0,
        status: 'empty',
        note: 'Không có bản ghi nào trong tệp sao lưu'
      });
    }
  }

  return {
    ok: true,
    dryRun: Boolean(dryRun),
    checksumValid: true,
    checksum: check.expectedChecksum,
    exportedAt: check.exportedAt,
    verifiedAt: new Date().toISOString(),
    totalChecked,
    totalUpserted,
    totalModified,
    reason: dryRun
      ? `Diễn tập phục hồi (Dry-Run) thành công: kiểm tra toàn vẹn ${totalChecked} bản ghi trên ${summary.length} bảng — dữ liệu trực tiếp KHÔNG bị thay đổi.`
      : `Phục hồi dữ liệu thành công: đã xử lý ${totalChecked} bản ghi (${totalUpserted} thêm mới, ${totalModified} cập nhật).`,
    summary
  };
}

async function recordBackupRunMetadata({ snapshot, dryRunResult = null, tier = 'daily', storageTargets = ['mongodb-manifest'], cloudKey = null, cloudBucket = null, cloudProvider = null }) {
  try {
    const db = await getDb();
    await db.collection('BackupSnapshots').insertOne({
      tier,
      format: snapshot.metadata.format,
      checksum: snapshot.metadata.checksum,
      totalDocuments: snapshot.metadata.totalDocuments,
      collectionsCount: Object.keys(snapshot.metadata.counts || {}).length,
      counts: snapshot.metadata.counts,
      exportedBy: snapshot.metadata.exportedBy,
      exportedAt: new Date(snapshot.metadata.exportedAt),
      dryRunVerified: Boolean(dryRunResult && dryRunResult.ok),
      storageTargets,
      cloudKey: cloudKey || null,
      cloudBucket: cloudBucket || null,
      cloudProvider: cloudProvider || null,
      createdAt: new Date()
    });
  } catch {
    // Non-blocking manifest log
  }
}

async function listRecentBackupRuns(limit = 10) {
  try {
    const db = await getDb();
    const snapshots = await db.collection('BackupSnapshots').find({}).sort({ createdAt: -1 }).limit(limit).toArray();
    if (snapshots.length >= limit) return snapshots;

    // Also surface legacy / cross-platform (ASP.NET Core) backup creation events from AuditLogs
    const auditBackups = await db.collection('AuditLogs')
      .find({ action: { $in: ['DatabaseBackupCreated', 'DATABASE_BACKUP_EXPORTED', 'AUTOMATED_BACKUP_COMPLETED'] } })
      .sort({ timestamp: -1, createdAt: -1 })
      .limit(limit)
      .toArray();

    const seenChecksums = new Set(snapshots.map((s) => String(s.checksum || '').slice(0, 12)).filter(Boolean));
    const merged = [...snapshots];
    for (const log of auditBackups) {
      if (merged.length >= limit) break;
      const details = String(log.details || '');
      const shaMatch = details.match(/SHA-256:\s*([a-f0-9]{8,64})/i);
      const checksum = shaMatch ? shaMatch[1] : 'n/a';
      const prefix = checksum !== 'n/a' ? checksum.slice(0, 12) : '';
      if (prefix && seenChecksums.has(prefix)) continue;
      if (prefix) seenChecksums.add(prefix);

      const docsMatch = details.match(/(\d+)\s*(?:docs|bản ghi)/i);
      const tierMatch = details.match(/\((Scheduled|Manual|Daily|Weekly|Monthly)\)/i);
      const ts = log.timestamp || log.createdAt || new Date();
      merged.push({
        tier: tierMatch ? tierMatch[1].toLowerCase() : (log.action === 'DatabaseBackupCreated' ? 'scheduled' : 'manual'),
        totalDocuments: docsMatch ? Number(docsMatch[1]) : 0,
        checksum,
        exportedBy: log.actorEmail || log.actor || log.source || 'system',
        exportedAt: ts,
        createdAt: ts,
        dryRunVerified: false
      });
    }
    return merged.sort((a, b) => new Date(b.exportedAt || b.createdAt || 0) - new Date(a.exportedAt || a.createdAt || 0)).slice(0, limit);
  } catch {
    return [];
  }
}

module.exports = {
  BACKUP_COLLECTIONS,
  RESTORABLE_COLLECTIONS,
  exportBackupSnapshot,
  verifyBackupSnapshot,
  restoreBackupSnapshot,
  recordBackupRunMetadata,
  listRecentBackupRuns
};
