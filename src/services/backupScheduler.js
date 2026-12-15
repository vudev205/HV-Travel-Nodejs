const fs = require('fs');
const path = require('path');
const { getDb } = require('../config/db');
const {
  exportBackupSnapshot,
  verifyBackupSnapshot,
  restoreBackupSnapshot,
  recordBackupRunMetadata
} = require('./backupService');
const {
  isSafeExternalHttpsUrl,
  writeAuditLog
} = require('../middlewares/security');
const {
  getCloudBackupStatus,
  uploadBackupToCloud
} = require('./cloudBackupStorage');

const SETTINGS_KEY = 'hv_backup_schedule';
const ALLOWED_INTERVAL_HOURS = [6, 12, 24, 168];
const ALLOWED_RETAIN_COUNTS = [3, 7, 14, 30];
const SCHEDULED_BACKUP_DIR = path.resolve(__dirname, '..', '..', 'backups', 'scheduled');
const BACKUP_FILE_PATTERN = /^hv-travel-backup-[a-z]+-[0-9TZ-]+\.json$/;
const POLL_INTERVAL_MS = 5 * 60 * 1000;

let _running = false;
let _schedulerStarted = false;
let _pollTimer = null;
let _bootTimer = null;

function clampIntervalHours(val) {
  const n = parseInt(val, 10);
  return ALLOWED_INTERVAL_HOURS.includes(n) ? n : 24;
}

function clampRetainCount(val) {
  const n = parseInt(val, 10);
  return ALLOWED_RETAIN_COUNTS.includes(n) ? n : 7;
}

function listLocalScheduledFiles() {
  if (process.env.VERCEL) return [];
  try {
    if (!fs.existsSync(SCHEDULED_BACKUP_DIR)) return [];
    return fs.readdirSync(SCHEDULED_BACKUP_DIR)
      .filter((name) => BACKUP_FILE_PATTERN.test(name))
      .sort()
      .reverse();
  } catch {
    return [];
  }
}

function writeAndPruneLocalBackup(rawJson, tier, retainCount) {
  fs.mkdirSync(SCHEDULED_BACKUP_DIR, { recursive: true });
  const safeTier = String(tier || 'scheduled').replace(/[^a-z]/gi, '').toLowerCase() || 'scheduled';
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const fileName = `hv-travel-backup-${safeTier}-${stamp}.json`;
  const filePath = path.join(SCHEDULED_BACKUP_DIR, fileName);
  // eslint-disable-next-line security/detect-non-literal-fs-filename -- sanitized timestamp filename inside fixed directory
  fs.writeFileSync(filePath, rawJson, 'utf8');

  const files = listLocalScheduledFiles();
  const limit = clampRetainCount(retainCount);
  for (const oldName of files.slice(limit)) {
    try {
      // eslint-disable-next-line security/detect-non-literal-fs-filename -- regex-validated filename inside fixed directory
      fs.unlinkSync(path.join(SCHEDULED_BACKUP_DIR, oldName));
    } catch {
      // Ignore concurrent deletion
    }
  }
  return { fileName, filePath };
}

async function getBackupScheduleConfig() {
  const envEnabled = process.env.AUTO_BACKUP_ENABLED === 'true';
  const envHours = clampIntervalHours(process.env.AUTO_BACKUP_INTERVAL_HOURS || 24);
  let doc = null;
  try {
    const db = await getDb();
    doc = await db.collection('siteSettings').findOne({ settingsKey: SETTINGS_KEY });
  } catch {
    doc = null;
  }

  const enabled = doc && typeof doc.enabled === 'boolean' ? doc.enabled : envEnabled;
  const intervalHours = doc ? clampIntervalHours(doc.intervalHours) : envHours;
  const retainCount = doc ? clampRetainCount(doc.retainCount) : 7;
  const runDryRunVerify = doc && typeof doc.runDryRunVerify === 'boolean' ? doc.runDryRunVerify : true;
  const lastRunAt = doc?.lastRunAt ? new Date(doc.lastRunAt) : null;
  const nextRunAt = enabled
    ? (lastRunAt ? new Date(lastRunAt.getTime() + intervalHours * 3600 * 1000) : new Date())
    : null;
  const localFiles = listLocalScheduledFiles();

  return {
    enabled,
    intervalHours,
    retainCount,
    runDryRunVerify,
    lastRunAt,
    nextRunAt,
    lastStatus: doc?.lastStatus || null,
    lastMessage: doc?.lastMessage || '',
    updatedBy: doc?.updatedBy || null,
    updatedAt: doc?.updatedAt || null,
    localFilesCount: localFiles.length,
    latestLocalFile: localFiles[0] || null,
    isServerless: Boolean(process.env.VERCEL),
    isRunning: _running
  };
}

async function saveBackupScheduleConfig({ enabled, intervalHours, retainCount, runDryRunVerify = true, updatedBy = 'admin' }) {
  const db = await getDb();
  const now = new Date();
  const cleanEnabled = Boolean(enabled);
  const cleanHours = clampIntervalHours(intervalHours);
  const cleanRetain = clampRetainCount(retainCount);
  const cleanDryRun = runDryRunVerify !== false;

  const existing = await db.collection('siteSettings').findOne({ settingsKey: SETTINGS_KEY });
  const lastRunAt = existing?.lastRunAt ? new Date(existing.lastRunAt) : null;
  const nextRunAt = cleanEnabled
    ? (lastRunAt ? new Date(lastRunAt.getTime() + cleanHours * 3600 * 1000) : now)
    : null;

  await db.collection('siteSettings').updateOne(
    { settingsKey: SETTINGS_KEY },
    {
      $set: {
        settingsKey: SETTINGS_KEY,
        enabled: cleanEnabled,
        intervalHours: cleanHours,
        retainCount: cleanRetain,
        runDryRunVerify: cleanDryRun,
        nextRunAt,
        updatedBy: String(updatedBy || 'admin').slice(0, 120),
        updatedAt: now
      },
      $setOnInsert: { createdAt: now }
    },
    { upsert: true }
  );
  return getBackupScheduleConfig();
}

async function runScheduledBackupNow({
  actorEmail = 'vps-scheduler',
  tier = 'scheduled',
  saveToDisk = !process.env.VERCEL,
  runDryRunVerify = true,
  retainCount = 7
} = {}) {
  if (_running) {
    return { ok: false, skipped: true, reason: 'Một tiến trình sao lưu tự động khác đang chạy.' };
  }
  _running = true;
  const startedAt = new Date();

  try {
    const snapshot = await exportBackupSnapshot({ actorEmail, tier });
    const rawJson = JSON.stringify(snapshot, null, 2);
    const verified = verifyBackupSnapshot(rawJson);
    if (!verified.valid) {
      throw new Error(verified.reason || 'Xác minh SHA-256 thất bại sau khi xuất.');
    }

    const dryRunResult = runDryRunVerify
      ? await restoreBackupSnapshot(rawJson, { dryRun: true })
      : null;

    const storageTargets = ['mongodb-manifest'];
    let savedFileName = null;
    if (saveToDisk && !process.env.VERCEL) {
      const saved = writeAndPruneLocalBackup(rawJson, tier, retainCount);
      savedFileName = saved.fileName;
      storageTargets.push(`vps-disk:${saved.fileName}`);
    }

    let cloudResult = null;
    if (getCloudBackupStatus().configured) {
      const cloudFileName = savedFileName || `hv-travel-backup-${tier}-${startedAt.toISOString().replace(/[:.]/g, '-')}.json`;
      cloudResult = await uploadBackupToCloud({
        rawJson,
        fileName: cloudFileName,
        checksum: snapshot.metadata.checksum,
        tier
      });
      if (cloudResult.ok) {
        storageTargets.push(`cloud-s3:${cloudResult.bucket}/${cloudResult.key}`);
        await writeAuditLog({
          action: 'CLOUD_BACKUP_UPLOADED',
          category: 'Backup',
          actor: actorEmail,
          ip: '127.0.0.1',
          details: `Uploaded ${cloudResult.key} (${cloudResult.sizeBytes} bytes) to ${cloudResult.provider} bucket ${cloudResult.bucket}`
        });
      } else if (!cloudResult.skipped) {
        await writeAuditLog({
          action: 'CLOUD_BACKUP_FAILED',
          category: 'Backup',
          severity: 'Warning',
          actor: actorEmail,
          ip: '127.0.0.1',
          details: cloudResult.error || 'Cloud backup upload failed',
          success: false
        });
      }
    }

    const offsiteUrl = String(process.env.BACKUP_OFFSITE_WEBHOOK_URL || '').trim();
    if (offsiteUrl && isSafeExternalHttpsUrl(offsiteUrl)) {
      try {
        const headers = {
          'content-type': 'application/json',
          'x-backup-checksum': snapshot.metadata.checksum
        };
        if (process.env.BACKUP_OFFSITE_TOKEN) {
          headers.authorization = `Bearer ${process.env.BACKUP_OFFSITE_TOKEN}`;
        }
        const resp = await fetch(offsiteUrl, {
          method: 'POST',
          headers,
          body: rawJson,
          signal: AbortSignal.timeout(10000)
        });
        if (resp.ok) storageTargets.push('offsite-https');
      } catch {
        // Non-blocking off-site upload
      }
    }

    await recordBackupRunMetadata({
      snapshot,
      dryRunResult,
      tier,
      storageTargets,
      cloudKey: cloudResult && cloudResult.ok ? cloudResult.key : null,
      cloudBucket: cloudResult && cloudResult.ok ? cloudResult.bucket : null,
      cloudProvider: cloudResult && cloudResult.ok ? cloudResult.provider : null
    });

    const summaryMsg = `${snapshot.metadata.totalDocuments} docs | SHA-256: ${snapshot.metadata.checksum.slice(0, 16)}... | Dry-Run: ${dryRunResult ? (dryRunResult.ok ? 'OK' : 'FAIL') : 'SKIP'}${savedFileName ? ` | File: ${savedFileName}` : ''}${cloudResult && cloudResult.ok ? ` | Cloud: ${cloudResult.provider}` : ''}`;

    await writeAuditLog({
      action: 'AUTOMATED_BACKUP_COMPLETED',
      category: 'Backup',
      actor: actorEmail,
      ip: '127.0.0.1',
      details: summaryMsg
    });

    const db = await getDb();
    const cfg = await db.collection('siteSettings').findOne({ settingsKey: SETTINGS_KEY });
    const hours = clampIntervalHours(cfg?.intervalHours || 24);
    const nextRunAt = cfg?.enabled ? new Date(startedAt.getTime() + hours * 3600 * 1000) : null;
    await db.collection('siteSettings').updateOne(
      { settingsKey: SETTINGS_KEY },
      {
        $set: {
          settingsKey: SETTINGS_KEY,
          lastRunAt: startedAt,
          nextRunAt,
          lastStatus: 'ok',
          lastMessage: summaryMsg,
          updatedAt: new Date()
        },
        $setOnInsert: {
          enabled: false,
          intervalHours: 24,
          retainCount: 7,
          runDryRunVerify: true,
          createdAt: new Date()
        }
      },
      { upsert: true }
    );

    return {
      ok: true,
      checksum: snapshot.metadata.checksum,
      totalDocuments: snapshot.metadata.totalDocuments,
      dryRunOk: Boolean(!dryRunResult || dryRunResult.ok),
      fileName: savedFileName,
      cloud: cloudResult,
      storageTargets,
      reason: summaryMsg
    };
  } catch (err) {
    const errMsg = String(err?.message || 'Unknown backup error').slice(0, 240);
    await writeAuditLog({
      action: 'AUTOMATED_BACKUP_FAILED',
      category: 'Backup',
      severity: 'Critical',
      actor: actorEmail,
      ip: '127.0.0.1',
      details: errMsg,
      success: false
    }).catch(() => {});

    try {
      const db = await getDb();
      await db.collection('siteSettings').updateOne(
        { settingsKey: SETTINGS_KEY },
        {
          $set: {
            settingsKey: SETTINGS_KEY,
            lastRunAt: startedAt,
            lastStatus: 'error',
            lastMessage: errMsg,
            updatedAt: new Date()
          },
          $setOnInsert: { enabled: false, intervalHours: 24, retainCount: 7, runDryRunVerify: true, createdAt: new Date() }
        },
        { upsert: true }
      );
    } catch {
      // Non-blocking
    }
    return { ok: false, reason: errMsg };
  } finally {
    _running = false;
  }
}

async function tickBackupScheduler() {
  if (_running) return;
  try {
    const cfg = await getBackupScheduleConfig();
    if (!cfg.enabled) return;
    const nowMs = Date.now();
    const lastMs = cfg.lastRunAt ? cfg.lastRunAt.getTime() : 0;
    const intervalMs = cfg.intervalHours * 3600 * 1000;
    if (!lastMs || nowMs - lastMs >= intervalMs) {
      const res = await runScheduledBackupNow({
        actorEmail: 'vps-scheduler',
        tier: cfg.intervalHours >= 168 ? 'weekly' : 'daily',
        saveToDisk: true,
        runDryRunVerify: cfg.runDryRunVerify,
        retainCount: cfg.retainCount
      });
      if (res.ok) {
        console.log(`[HV-Travel Auto-Backup] Completed: ${res.reason}`);
      } else if (!res.skipped) {
        console.error(`[HV-Travel Auto-Backup] Failed: ${res.reason}`);
      }
    }
  } catch (err) {
    console.error('[HV-Travel Auto-Backup Tick Error]', err.message);
  }
}

function startBackupScheduler() {
  if (_schedulerStarted || process.env.VERCEL || process.env.NODE_ENV === 'test') return;
  _schedulerStarted = true;
  // Delay first check 20s after server boot so startup stays instant
  _bootTimer = setTimeout(() => {
    tickBackupScheduler();
  }, 20000);
  if (typeof _bootTimer.unref === 'function') _bootTimer.unref();

  _pollTimer = setInterval(() => {
    tickBackupScheduler();
  }, POLL_INTERVAL_MS);
  if (typeof _pollTimer.unref === 'function') _pollTimer.unref();
}

function stopBackupScheduler() {
  if (_bootTimer) clearTimeout(_bootTimer);
  if (_pollTimer) clearInterval(_pollTimer);
  _bootTimer = null;
  _pollTimer = null;
  _schedulerStarted = false;
}

module.exports = {
  ALLOWED_INTERVAL_HOURS,
  ALLOWED_RETAIN_COUNTS,
  SCHEDULED_BACKUP_DIR,
  getBackupScheduleConfig,
  saveBackupScheduleConfig,
  runScheduledBackupNow,
  tickBackupScheduler,
  startBackupScheduler,
  stopBackupScheduler
};
