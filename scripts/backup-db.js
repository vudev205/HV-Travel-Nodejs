require('dotenv').config();
const fs = require('fs');
const path = require('path');
const {
  exportBackupSnapshot,
  verifyBackupSnapshot,
  restoreBackupSnapshot,
  recordBackupRunMetadata
} = require('../src/services/backupService');
const { isSafeExternalHttpsUrl } = require('../src/middlewares/security');
const { closeDb } = require('../src/config/db');

function parseArgs(argv) {
  const args = { tier: 'daily', dryRunVerify: true };
  for (const a of argv) {
    if (a.startsWith('--tier=')) args.tier = a.split('=')[1] || 'daily';
    if (a === '--no-verify') args.dryRunVerify = false;
  }
  return args;
}

async function main() {
  const { tier, dryRunVerify } = parseArgs(process.argv.slice(2));
  const outDir = path.join(__dirname, '..', 'backups', tier);
  fs.mkdirSync(outDir, { recursive: true });

  const snapshot = await exportBackupSnapshot({ actorEmail: `cli-backup-${tier}`, tier });
  const rawJson = JSON.stringify(snapshot, null, 2);
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const fileName = `hv-travel-backup-${tier}-${stamp}.json`;
  const filePath = path.join(outDir, fileName);
  fs.writeFileSync(filePath, rawJson, 'utf8');

  const storageTargets = [`local:${tier}`];

  // Optional Secondary / Offline Mirror Directory (3-2-1 Backup Strategy)
  const secondaryDir = (process.env.BACKUP_SECONDARY_DIR || '').trim();
  if (secondaryDir) {
    const secTarget = path.join(secondaryDir, tier);
    fs.mkdirSync(secTarget, { recursive: true });
    fs.writeFileSync(path.join(secTarget, fileName), rawJson, 'utf8');
    storageTargets.push(`secondary:${secTarget}`);
  }

  // Optional Off-site Cloud Webhook Upload (SSRF-guarded HTTPS only)
  const offsiteUrl = (process.env.BACKUP_OFFSITE_WEBHOOK_URL || '').trim();
  if (offsiteUrl && isSafeExternalHttpsUrl(offsiteUrl)) {
    const headers = { 'content-type': 'application/json', 'x-backup-checksum': snapshot.metadata.checksum };
    if (process.env.BACKUP_OFFSITE_TOKEN) {
      headers.authorization = `Bearer ${process.env.BACKUP_OFFSITE_TOKEN}`;
    }
    const resp = await fetch(offsiteUrl, { method: 'POST', headers, body: rawJson });
    if (!resp.ok) throw new Error(`Off-site backup upload failed with HTTP ${resp.status}`);
    storageTargets.push('offsite-https');
  }

  // Automatic SHA-256 & Restore Dry-Run integrity check
  const check = verifyBackupSnapshot(rawJson);
  if (!check.valid) throw new Error(`Post-backup checksum check failed: ${check.reason}`);

  let dryRunResult = null;
  if (dryRunVerify) {
    dryRunResult = await restoreBackupSnapshot(rawJson, { dryRun: true });
    if (!dryRunResult.ok) throw new Error(`Post-backup restore dry-run failed: ${dryRunResult.reason}`);
  }

  await recordBackupRunMetadata({ snapshot, dryRunResult, tier, storageTargets });

  console.log('Backup created & verified successfully:');
  console.log(`  Tier:      ${tier}`);
  console.log(`  File:      ${filePath}`);
  console.log(`  Targets:   ${storageTargets.join(', ')}`);
  console.log(`  Documents: ${snapshot.metadata.totalDocuments}`);
  console.log(`  SHA-256:   ${snapshot.metadata.checksum}`);
  console.log(`  Dry-Run:   ${dryRunResult ? (dryRunResult.ok ? 'PASSED' : 'FAILED') : 'SKIPPED'}`);
}

main()
  .catch((err) => {
    console.error('Backup failed:', err.message);
    process.exitCode = 1;
  })
  .finally(() => closeDb());
