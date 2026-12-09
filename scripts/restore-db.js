require('dotenv').config();
const fs = require('fs');
const path = require('path');
const { restoreBackupSnapshot } = require('../src/services/backupService');
const { closeDb } = require('../src/config/db');

async function main() {
  const args = process.argv.slice(2);
  const applyMode = args.includes('--apply');
  const fileArg = args.find((a) => !a.startsWith('--'));

  if (!fileArg) {
    console.error('Usage: node scripts/restore-db.js <path-to-backup.json> [--apply]');
    console.error('  Default mode is --dry-run (verifies SHA-256 and validates documents without writing).');
    process.exitCode = 1;
    return;
  }

  const fullPath = path.resolve(fileArg);
  if (!fs.existsSync(fullPath)) {
    console.error(`Backup file not found: ${fullPath}`);
    process.exitCode = 1;
    return;
  }

  const rawJson = fs.readFileSync(fullPath, 'utf8');
  const result = await restoreBackupSnapshot(rawJson, { dryRun: !applyMode });

  console.log(`Mode:     ${result.dryRun ? 'DRY-RUN (Verification Only)' : 'APPLY (Live Restore)'}`);
  console.log(`Status:   ${result.ok ? 'OK' : 'FAILED'}`);
  console.log(`Message:  ${result.reason}`);
  if (result.checksum) console.log(`SHA-256:  ${result.checksum}`);
  for (const item of result.summary || []) {
    console.log(`  - ${item.collection}: ${item.documents} docs [${item.status}] (${item.note})`);
  }

  if (!result.ok) process.exitCode = 1;
}

main()
  .catch((err) => {
    console.error('Restore failed:', err.message);
    process.exitCode = 1;
  })
  .finally(() => closeDb());
