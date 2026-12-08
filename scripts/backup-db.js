require('dotenv').config();
const fs = require('fs');
const path = require('path');
const { exportBackupSnapshot } = require('../src/services/backupService');
const { closeDb } = require('../src/config/db');

async function main() {
  const outDir = path.join(__dirname, '..', 'backups');
  fs.mkdirSync(outDir, { recursive: true });

  const snapshot = await exportBackupSnapshot({ actorEmail: 'cli-backup-script' });
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const filePath = path.join(outDir, `hv-travel-backup-${stamp}.json`);
  fs.writeFileSync(filePath, JSON.stringify(snapshot, null, 2), 'utf8');

  console.log('Backup created successfully:');
  console.log(`  File:      ${filePath}`);
  console.log(`  Documents: ${snapshot.metadata.totalDocuments}`);
  console.log(`  SHA-256:   ${snapshot.metadata.checksum}`);
}

main()
  .catch((err) => {
    console.error('Backup failed:', err.message);
    process.exitCode = 1;
  })
  .finally(() => closeDb());
