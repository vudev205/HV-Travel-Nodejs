#!/usr/bin/env node
/**
 * Pulls the community-maintained disposable email blocklist and writes it to
 * src/data/disposable-domains.json, which src/services/emailValidator.js merges with its seed list.
 *
 * Usage:  npm run email:update-blocklist
 * Source: https://github.com/disposable-email-domains/disposable-email-domains (CC0)
 */
const fs = require('fs');
const path = require('path');

const SOURCE_URL = 'https://raw.githubusercontent.com/disposable-email-domains/disposable-email-domains/main/disposable_email_blocklist.conf';
const OUT_FILE = path.join(__dirname, '..', 'src', 'data', 'disposable-domains.json');
const isDnsLabel = (l) => l.length >= 1 && l.length <= 63 && /^[a-z0-9-]+$/.test(l) && !l.startsWith('-') && !l.endsWith('-');
const isDomain = (d) => d.length <= 253 && d.includes('.') && d.split('.').every(isDnsLabel);

async function main() {
  const res = await fetch(SOURCE_URL, { signal: AbortSignal.timeout(20000) });
  if (!res.ok) throw new Error(`Download failed: HTTP ${res.status}`);
  const text = await res.text();

  const domains = Array.from(new Set(
    text.split(/\r?\n/)
      .map((line) => line.trim().toLowerCase())
      .filter((line) => line && !line.startsWith('#') && isDomain(line))
  )).sort();

  // Sanity guard: refuse to overwrite a good list with a truncated / hijacked response
  if (domains.length < 1000) {
    throw new Error(`Only ${domains.length} domains parsed; refusing to overwrite ${OUT_FILE}`);
  }

  fs.mkdirSync(path.dirname(OUT_FILE), { recursive: true });
  fs.writeFileSync(OUT_FILE, JSON.stringify(domains));
  console.log(`Wrote ${domains.length} disposable domains to ${path.relative(process.cwd(), OUT_FILE)}`);
}

main().catch((err) => {
  console.error('[update-disposable-domains]', err.message);
  process.exit(1);
});
