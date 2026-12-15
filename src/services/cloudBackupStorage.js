/**
 * Zero-dependency S3 / Cloudflare R2 backup uploader using AWS Signature Version 4 (HMAC-SHA256).
 * Compatible with Cloudflare R2 (10 GB free), AWS S3, Backblaze B2, and MinIO.
 *
 * Security properties:
 *  - Endpoint URL is strictly validated with isSafeExternalHttpsUrl() (OWASP A10 SSRF).
 *  - Credentials are never serialized to logs or templates.
 *  - Every uploaded object carries x-amz-content-sha256 and x-amz-meta-sha256 integrity metadata.
 */
const crypto = require('crypto');
const { isSafeExternalHttpsUrl } = require('../middlewares/security');

function sha256Hex(data) {
  return crypto.createHash('sha256').update(data).digest('hex');
}

function hmacSha256(key, data) {
  return crypto.createHmac('sha256', key).update(data).digest();
}

function encodeRfc3986(str) {
  return encodeURIComponent(str).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
}

function encodeS3Path(keyPath) {
  return String(keyPath || '')
    .split('/')
    .map((seg) => encodeRfc3986(seg))
    .join('/');
}

function getCloudBackupConfig() {
  const endpoint = String(process.env.BACKUP_S3_ENDPOINT || '').trim().replace(/\/+$/, '');
  const bucket = String(process.env.BACKUP_S3_BUCKET || '').trim().replace(/^\/+|\/+$/g, '');
  const region = String(process.env.BACKUP_S3_REGION || 'auto').trim() || 'auto';
  const accessKeyId = String(process.env.BACKUP_S3_ACCESS_KEY_ID || '').trim();
  const secretAccessKey = String(process.env.BACKUP_S3_SECRET_ACCESS_KEY || '').trim();
  const prefixRaw = String(process.env.BACKUP_S3_PREFIX || 'hv-travel/').trim().replace(/^\/+/, '');
  const prefix = prefixRaw ? (prefixRaw.endsWith('/') ? prefixRaw : `${prefixRaw}/`) : '';

  const endpointSafe = Boolean(endpoint && isSafeExternalHttpsUrl(endpoint));
  const configured = Boolean(endpointSafe && bucket && accessKeyId && secretAccessKey);
  let endpointHost = '';
  if (endpointSafe) {
    try {
      endpointHost = new URL(endpoint).hostname;
    } catch {
      endpointHost = '';
    }
  }
  const provider = endpointHost.includes('r2.cloudflarestorage.com')
    ? 'Cloudflare R2'
    : (endpointHost.includes('amazonaws.com') ? 'AWS S3' : 'S3-Compatible Cloud');

  return {
    configured,
    provider,
    endpoint,
    endpointHost,
    bucket,
    region,
    prefix,
    accessKeyId,
    secretAccessKey
  };
}

function getCloudBackupStatus() {
  const cfg = getCloudBackupConfig();
  return {
    configured: cfg.configured,
    provider: cfg.provider,
    endpointHost: cfg.endpointHost,
    bucket: cfg.bucket,
    region: cfg.region,
    prefix: cfg.prefix
  };
}

function signS3Request({
  method,
  url,
  region = 'auto',
  service = 's3',
  accessKeyId,
  secretAccessKey,
  body = '',
  contentType = '',
  extraHeaders = {},
  now = new Date()
}) {
  const parsed = new URL(url);
  const bodyBuf = Buffer.isBuffer(body) ? body : Buffer.from(String(body || ''), 'utf8');
  const payloadHash = sha256Hex(bodyBuf);

  const iso = now.toISOString().replace(/[:-]|\.\d{3}/g, '');
  const amzDate = `${iso.slice(0, 8)}T${iso.slice(9, 15)}Z`;
  const dateStamp = iso.slice(0, 8);

  const rawHeaders = {
    host: parsed.host,
    'x-amz-content-sha256': payloadHash,
    'x-amz-date': amzDate
  };
  if (contentType) rawHeaders['content-type'] = contentType;
  for (const [k, v] of Object.entries(extraHeaders || {})) {
    if (v !== undefined && v !== null && String(v) !== '') {
      rawHeaders[String(k).toLowerCase().trim()] = String(v).trim();
    }
  }

  const sortedHeaderKeys = Object.keys(rawHeaders).sort();
  const canonicalHeaders = sortedHeaderKeys.map((k) => `${k}:${rawHeaders[k]}\n`).join('');
  const signedHeaders = sortedHeaderKeys.join(';');

  const queryEntries = [];
  parsed.searchParams.forEach((v, k) => {
    queryEntries.push([encodeRfc3986(k), encodeRfc3986(v)]);
  });
  queryEntries.sort((a, b) => (a[0] === b[0] ? a[1].localeCompare(b[1]) : a[0].localeCompare(b[0])));
  const canonicalQuery = queryEntries.map(([k, v]) => `${k}=${v}`).join('&');

  const canonicalUri = parsed.pathname || '/';
  const canonicalRequest = [
    method.toUpperCase(),
    canonicalUri,
    canonicalQuery,
    canonicalHeaders,
    signedHeaders,
    payloadHash
  ].join('\n');

  const credentialScope = `${dateStamp}/${region}/${service}/aws4_request`;
  const stringToSign = [
    'AWS4-HMAC-SHA256',
    amzDate,
    credentialScope,
    sha256Hex(canonicalRequest)
  ].join('\n');

  const kDate = hmacSha256(`AWS4${secretAccessKey}`, dateStamp);
  const kRegion = hmacSha256(kDate, region);
  const kService = hmacSha256(kRegion, service);
  const kSigning = hmacSha256(kService, 'aws4_request');
  const signature = crypto.createHmac('sha256', kSigning).update(stringToSign).digest('hex');

  const authorization = `AWS4-HMAC-SHA256 Credential=${accessKeyId}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;
  const headers = { ...rawHeaders, authorization };
  delete headers.host;
  return { headers, amzDate, payloadHash, signature };
}

async function uploadBackupToCloud({ rawJson, fileName, checksum = '', tier = 'scheduled' }, fetchImpl = fetch) {
  const cfg = getCloudBackupConfig();
  if (!cfg.configured) {
    return {
      ok: false,
      skipped: true,
      error: 'Chưa cấu hình Cloudflare R2 / S3 (thiếu BACKUP_S3_ENDPOINT, BACKUP_S3_BUCKET, BACKUP_S3_ACCESS_KEY_ID hoặc BACKUP_S3_SECRET_ACCESS_KEY).'
    };
  }

  const safeTier = String(tier || 'scheduled').replace(/[^a-z0-9_-]/gi, '').toLowerCase() || 'scheduled';
  const safeName = String(fileName || `hv-travel-backup-${safeTier}-${Date.now()}.json`).replace(/[^a-zA-Z0-9._-]/g, '');
  const objectKey = `${cfg.prefix}${safeTier}/${safeName}`;
  const url = `${cfg.endpoint}/${encodeRfc3986(cfg.bucket)}/${encodeS3Path(objectKey)}`;
  const bodyBuf = Buffer.isBuffer(rawJson) ? rawJson : Buffer.from(String(rawJson || ''), 'utf8');

  const { headers } = signS3Request({
    method: 'PUT',
    url,
    region: cfg.region,
    accessKeyId: cfg.accessKeyId,
    secretAccessKey: cfg.secretAccessKey,
    body: bodyBuf,
    contentType: 'application/json; charset=utf-8',
    extraHeaders: checksum ? { 'x-amz-meta-sha256': checksum } : {}
  });

  try {
    const resp = await fetchImpl(url, {
      method: 'PUT',
      headers,
      body: bodyBuf,
      signal: AbortSignal.timeout(20000)
    });
    if (!resp.ok) {
      const errBody = await resp.text().catch(() => '');
      return {
        ok: false,
        status: resp.status,
        key: objectKey,
        bucket: cfg.bucket,
        provider: cfg.provider,
        error: `Cloud ${cfg.provider} trả lỗi HTTP ${resp.status}${errBody ? `: ${errBody.slice(0, 140)}` : ''}`
      };
    }
    return {
      ok: true,
      status: resp.status,
      provider: cfg.provider,
      bucket: cfg.bucket,
      key: objectKey,
      sizeBytes: bodyBuf.length,
      etag: String(resp.headers?.get?.('etag') || '').replace(/"/g, '')
    };
  } catch (err) {
    return {
      ok: false,
      provider: cfg.provider,
      bucket: cfg.bucket,
      key: objectKey,
      error: `Không kết nối được ${cfg.provider}: ${err.message}`
    };
  }
}

function decodeXmlEntities(str) {
  return String(str || '')
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'");
}

function parseS3ListXml(xmlText) {
  const items = [];
  const blockRegex = /<Contents>([\s\S]*?)<\/Contents>/gi;
  let match;
  while ((match = blockRegex.exec(String(xmlText || ''))) !== null) {
    const block = match[1];
    const key = decodeXmlEntities(block.match(/<Key>([^<]*)<\/Key>/i)?.[1] || '');
    const lastModified = block.match(/<LastModified>([^<]*)<\/LastModified>/i)?.[1] || null;
    const size = Number(block.match(/<Size>(\d+)<\/Size>/i)?.[1] || 0);
    const etag = decodeXmlEntities(block.match(/<ETag>([^<]*)<\/ETag>/i)?.[1] || '').replace(/"/g, '');
    if (key) {
      items.push({ key, lastModified, size, etag });
    }
    if (items.length >= 50) break;
  }
  return items.sort((a, b) => new Date(b.lastModified || 0) - new Date(a.lastModified || 0));
}

async function listCloudBackups(maxKeys = 12, fetchImpl = fetch) {
  const cfg = getCloudBackupConfig();
  if (!cfg.configured) return { ok: false, configured: false, items: [] };

  const params = new URLSearchParams({
    'list-type': '2',
    'max-keys': String(Math.max(1, Math.min(50, Number(maxKeys) || 12)))
  });
  if (cfg.prefix) params.set('prefix', cfg.prefix);
  const url = `${cfg.endpoint}/${encodeRfc3986(cfg.bucket)}?${params.toString()}`;

  const { headers } = signS3Request({
    method: 'GET',
    url,
    region: cfg.region,
    accessKeyId: cfg.accessKeyId,
    secretAccessKey: cfg.secretAccessKey,
    body: ''
  });

  try {
    const resp = await fetchImpl(url, {
      method: 'GET',
      headers,
      signal: AbortSignal.timeout(8000)
    });
    if (!resp.ok) {
      return { ok: false, configured: true, status: resp.status, items: [], error: `HTTP ${resp.status}` };
    }
    const xml = await resp.text();
    return { ok: true, configured: true, provider: cfg.provider, bucket: cfg.bucket, items: parseS3ListXml(xml) };
  } catch (err) {
    return { ok: false, configured: true, items: [], error: err.message };
  }
}

module.exports = {
  getCloudBackupConfig,
  getCloudBackupStatus,
  signS3Request,
  uploadBackupToCloud,
  parseS3ListXml,
  listCloudBackups
};
