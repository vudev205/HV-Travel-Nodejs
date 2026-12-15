const { isSmtpConfigured, sendSecurityAlertEmail } = require('./emailService');
const { isSafeExternalHttpsUrl } = require('../middlewares/security');

const ALERT_TRIGGER_ACTIONS = new Set([
  'WAF_IP_AUTOBANNED',
  'WAF_SQLI_BLOCKED',
  'WAF_XSS_BLOCKED',
  'WAF_CMDI_BLOCKED',
  'WAF_PATH_TRAVERSAL_BLOCKED',
  'WAF_SSTI_BLOCKED',
  'WAF_LOG4J_JNDI_BLOCKED',
  'WAF_XXE_BLOCKED',
  'WAF_CRLF_BLOCKED',
  'WAF_BAD_METHOD_BLOCKED',
  'NOSQL_INJECTION_BLOCKED',
  'DDOS_RATE_LIMIT_TRIGGERED',
  'DATABASE_BACKUP_TAMPERED',
  'DATABASE_BACKUP_RESTORED',
  'RBAC_ACCESS_DENIED',
  'ADMIN_ROLE_UPDATED',
  'ADMIN_2FA_DISABLED',
  'SECURITY_POLICY_UPDATED',
  'ADMIN_IP_WHITELIST_BLOCKED',
  'ADMIN_IP_WHITELIST_UPDATED'
]);

if (!global._hvSecurityAlerts) {
  global._hvSecurityAlerts = {
    lastSentByKey: new Map()
  };
}

function getAlertChannelStatus() {
  const webhookUrl = String(process.env.SECURITY_WEBHOOK_URL || '').trim();
  const alertEmail = String(process.env.SECURITY_ALERT_EMAIL || process.env.EMAIL_USER || '').trim();
  return {
    emailReady: isSmtpConfigured() && Boolean(alertEmail),
    alertEmail: alertEmail ? alertEmail.replace(/(^.).+(@.+)/, '$1***$2') : null,
    webhookReady: Boolean(webhookUrl && isSafeExternalHttpsUrl(webhookUrl)),
    siemExportReady: true
  };
}

function mapCefSeverity(severity) {
  const s = String(severity || 'Info').toLowerCase();
  if (s === 'critical') return 9;
  if (s === 'error' || s === 'high') return 7;
  if (s === 'warning') return 5;
  return 2;
}

function escapeCefValue(val) {
  return String(val || '')
    .replace(/\\/g, '\\\\')
    .replace(/\|/g, '\\|')
    .replace(/=/g, '\\=')
    .replace(/\r?\n/g, ' ');
}

function formatAuditLogAsCef(log) {
  const action = escapeCefValue(log?.action || log?.eventType || 'EVENT');
  const category = escapeCefValue(log?.category || 'Security');
  const sev = mapCefSeverity(log?.severity);
  const src = escapeCefValue(log?.ipAddress || 'unknown');
  const suser = escapeCefValue(log?.actorEmail || log?.actor || 'system');
  const msg = escapeCefValue(log?.details || log?.message || '');
  const outcome = log?.success === false ? 'Failure' : 'Success';
  const rt = new Date(log?.timestamp || log?.createdAt || Date.now()).getTime();
  return `CEF:0|HVTravel|NodeJS-Web|1.0|${action}|${category}|${sev}|src=${src} suser=${suser} outcome=${outcome} rt=${rt} msg=${msg}`;
}

function formatAuditLogsForSiem(logs, format = 'ndjson') {
  const safeLogs = Array.isArray(logs) ? logs : [];
  const fmt = String(format || 'ndjson').toLowerCase();

  if (fmt === 'cef') {
    return {
      contentType: 'text/plain; charset=utf-8',
      extension: 'cef',
      body: safeLogs.map((l) => formatAuditLogAsCef(l)).join('\n')
    };
  }

  if (fmt === 'json') {
    return {
      contentType: 'application/json; charset=utf-8',
      extension: 'json',
      body: JSON.stringify({
        schema: 'HV-Travel-SIEM-Export-v1',
        exportedAt: new Date().toISOString(),
        count: safeLogs.length,
        events: safeLogs
      }, null, 2)
    };
  }

  // Default: NDJSON (newline-delimited JSON for ELK / Filebeat / Wazuh / Datadog / Loki)
  const lines = safeLogs.map((l) => JSON.stringify({
    '@timestamp': new Date(l.timestamp || l.createdAt || Date.now()).toISOString(),
    service: 'hv-travel-nodejs',
    source: l.source || 'NodeJS-Web',
    event: {
      action: l.action || l.eventType || 'EVENT',
      category: l.category || 'Security',
      severity: l.severity || 'Info',
      outcome: l.success === false ? 'failure' : 'success'
    },
    actor: l.actorEmail || l.actor || 'system',
    client_ip: l.ipAddress || 'unknown',
    message: l.details || l.message || ''
  }));

  return {
    contentType: 'application/x-ndjson; charset=utf-8',
    extension: 'ndjson',
    body: lines.join('\n')
  };
}

function shouldDispatchAlert(entry) {
  if (!entry || typeof entry !== 'object') return false;
  if (process.env.NODE_ENV === 'test' || process.env.DISABLE_REALTIME_ALERTS === 'true') return false;
  const action = String(entry.action || '');
  const severity = String(entry.severity || '').toLowerCase();
  return severity === 'critical' || ALERT_TRIGGER_ACTIONS.has(action);
}

async function dispatchSecurityAlert(entry) {
  if (!shouldDispatchAlert(entry)) return { dispatched: false, reason: 'filtered' };

  const cooldownMs = Math.max(5000, parseInt(process.env.SECURITY_ALERT_COOLDOWN_MS, 10) || 5 * 60 * 1000);
  const key = `${entry.action}:${entry.ipAddress || 'any'}`;
  const now = Date.now();
  const prevAt = global._hvSecurityAlerts.lastSentByKey.get(key) || 0;
  if (now - prevAt < cooldownMs) {
    return { dispatched: false, reason: 'cooldown' };
  }
  global._hvSecurityAlerts.lastSentByKey.set(key, now);
  if (global._hvSecurityAlerts.lastSentByKey.size > 500) global._hvSecurityAlerts.lastSentByKey.clear();

  const results = [];

  // 1. Optional Webhook / SIEM HTTP Collector (SSRF-verified HTTPS URL only)
  const webhookUrl = String(process.env.SECURITY_WEBHOOK_URL || '').trim();
  if (webhookUrl && isSafeExternalHttpsUrl(webhookUrl)) {
    try {
      const resp = await fetch(webhookUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          text: `[HV Travel Security][${entry.severity}] ${entry.action} — actor=${entry.actorEmail} ip=${entry.ipAddress} — ${entry.details}`,
          cef: formatAuditLogAsCef(entry),
          event: entry
        }),
        signal: AbortSignal.timeout(4000)
      });
      results.push({ channel: 'webhook', ok: resp.ok, status: resp.status });
    } catch (err) {
      results.push({ channel: 'webhook', ok: false, error: err.message });
    }
  }

  // 2. Optional Email alert via configured SMTP
  const alertEmail = String(process.env.SECURITY_ALERT_EMAIL || '').trim();
  if (alertEmail && isSmtpConfigured()) {
    try {
      await sendSecurityAlertEmail({ to: alertEmail, entry });
      results.push({ channel: 'email', ok: true });
    } catch (err) {
      results.push({ channel: 'email', ok: false, error: err.message });
    }
  }

  return { dispatched: results.length > 0, results };
}

module.exports = {
  ALERT_TRIGGER_ACTIONS,
  getAlertChannelStatus,
  formatAuditLogAsCef,
  formatAuditLogsForSiem,
  dispatchSecurityAlert
};
