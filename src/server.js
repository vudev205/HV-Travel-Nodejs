const app = require('./app');
const { startBackupScheduler } = require('./services/backupScheduler');

if (!process.env.VERCEL && require.main === module) {
  const PORT = parseInt(process.env.PORT, 10) || 3000;
  // When running behind Cloudflare Tunnel, default to 127.0.0.1 so external/LAN hosts cannot bypass Cloudflare WAF
  const HOST = (process.env.HOST || (process.env.CLOUDFLARE_TUNNEL === 'true' ? '127.0.0.1' : '0.0.0.0')).trim();
  const server = app.listen(PORT, HOST, () => {
    console.log(`HV-Travel Node.js running at http://${HOST === '0.0.0.0' ? 'localhost' : HOST}:${PORT}`);
    startBackupScheduler();
  });
  // Slowloris & slow-header anti-DoS socket hardening for standalone Node server
  server.keepAliveTimeout = 65000;
  server.headersTimeout = 20000;
  server.requestTimeout = 30000;
  server.maxHeadersCount = 64;
}

module.exports = app;
