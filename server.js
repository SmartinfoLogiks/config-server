'use strict';

const fs = require('fs');
const http = require('http');
const https = require('https');
const { loadConfig } = require('./src/config');
const { openDatabase } = require('./src/db');
const { createApp } = require('./src/app');
const { RESTART_EXIT_CODE } = require('./src/updater');

function fatal(message) {
  process.stderr.write(`FATAL: ${message}\n`);
  process.exit(1);
}

let config;
let ctx;
let server;
let plainServer;
try {
  config = loadConfig();
  const tls = config.tlsMode === 'native' ? {
    cert: fs.readFileSync(config.tlsCertFile),
    key: fs.readFileSync(config.tlsKeyFile),
    minVersion: 'TLSv1.2',
  } : null;
  ctx = openDatabase(config);
  const app = createApp({
    config, ctx, restart: () => shutdown('Restart requested', RESTART_EXIT_CODE),
  });
  server = tls ? https.createServer(tls, app) : http.createServer(app);
  if (config.allowHttp) {
    // Marked here, from the socket it arrived on, so no header can change it.
    plainServer = http.createServer((req, res) => {
      req.plainHttp = true;
      app(req, res);
    });
  }
} catch (err) {
  fatal(err.code === 'ENOENT' && /\.(pem|key|crt)/.test(err.path || '')
    ? `TLS file not found: ${err.path}. Run "npm run cert" for local development.`
    : err.message);
}

for (const s of [server, plainServer].filter(Boolean)) {
  s.headersTimeout = 15_000;
  s.requestTimeout = 30_000;
  s.on('error', (err) => fatal(err.message));
}
server.listen(config.port, config.host, () => {
  const scheme = config.tlsMode === 'native' ? 'https' : 'http (behind TLS proxy)';
  console.log(`Config server listening on ${scheme} ${config.host}:${server.address().port}`);
  if (config.tlsMode === 'native') {
    const host = ['0.0.0.0', '::'].includes(config.host) ? 'localhost' : config.host;
    console.log(`Open https://${host.includes(':') ? `[${host}]` : host}:${server.address().port} (https, not http)`);
  }
  console.log(`Superadmin changes to tenant data: ${config.superadminTenantWrite ? 'enabled' : 'disabled'}`);
  if (!ctx.db.prepare("SELECT 1 FROM users WHERE role = 'superadmin'").get()) {
    console.log('No superadmin yet. Create one with: node scripts/manage.js create-superadmin <username>');
  }
  plainServer?.listen(config.httpPort, config.httpHost, () => {
    console.log(`WARNING: plain HTTP enabled for the config API at http://${config.httpHost}:${plainServer.address().port} `
      + '(ALLOW_HTTP=true). Tokens sent to it are not encrypted. Use for testing only.');
  });
});

let stopping = false;
function shutdown(reason, exitCode = 0) {
  if (stopping) return;
  stopping = true;
  console.log(`${reason}, shutting down`);
  const closing = [server, plainServer].filter((s) => s?.listening).map((s) => new Promise((done) => {
    s.close(done);
    s.closeIdleConnections();
  }));
  Promise.all(closing).then(() => {
    ctx.db.close();
    process.exit(exitCode);
  });
  setTimeout(() => process.exit(exitCode || 1), 10_000).unref();
}

process.on('SIGINT', () => shutdown('SIGINT received'));
process.on('SIGTERM', () => shutdown('SIGTERM received'));
