'use strict';

const path = require('path');

const ROOT = path.join(__dirname, '..');

// The environment as it was before .env was read, for child processes: they read
// .env afresh, so they see it as the next start of the server will.
const BASE_ENV = { ...process.env };

require('dotenv').config({ path: process.env.CONFIG_ENV_FILE || path.join(ROOT, '.env'), quiet: true });

const LOOPBACK_HOSTS = new Set(['127.0.0.1', '::1', 'localhost']);

function resolvePath(p) {
  return path.resolve(ROOT, p);
}

function loadConfig(env = process.env) {
  const masterKey = env.CONFIG_MASTER_KEY || '';
  if (masterKey.length < 32) {
    throw new Error('CONFIG_MASTER_KEY must be set to at least 32 characters (node scripts/manage.js gen-key)');
  }

  const tlsMode = env.TLS_MODE || 'native';
  if (!['native', 'proxy'].includes(tlsMode)) {
    throw new Error('TLS_MODE must be "native" or "proxy"');
  }

  const port = Number(env.PORT ?? 4000);
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    throw new Error('PORT must be a number between 0 and 65535');
  }

  const host = env.HOST || '127.0.0.1';
  const trustProxy = env.TRUST_PROXY || 'loopback';
  if (tlsMode === 'proxy' && !LOOPBACK_HOSTS.has(host) && env.ALLOW_PUBLIC_PROXY_BIND !== 'true') {
    throw new Error('TLS_MODE=proxy serves plain HTTP, so HOST must be loopback. On an isolated network '
      + '(e.g. containers) set ALLOW_PUBLIC_PROXY_BIND=true and TRUST_PROXY to the proxy address.');
  }

  // Off by default: superadmins manage tenants and users, and can only read
  // tenant configuration unless this is turned on.
  const superadminWrite = env.SUPERADMIN_TENANT_WRITE || 'false';
  if (!['true', 'false'].includes(superadminWrite)) {
    throw new Error('SUPERADMIN_TENANT_WRITE must be "true" or "false"');
  }

  // Plain HTTP for test environments. It is a second listener that serves only
  // the application API, and only for applications that opt in.
  const allowHttp = env.ALLOW_HTTP || 'false';
  if (!['true', 'false'].includes(allowHttp)) {
    throw new Error('ALLOW_HTTP must be "true" or "false"');
  }
  const httpPort = Number(env.HTTP_PORT || 4080);
  if (env.HTTP_PORT !== '0' && (!Number.isInteger(httpPort) || httpPort < 1 || httpPort > 65535)) {
    throw new Error('HTTP_PORT must be a number between 0 and 65535');
  }

  // Off by default: it lets a superadmin install and run new code.
  const allowWebUpdate = env.ALLOW_WEB_UPDATE || 'false';
  if (!['true', 'false'].includes(allowWebUpdate)) {
    throw new Error('ALLOW_WEB_UPDATE must be "true" or "false"');
  }

  return {
    allowWebUpdate: allowWebUpdate === 'true',
    supervised: env.SUPERVISED === 'true',
    baseEnv: BASE_ENV,
    allowHttp: allowHttp === 'true',
    httpPort: env.HTTP_PORT === '0' ? 0 : httpPort,
    httpHost: env.HTTP_HOST || host,
    superadminTenantWrite: superadminWrite === 'true',
    masterKey,
    host,
    port,
    tlsMode,
    trustProxy,
    dataDir: resolvePath(env.DATA_DIR || 'data'),
    tlsCertFile: resolvePath(env.TLS_CERT_FILE || 'certs/server.pem'),
    tlsKeyFile: resolvePath(env.TLS_KEY_FILE || 'certs/server.key'),
  };
}

module.exports = { loadConfig, ROOT };
