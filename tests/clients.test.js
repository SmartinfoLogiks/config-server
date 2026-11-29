'use strict';

// Exercises the client libraries against a real server. Python and PHP are
// skipped when no interpreter is available (set PHP_DOCKER_IMAGE to run PHP in
// a container, e.g. php:8.3-cli).
const test = require('node:test');
const assert = require('node:assert/strict');
const { execFile, execFileSync } = require('child_process');
const fs = require('fs');
const path = require('path');
const { promisify } = require('util');
const h = require('./helpers');

const exec = promisify(execFile);
const has = (cmd) => {
  try { execFileSync(cmd, ['--version'], { stdio: 'ignore' }); return true; } catch { return false; }
};
const PASSWORD = 'correct-horse-battery-1';
let box;
let server;
let admin;
let env;

test.before(async () => {
  box = h.sandbox(['host.docker.internal']);
  const temp = h.createSuperadmin(box);
  server = await h.startServer(box, {
    SUPERADMIN_TENANT_WRITE: 'true', ALLOW_HTTP: 'true', HTTP_PORT: '0', HOST: '0.0.0.0',
  });
  admin = await h.activate(server, 'root', temp, PASSWORD);
  await admin.call('POST', '/tenants', { slug: 'acme' });
  await admin.call('POST', '/tenants/acme/apps', { slug: 'shop' });
  await admin.call('POST', '/tenants/acme/apps/shop/modules', { slug: 'billing' });
  const make = async (scope) => (await admin.call('POST', '/tenants/acme/apps/shop/tokens', { name: scope, scope })).body.token;
  // A second application that returns encrypted responses, read over plain HTTP.
  await admin.call('POST', '/tenants/acme/apps', { slug: 'sealed' });
  await admin.call('POST', '/tenants/acme/apps/sealed/modules', { slug: 'billing' });
  await admin.call('PUT', '/tenants/acme/apps/sealed/modules/billing/configs/sealed.value', { value: ['ü', 1] });
  const { responseKey } = (await admin.call('PATCH', '/tenants/acme/apps/sealed', { encryptResponses: true, allowHttp: true })).body;
  const sealedToken = (await admin.call('POST', '/tenants/acme/apps/sealed/tokens', { name: 'sealed' })).body.token;
  env = {
    CONFIG_HTTP_URL: server.httpUrl.replace('127.0.0.1', 'localhost'),
    CONFIG_SEALED_TOKEN: sealedToken,
    CONFIG_RESPONSE_KEY: responseKey,
    CONFIG_URL: server.url.replace('127.0.0.1', 'localhost'),
    CONFIG_CA: box.caFile,
    CONFIG_TOKEN: await make('write'),
    CONFIG_READ_TOKEN: await make('read'),
  };
});

test.after(async () => {
  await server?.stop();
  fs.rmSync(box.dir, { recursive: true, force: true });
});

const script = (name) => path.join(__dirname, 'clients', name);
const run = async (cmd, args, extra = {}) => {
  const { stdout } = await exec(cmd, args, { env: { ...process.env, ...env, ...extra } });
  assert.match(stdout, /ALL OK/);
};

test('node client (fetch)', () => run('node', [script('node_client_check.js')], { NODE_EXTRA_CA_CERTS: box.caFile }));

test('node client (axios)', { skip: (() => { try { require.resolve('axios'); return false; } catch { return 'axios not installed'; } })() },
  () => run('node', [script('node_client_check.js')], { USE_AXIOS: '1' }));

// PYTHON selects the interpreter, e.g. a virtualenv that has "cryptography".
const python = process.env.PYTHON || 'python3';
test('python client', { skip: !has(python) && 'python3 not found' },
  () => run(python, ['-B', script('python_client_check.py')]));

const image = process.env.PHP_DOCKER_IMAGE;
test('php client', { skip: !has('php') && !image && 'php not found' }, async () => {
  if (has('php')) return run('php', [script('php_client_check.php')]);
  const vars = {
    ...env,
    CONFIG_URL: env.CONFIG_URL.replace('localhost', 'host.docker.internal'),
    CONFIG_CA: '/ca.pem',
    CONFIG_HTTP_URL: env.CONFIG_HTTP_URL.replace('localhost', 'host.docker.internal'),
  };
  return run('docker', ['run', '--rm', '--add-host', 'host.docker.internal:host-gateway',
    '-v', `${h.ROOT}:/app:ro`, '-v', `${box.caFile}:/ca.pem:ro`,
    ...Object.entries(vars).flatMap(([k, v]) => ['-e', `${k}=${v}`]),
    image, 'php', '/app/tests/clients/php_client_check.php']);
});
