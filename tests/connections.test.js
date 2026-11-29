'use strict';

// Per-application settings (encrypted responses, plain HTTP) and the optional HTTP listener.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const Database = require('better-sqlite3');
const h = require('./helpers');
const { ConfigClient, decryptResponse } = require('../clients/node/configClient');

const PASSWORD = 'correct-horse-battery-1';
const MARKER = 'PLAINTEXT-MARKER-7777';
let box;
let server;
let root;
const tokens = {};

const ok = (res, status = 200) => {
  assert.equal(res.status, status, `expected ${status}, got ${res.status}: ${res.text}`);
  return res.body;
};
const appPath = (app) => `/tenants/acme/apps/${app}`;
// The same request over the plain listener and over HTTPS.
const over = (url, token, headers = {}) => (method, urlPath, body) => h.request(
  { url, ca: server.ca }, method, urlPath, { body, headers: { authorization: `Bearer ${token}`, ...headers } });
const plain = (app, headers) => over(server.httpUrl, tokens[app], headers);
const secure = (app, headers) => over(server.url, tokens[app], headers);

test.before(async () => {
  box = h.sandbox();
  const temp = h.createSuperadmin(box);
  server = await h.startServer(box, { SUPERADMIN_TENANT_WRITE: 'true', ALLOW_HTTP: 'true', HTTP_PORT: '0' });
  root = await h.activate(server, 'root', temp, PASSWORD);
  ok(await root.call('POST', '/tenants', { slug: 'acme' }), 201);
  for (const app of ['strict', 'sealed', 'open']) {
    ok(await root.call('POST', '/tenants/acme/apps', { slug: app }), 201);
    ok(await root.call('POST', `${appPath(app)}/modules`, { slug: 'db' }), 201);
    ok(await root.call('PUT', `${appPath(app)}/modules/db/configs/password`, { value: MARKER, secret: true }));
    tokens[app] = ok(await root.call('POST', `${appPath(app)}/tokens`, { name: 'w', scope: 'write' }), 201).token;
  }
});

test.after(async () => {
  await server?.stop();
  fs.rmSync(box.dir, { recursive: true, force: true });
});

let responseKey;

test('applications default to HTTPS only and plain responses; settings are validated', async () => {
  const info = ok(await root.call('GET', appPath('strict')));
  assert.deepEqual([info.allowHttp, info.encryptResponses, info.hasResponseKey], [false, false, false]);
  ok(await root.call('PATCH', appPath('strict'), {}), 400);
  ok(await root.call('PATCH', appPath('strict'), { allowHttp: 'yes' }), 400);
  ok(await root.call('POST', '/tenants/acme/apps', { slug: 'bad', encryptResponses: 1 }), 400);
  ok(await plain('strict')('GET', '/api/v1/config/db'), 403);
  ok(await plain('strict')('PUT', '/api/v1/config/db/x', { value: 1 }), 403);
  ok(await secure('strict')('GET', '/api/v1/config/db'));

  const sealed = ok(await root.call('PATCH', appPath('sealed'), { encryptResponses: true, allowHttp: true }));
  assert.match(sealed.responseKey, /^cfgk_[A-Za-z0-9_-]{43}$/);
  responseKey = sealed.responseKey;
  assert.equal(ok(await root.call('PATCH', appPath('open'), { allowHttp: true })).responseKey, undefined);
});

test('encryption is independent of HTTP and can be chosen when an app is created', async () => {
  const created = ok(await root.call('POST', '/tenants/acme/apps', { slug: 'private', encryptResponses: true }), 201);
  assert.deepEqual([created.allowHttp, created.encryptResponses], [false, true]);
  ok(await root.call('POST', `${appPath('private')}/modules`, { slug: 'db' }), 201);
  tokens.private = ok(await root.call('POST', `${appPath('private')}/tokens`, { name: 'w', scope: 'write' }), 201).token;
  ok(await plain('private')('GET', '/api/v1/config/db'), 403);
  const written = ok(await secure('private')('PUT', '/api/v1/config/db/k', { value: MARKER }));
  assert.equal(written.encrypted, true);
  assert.equal(decryptResponse(written, created.responseKey, { method: 'PUT', path: '/config/db/k' }).value, MARKER);
  // Changing one setting leaves the other alone; the key survives switching off and on.
  const off = ok(await root.call('PATCH', appPath('private'), { encryptResponses: false }));
  assert.equal(off.allowHttp, false);
  assert.equal(ok(await secure('private')('GET', '/api/v1/config/db/k')).value, MARKER);
  assert.equal(ok(await root.call('PATCH', appPath('private'), { encryptResponses: true })).responseKey, undefined);
});

test('the plain listener never serves the console, sign-in or static files', async () => {
  ok(await h.request({ url: server.httpUrl }, 'GET', '/health')); // liveness only
  for (const [method, urlPath] of [['GET', '/'], ['GET', '/js/main.js'],
    ['POST', '/api/admin/auth/login'], ['GET', '/api/admin/tenants'], ['GET', '/api/v1/../admin/tenants']]) {
    const res = await h.request({ url: server.httpUrl }, method, urlPath, {
      headers: { 'x-forwarded-proto': 'https' },
    });
    assert.ok([403, 401, 404].includes(res.status), `${urlPath} -> ${res.status}`);
    assert.equal(res.headers['set-cookie'], undefined);
  }
  // A forwarded header cannot make an HTTPS-only application accept plain HTTP.
  ok(await plain('strict', { 'x-forwarded-proto': 'https' })('GET', '/api/v1/config/db'), 403);
});

test('plain HTTP without encryption reads and writes over both transports', async () => {
  for (const send of [plain('open'), secure('open')]) {
    assert.equal(ok(await send('GET', '/api/v1/config/db')).values.password, MARKER);
    ok(await send('PUT', '/api/v1/config/db/flag', { value: true }));
  }
});

test('encrypted responses never carry readable values and are read only over HTTP', async () => {
  for (const send of [plain('sealed'), secure('sealed')]) {
    for (const urlPath of ['/config', '/config/db', '/config/db/password']) {
      const res = await send('GET', `/api/v1${urlPath}`);
      ok(res);
      assert.ok(!res.text.includes(MARKER) && !res.text.includes('password"'), res.text);
      const opened = decryptResponse(res.body, responseKey, { path: urlPath });
      assert.ok(JSON.stringify(opened).includes(MARKER));
    }
  }
  ok(await plain('sealed')('PUT', '/api/v1/config/db/x', { value: 1 }), 403);
  ok(await plain('sealed')('DELETE', '/api/v1/config/db/password'), 403);
  const written = await secure('sealed')('PUT', '/api/v1/config/db/x', { value: MARKER });
  assert.ok(!written.text.includes(MARKER));
  assert.equal(decryptResponse(ok(written), responseKey, { method: 'PUT', path: '/config/db/x' }).value, MARKER);
});

test('an encrypted answer is bound to its request and detects tampering', async () => {
  const body = ok(await plain('sealed', { 'x-config-nonce': 'abc123' })('GET', '/api/v1/config/db'));
  const good = { path: '/config/db', nonce: 'abc123' };
  assert.ok(decryptResponse(body, responseKey, good));
  assert.throws(() => decryptResponse(body, responseKey, { ...good, nonce: 'other' }));
  assert.throws(() => decryptResponse(body, responseKey, { ...good, path: '/config' }));
  assert.throws(() => decryptResponse({ ...body, tag: body.tag.slice(0, 8) }, responseKey, good));
  const flipped = Buffer.from(body.data, 'base64');
  flipped[0] ^= 1;
  assert.throws(() => decryptResponse({ ...body, data: flipped.toString('base64') }, responseKey, good));
  ok(await plain('sealed', { 'x-config-nonce': 'bad nonce!' })('GET', '/api/v1/config/db'), 400);
});

test('unchanged content revalidates with 304', async () => {
  const first = await plain('sealed')('GET', '/api/v1/config/db');
  const again = await plain('sealed', { 'if-none-match': first.headers.etag })('GET', '/api/v1/config/db');
  assert.equal(again.status, 304);
});

test('node client over HTTP: opt-in, decryption and no downgrade', async () => {
  const base = { baseUrl: server.httpUrl, cacheTtlMs: 0 };
  assert.throws(() => new ConfigClient({ ...base, token: tokens.open }), /https/);
  const open = new ConfigClient({ ...base, token: tokens.open, allowHttp: true });
  assert.equal(await open.get('db', 'password'), MARKER);
  const sealed = new ConfigClient({ ...base, token: tokens.sealed, allowHttp: true, responseKey });
  assert.equal(await sealed.get('db', 'password'), MARKER);
  assert.equal(await sealed.get('db', 'password'), MARKER);
  await assert.rejects(new ConfigClient({ ...base, token: tokens.sealed, allowHttp: true }).getAll(), { status: 422 });
  // A client expecting encryption refuses a readable answer.
  await assert.rejects(new ConfigClient({ ...base, token: tokens.open, allowHttp: true, responseKey }).getAll(),
    { status: 422 });
});

test('the response key is stored encrypted, reveal is audited and rotation takes effect', async () => {
  const db = new Database(path.join(box.env.DATA_DIR, 'config.db'), { readonly: true });
  const stored = db.prepare("SELECT response_key FROM apps WHERE slug = 'sealed'").get().response_key;
  db.close();
  assert.ok(!stored.includes(Buffer.from(responseKey.slice(5), 'base64url')));
  assert.equal(ok(await root.call('GET', `${appPath('sealed')}/response-key`)).responseKey, responseKey);
  const next = ok(await root.call('POST', `${appPath('sealed')}/response-key`)).responseKey;
  assert.notEqual(next, responseKey);
  const body = ok(await plain('sealed')('GET', '/api/v1/config/db'));
  assert.throws(() => decryptResponse(body, responseKey, { path: '/config/db' }));
  assert.ok(decryptResponse(body, next, { path: '/config/db' }));
  const { entries } = ok(await root.call('GET', '/audit?limit=200'));
  for (const action of ['app.update', 'app.key_reveal', 'app.rotate_key']) {
    assert.ok(entries.some((e) => e.action === action), action);
  }
  ok(await root.call('GET', `${appPath('open')}/response-key`), 404);
});

test('without ALLOW_HTTP there is no plain listener, and old databases are migrated', async () => {
  await server.stop();
  const database = () => new Database(path.join(box.env.DATA_DIR, 'config.db'));
  // The layout of the first release: none of the settings columns.
  let db = database();
  db.exec(`ALTER TABLE apps DROP COLUMN response_key; ALTER TABLE apps DROP COLUMN allow_http;
    ALTER TABLE apps DROP COLUMN encrypt_responses`);
  db.close();
  await (await h.startServer(box)).stop();
  // The layout with a single "connection" choice is converted to the two settings.
  db = database();
  db.exec(`ALTER TABLE apps ADD COLUMN connection TEXT NOT NULL DEFAULT 'https'
    CHECK (connection IN ('https','encrypted','none'));
    UPDATE apps SET connection = 'none' WHERE slug = 'strict';
    UPDATE apps SET connection = 'encrypted' WHERE slug = 'sealed'`);
  db.close();
  await (await h.startServer(box)).stop();
  db = database();
  const rows = db.prepare(`SELECT slug, allow_http AS a, encrypt_responses AS e FROM apps
    WHERE slug IN ('open','sealed','strict') ORDER BY slug`).all();
  assert.deepEqual(rows.map((r) => [r.slug, r.a, r.e]), [['open', 0, 0], ['sealed', 1, 1], ['strict', 1, 0]]);
  assert.ok(!db.prepare('PRAGMA table_info(apps)').all().some((col) => col.name === 'connection'));
  db.exec('UPDATE apps SET allow_http = 0, encrypt_responses = 0');
  db.close();
  server = await h.startServer(box);
  assert.equal(server.httpUrl, null);
  assert.ok(!server.logs().includes('plain HTTP enabled'));
  assert.equal(ok(await secure('open')('GET', '/api/v1/config/db')).values.password, MARKER);
  const session = await h.login(server, 'root', PASSWORD);
  const info = ok(await session.call('GET', appPath('open')));
  assert.deepEqual([info.allowHttp, info.encryptResponses, info.httpPort], [false, false, null]);
  // Superadmin write switch also covers application settings.
  ok(await session.call('PATCH', appPath('open'), { allowHttp: true }), 403);
});
