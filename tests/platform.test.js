'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const Database = require('better-sqlite3');
const h = require('./helpers');
const totp = require('../src/totp');

const PASSWORD = 'correct-horse-battery-1';
let box;
let server;
let root;
let acmeAdmin;
let globexAdmin;
let readToken;
let writeToken;

const ok = (res, status = 200) => {
  assert.equal(res.status, status, `expected ${status}, got ${res.status}: ${res.text}`);
  return res.body;
};

test.before(async () => {
  box = h.sandbox();
  const temp = h.createSuperadmin(box);
  server = await h.startServer(box);
  root = await h.activate(server, 'root', temp, PASSWORD);

  for (const slug of ['acme', 'globex']) {
    ok(await root.call('POST', '/tenants', { slug, name: slug }), 201);
    const user = ok(await root.call('POST', '/users', { username: `${slug}-admin`, tenant: slug }), 201);
    const session = await h.activate(server, user.username, user.temporaryPassword, PASSWORD);
    ok(await session.call('POST', `/tenants/${slug}/apps`, { slug: 'shop' }), 201);
    for (const mod of ['billing', 'mail']) {
      ok(await session.call('POST', `/tenants/${slug}/apps/shop/modules`, { slug: mod }), 201);
    }
    if (slug === 'acme') acmeAdmin = session; else globexAdmin = session;
  }
  ok(await acmeAdmin.call('PUT', '/tenants/acme/apps/shop/modules/billing/configs/currency', { value: 'EUR' }));
  ok(await acmeAdmin.call('PUT', '/tenants/acme/apps/shop/modules/billing/configs/gateway.secret',
    { value: 'PLAINTEXT-MARKER-4242', secret: true }));
  ok(await acmeAdmin.call('PUT', '/tenants/acme/apps/shop/modules/mail/configs/from', { value: 'a@acme.test' }));
  ok(await globexAdmin.call('PUT', '/tenants/globex/apps/shop/modules/billing/configs/currency', { value: 'USD' }));

  readToken = ok(await acmeAdmin.call('POST', '/tenants/acme/apps/shop/tokens',
    { name: 'reader', modules: ['billing'] }), 201).token;
  writeToken = ok(await acmeAdmin.call('POST', '/tenants/acme/apps/shop/tokens',
    { name: 'writer', scope: 'write' }), 201).token;
});

test.after(async () => {
  await server?.stop();
  fs.rmSync(box.dir, { recursive: true, force: true });
});

test('health is public; everything else needs credentials', async () => {
  ok(await h.request(server, 'GET', '/health'));
  ok(await h.request(server, 'GET', '/api/v1/config'), 401);
  ok(await h.request(server, 'GET', '/api/admin/tenants'), 401);
  ok(await h.api(server, `${readToken.slice(0, -2)}xx`)('GET', '/config'), 401);
});

test('TLS only, with security headers and a hardened cookie', async () => {
  await assert.rejects(h.request({ url: server.url.replace('https', 'http') }, 'GET', '/health'));
  const session = await h.login(server, 'root', PASSWORD);
  const cookie = session.res.headers['set-cookie'][0];
  for (const flag of ['__Host-sid=', 'HttpOnly', 'Secure', 'SameSite=Strict']) assert.ok(cookie.includes(flag), flag);
  assert.match(session.res.headers['strict-transport-security'], /max-age/);
  assert.match(session.res.headers['content-security-policy'], /default-src 'self'/);
  assert.equal(session.res.headers['cache-control'], 'no-store');
});

test('malformed input gets a JSON error with no stack trace, and auth comes first', async () => {
  const anonymous = await h.request(server, 'PUT', '/api/v1/config/billing/a', { raw: '{bad' });
  ok(anonymous, 401);
  const authed = await h.request(server, 'PUT', '/api/v1/config/billing/a', {
    raw: '{bad', headers: { authorization: `Bearer ${writeToken}` },
  });
  assert.deepEqual(ok(authed, 400), { error: 'Malformed JSON body' });
  assert.ok(!(await h.request(server, 'POST', '/api/admin/auth/login', { raw: '{bad' })).text.includes('node_modules'));
});

test('application API: scoping by app, module and permission', async () => {
  const read = h.api(server, readToken);
  const all = ok(await read('GET', '/config'));
  assert.deepEqual(Object.keys(all.modules), ['billing']);
  assert.equal(all.modules.billing.currency, 'EUR');
  assert.equal(all.modules.billing['gateway.secret'], 'PLAINTEXT-MARKER-4242');
  ok(await read('GET', '/config/mail'), 404);
  ok(await read('PUT', '/config/billing/currency', { value: 'GBP' }), 403);
  ok(await read('DELETE', '/config/billing/currency'), 403);

  const write = h.api(server, writeToken);
  assert.equal(ok(await write('PUT', '/config/mail/retries', { value: { max: 3 } })).version, 1);
  ok(await write('PUT', '/config/mail/retries', { value: 4, expectedVersion: 99 }), 409);
  assert.equal(ok(await write('PUT', '/config/mail/retries', { value: 4, expectedVersion: 1 })).version, 2);
  assert.equal(ok(await write('GET', '/config/mail/retries')).value, 4);
  ok(await write('DELETE', '/config/mail/retries'));
  ok(await write('GET', '/config/mail/retries'), 404);
  ok(await write('PUT', '/config/nope/x', { value: 1 }), 404);
});

test('unchanged responses can be revalidated with ETag', async () => {
  const first = await h.api(server, readToken)('GET', '/config/billing');
  const again = await h.request(server, 'GET', '/api/v1/config/billing', {
    headers: { authorization: `Bearer ${readToken}`, 'if-none-match': first.headers.etag },
  });
  assert.equal(again.status, 304);
});

test('inherited and reserved property names are not keys', async () => {
  const write = h.api(server, writeToken);
  ok(await write('GET', '/config/billing/toString'), 404);
  ok(await write('DELETE', '/config/billing/hasOwnProperty'), 404);
  for (const key of ['__proto__', 'constructor', 'prototype']) {
    ok(await write('PUT', `/config/billing/${key}`, { value: 1 }), 400);
  }
});

test('tenant isolation', async () => {
  for (const [method, url, body] of [
    ['GET', '/tenants/acme/apps'],
    ['GET', '/tenants/acme/apps/shop/modules/billing/configs'],
    ['GET', '/tenants/acme/apps/shop/modules/billing/configs/gateway.secret'],
    ['GET', '/tenants/acme/apps/shop/export'],
    ['GET', '/tenants/acme/apps/shop/tokens'],
    ['POST', '/tenants/acme/apps', { slug: 'evil' }],
    ['PUT', '/tenants/acme/apps/shop/modules/billing/configs/currency', { value: 'X' }],
    ['GET', '/audit?tenant=acme'],
  ]) {
    const res = await globexAdmin.call(method, url, body);
    if (url.startsWith('/audit')) {
      assert.ok(res.body.entries.every((e) => e.tenant === 'globex'), 'audit leaked another tenant');
    } else {
      ok(res, 404);
    }
  }
  assert.deepEqual(ok(await globexAdmin.call('GET', '/tenants')).tenants.map((t) => t.slug), ['globex']);
  assert.ok(ok(await globexAdmin.call('GET', '/users')).users.every((u) => u.tenant === 'globex'));
  const acmeUser = ok(await root.call('GET', '/users')).users.find((u) => u.username === 'acme-admin');
  ok(await globexAdmin.call('PATCH', `/users/${acmeUser.id}`, { resetPassword: true }), 404);
  ok(await globexAdmin.call('DELETE', `/users/${acmeUser.id}`), 404);
  // A token id from one tenant cannot be revoked through another tenant's app.
  const [token] = ok(await acmeAdmin.call('GET', '/tenants/acme/apps/shop/tokens')).tokens;
  ok(await globexAdmin.call('DELETE', `/tenants/globex/apps/shop/tokens/${token.id}`), 404);
});

test('tenant admins cannot do superadmin things', async () => {
  ok(await acmeAdmin.call('POST', '/tenants', { slug: 'mine' }), 403);
  ok(await acmeAdmin.call('PATCH', '/tenants/acme', { status: 'suspended' }), 403);
  ok(await acmeAdmin.call('DELETE', '/tenants/acme', { confirm: 'acme' }), 403);
  ok(await acmeAdmin.call('POST', '/users', { username: 'sneaky', role: 'superadmin' }), 403);
  ok(await acmeAdmin.call('POST', '/users', { username: 'sneaky', tenant: 'globex' }), 404);
  const users = ok(await root.call('GET', '/users')).users;
  ok(await acmeAdmin.call('DELETE', `/users/${users.find((u) => u.username === 'root').id}`), 404);
});

test('reports, search and listings are scoped to the tenant', async () => {
  for (const url of ['/overview', '/apps', '/tokens', '/search?q=', '/reports/usage', '/reports/activity',
    '/reports/tokens', '/reports/security', '/audit']) {
    const separator = url.includes('?') ? '&' : '?';
    const res = await globexAdmin.call('GET', `${url}${separator}tenant=acme`);
    ok(res);
    assert.ok(!res.text.includes('acme'), `${url} leaked another tenant: ${res.text.slice(0, 200)}`);
    assert.ok(!res.text.includes('PLAINTEXT-MARKER'), `${url} exposed a value`);
    ok(await root.call('GET', url));
  }
  ok(await globexAdmin.call('GET', '/system'), 403);
  assert.equal(ok(await root.call('GET', '/system')).superadminTenantWrite, false);
});

test('report figures and filters', async () => {
  const usage = ok(await acmeAdmin.call('GET', '/reports/usage'));
  assert.equal(usage.tenants.length, 1);
  assert.deepEqual([usage.tenants[0].apps, usage.tenants[0].modules, usage.tenants[0].secrets], [1, 2, 1]);
  const found = ok(await acmeAdmin.call('GET', '/search?q=gateway')).results;
  assert.deepEqual(found.map((r) => [r.key, r.secret]), [['gateway.secret', true]]);
  // Wildcard characters are matched literally.
  assert.equal(ok(await acmeAdmin.call('GET', '/search?q=%25')).results.length, 0);
  const writes = ok(await acmeAdmin.call('GET', '/audit?action=config.&actor=acme-admin')).entries;
  assert.ok(writes.length > 0 && writes.every((e) => e.action.startsWith('config.') && e.actor === 'acme-admin'));
  assert.equal(ok(await acmeAdmin.call('GET', '/audit?to=2000-01-01')).entries.length, 0);
  const activity = ok(await acmeAdmin.call('GET', '/reports/activity?days=7'));
  assert.equal(activity.series.length, 7);
  assert.ok(activity.series.at(-1).changes > 0);
});

test('superadmin cannot change tenant data unless enabled', async () => {
  const base = '/tenants/acme/apps';
  assert.equal(ok(await root.call('GET', '/auth/me')).user.permissions.tenantWrite, false);
  for (const [method, url, body] of [
    ['POST', base, { slug: 'nope' }],
    ['DELETE', `${base}/shop`, { confirm: 'shop' }],
    ['POST', `${base}/shop/modules`, { slug: 'nope' }],
    ['DELETE', `${base}/shop/modules/mail`, { confirm: 'mail' }],
    ['PUT', `${base}/shop/modules/billing/configs/currency`, { value: 'X' }],
    ['DELETE', `${base}/shop/modules/billing/configs/currency`],
    ['POST', `${base}/shop/import`, { modules: {} }],
    ['POST', `${base}/shop/tokens`, { name: 'nope' }],
    // Express matches paths case-insensitively; the guard must not be bypassed.
    ['PUT', '/tenants/acme/APPS/shop/modules/billing/configs/currency', { value: 'X' }],
  ]) ok(await root.call(method, url, body), 403);
  ok(await root.call('GET', `${base}/shop/modules/billing/configs`));
  const token = ok(await acmeAdmin.call('POST', `${base}/shop/tokens`, { name: 'leaked' }), 201);
  ok(await root.call('DELETE', `${base}/shop/tokens/${token.id}`));
});

test('a module can be read and saved as one JSON document', async () => {
  const mod = '/tenants/acme/apps/shop/modules';
  ok(await acmeAdmin.call('POST', mod, { slug: 'json' }), 201);
  const url = `${mod}/json/document`;
  const empty = ok(await acmeAdmin.call('GET', url));
  const first = {
    revision: empty.revision, values: { a: 1, b: { c: [true] }, pw: 'DOC-SECRET', 'to-delete': 'x' }, secrets: ['pw'],
  };
  const preview = ok(await acmeAdmin.call('PUT', url, { ...first, dryRun: true }));
  assert.equal(preview.added.length, 4);
  assert.deepEqual(ok(await acmeAdmin.call('GET', url)).values, {}, 'preview must not write');
  ok(await acmeAdmin.call('PUT', url, first));
  ok(await acmeAdmin.call('PUT', url, first), 409); // stale revision

  const masked = ok(await acmeAdmin.call('GET', url));
  assert.equal(masked.values.pw, masked.placeholder);
  const edited = { ...masked.values, a: 2 };
  delete edited['to-delete'];
  const result = ok(await acmeAdmin.call('PUT', url, { revision: masked.revision, values: edited, secrets: ['pw'] }));
  assert.deepEqual([result.added, result.updated, result.deleted], [[], ['a'], ['to-delete']]);
  const revealed = ok(await acmeAdmin.call('GET', `${url}?reveal=true`));
  assert.equal(revealed.values.pw, 'DOC-SECRET');

  // Nothing is applied when any part is invalid, and masks cannot unmask secrets.
  const bad = (values, secrets) => acmeAdmin.call('PUT', url, { revision: revealed.revision, values, secrets });
  ok(await bad({ a: 3, 'bad key!': 1 }, []), 400);
  ok(await bad(masked.values, []), 400);
  ok(await bad({ fresh: masked.placeholder }, ['fresh']), 400);
  ok(await bad([1], []), 400);
  assert.deepEqual(ok(await acmeAdmin.call('GET', `${url}?reveal=true`)), revealed);

  // Large modules fit; other tenants and read-only superadmins cannot write.
  ok(await bad({ ...revealed.values, big1: 'x'.repeat(60_000), big2: 'x'.repeat(60_000) }, ['pw']));
  ok(await globexAdmin.call('GET', url), 404);
  ok(await root.call('PUT', url, first), 403);
  ok(await root.call('GET', url));
  ok(await acmeAdmin.call('DELETE', `${mod}/json`, { confirm: 'json' }));
});

test('CSRF token is required for changes', async () => {
  const res = await h.request(server, 'POST', '/api/admin/tenants/acme/apps', {
    body: { slug: 'csrf' }, headers: { cookie: acmeAdmin.cookie },
  });
  ok(res, 403);
});

test('secrets are masked in listings and revealing them is audited', async () => {
  const listing = await acmeAdmin.call('GET', '/tenants/acme/apps/shop/modules/billing/configs');
  assert.ok(!listing.text.includes('PLAINTEXT-MARKER'));
  const one = ok(await acmeAdmin.call('GET', '/tenants/acme/apps/shop/modules/billing/configs/gateway.secret'));
  assert.equal(one.value, 'PLAINTEXT-MARKER-4242');
  const audit = ok(await acmeAdmin.call('GET', '/audit'));
  assert.ok(audit.entries.some((e) => e.action === 'config.reveal'));
});

test('nothing sensitive is stored or logged in plaintext', () => {
  const files = fs.readdirSync(box.env.DATA_DIR);
  const blob = Buffer.concat(files.map((f) => fs.readFileSync(path.join(box.env.DATA_DIR, f))));
  for (const secret of ['PLAINTEXT-MARKER-4242', 'a@acme.test', PASSWORD, readToken, readToken.slice('cfg_0123456789abcdef_'.length)]) {
    assert.ok(!blob.includes(secret), `found in database: ${secret}`);
    assert.ok(!server.logs().includes(secret), `found in logs: ${secret}`);
  }
  for (const f of files) assert.equal(fs.statSync(path.join(box.env.DATA_DIR, f)).mode & 0o077, 0, f);
});

test('a ciphertext moved to another row does not decrypt', async () => {
  const db = new Database(path.join(box.env.DATA_DIR, 'config.db'));
  const row = (key, value) => db.prepare(`SELECT module_id, key, value FROM configs
    WHERE key = ? AND size = ?`).get(key, JSON.stringify(value).length);
  const acme = row('currency', 'EUR');
  const secret = db.prepare("SELECT value FROM configs WHERE key = 'gateway.secret'").get();
  const update = db.prepare('UPDATE configs SET value = ? WHERE module_id = ? AND key = ?');
  update.run(secret.value, acme.module_id, acme.key);
  ok(await h.api(server, readToken)('GET', '/config/billing/currency'), 500);
  update.run(acme.value, acme.module_id, acme.key);
  db.close();
  ok(await h.api(server, readToken)('GET', '/config/billing/currency'));
});

test('export and import round-trip, including exports over 100 KB', async () => {
  const base = '/tenants/acme/apps/shop';
  for (let i = 0; i < 4; i += 1) {
    ok(await acmeAdmin.call('PUT', `${base}/modules/mail/configs/big${i}`, { value: 'x'.repeat(60_000) }));
  }
  const backup = ok(await acmeAdmin.call('GET', `${base}/export`));
  assert.ok(JSON.stringify(backup).length > 200_000);
  ok(await acmeAdmin.call('PUT', `${base}/modules/billing/configs/extra`, { value: 1 }));
  ok(await acmeAdmin.call('POST', `${base}/import`, { ...backup, mode: 'Replace' }), 400);
  ok(await acmeAdmin.call('POST', `${base}/import`, { ...backup, mode: 'replace' }));
  assert.deepEqual(ok(await acmeAdmin.call('GET', `${base}/export`)), backup);
});

test('a failed import changes nothing', async () => {
  const base = '/tenants/acme/apps/shop';
  const before = ok(await acmeAdmin.call('GET', `${base}/export`));
  ok(await acmeAdmin.call('POST', `${base}/import`, {
    mode: 'replace', modules: { billing: { fine: { value: 1 }, 'bad key!': { value: 2 } } },
  }), 400);
  assert.deepEqual(ok(await acmeAdmin.call('GET', `${base}/export`)), before);
});

test('size limits', async () => {
  const url = '/tenants/acme/apps/shop/modules/mail/configs/huge';
  ok(await acmeAdmin.call('PUT', url, { value: 'x'.repeat(70_000) }), 413);
  ok(await acmeAdmin.call('GET', url), 404);

  // The per-app total applies to imports too, and rolls the whole import back.
  const entries = Object.fromEntries(Array.from({ length: 90 }, (_, i) => [`q${i}`, { value: 'x'.repeat(60_000) }]));
  ok(await acmeAdmin.call('POST', '/tenants/acme/apps/shop/import', { modules: { mail: entries } }), 413);
  ok(await acmeAdmin.call('GET', '/tenants/acme/apps/shop/modules/mail/configs/q0'), 404);
});

test('revoked tokens and suspended tenants lose access', async () => {
  const base = '/tenants/acme/apps/shop/tokens';
  const temp = ok(await acmeAdmin.call('POST', base, { name: 'temp' }), 201);
  ok(await h.api(server, temp.token)('GET', '/config'));
  ok(await acmeAdmin.call('DELETE', `${base}/${temp.id}`));
  ok(await h.api(server, temp.token)('GET', '/config'), 401);

  ok(await root.call('PATCH', '/tenants/globex', { status: 'suspended' }));
  ok(await globexAdmin.call('GET', '/tenants'), 401);
  ok((await h.login(server, 'globex-admin', PASSWORD)).res, 401);
  ok(await root.call('PATCH', '/tenants/globex', { status: 'active' }));
});

test('deleting a module never widens a restricted token', async () => {
  const base = '/tenants/acme/apps/shop';
  ok(await acmeAdmin.call('POST', `${base}/modules`, { slug: 'temp' }), 201);
  const token = ok(await acmeAdmin.call('POST', `${base}/tokens`, { name: 't', modules: ['temp'] }), 201).token;
  ok(await acmeAdmin.call('DELETE', `${base}/modules/temp`, { confirm: 'temp' }));
  assert.deepEqual(ok(await h.api(server, token)('GET', '/config')).modules, {});
});

test('forced password change, lockout and disabling', async () => {
  const user = ok(await root.call('POST', '/users', { username: 'newbie', tenant: 'acme' }), 201);
  const first = await h.login(server, 'newbie', user.temporaryPassword);
  ok(await first.call('GET', '/tenants'), 403);
  ok(await first.call('POST', '/auth/password',
    { currentPassword: user.temporaryPassword, newPassword: 'short' }), 400);
  for (let i = 0; i < 5; i += 1) ok((await h.login(server, 'newbie', 'wrong-password-123')).res, 401);
  ok((await h.login(server, 'newbie', user.temporaryPassword)).res, 401);
  ok(await root.call('PATCH', `/users/${user.id}`, { unlock: true }));
  ok((await h.login(server, 'newbie', user.temporaryPassword)).res);
  ok(await root.call('PATCH', `/users/${user.id}`, { status: 'disabled' }));
  ok(await first.call('GET', '/auth/me'), 401);
});

test('two-factor authentication', async () => {
  const user = ok(await root.call('POST', '/users', { username: 'mfa-user', tenant: 'acme' }), 201);
  const session = await h.activate(server, 'mfa-user', user.temporaryPassword, PASSWORD);
  const { secret } = ok(await session.call('POST', '/auth/mfa/setup', { password: PASSWORD }));
  const step = totp.currentStep();
  ok(await session.call('POST', '/auth/mfa/enable', { code: totp.codeAt(secret, step - 1) }));
  const missing = await h.login(server, 'mfa-user', PASSWORD);
  assert.equal(ok(missing.res, 401).mfaRequired, true);
  ok((await h.login(server, 'mfa-user', PASSWORD, totp.codeAt(secret, step - 1))).res, 401);
  const code = totp.codeAt(secret, step);
  ok((await h.login(server, 'mfa-user', PASSWORD, code)).res);
  ok((await h.login(server, 'mfa-user', PASSWORD, code)).res, 401);
});

test('logout ends the session', async () => {
  const session = await h.login(server, 'root', PASSWORD);
  ok(await session.call('POST', '/auth/logout'));
  ok(await session.call('GET', '/auth/me'), 401);
});

test('repeated failed sign-ins from one address are rate limited', async () => {
  let status;
  for (let i = 0; i < 25 && status !== 429; i += 1) {
    status = (await h.login(server, `nobody${i}`, 'wrong-password-123')).res.status;
  }
  assert.equal(status, 429);
});

test('SUPERADMIN_TENANT_WRITE=true lets a superadmin act for a tenant', async () => {
  await server.stop();
  server = await h.startServer(box, { SUPERADMIN_TENANT_WRITE: 'true' });
  // The rate-limit test above only affects the previous process.
  const admin = await h.login(server, 'root', PASSWORD);
  assert.equal(admin.res.body.user.permissions.tenantWrite, true);
  const base = '/tenants/acme/apps';
  ok(await admin.call('POST', base, { slug: 'by-root' }), 201);
  ok(await admin.call('POST', `${base}/by-root/modules`, { slug: 'main' }), 201);
  ok(await admin.call('PUT', `${base}/by-root/modules/main/configs/k`, { value: 1 }));
  ok(await admin.call('POST', `${base}/by-root/tokens`, { name: 'for-acme' }), 201);
  const entries = ok(await admin.call('GET', '/audit?actor=root&action=config.&tenant=acme')).entries;
  assert.match(entries[0].target, /on behalf of tenant/);
  ok(await admin.call('DELETE', `${base}/by-root`, { confirm: 'by-root' }));
  await assert.rejects(h.startServer(box, { SUPERADMIN_TENANT_WRITE: 'yes' }), /must be "true" or "false"/);
});

test('data survives restart, backup works, wrong key is refused, rotation keeps tokens', async () => {
  const out = h.manage(box, ['backup', path.join(box.dir, 'backups')]);
  assert.match(out, /Backup written/);
  await server.stop();

  await assert.rejects(h.startServer(box, { CONFIG_MASTER_KEY: 'x'.repeat(40) }), /does not match/);
  await assert.rejects(h.startServer(box, { CONFIG_MASTER_KEY: 'short' }), /at least 32/);

  const next = 'rotated-master-key-abcdefghijklmnopqrstuvwxyz';
  h.manage(box, ['rotate-master-key'], { NEW_CONFIG_MASTER_KEY: next });
  await assert.rejects(h.startServer(box), /does not match/);
  server = await h.startServer(box, { CONFIG_MASTER_KEY: next });
  assert.equal(ok(await h.api(server, readToken)('GET', '/config/billing/currency')).value, 'EUR');
});

test('proxy mode refuses requests that did not arrive over HTTPS', async () => {
  const other = h.sandbox();
  const proxied = await h.startServer(other, { TLS_MODE: 'proxy' });
  try {
    ok(await h.request(proxied, 'GET', '/api/v1/config'), 403);
    ok(await h.request(proxied, 'GET', '/api/v1/config', { headers: { 'x-forwarded-proto': 'https' } }), 401);
  } finally {
    await proxied.stop();
    fs.rmSync(other.dir, { recursive: true, force: true });
  }
  await assert.rejects(h.startServer(other, { TLS_MODE: 'proxy', HOST: '0.0.0.0' }), /loopback/);
});
