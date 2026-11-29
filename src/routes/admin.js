'use strict';

// Management API behind the web UI. Every route needs a session; tenant admins
// are confined to their own tenant.
const express = require('express');
const c = require('../crypto');
const { check, isPlainObject, validSlug, validName, now } = require('../util');
const { handle } = require('../security');
const { LIMITS } = require('../store');
const { createUser, resetPassword } = require('../users');
const { createReportRouter } = require('./reports');
const { createUpdateRouter } = require('./update');

const MAX_TOKEN_DAYS = 730;
const LARGE_BODY_PATH = /^\/tenants\/[^/]+\/apps\/[^/]+\/(import|modules\/[^/]+\/document)\/?$/i;

function createAdminRouter({
  ctx, store, audit, auth, config, updater,
}) {
  const { db } = ctx;
  const router = express.Router();

  router.use('/auth', auth.router);
  router.use(auth.requireSession);
  router.use(handle((req, res, next) => {
    check(!req.user.must_change_password, 'Password change required', 403);
    next();
  }));
  const smallJson = express.json({ limit: '100kb' });
  const largeJson = express.json({ limit: LIMITS.importBody });
  router.use((req, res, next) => (LARGE_BODY_PATH.test(req.path) ? largeJson : smallJson)(req, res, next));

  const isSuper = (req) => req.user.role === 'superadmin';
  const superOnly = (req, res, next) => (isSuper(req)
    ? next() : res.status(403).json({ error: 'Superadmin access required' }));

  // Entries made under a tenant path are filed under that tenant, and changes a
  // superadmin makes to a tenant's data are marked as such.
  const record = (req, action, target = '') => {
    const onBehalf = isSuper(req) && /^(app|module|config|token)\.(create|update|write|delete|import|revoke|rotate_key)$/.test(action);
    audit(req, action, {
      target: onBehalf ? `${target} [on behalf of tenant]` : target,
      tenantId: req.tenant?.id ?? req.user.tenant_id,
    });
  };

  // ---- tenants ----
  const tenantView = (t) => ({ slug: t.slug, name: t.name, status: t.status, createdAt: t.created_at });

  router.get('/tenants', (req, res) => {
    const rows = isSuper(req)
      ? db.prepare('SELECT * FROM tenants ORDER BY slug').all()
      : db.prepare('SELECT * FROM tenants WHERE id = ?').all(req.user.tenant_id);
    res.json({ tenants: rows.map(tenantView) });
  });

  router.post('/tenants', superOnly, handle((req, res) => {
    const slug = validSlug(req.body?.slug, 'tenant slug');
    const name = validName(req.body?.name, slug);
    db.transaction(() => {
      const info = db.prepare('INSERT INTO tenants (slug, name, created_at) VALUES (?, ?, ?)').run(slug, name, now());
      ctx.createTenantKey(info.lastInsertRowid);
      audit(req, 'tenant.create', { tenantId: Number(info.lastInsertRowid), target: slug });
    }).immediate();
    res.status(201).json(tenantView(db.prepare('SELECT * FROM tenants WHERE slug = ?').get(slug)));
  }));

  // ---- users ----
  const userView = (u) => ({
    id: u.id,
    username: u.username,
    role: u.role,
    tenant: u.tenant_slug,
    status: u.status,
    mfaEnabled: Boolean(u.mfa_secret),
    locked: u.locked_until > Date.now(),
    lastLoginAt: u.last_login_at,
  });

  router.get('/users', (req, res) => {
    const rows = db.prepare(`SELECT users.*, tenants.slug AS tenant_slug FROM users
      LEFT JOIN tenants ON tenants.id = tenant_id
      WHERE @tid IS NULL OR tenant_id = @tid ORDER BY username`)
      .all({ tid: isSuper(req) ? null : req.user.tenant_id });
    res.json({ users: rows.map(userView) });
  });

  router.post('/users', handle(async (req, res) => {
    const { username, role = 'tenantadmin', tenant } = req.body || {};
    let tenantId = null;
    if (!isSuper(req)) {
      check(role === 'tenantadmin', 'You can only create tenant admins', 403);
      check(tenant === undefined || tenant === req.user.tenant_slug, 'Tenant not found', 404);
      tenantId = req.user.tenant_id;
    } else if (role === 'tenantadmin') {
      const row = db.prepare('SELECT id FROM tenants WHERE slug = ?').get(String(tenant ?? ''));
      check(row, 'Choose an existing tenant');
      tenantId = row.id;
    }
    const created = await createUser(db, { username, role, tenantId });
    audit(req, 'user.create', { tenantId, target: `${created.username} (${role})` });
    res.status(201).json(created);
  }));

  function targetUser(req) {
    const user = db.prepare('SELECT * FROM users WHERE id = ?').get(Number(req.params.userId) || 0);
    check(user && (isSuper(req) || user.tenant_id === req.user.tenant_id), 'User not found', 404);
    check(user.id !== req.user.id, 'Use the My account page to change your own account', 400);
    return user;
  }

  function keepOneSuperadmin(user) {
    if (user.role !== 'superadmin' || user.status !== 'active') return;
    const { n } = db.prepare("SELECT COUNT(*) AS n FROM users WHERE role = 'superadmin' AND status = 'active'").get();
    check(n > 1, 'At least one active superadmin is required');
  }

  router.patch('/users/:userId', handle(async (req, res) => {
    const user = targetUser(req);
    const { status, resetPassword: reset, resetMfa, unlock } = req.body || {};
    check(status === undefined || status === 'active' || status === 'disabled',
      '"status" must be "active" or "disabled"');
    const out = { id: user.id };
    if (reset === true) out.temporaryPassword = await resetPassword(db, user.id);
    db.transaction(() => {
      if (status !== undefined) {
        if (status === 'disabled') keepOneSuperadmin(user);
        db.prepare('UPDATE users SET status = ? WHERE id = ?').run(status, user.id);
      }
      if (resetMfa === true) {
        db.prepare('UPDATE users SET mfa_secret = NULL, mfa_pending = NULL WHERE id = ?').run(user.id);
      }
      if (unlock === true) {
        db.prepare('UPDATE users SET failed_count = 0, locked_until = 0 WHERE id = ?').run(user.id);
      }
      if (status === 'disabled' || resetMfa === true) {
        db.prepare('DELETE FROM sessions WHERE user_id = ?').run(user.id);
      }
      const changes = [status && `status=${status}`, reset === true && 'password reset',
        resetMfa === true && 'mfa reset', unlock === true && 'unlocked'].filter(Boolean).join(', ');
      audit(req, 'user.update', { tenantId: user.tenant_id, target: `${user.username}: ${changes}` });
    })();
    res.json(out);
  }));

  router.delete('/users/:userId', handle((req, res) => {
    const user = targetUser(req);
    db.transaction(() => {
      keepOneSuperadmin(user);
      db.prepare('DELETE FROM users WHERE id = ?').run(user.id);
      audit(req, 'user.delete', { tenantId: user.tenant_id, target: user.username });
    })();
    res.json({ deleted: user.username });
  }));

  // ---- tenant > app > module ----
  // Each level is looked up inside its parent, which enforces tenant isolation.
  const nested = () => express.Router({ mergeParams: true });
  const tenantRouter = nested();
  const appRouter = nested();
  const moduleRouter = nested();

  router.use('/tenants/:tenantSlug', handle((req, res, next) => {
    const tenant = db.prepare('SELECT * FROM tenants WHERE slug = ?').get(req.params.tenantSlug);
    // Other tenants are indistinguishable from missing ones.
    check(tenant && (isSuper(req) || tenant.id === req.user.tenant_id), 'Tenant not found', 404);
    req.tenant = tenant;
    next();
  }), tenantRouter);

  // Superadmin writes to tenant data are opt-in. Revoking a token stays
  // available so a leaked credential can always be shut off.
  tenantRouter.use('/apps', handle((req, res, next) => {
    const readOnly = req.method === 'GET' || req.method === 'HEAD';
    const revoke = req.method === 'DELETE' && /^\/[^/]+\/tokens\/[^/]+\/?$/.test(req.path);
    check(!isSuper(req) || config.superadminTenantWrite || readOnly || revoke,
      'Superadmin changes to tenant data are turned off (SUPERADMIN_TENANT_WRITE=false)', 403);
    next();
  }));

  tenantRouter.use('/apps/:appSlug', handle((req, res, next) => {
    req.appRow = db.prepare('SELECT * FROM apps WHERE tenant_id = ? AND slug = ?')
      .get(req.tenant.id, req.params.appSlug);
    check(req.appRow, 'App not found', 404);
    next();
  }), appRouter);

  appRouter.use('/modules/:moduleSlug', handle((req, res, next) => {
    req.moduleRow = db.prepare('SELECT * FROM modules WHERE app_id = ? AND slug = ?')
      .get(req.appRow.id, req.params.moduleSlug);
    check(req.moduleRow, 'Module not found', 404);
    next();
  }), moduleRouter);

  // ---- tenant ----
  tenantRouter.patch('/', superOnly, handle((req, res) => {
    const name = validName(req.body?.name, req.tenant.name);
    const status = req.body?.status ?? req.tenant.status;
    check(status === 'active' || status === 'suspended', '"status" must be "active" or "suspended"');
    db.transaction(() => {
      db.prepare('UPDATE tenants SET name = ?, status = ? WHERE id = ?').run(name, status, req.tenant.id);
      if (status === 'suspended') {
        db.prepare('DELETE FROM sessions WHERE user_id IN (SELECT id FROM users WHERE tenant_id = ?)')
          .run(req.tenant.id);
      }
      record(req, 'tenant.update', `${req.tenant.slug} status=${status}`);
    })();
    res.json(tenantView({ ...req.tenant, name, status }));
  }));

  tenantRouter.delete('/', superOnly, handle((req, res) => {
    check(req.body?.confirm === req.tenant.slug, 'Send "confirm" with the tenant slug to delete it');
    db.transaction(() => {
      db.prepare('DELETE FROM tenants WHERE id = ?').run(req.tenant.id);
      record(req, 'tenant.delete', req.tenant.slug);
    })();
    res.json({ deleted: req.tenant.slug });
  }));

  // ---- apps ----
  const keyContext = (tenantId, appId) => `respkey:${tenantId}:${appId}`;
  const settingsView = (app) => ({
    slug: app.slug,
    name: app.name,
    allowHttp: Boolean(app.allow_http),
    encryptResponses: Boolean(app.encrypt_responses),
    hasResponseKey: Boolean(app.response_key),
    // Null while the plain HTTP listener is switched off.
    httpPort: config.allowHttp ? config.httpPort : null,
  });

  // The settings present in a request body, validated.
  function appSettings(body) {
    const out = {};
    for (const name of ['allowHttp', 'encryptResponses']) {
      if (body?.[name] === undefined) continue;
      check(typeof body[name] === 'boolean', `"${name}" must be true or false`);
      out[name] = body[name];
    }
    return out;
  }

  function newResponseKey(tenantId, appId) {
    const key = c.randomKey();
    db.prepare('UPDATE apps SET response_key = ? WHERE id = ?')
      .run(c.seal(ctx.tenantKey(tenantId), key, keyContext(tenantId, appId)), appId);
    return c.formatResponseKey(key);
  }

  // Call inside a transaction. The result carries "responseKey" when one was created.
  function saveSettings(req, appId, { allowHttp, encryptResponses }) {
    const find = db.prepare('SELECT * FROM apps WHERE id = ?');
    const flag = (value) => (value === undefined ? null : Number(value));
    db.prepare(`UPDATE apps SET allow_http = COALESCE(?, allow_http),
      encrypt_responses = COALESCE(?, encrypt_responses) WHERE id = ?`)
      .run(flag(allowHttp), flag(encryptResponses), appId);
    const app = find.get(appId);
    const responseKey = app.encrypt_responses && !app.response_key
      ? newResponseKey(req.tenant.id, appId) : undefined;
    return { ...settingsView(find.get(appId)), responseKey };
  }

  tenantRouter.get('/apps', (req, res) => {
    const rows = db.prepare(`SELECT apps.*, (SELECT COUNT(*) FROM modules WHERE app_id = apps.id) AS modules
      FROM apps WHERE tenant_id = ? ORDER BY slug`).all(req.tenant.id);
    res.json({
      apps: rows.map((a) => ({
        slug: a.slug,
        name: a.name,
        modules: a.modules,
        allowHttp: Boolean(a.allow_http),
        encryptResponses: Boolean(a.encrypt_responses),
        createdAt: a.created_at,
      })),
    });
  });

  tenantRouter.post('/apps', handle((req, res) => {
    const slug = validSlug(req.body?.slug, 'app slug');
    const name = validName(req.body?.name, slug);
    const settings = appSettings(req.body);
    const out = db.transaction(() => {
      const info = db.prepare('INSERT INTO apps (tenant_id, slug, name, created_at) VALUES (?, ?, ?, ?)')
        .run(req.tenant.id, slug, name, now());
      const result = saveSettings(req, Number(info.lastInsertRowid), settings);
      record(req, 'app.create', slug);
      return result;
    }).immediate();
    res.status(201).json(out);
  }));

  appRouter.delete('/', handle((req, res) => {
    check(req.body?.confirm === req.appRow.slug, 'Send "confirm" with the app slug to delete it');
    db.transaction(() => {
      db.prepare('DELETE FROM apps WHERE id = ?').run(req.appRow.id);
      record(req, 'app.delete', req.appRow.slug);
    })();
    res.json({ deleted: req.appRow.slug });
  }));

  // ---- application settings ----
  appRouter.get('/', (req, res) => res.json(settingsView(req.appRow)));

  appRouter.patch('/', handle((req, res) => {
    const settings = appSettings(req.body);
    check(Object.keys(settings).length > 0, 'Send "allowHttp" and/or "encryptResponses"');
    const out = db.transaction(() => {
      const result = saveSettings(req, req.appRow.id, settings);
      record(req, 'app.update', `${req.appRow.slug} allowHttp=${result.allowHttp} `
        + `encryptResponses=${result.encryptResponses}`);
      return result;
    }).immediate();
    res.json(out);
  }));

  appRouter.get('/response-key', handle((req, res) => {
    check(req.appRow.response_key, 'This application has no response key', 404);
    const key = c.open(ctx.tenantKey(req.tenant.id), req.appRow.response_key,
      keyContext(req.tenant.id, req.appRow.id));
    record(req, 'app.key_reveal', req.appRow.slug);
    res.json({ responseKey: c.formatResponseKey(key) });
  }));

  // Replaces the key at once: callers holding the old one can no longer decrypt.
  appRouter.post('/response-key', handle((req, res) => {
    const responseKey = db.transaction(() => {
      check(req.appRow.response_key, 'Turn on encrypted responses first', 404);
      const key = newResponseKey(req.tenant.id, req.appRow.id);
      record(req, 'app.rotate_key', req.appRow.slug);
      return key;
    }).immediate();
    res.json({ responseKey });
  }));

  // ---- backup / bulk load ----
  appRouter.get('/export', handle((req, res) => {
    const data = store.exportApp(req.tenant.id, req.appRow.id);
    record(req, 'app.export', req.appRow.slug);
    res.json(data);
  }));

  appRouter.post('/import', handle((req, res) => {
    const { modules, mode = 'merge' } = req.body || {};
    const result = db.transaction(() => {
      const out = store.importApp({
        tenantId: req.tenant.id, appId: req.appRow.id, modules, mode, actor: req.actor,
      });
      record(req, 'app.import', `${req.appRow.slug} mode=${mode} keys=${out.imported}`);
      return out;
    })();
    res.json(result);
  }));

  // ---- modules ----
  appRouter.get('/modules', (req, res) => {
    const rows = db.prepare(`SELECT modules.*, (SELECT COUNT(*) FROM configs WHERE module_id = modules.id) AS keys
      FROM modules WHERE app_id = ? ORDER BY slug`).all(req.appRow.id);
    res.json({ modules: rows.map((m) => ({ slug: m.slug, name: m.name, keys: m.keys, createdAt: m.created_at })) });
  });

  appRouter.post('/modules', handle((req, res) => {
    const mod = db.transaction(() => {
      const created = store.createModule(req.appRow.id, req.body?.slug,
        validName(req.body?.name, String(req.body?.slug ?? '')));
      record(req, 'module.create', `${req.appRow.slug}/${created.slug}`);
      return created;
    })();
    res.status(201).json({ slug: mod.slug, name: mod.name });
  }));

  moduleRouter.delete('/', handle((req, res) => {
    check(req.body?.confirm === req.moduleRow.slug, 'Send "confirm" with the module slug to delete it');
    db.transaction(() => {
      db.prepare('DELETE FROM modules WHERE id = ?').run(req.moduleRow.id);
      record(req, 'module.delete', `${req.appRow.slug}/${req.moduleRow.slug}`);
    })();
    res.json({ deleted: req.moduleRow.slug });
  }));

  // ---- config values ----
  const path = (req, key) => `${req.appRow.slug}/${req.moduleRow.slug}/${key}`;

  // Secret values are left out of listings; reading one is a separate, audited call.
  moduleRouter.get('/configs', handle((req, res) => {
    const configs = store.list(req.moduleRow.id).map((row) => ({
      ...store.describe(row),
      ...(row.is_secret ? {} : { value: store.decode(req.tenant.id, row) }),
    }));
    res.json({ configs });
  }));

  moduleRouter.get('/configs/:key', handle((req, res) => {
    const row = store.get(req.moduleRow.id, req.params.key);
    const value = store.decode(req.tenant.id, row);
    if (row.is_secret) record(req, 'config.reveal', path(req, row.key));
    res.json({ ...store.describe(row), value });
  }));

  moduleRouter.put('/configs/:key', handle((req, res) => {
    const { value, secret, expectedVersion } = req.body || {};
    const result = db.transaction(() => {
      const out = store.set({
        tenantId: req.tenant.id,
        appId: req.appRow.id,
        moduleId: req.moduleRow.id,
        key: req.params.key,
        value,
        secret,
        expectedVersion,
        actor: req.actor,
      });
      record(req, 'config.write', path(req, out.key));
      return out;
    })();
    res.json(result);
  }));

  moduleRouter.delete('/configs/:key', handle((req, res) => {
    db.transaction(() => {
      store.remove(req.moduleRow.id, req.params.key);
      record(req, 'config.delete', path(req, req.params.key));
    })();
    res.json({ deleted: req.params.key });
  }));

  // ---- whole module as JSON ----
  moduleRouter.get('/document', handle((req, res) => {
    const reveal = req.query.reveal === 'true';
    const doc = store.readDocument(req.tenant.id, req.moduleRow.id, reveal);
    if (reveal) for (const key of doc.secrets) record(req, 'config.reveal', path(req, key));
    res.json(doc);
  }));

  moduleRouter.put('/document', handle((req, res) => {
    const {
      revision, values, secrets, dryRun = false,
    } = req.body || {};
    check(typeof dryRun === 'boolean', '"dryRun" must be true or false');
    res.json(store.applyDocument({
      tenantId: req.tenant.id,
      appId: req.appRow.id,
      moduleId: req.moduleRow.id,
      values,
      secrets,
      expected: revision,
      dryRun,
      actor: req.actor,
      onChange: (action, key) => record(req, action, path(req, key)),
    }));
  }));

  // ---- API tokens ----
  const tokenView = (t) => ({
    id: t.id,
    name: t.name,
    scope: t.scope,
    modules: t.all_modules ? null : db.prepare(`SELECT slug FROM token_modules
      JOIN modules ON modules.id = module_id WHERE token_id = ? ORDER BY slug`).all(t.id).map((m) => m.slug),
    expiresAt: new Date(t.expires_at).toISOString(),
    revokedAt: t.revoked_at,
    lastUsedAt: t.last_used_at,
    createdAt: t.created_at,
    createdBy: t.created_by,
  });

  appRouter.get('/tokens', (req, res) => {
    const rows = db.prepare('SELECT * FROM api_tokens WHERE app_id = ? ORDER BY created_at DESC').all(req.appRow.id);
    res.json({ tokens: rows.map(tokenView) });
  });

  appRouter.post('/tokens', handle((req, res) => {
    const { scope = 'read', modules = null, expiresInDays = 365 } = req.body || {};
    const name = validName(req.body?.name);
    check(scope === 'read' || scope === 'write', '"scope" must be "read" or "write"');
    check(Number.isInteger(expiresInDays) && expiresInDays >= 1 && expiresInDays <= MAX_TOKEN_DAYS,
      `"expiresInDays" must be between 1 and ${MAX_TOKEN_DAYS}`);
    check(modules === null || (Array.isArray(modules) && modules.length > 0),
      '"modules" must be a non-empty list of module slugs, or null for all modules');
    const existing = new Map(store.modulesOf(req.appRow.id).map((m) => [m.slug, m.id]));
    const moduleIds = [...new Set(modules ?? [])].map((slug) => {
      check(existing.has(slug), `Module '${slug}' not found`);
      return existing.get(slug);
    });

    const id = require('crypto').randomBytes(8).toString('hex');
    const token = `cfg_${id}_${c.randomToken(32)}`;
    db.transaction(() => {
      db.prepare(`INSERT INTO api_tokens (id, app_id, name, secret_hash, scope, all_modules, expires_at,
        created_at, created_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`)
        .run(id, req.appRow.id, name, c.hmac(ctx.pepper, token), scope, modules === null ? 1 : 0,
          Date.now() + expiresInDays * 86_400_000, now(), req.actor);
      const link = db.prepare('INSERT INTO token_modules (token_id, module_id) VALUES (?, ?)');
      for (const moduleId of moduleIds) link.run(id, moduleId);
      record(req, 'token.create', `${req.appRow.slug} ${id} (${scope})`);
    })();
    // The only time the token is ever shown; only its keyed hash is stored.
    res.status(201).json({ ...tokenView(db.prepare('SELECT * FROM api_tokens WHERE id = ?').get(id)), token });
  }));

  appRouter.delete('/tokens/:tokenId', handle((req, res) => {
    db.transaction(() => {
      const result = db.prepare(`UPDATE api_tokens SET revoked_at = ?
        WHERE id = ? AND app_id = ? AND revoked_at IS NULL`).run(now(), req.params.tokenId, req.appRow.id);
      check(result.changes === 1, 'Active token not found', 404);
      record(req, 'token.revoke', `${req.appRow.slug} ${req.params.tokenId}`);
    })();
    res.json({ revoked: req.params.tokenId });
  }));

  router.use(createReportRouter({ ctx, config }));
  router.use(createUpdateRouter({
    updater, audit, auth, config,
  }));

  return router;
}

module.exports = { createAdminRouter };
