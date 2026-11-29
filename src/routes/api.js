'use strict';

// Machine API used by applications. Authenticated with scoped bearer tokens.
const express = require('express');
const c = require('../crypto');
const { HttpError, check, now } = require('../util');
const { rateLimiter, handle } = require('../security');

const TOKEN_RE = /^Bearer (cfg_([0-9a-f]{16})_[A-Za-z0-9_-]{43})$/;

function createApiRouter({ ctx, store, audit }) {
  const { db } = ctx;
  const router = express.Router();
  const failures = rateLimiter({ limit: 30, windowMs: 60_000 });
  const usageLimit = rateLimiter({ limit: 1200, windowMs: 60_000 });

  const findToken = db.prepare(`
    SELECT api_tokens.*, apps.slug AS app_slug, apps.allow_http, apps.encrypt_responses, apps.response_key,
      tenants.id AS tenant_id, tenants.slug AS tenant_slug
    FROM api_tokens
    JOIN apps ON apps.id = api_tokens.app_id
    JOIN tenants ON tenants.id = apps.tenant_id
    WHERE api_tokens.id = ? AND tenants.status = 'active'`);
  const touch = db.prepare('UPDATE api_tokens SET last_used_at = ? WHERE id = ?');

  // Authentication runs before any body parsing.
  router.use(handle((req, res, next) => {
    const match = TOKEN_RE.exec(req.get('authorization') || '');
    const token = match && findToken.get(match[2]);
    const valid = token
      && c.safeEqual(c.hmac(ctx.pepper, match[1]), token.secret_hash)
      && !token.revoked_at
      && token.expires_at > Date.now();
    if (!valid) {
      failures(req.ip, res);
      res.set('WWW-Authenticate', 'Bearer');
      throw new HttpError(401, 'Invalid, expired or missing API token');
    }
    usageLimit(token.id, res);
    req.token = token;
    req.actor = `token:${token.id}`;
    if (req.plainHttp) {
      check(token.allow_http, 'This application accepts HTTPS only. The token was sent unencrypted, '
        + 'so consider replacing it', 403);
      // The request itself is readable on the network, so nothing may be changed this way.
      check(!token.encrypt_responses || req.method === 'GET' || req.method === 'HEAD',
        'Applications with encrypted responses can only write over HTTPS', 403);
    }
    if (!token.last_used_at || Date.now() - Date.parse(token.last_used_at) > 60_000) {
      touch.run(now(), token.id);
    }
    next();
  }));

  router.use(express.json({ limit: '100kb' }));

  function allowedModules(token) {
    if (token.all_modules) return store.modulesOf(token.app_id);
    return db.prepare(`SELECT modules.* FROM modules JOIN token_modules ON token_modules.module_id = modules.id
      WHERE token_modules.token_id = ? ORDER BY slug`).all(token.id);
  }

  // Modules outside the token's grant look the same as missing ones.
  function moduleFor(req) {
    const mod = allowedModules(req.token).find((m) => m.slug === req.params.module);
    check(mod, `Module '${req.params.module}' not found`, 404);
    return mod;
  }

  // Every successful answer goes through here, so an application with encrypted
  // responses turned on never receives readable configuration.
  function send(req, res, body) {
    const { response_key: wrapped, tenant_id: tenantId, app_id: appId } = req.token;
    if (!req.token.encrypt_responses) return res.json(body);
    const nonce = req.get('x-config-nonce') || '';
    check(/^[A-Za-z0-9_-]{0,64}$/.test(nonce), 'X-Config-Nonce must be up to 64 characters of A-Z a-z 0-9 - _');
    const key = c.open(ctx.tenantKey(tenantId), wrapped, `respkey:${tenantId}:${appId}`);
    const text = JSON.stringify(body);
    // Ciphertext differs every time, so revalidation uses a keyed hash of the content.
    res.set('ETag', `"${c.hmac(ctx.pepper, `etag:${appId}:${text}`).toString('base64url')}"`);
    return res.json(c.encryptResponse(key, `config-response-v1\n${req.method}\n${req.path}\n${nonce}`, text));
  }

  function requireWrite(req) {
    check(req.token.scope === 'write', 'This token is read-only', 403);
  }

  router.get('/config', handle((req, res) => {
    const { tenant_id: tenantId, tenant_slug: tenant, app_slug: app } = req.token;
    const modules = db.transaction(() => Object.fromEntries(
      allowedModules(req.token).map((m) => [m.slug, store.values(tenantId, m.id)])))();
    send(req, res, { tenant, app, modules });
  }));

  router.get('/config/:module', handle((req, res) => {
    const mod = moduleFor(req);
    send(req, res, { module: mod.slug, values: store.values(req.token.tenant_id, mod.id) });
  }));

  router.get('/config/:module/:key', handle((req, res) => {
    const mod = moduleFor(req);
    const row = store.get(mod.id, req.params.key);
    send(req, res, {
      module: mod.slug, key: row.key, value: store.decode(req.token.tenant_id, row), version: row.version,
    });
  }));

  router.put('/config/:module/:key', handle((req, res) => {
    requireWrite(req);
    const mod = moduleFor(req);
    const { value, secret, expectedVersion } = req.body || {};
    const { tenant_id: tenantId, app_id: appId } = req.token;
    const saved = db.transaction(() => {
      const result = store.set({
        tenantId, appId, moduleId: mod.id, key: req.params.key, value, secret, expectedVersion, actor: req.actor,
      });
      audit(req, 'config.write', { tenantId, target: `${req.token.app_slug}/${mod.slug}/${result.key}` });
      return result;
    })();
    send(req, res, { module: mod.slug, key: saved.key, value, version: saved.version });
  }));

  router.delete('/config/:module/:key', handle((req, res) => {
    requireWrite(req);
    const mod = moduleFor(req);
    db.transaction(() => {
      store.remove(mod.id, req.params.key);
      audit(req, 'config.delete', {
        tenantId: req.token.tenant_id, target: `${req.token.app_slug}/${mod.slug}/${req.params.key}`,
      });
    })();
    send(req, res, { module: mod.slug, deleted: req.params.key });
  }));

  return router;
}

module.exports = { createApiRouter };
