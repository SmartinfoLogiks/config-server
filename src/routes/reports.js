'use strict';

// Read-only views across apps and tenants: dashboard, search, reports and the
// audit log. Mounted behind the session check. Tenant admins are always limited
// to their own tenant; superadmins see everything or filter with ?tenant=.
const fs = require('fs');
const express = require('express');
const { check } = require('../util');
const { handle } = require('../security');
const { LIMITS } = require('../store');
const { version } = require('../../package.json');

const DAY = 86_400_000;
const EXPIRY_WARNING_DAYS = 30;
const UNUSED_DAYS = 90;

function createReportRouter({ ctx, config }) {
  const { db } = ctx;
  const router = express.Router();
  const startedAt = Date.now();
  const isSuper = (req) => req.user.role === 'superadmin';
  const text = (v) => (typeof v === 'string' ? v : '');

  // The tenant id every query is restricted to, or null for "all tenants".
  function scope(req) {
    if (!isSuper(req)) return req.user.tenant_id;
    const slug = text(req.query.tenant);
    if (!slug) return null;
    const row = db.prepare('SELECT id FROM tenants WHERE slug = ?').get(slug);
    check(row, 'Tenant not found', 404);
    return row.id;
  }

  const inScope = (column) => `(@tid IS NULL OR ${column} = @tid)`;
  const JOINS = 'JOIN apps ON apps.id = modules.app_id JOIN tenants ON tenants.id = apps.tenant_id';

  function appRows(tid) {
    return db.prepare(`SELECT tenants.slug AS tenant, apps.slug AS app, apps.name,
        COUNT(DISTINCT modules.id) AS modules, COUNT(configs.key) AS keys,
        COALESCE(SUM(configs.is_secret), 0) AS secrets, COALESCE(SUM(configs.size), 0) AS bytes,
        MAX(configs.updated_at) AS lastChange,
        (SELECT COUNT(*) FROM api_tokens t WHERE t.app_id = apps.id AND t.revoked_at IS NULL
          AND t.expires_at > @now) AS activeTokens
      FROM apps JOIN tenants ON tenants.id = apps.tenant_id
      LEFT JOIN modules ON modules.app_id = apps.id
      LEFT JOIN configs ON configs.module_id = modules.id
      WHERE ${inScope('apps.tenant_id')} GROUP BY apps.id ORDER BY tenants.slug, apps.slug`)
      .all({ tid, now: Date.now() });
  }

  function tokenRows(tid) {
    const t = Date.now();
    const moduleNames = db.prepare(`SELECT slug FROM token_modules JOIN modules ON modules.id = module_id
      WHERE token_id = ? ORDER BY slug`);
    return db.prepare(`SELECT api_tokens.*, apps.slug AS app, tenants.slug AS tenant, tenants.status AS tenant_status
      FROM api_tokens JOIN apps ON apps.id = api_tokens.app_id JOIN tenants ON tenants.id = apps.tenant_id
      WHERE ${inScope('apps.tenant_id')} ORDER BY api_tokens.created_at DESC`).all({ tid }).map((r) => {
      let status = 'active';
      if (r.revoked_at) status = 'revoked';
      else if (r.expires_at <= t) status = 'expired';
      else if (r.tenant_status !== 'active') status = 'suspended';
      const warnings = [];
      if (status === 'active') {
        if (r.expires_at - t < EXPIRY_WARNING_DAYS * DAY) warnings.push('expires soon');
        if (!r.last_used_at && t - Date.parse(r.created_at) > 7 * DAY) warnings.push('never used');
        if (r.last_used_at && t - Date.parse(r.last_used_at) > UNUSED_DAYS * DAY) warnings.push('unused 90+ days');
        if (r.scope === 'write' && r.all_modules) warnings.push('write access to all modules');
      }
      return {
        id: r.id,
        tenant: r.tenant,
        app: r.app,
        name: r.name,
        scope: r.scope,
        modules: r.all_modules ? null : moduleNames.all(r.id).map((m) => m.slug),
        status,
        warnings,
        expiresAt: new Date(r.expires_at).toISOString(),
        lastUsedAt: r.last_used_at,
        createdAt: r.created_at,
        createdBy: r.created_by,
      };
    });
  }

  function userRows(tid) {
    const t = Date.now();
    return db.prepare(`SELECT users.*, tenants.slug AS tenant FROM users
      LEFT JOIN tenants ON tenants.id = tenant_id WHERE ${inScope('tenant_id')} ORDER BY username`)
      .all({ tid }).map((u) => {
        const findings = [];
        if (u.status === 'active') {
          if (!u.mfa_secret) findings.push('no two-factor');
          if (u.locked_until > t) findings.push('locked');
          if (u.must_change_password) findings.push('one-time password pending');
          if (u.last_login_at && t - Date.parse(u.last_login_at) > UNUSED_DAYS * DAY) findings.push('inactive 90+ days');
        }
        return {
          username: u.username,
          role: u.role,
          tenant: u.tenant,
          status: u.status,
          mfaEnabled: Boolean(u.mfa_secret),
          lastLoginAt: u.last_login_at,
          findings,
        };
      });
  }

  // Event counts per UTC day, with empty days filled in.
  function daily(tid, days) {
    const first = new Date(Date.now() - (days - 1) * DAY).toISOString().slice(0, 10);
    const rows = db.prepare(`SELECT substr(ts, 1, 10) AS day, COUNT(*) AS events,
        SUM(action GLOB 'config.write' OR action GLOB 'config.delete' OR action = 'app.import') AS changes,
        SUM(action IN ('auth.failed', 'auth.locked')) AS failures
      FROM audit_log WHERE ${inScope('tenant_id')} AND ts >= @first GROUP BY day`).all({ tid, first });
    const byDay = new Map(rows.map((r) => [r.day, r]));
    return Array.from({ length: days }, (_, i) => {
      const day = new Date(Date.parse(first) + i * DAY).toISOString().slice(0, 10);
      const r = byDay.get(day);
      return {
        day, events: r?.events ?? 0, changes: r?.changes ?? 0, failures: r?.failures ?? 0,
      };
    });
  }

  const auditEntries = (rows) => rows.map(({ id, ts, actor, tenant, action, target, ip }) => ({
    id, ts, actor, tenant, action, target, ip,
  }));

  const recentChanges = (tid, limit) => auditEntries(db.prepare(`SELECT audit_log.*, tenants.slug AS tenant
    FROM audit_log LEFT JOIN tenants ON tenants.id = tenant_id
    WHERE ${inScope('tenant_id')} AND action NOT LIKE 'auth.%' ORDER BY audit_log.id DESC LIMIT @limit`)
    .all({ tid, limit }));

  router.get('/overview', handle((req, res) => {
    const tid = scope(req);
    const apps = appRows(tid);
    const tokens = tokenRows(tid);
    const users = userRows(tid);
    const activity = daily(tid, 14);
    const count = (sql) => db.prepare(sql).get({ tid }).n;
    const sum = (field) => apps.reduce((n, a) => n + a[field], 0);
    res.json({
      counts: {
        tenants: count(`SELECT COUNT(*) AS n FROM tenants WHERE ${inScope('id')}`),
        apps: apps.length,
        modules: sum('modules'),
        keys: sum('keys'),
        secrets: sum('secrets'),
        activeTokens: tokens.filter((t) => t.status === 'active').length,
        users: users.length,
      },
      attention: {
        expiringTokens: tokens.filter((t) => t.warnings.includes('expires soon')).length,
        usersWithoutMfa: users.filter((u) => u.findings.includes('no two-factor')).length,
        lockedUsers: users.filter((u) => u.findings.includes('locked')).length,
        failedSignIns: activity.slice(-7).reduce((n, d) => n + d.failures, 0),
      },
      activity,
      recent: recentChanges(tid, 8),
    });
  }));

  router.get('/apps', handle((req, res) => res.json({ apps: appRows(scope(req)) })));
  router.get('/tokens', handle((req, res) => res.json({ tokens: tokenRows(scope(req)) })));

  // Searches key names only: values are encrypted and are not searchable.
  router.get('/search', handle((req, res) => {
    const tid = scope(req);
    const q = text(req.query.q).trim().slice(0, 128);
    const like = `%${q.replace(/[\\%_]/g, '\\$&')}%`;
    const rows = db.prepare(`SELECT tenants.slug AS tenant, apps.slug AS app, modules.slug AS module,
        configs.key, configs.is_secret, configs.version, configs.updated_at AS updatedAt,
        configs.updated_by AS updatedBy
      FROM configs JOIN modules ON modules.id = configs.module_id ${JOINS}
      WHERE ${inScope('apps.tenant_id')} AND (configs.key LIKE @like ESCAPE '\\'
        OR modules.slug LIKE @like ESCAPE '\\' OR apps.slug LIKE @like ESCAPE '\\')
      ORDER BY tenants.slug, apps.slug, modules.slug, configs.key LIMIT 501`).all({ tid, like });
    res.json({
      truncated: rows.length > 500,
      results: rows.slice(0, 500).map(({ is_secret: secret, ...r }) => ({ ...r, secret: secret === 1 })),
    });
  }));

  // ---- reports ----
  router.get('/reports/usage', handle((req, res) => {
    const tid = scope(req);
    const apps = appRows(tid);
    const tenants = db.prepare(`SELECT slug, name, status,
        (SELECT COUNT(*) FROM users WHERE tenant_id = tenants.id) AS users
      FROM tenants WHERE ${inScope('id')} ORDER BY slug`).all({ tid }).map((t) => {
      const own = apps.filter((a) => a.tenant === t.slug);
      const sum = (field) => own.reduce((n, a) => n + a[field], 0);
      return {
        tenant: t.slug,
        name: t.name,
        status: t.status,
        users: t.users,
        apps: own.length,
        modules: sum('modules'),
        keys: sum('keys'),
        secrets: sum('secrets'),
        bytes: sum('bytes'),
        activeTokens: sum('activeTokens'),
        lastChange: own.map((a) => a.lastChange).filter(Boolean).sort().at(-1) ?? null,
      };
    });
    res.json({ tenants, apps, limits: { appBytes: LIMITS.appBytes, appKeys: LIMITS.appKeys } });
  }));

  router.get('/reports/activity', handle((req, res) => {
    const tid = scope(req);
    const days = [7, 30, 90].includes(Number(req.query.days)) ? Number(req.query.days) : 30;
    const series = daily(tid, days);
    const group = (column) => db.prepare(`SELECT ${column} AS name, COUNT(*) AS count FROM audit_log
      WHERE ${inScope('tenant_id')} AND ts >= @first GROUP BY ${column} ORDER BY count DESC, name LIMIT 10`)
      .all({ tid, first: series[0].day });
    res.json({ days, series, byAction: group('action'), byActor: group('actor') });
  }));

  router.get('/reports/tokens', handle((req, res) => res.json({ tokens: tokenRows(scope(req)) })));
  router.get('/reports/security', handle((req, res) => {
    const tid = scope(req);
    res.json({ users: userRows(tid), series: daily(tid, 30) });
  }));

  // ---- audit log ----
  router.get('/audit', handle((req, res) => {
    const tid = scope(req);
    const limit = Math.min(Math.max(Number.parseInt(req.query.limit, 10) || 100, 1), 500);
    const day = (v) => (/^\d{4}-\d{2}-\d{2}$/.test(text(v)) ? v : null);
    const rows = db.prepare(`SELECT audit_log.*, tenants.slug AS tenant FROM audit_log
      LEFT JOIN tenants ON tenants.id = tenant_id
      WHERE ${inScope('tenant_id')} AND audit_log.id < @before
        AND (@actor = '' OR actor = @actor)
        AND (@action = '' OR substr(action, 1, length(@action)) = @action)
        AND (@from IS NULL OR ts >= @from)
        AND (@to IS NULL OR substr(ts, 1, 10) <= @to)
      ORDER BY audit_log.id DESC LIMIT @limit`).all({
      tid,
      limit,
      before: Number.parseInt(req.query.before, 10) || Number.MAX_SAFE_INTEGER,
      actor: text(req.query.actor).trim(),
      action: text(req.query.action).trim(),
      from: day(req.query.from),
      to: day(req.query.to),
    });
    res.json({ entries: auditEntries(rows) });
  }));

  router.get('/system', handle((req, res) => {
    check(isSuper(req), 'Superadmin access required', 403);
    const size = (f) => { try { return fs.statSync(f).size; } catch { return 0; } };
    res.json({
      version,
      node: process.version,
      uptimeSeconds: Math.floor((Date.now() - startedAt) / 1000),
      databaseBytes: size(ctx.file) + size(`${ctx.file}-wal`),
      tlsMode: config.tlsMode,
      superadminTenantWrite: config.superadminTenantWrite,
      allowHttp: config.allowHttp,
      limits: {
        valueBytes: LIMITS.valueBytes,
        appBytes: LIMITS.appBytes,
        appKeys: LIMITS.appKeys,
        appModules: LIMITS.appModules,
      },
    });
  }));

  return router;
}

module.exports = { createReportRouter };
