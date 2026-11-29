'use strict';

const crypto = require('crypto');
const c = require('./crypto');
const { HttpError, check, isPlainObject, validSlug, validKey, now } = require('./util');

// Limits keep every app export small enough to be imported again.
const LIMITS = {
  valueBytes: 64 * 1024,
  appBytes: 5 * 1024 * 1024,
  appKeys: 5000,
  appModules: 200,
  importBody: '10mb',
};

function createStore(ctx) {
  const { db } = ctx;
  const aad = (tenantId, moduleId, key) => `config:${tenantId}:${moduleId}:${key}`;

  const getRow = db.prepare('SELECT * FROM configs WHERE module_id = ? AND key = ?');
  const listRows = db.prepare('SELECT * FROM configs WHERE module_id = ? ORDER BY key');
  const usage = db.prepare(`SELECT COUNT(*) AS keys, COALESCE(SUM(size), 0) AS bytes
    FROM configs JOIN modules ON modules.id = configs.module_id WHERE modules.app_id = ?`);

  function decode(tenantId, row) {
    const plain = c.open(ctx.tenantKey(tenantId), row.value, aad(tenantId, row.module_id, row.key));
    return JSON.parse(plain.toString('utf8'));
  }

  const describe = (row) => ({
    key: row.key,
    secret: row.is_secret === 1,
    version: row.version,
    updatedAt: row.updated_at,
    updatedBy: row.updated_by,
  });

  const list = (moduleId) => listRows.all(moduleId);

  function get(moduleId, key) {
    const row = getRow.get(moduleId, validKey(key));
    check(row, `Key '${key}' not found`, 404);
    return row;
  }

  function values(tenantId, moduleId) {
    return Object.fromEntries(list(moduleId).map((r) => [r.key, decode(tenantId, r)]));
  }

  function checkQuota(appId) {
    const u = usage.get(appId);
    check(u.keys <= LIMITS.appKeys, `App limit of ${LIMITS.appKeys} keys exceeded`, 413);
    check(u.bytes <= LIMITS.appBytes, `App storage limit of ${LIMITS.appBytes} bytes exceeded`, 413);
  }

  // Callers must run this inside a transaction and check the quota before it commits.
  function write({ tenantId, moduleId, key, value, secret, expectedVersion, actor }) {
    validKey(key);
    check(value !== undefined, 'Request body must include "value"');
    check(secret === undefined || typeof secret === 'boolean', '"secret" must be true or false');
    const json = Buffer.from(JSON.stringify(value), 'utf8');
    check(json.length <= LIMITS.valueBytes, `Value exceeds ${LIMITS.valueBytes} bytes`, 413);

    const existing = getRow.get(moduleId, key);
    if (expectedVersion !== undefined) {
      check(Number.isInteger(expectedVersion), '"expectedVersion" must be an integer');
      if ((existing?.version ?? 0) !== expectedVersion) {
        throw new HttpError(409, 'Version conflict: the key was changed by someone else',
          { currentVersion: existing?.version ?? 0 });
      }
    }
    const version = (existing?.version ?? 0) + 1;
    const isSecret = secret ?? existing?.is_secret === 1;
    db.prepare(`INSERT INTO configs (module_id, key, value, size, is_secret, version, updated_at, updated_by)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(module_id, key) DO UPDATE SET value = excluded.value, size = excluded.size,
        is_secret = excluded.is_secret, version = excluded.version,
        updated_at = excluded.updated_at, updated_by = excluded.updated_by`)
      .run(moduleId, key, c.seal(ctx.tenantKey(tenantId), json, aad(tenantId, moduleId, key)),
        json.length, isSecret ? 1 : 0, version, now(), actor);
    return { key, version, secret: Boolean(isSecret) };
  }

  const set = db.transaction((entry) => {
    const result = write(entry);
    checkQuota(entry.appId);
    return result;
  });

  function remove(moduleId, key) {
    const result = db.prepare('DELETE FROM configs WHERE module_id = ? AND key = ?').run(moduleId, validKey(key));
    check(result.changes === 1, `Key '${key}' not found`, 404);
  }

  const modulesOf = (appId) => db.prepare('SELECT * FROM modules WHERE app_id = ? ORDER BY slug').all(appId);

  function createModule(appId, slug, name) {
    const info = db.prepare('INSERT INTO modules (app_id, slug, name, created_at) VALUES (?, ?, ?, ?)')
      .run(appId, validSlug(slug, 'module slug'), name, now());
    check(modulesOf(appId).length <= LIMITS.appModules, `App limit of ${LIMITS.appModules} modules exceeded`, 413);
    return db.prepare('SELECT * FROM modules WHERE id = ?').get(info.lastInsertRowid);
  }

  const createModuleTx = db.transaction(createModule);

  function exportApp(tenantId, appId) {
    return db.transaction(() => ({
      format: 1,
      modules: Object.fromEntries(modulesOf(appId).map((m) => [m.slug, Object.fromEntries(
        list(m.id).map((r) => [r.key, { value: decode(tenantId, r), secret: r.is_secret === 1 }]),
      )])),
    }))();
  }

  // All-or-nothing: any invalid entry rolls back the whole import.
  const importApp = db.transaction(({ tenantId, appId, modules, mode, actor }) => {
    check(mode === 'merge' || mode === 'replace', '"mode" must be "merge" or "replace"');
    check(isPlainObject(modules), '"modules" must be an object');
    const bySlug = new Map(modulesOf(appId).map((m) => [m.slug, m]));
    if (mode === 'replace') {
      for (const m of bySlug.values()) db.prepare('DELETE FROM configs WHERE module_id = ?').run(m.id);
    }
    let imported = 0;
    for (const [slug, entries] of Object.entries(modules)) {
      check(isPlainObject(entries), `Module '${slug}' must be an object`);
      const mod = bySlug.get(slug) ?? createModule(appId, slug, slug);
      for (const [key, entry] of Object.entries(entries)) {
        check(isPlainObject(entry) && 'value' in entry, `Entry '${slug}.${key}' must look like {"value": ...}`);
        write({
          tenantId, moduleId: mod.id, key, value: entry.value, secret: entry.secret, actor,
        });
        imported += 1;
      }
    }
    checkQuota(appId);
    return { imported, mode };
  });

  // Stands in for a secret value in the JSON view; sending it back keeps the value.
  const KEEP_SECRET = '<secret: unchanged>';

  // Changes whenever any key in the module is added, edited or removed.
  const revision = (rows) => crypto.createHash('sha256')
    .update(JSON.stringify(rows.map((r) => [r.key, r.version, r.updated_at]))).digest('hex').slice(0, 24);

  // A whole module as one JSON object.
  const readDocument = db.transaction((tenantId, moduleId, reveal) => {
    const rows = list(moduleId);
    return {
      revision: revision(rows),
      values: Object.fromEntries(rows.map((r) => [r.key, r.is_secret && !reveal ? KEEP_SECRET : decode(tenantId, r)])),
      secrets: rows.filter((r) => r.is_secret).map((r) => r.key),
      placeholder: KEEP_SECRET,
    };
  });

  // Makes the module match the document: keys missing from `values` are deleted.
  // Only keys that actually differ are rewritten. `onChange` runs per change,
  // inside the same transaction.
  const applyDocument = db.transaction(({
    tenantId, appId, moduleId, values, secrets, expected, dryRun, actor, onChange,
  }) => {
    check(isPlainObject(values), '"values" must be a JSON object of key: value');
    check(Array.isArray(secrets) && secrets.every((k) => typeof k === 'string'), '"secrets" must be a list of key names');
    const rows = list(moduleId);
    if (expected !== revision(rows)) {
      throw new HttpError(409, 'The module was changed by someone else. Reload it and apply your edits again.');
    }
    const secretSet = new Set(secrets);
    for (const key of secretSet) check(Object.hasOwn(values, key), `"${key}" is listed as secret but has no value`);

    const existing = new Map(rows.map((r) => [r.key, r]));
    const diff = { added: [], updated: [], deleted: [] };
    for (const [key, value] of Object.entries(values)) {
      validKey(key);
      const row = existing.get(key);
      const secret = secretSet.has(key);
      let next = value;
      if (value === KEEP_SECRET) {
        check(row?.is_secret, `"${key}" has no stored secret to keep; enter its value`);
        check(secret, `To stop treating "${key}" as secret, enter its value again`);
        next = decode(tenantId, row);
      }
      if (row && Boolean(row.is_secret) === secret
        && JSON.stringify(decode(tenantId, row)) === JSON.stringify(next)) continue;
      diff[row ? 'updated' : 'added'].push(key);
      if (!dryRun) {
        write({ tenantId, moduleId, key, value: next, secret, actor });
        onChange?.('config.write', key);
      }
    }
    for (const key of existing.keys()) {
      if (Object.hasOwn(values, key)) continue;
      diff.deleted.push(key);
      if (!dryRun) {
        remove(moduleId, key);
        onChange?.('config.delete', key);
      }
    }
    if (!dryRun) checkQuota(appId);
    return { ...diff, revision: revision(list(moduleId)) };
  });

  return {
    readDocument, applyDocument,
    list, get, decode, describe, values, set, remove, modulesOf,
    createModule: createModuleTx, exportApp, importApp,
  };
}

module.exports = { createStore, LIMITS };
