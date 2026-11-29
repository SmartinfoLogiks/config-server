'use strict';

const fs = require('fs');
const path = require('path');
const Database = require('better-sqlite3');
const c = require('./crypto');

const SCHEMA = `
CREATE TABLE IF NOT EXISTS meta (name TEXT PRIMARY KEY, value BLOB NOT NULL);

CREATE TABLE IF NOT EXISTS tenants (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  slug TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','suspended')),
  wrapped_dek BLOB,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('superadmin','tenantadmin')),
  tenant_id INTEGER REFERENCES tenants(id) ON DELETE CASCADE,
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','disabled')),
  must_change_password INTEGER NOT NULL DEFAULT 1,
  mfa_secret BLOB,
  mfa_pending BLOB,
  mfa_last_step INTEGER NOT NULL DEFAULT 0,
  failed_count INTEGER NOT NULL DEFAULT 0,
  locked_until INTEGER NOT NULL DEFAULT 0,
  last_login_at TEXT,
  created_at TEXT NOT NULL,
  CHECK ((role = 'superadmin') = (tenant_id IS NULL))
);

CREATE TABLE IF NOT EXISTS sessions (
  id_hash BLOB PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  csrf TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  last_seen INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS apps (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  tenant_id INTEGER NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  slug TEXT NOT NULL,
  name TEXT NOT NULL,
  created_at TEXT NOT NULL,
  allow_http INTEGER NOT NULL DEFAULT 0,
  encrypt_responses INTEGER NOT NULL DEFAULT 0,
  response_key BLOB,
  UNIQUE (tenant_id, slug)
);

CREATE TABLE IF NOT EXISTS modules (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  app_id INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
  slug TEXT NOT NULL,
  name TEXT NOT NULL,
  created_at TEXT NOT NULL,
  UNIQUE (app_id, slug)
);

CREATE TABLE IF NOT EXISTS configs (
  module_id INTEGER NOT NULL REFERENCES modules(id) ON DELETE CASCADE,
  key TEXT NOT NULL,
  value BLOB NOT NULL,
  size INTEGER NOT NULL,
  is_secret INTEGER NOT NULL DEFAULT 0,
  version INTEGER NOT NULL DEFAULT 1,
  updated_at TEXT NOT NULL,
  updated_by TEXT NOT NULL,
  PRIMARY KEY (module_id, key)
);

CREATE TABLE IF NOT EXISTS api_tokens (
  id TEXT PRIMARY KEY,
  app_id INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  secret_hash BLOB NOT NULL,
  scope TEXT NOT NULL CHECK (scope IN ('read','write')),
  all_modules INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  revoked_at TEXT,
  last_used_at TEXT,
  created_at TEXT NOT NULL,
  created_by TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS token_modules (
  token_id TEXT NOT NULL REFERENCES api_tokens(id) ON DELETE CASCADE,
  module_id INTEGER NOT NULL REFERENCES modules(id) ON DELETE CASCADE,
  PRIMARY KEY (token_id, module_id)
);

-- No foreign keys: audit history must survive deletion of what it refers to.
CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  actor TEXT NOT NULL,
  tenant_id INTEGER,
  action TEXT NOT NULL,
  target TEXT NOT NULL DEFAULT '',
  ip TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS audit_tenant ON audit_log (tenant_id, id);
`;

const KEY_CHECK = 'config-server-key-check';

function connect(dataDir) {
  process.umask(0o077);
  fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  fs.chmodSync(dataDir, 0o700);
  const file = path.join(dataDir, 'config.db');
  const db = new Database(file);
  fs.chmodSync(file, 0o600);
  db.pragma('journal_mode = WAL');
  db.pragma('synchronous = FULL');
  db.pragma('foreign_keys = ON');
  db.pragma('busy_timeout = 5000');
  db.pragma('secure_delete = ON');
  db.exec(SCHEMA);
  migrate(db);
  return { db, file };
}

// Columns added after the first release. Safe to run on every start.
function migrate(db) {
  db.transaction(() => {
    const columns = new Set(db.prepare('PRAGMA table_info(apps)').all().map((col) => col.name));
    const add = (name, type) => {
      if (!columns.has(name)) db.exec(`ALTER TABLE apps ADD COLUMN ${name} ${type}`);
    };
    add('allow_http', 'INTEGER NOT NULL DEFAULT 0');
    add('encrypt_responses', 'INTEGER NOT NULL DEFAULT 0');
    add('response_key', 'BLOB');
    // An earlier build stored both settings as one "connection" choice.
    if (columns.has('connection')) {
      db.exec(`UPDATE apps SET allow_http = (connection <> 'https'), encrypt_responses = (connection = 'encrypted');
        ALTER TABLE apps DROP COLUMN connection`);
    }
  }).immediate();
}

const getMeta = (db, name) => db.prepare('SELECT value FROM meta WHERE name = ?').get(name)?.value;
const setMeta = (db, name, value) => db
  .prepare('INSERT INTO meta (name, value) VALUES (?, ?) ON CONFLICT(name) DO UPDATE SET value = excluded.value')
  .run(name, value);

// Key hierarchy:
//   master secret --scrypt--> KEK --wraps--> per-tenant data keys,
//                                            system key (MFA secrets),
//                                            pepper (token hashing)
// Only wrapped keys are stored, so rotating the master secret re-wraps keys
// without re-encrypting data or invalidating API tokens.
function openDatabase(config) {
  const { db, file } = connect(config.dataDir);

  const init = db.transaction(() => {
    if (getMeta(db, 'kdf_salt')) return;
    const salt = require('crypto').randomBytes(16);
    const kek = c.deriveKek(config.masterKey, salt);
    setMeta(db, 'kdf_salt', salt);
    setMeta(db, 'key_check', c.seal(kek, Buffer.from(KEY_CHECK), 'meta:key_check'));
    setMeta(db, 'system_key', c.seal(kek, c.randomKey(), 'meta:system_key'));
    setMeta(db, 'pepper', c.seal(kek, c.randomKey(), 'meta:pepper'));
  });
  init.immediate();

  const salt = getMeta(db, 'kdf_salt');
  const kek = c.deriveKek(config.masterKey, salt);
  try {
    c.open(kek, getMeta(db, 'key_check'), 'meta:key_check');
  } catch {
    db.close();
    throw new Error('CONFIG_MASTER_KEY does not match this database (or the database is corrupt)');
  }

  const systemKey = c.open(kek, getMeta(db, 'system_key'), 'meta:system_key');
  const pepper = c.open(kek, getMeta(db, 'pepper'), 'meta:pepper');
  const dekCache = new Map();

  // Throws if another process rotated the master key since we loaded it.
  function assertKeyCurrent() {
    if (!getMeta(db, 'kdf_salt').equals(salt)) {
      throw new Error('Master key was rotated; restart the server with the new CONFIG_MASTER_KEY');
    }
  }

  function tenantKey(tenantId) {
    let key = dekCache.get(tenantId);
    if (!key) {
      const row = db.prepare('SELECT wrapped_dek FROM tenants WHERE id = ?').get(tenantId);
      key = c.open(kek, row.wrapped_dek, `dek:${tenantId}`);
      dekCache.set(tenantId, key);
    }
    return key;
  }

  // Call inside a transaction, right after inserting the tenant row.
  function createTenantKey(tenantId) {
    assertKeyCurrent();
    db.prepare('UPDATE tenants SET wrapped_dek = ? WHERE id = ?')
      .run(c.seal(kek, c.randomKey(), `dek:${tenantId}`), tenantId);
  }

  function rotateMasterKey(newMasterKey) {
    db.transaction(() => {
      assertKeyCurrent();
      const newSalt = require('crypto').randomBytes(16);
      const newKek = c.deriveKek(newMasterKey, newSalt);
      for (const t of db.prepare('SELECT id, wrapped_dek FROM tenants').all()) {
        const aad = `dek:${t.id}`;
        db.prepare('UPDATE tenants SET wrapped_dek = ? WHERE id = ?')
          .run(c.seal(newKek, c.open(kek, t.wrapped_dek, aad), aad), t.id);
      }
      setMeta(db, 'kdf_salt', newSalt);
      setMeta(db, 'key_check', c.seal(newKek, Buffer.from(KEY_CHECK), 'meta:key_check'));
      setMeta(db, 'system_key', c.seal(newKek, systemKey, 'meta:system_key'));
      setMeta(db, 'pepper', c.seal(newKek, pepper, 'meta:pepper'));
    }).immediate();
  }

  return { db, file, systemKey, pepper, tenantKey, createTenantKey, rotateMasterKey };
}

module.exports = { openDatabase };
