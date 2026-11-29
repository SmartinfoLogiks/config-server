#!/usr/bin/env node
'use strict';

// Offline administration. Run on the server host.
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const USAGE = `Usage: node scripts/manage.js <command>

  gen-key                                  print a new random master key
  create-superadmin <username>             create a superadmin (prints a one-time password)
  reset-password <username> [--reset-mfa]  new one-time password; optionally remove 2FA
  backup [directory]                       consistent copy of the database (safe while running)
  rotate-master-key                        re-wrap keys; reads NEW_CONFIG_MASTER_KEY (stop the server first)
  check                                    verify that the server could start (changes nothing)
  migrate                                  apply database changes for the installed version
`;

async function main() {
  const [command, arg, flag] = process.argv.slice(2);
  if (command === 'gen-key') {
    console.log(crypto.randomBytes(48).toString('base64url'));
    return;
  }
  if (command === 'check' || command === 'migrate') {
    // Loading everything first catches broken code or packages before the
    // database is touched.
    const { loadConfig } = require('../src/config');
    const { openDatabase } = require('../src/db');
    const { createApp } = require('../src/app');
    const Database = require('better-sqlite3');
    new Database(':memory:').close();
    const config = loadConfig();
    if (config.tlsMode === 'native') {
      require('tls').createSecureContext({
        cert: fs.readFileSync(config.tlsCertFile), key: fs.readFileSync(config.tlsKeyFile),
      });
    }
    if (command === 'migrate') {
      const ctx = openDatabase(config);
      try {
        createApp({ config, ctx, log: false });
      } finally {
        ctx.db.close();
      }
    }
    console.log(command === 'migrate' ? 'Database is up to date.' : 'The server can start.');
    return;
  }
  if (!['create-superadmin', 'reset-password', 'backup', 'rotate-master-key'].includes(command)) {
    process.stdout.write(USAGE);
    process.exitCode = command ? 1 : 0;
    return;
  }

  const { loadConfig, ROOT } = require('../src/config');
  const { openDatabase } = require('../src/db');
  const { createUser, resetPassword } = require('../src/users');
  const { createAudit } = require('../src/security');
  const config = loadConfig();
  const ctx = openDatabase(config);
  const audit = createAudit(ctx.db);

  try {
    if (command === 'create-superadmin') {
      const user = await createUser(ctx.db, { username: arg, role: 'superadmin' });
      audit(null, 'user.create', { actor: 'cli', target: `${user.username} (superadmin)` });
      console.log(`Superadmin "${user.username}" created.`);
      console.log(`One-time password (shown once, change it at first sign-in): ${user.temporaryPassword}`);
    } else if (command === 'reset-password') {
      const user = ctx.db.prepare('SELECT * FROM users WHERE username = ?').get(arg ?? '');
      if (!user) throw new Error(`No such user: ${arg ?? '(none given)'}`);
      const password = await resetPassword(ctx.db, user.id);
      ctx.db.prepare("UPDATE users SET status = 'active' WHERE id = ?").run(user.id);
      if (flag === '--reset-mfa') {
        ctx.db.prepare('UPDATE users SET mfa_secret = NULL, mfa_pending = NULL WHERE id = ?').run(user.id);
      }
      audit(null, 'user.update', { actor: 'cli', tenantId: user.tenant_id, target: `${user.username}: password reset` });
      console.log(`One-time password for "${user.username}": ${password}`);
    } else if (command === 'backup') {
      const dir = path.resolve(ROOT, arg || 'backups');
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
      const file = path.join(dir, `config-${new Date().toISOString().replace(/[:.]/g, '-')}.db`);
      await ctx.db.backup(file);
      fs.chmodSync(file, 0o600);
      console.log(`Backup written to ${file}`);
      console.log('Restoring it also requires the CONFIG_MASTER_KEY in use now; store that separately.');
    } else {
      const next = process.env.NEW_CONFIG_MASTER_KEY || '';
      if (next.length < 32) throw new Error('Set NEW_CONFIG_MASTER_KEY to at least 32 characters');
      ctx.rotateMasterKey(next);
      audit(null, 'key.rotate', { actor: 'cli' });
      console.log('Master key rotated. Set CONFIG_MASTER_KEY to the new value before starting the server.');
    }
  } finally {
    ctx.db.close();
  }
}

main().catch((err) => {
  console.error(err.message);
  process.exitCode = 1;
});
