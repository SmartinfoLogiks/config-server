'use strict';

const c = require('./crypto');
const { check, validPassword, now, USERNAME_RE } = require('./util');

// Creates a user with a one-time password that must be changed at first login.
async function createUser(db, { username, role, tenantId = null, password }) {
  check(typeof username === 'string' && USERNAME_RE.test(username),
    'Invalid username: 3-64 characters of a-z, 0-9, ".", "_", "@" or "-"');
  check(role === 'superadmin' || role === 'tenantadmin', '"role" must be "superadmin" or "tenantadmin"');
  check((role === 'superadmin') === (tenantId === null),
    'A tenantadmin needs a tenant; a superadmin must not have one');
  const temporaryPassword = password ?? c.randomToken(18);
  if (password !== undefined) validPassword(password, username);
  const hash = await c.hashPassword(temporaryPassword);
  const info = db.prepare(`INSERT INTO users (username, password_hash, role, tenant_id, created_at)
    VALUES (?, ?, ?, ?, ?)`).run(username, hash, role, tenantId, now());
  return { id: Number(info.lastInsertRowid), username, temporaryPassword };
}

async function resetPassword(db, userId) {
  const temporaryPassword = c.randomToken(18);
  const hash = await c.hashPassword(temporaryPassword);
  db.transaction(() => {
    db.prepare(`UPDATE users SET password_hash = ?, must_change_password = 1, failed_count = 0,
      locked_until = 0 WHERE id = ?`).run(hash, userId);
    db.prepare('DELETE FROM sessions WHERE user_id = ?').run(userId);
  })();
  return temporaryPassword;
}

module.exports = { createUser, resetPassword };
