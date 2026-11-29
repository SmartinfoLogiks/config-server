'use strict';

// Login, sessions, password change and two-factor authentication for the
// management UI.
const express = require('express');
const c = require('../crypto');
const totp = require('../totp');
const { HttpError, check, validPassword, now } = require('../util');
const { rateLimiter, handle } = require('../security');

const COOKIE = '__Host-sid';
const COOKIE_OPTS = { httpOnly: true, secure: true, sameSite: 'strict', path: '/' };
const IDLE_MS = 30 * 60_000;
const ABSOLUTE_MS = 8 * 60 * 60_000;
const MAX_FAILURES = 5;
const LOCK_MS = 15 * 60_000;

function readCookie(req, name) {
  for (const part of (req.headers.cookie || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0 && part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return null;
}

const describeUser = (u, config) => ({
  permissions: { tenantWrite: u.role !== 'superadmin' || config.superadminTenantWrite },
  id: u.id,
  username: u.username,
  role: u.role,
  tenant: u.tenant_slug ?? null,
  mfaEnabled: Boolean(u.mfa_secret),
  mustChangePassword: u.must_change_password === 1,
});

function createAuth({ ctx, audit, config }) {
  const { db } = ctx;
  const publicUser = (u) => describeUser(u, config);
  const attempts = rateLimiter({ limit: 20, windowMs: 5 * 60_000 });
  // Verified against when the user does not exist, so timing is the same.
  const dummyHash = c.hashPassword(c.randomToken());

  const userQuery = `SELECT users.*, tenants.slug AS tenant_slug, tenants.status AS tenant_status
    FROM users LEFT JOIN tenants ON tenants.id = users.tenant_id`;
  const userByName = db.prepare(`${userQuery} WHERE username = ?`);
  const userById = db.prepare(`${userQuery} WHERE users.id = ?`);

  const sealMfa = (userId, secret) => c.seal(ctx.systemKey, Buffer.from(secret), `totp:${userId}`);
  const openMfa = (userId, blob) => c.open(ctx.systemKey, blob, `totp:${userId}`).toString();

  const usable = (u) => u.status === 'active' && u.tenant_status !== 'suspended';

  function startSession(res, userId) {
    const sid = c.randomToken();
    const csrf = c.randomToken();
    const t = Date.now();
    db.prepare('DELETE FROM sessions WHERE expires_at <= ? OR last_seen <= ?').run(t, t - IDLE_MS);
    db.prepare('INSERT INTO sessions (id_hash, user_id, csrf, expires_at, last_seen) VALUES (?, ?, ?, ?, ?)')
      .run(c.hmac(ctx.pepper, sid), userId, csrf, t + ABSOLUTE_MS, t);
    res.cookie(COOKIE, sid, COOKIE_OPTS);
    return csrf;
  }

  // Requires a live session; state-changing requests also need the CSRF token.
  const requireSession = handle((req, res, next) => {
    const sid = readCookie(req, COOKIE);
    const idHash = sid && c.hmac(ctx.pepper, sid);
    const session = idHash && db.prepare('SELECT * FROM sessions WHERE id_hash = ?').get(idHash);
    const t = Date.now();
    const user = session && session.expires_at > t && session.last_seen > t - IDLE_MS
      && userById.get(session.user_id);
    check(user && usable(user), 'Not signed in', 401);
    if (!['GET', 'HEAD'].includes(req.method)) {
      check(c.safeEqual(req.get('x-csrf-token') || '', session.csrf), 'Invalid CSRF token', 403);
    }
    db.prepare('UPDATE sessions SET last_seen = ? WHERE id_hash = ?').run(t, idHash);
    req.user = user;
    req.session = session;
    req.actor = user.username;
    next();
  });

  function recordFailure(req, user, reason) {
    const count = user.failed_count + 1;
    const locked = count >= MAX_FAILURES;
    db.prepare('UPDATE users SET failed_count = ?, locked_until = ? WHERE id = ?')
      .run(locked ? 0 : count, locked ? Date.now() + LOCK_MS : user.locked_until, user.id);
    audit(req, locked ? 'auth.locked' : 'auth.failed', {
      actor: user.username, tenantId: user.tenant_id, target: reason,
    });
  }

  // Re-authentication for sensitive account changes.
  async function confirmPassword(req, res, password) {
    attempts(req.ip, res);
    check(typeof password === 'string' && password.length <= 128
      && await c.verifyPassword(password, req.user.password_hash), 'Current password is incorrect', 403);
    attempts.refund(req.ip);
  }

  const router = express.Router();
  const json = express.json({ limit: '10kb' });

  router.post('/login', json, handle(async (req, res) => {
    attempts(req.ip, res);
    const { username, password, code } = req.body || {};
    check(typeof username === 'string' && typeof password === 'string' && password.length <= 128,
      'Username and password are required');
    const user = userByName.get(username.trim().toLowerCase());
    const passwordOk = await c.verifyPassword(password, user ? user.password_hash : await dummyHash);
    const invalid = new HttpError(401, 'Invalid credentials, or the account is temporarily locked');
    if (!user) {
      audit(req, 'auth.failed', { target: 'unknown user' });
      throw invalid;
    }
    // Re-read: other attempts may have finished while the password was hashing.
    const fresh = userById.get(user.id);
    if (!fresh || !usable(fresh) || fresh.locked_until > Date.now()) throw invalid;
    if (!passwordOk) {
      recordFailure(req, fresh, 'password');
      throw invalid;
    }
    if (fresh.mfa_secret) {
      if (!code) {
        attempts.refund(req.ip);
        throw new HttpError(401, 'Enter your authentication code', { mfaRequired: true });
      }
      const step = totp.verify(openMfa(fresh.id, fresh.mfa_secret), code, fresh.mfa_last_step);
      if (step === null) {
        recordFailure(req, fresh, 'mfa code');
        throw new HttpError(401, 'Invalid or already used authentication code', { mfaRequired: true });
      }
      db.prepare('UPDATE users SET mfa_last_step = ? WHERE id = ?').run(step, fresh.id);
    }
    db.prepare('UPDATE users SET failed_count = 0, locked_until = 0, last_login_at = ? WHERE id = ?')
      .run(now(), fresh.id);
    attempts.refund(req.ip);
    const csrf = startSession(res, fresh.id);
    audit(req, 'auth.login', { actor: fresh.username, tenantId: fresh.tenant_id });
    res.json({ user: publicUser(fresh), csrfToken: csrf });
  }));

  router.get('/me', requireSession, (req, res) => {
    res.json({ user: publicUser(req.user), csrfToken: req.session.csrf });
  });

  router.post('/logout', requireSession, handle((req, res) => {
    db.prepare('DELETE FROM sessions WHERE id_hash = ?').run(req.session.id_hash);
    audit(req, 'auth.logout', { tenantId: req.user.tenant_id });
    res.clearCookie(COOKIE, COOKIE_OPTS);
    res.json({ ok: true });
  }));

  router.post('/password', requireSession, json, handle(async (req, res) => {
    const { currentPassword, newPassword } = req.body || {};
    await confirmPassword(req, res, currentPassword);
    validPassword(newPassword, req.user.username);
    check(newPassword !== currentPassword, 'New password must differ from the current one');
    const hash = await c.hashPassword(newPassword);
    db.prepare('UPDATE users SET password_hash = ?, must_change_password = 0 WHERE id = ?').run(hash, req.user.id);
    db.prepare('DELETE FROM sessions WHERE user_id = ?').run(req.user.id);
    const csrf = startSession(res, req.user.id);
    audit(req, 'auth.password_changed', { tenantId: req.user.tenant_id });
    res.json({ user: publicUser(userById.get(req.user.id)), csrfToken: csrf });
  }));

  router.post('/mfa/setup', requireSession, json, handle(async (req, res) => {
    check(!req.user.must_change_password, 'Change your password first', 403);
    check(!req.user.mfa_secret, 'Two-factor authentication is already enabled', 409);
    await confirmPassword(req, res, req.body?.password);
    const secret = totp.generateSecret();
    db.prepare('UPDATE users SET mfa_pending = ? WHERE id = ?').run(sealMfa(req.user.id, secret), req.user.id);
    const label = encodeURIComponent(`ConfigServer:${req.user.username}`);
    res.json({ secret, otpauthUrl: `otpauth://totp/${label}?secret=${secret}&issuer=ConfigServer` });
  }));

  router.post('/mfa/enable', requireSession, json, handle((req, res) => {
    attempts(req.ip, res);
    check(req.user.mfa_pending, 'Start two-factor setup first');
    const step = totp.verify(openMfa(req.user.id, req.user.mfa_pending), req.body?.code);
    check(step !== null, 'Invalid authentication code');
    attempts.refund(req.ip);
    db.prepare('UPDATE users SET mfa_secret = mfa_pending, mfa_pending = NULL, mfa_last_step = ? WHERE id = ?')
      .run(step, req.user.id);
    db.prepare('DELETE FROM sessions WHERE user_id = ? AND id_hash != ?').run(req.user.id, req.session.id_hash);
    audit(req, 'auth.mfa_enabled', { tenantId: req.user.tenant_id });
    res.json({ mfaEnabled: true });
  }));

  router.post('/mfa/disable', requireSession, json, handle(async (req, res) => {
    await confirmPassword(req, res, req.body?.password);
    db.prepare('UPDATE users SET mfa_secret = NULL, mfa_pending = NULL WHERE id = ?').run(req.user.id);
    audit(req, 'auth.mfa_disabled', { tenantId: req.user.tenant_id });
    res.json({ mfaEnabled: false });
  }));

  return { router, requireSession, confirmPassword };
}

module.exports = { createAuth };
