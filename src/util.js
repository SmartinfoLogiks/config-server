'use strict';

class HttpError extends Error {
  constructor(status, message, extra) {
    super(message);
    this.status = status;
    this.extra = extra;
  }
}

const SLUG_RE = /^[a-z0-9][a-z0-9_-]{0,62}$/;
const KEY_RE = /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$/;
const USERNAME_RE = /^[a-z0-9][a-z0-9._@-]{2,63}$/;
const RESERVED = new Set(['__proto__', 'constructor', 'prototype']);

function check(condition, message, status = 400) {
  if (!condition) throw new HttpError(status, message);
}

function isPlainObject(v) {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function validSlug(v, what = 'slug') {
  check(typeof v === 'string' && SLUG_RE.test(v) && !RESERVED.has(v),
    `Invalid ${what}: use 1-63 characters of a-z, 0-9, "-" or "_"`);
  return v;
}

function validKey(v) {
  check(typeof v === 'string' && KEY_RE.test(v) && !RESERVED.has(v),
    'Invalid key: use 1-128 characters of A-Z, a-z, 0-9, "_", "." or "-"');
  return v;
}

function validName(v, fallback) {
  const name = v === undefined || v === '' ? fallback : v;
  check(typeof name === 'string' && name.trim().length > 0 && name.length <= 128, 'Invalid name');
  return name.trim();
}

function validPassword(password, username) {
  check(typeof password === 'string' && password.length >= 12 && password.length <= 128,
    'Password must be 12-128 characters');
  check(!password.toLowerCase().includes(username.toLowerCase()), 'Password must not contain the username');
  return password;
}

const now = () => new Date().toISOString();

module.exports = {
  HttpError, check, isPlainObject, validSlug, validKey, validName, validPassword, now, USERNAME_RE,
};
