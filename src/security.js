'use strict';

const { HttpError } = require('./util');
const { now } = require('./util');

function securityHeaders(req, res, next) {
  res.set({
    'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
    'Content-Security-Policy': "default-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; "
      + "frame-ancestors 'none'; form-action 'self'",
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    'Cross-Origin-Opener-Policy': 'same-origin',
    'Cross-Origin-Resource-Policy': 'same-origin',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
    'Cache-Control': 'no-store',
  });
  next();
}

// One JSON line per request. Query strings, headers and bodies are left out so
// secrets never reach the logs.
function requestLogger(req, res, next) {
  const started = Date.now();
  const path = req.originalUrl.split('?')[0];
  res.on('finish', () => {
    process.stdout.write(`${JSON.stringify({
      ts: now(), ip: req.ip, method: req.method, path, status: res.statusCode,
      ms: Date.now() - started, actor: req.actor,
    })}\n`);
  });
  next();
}

// Fixed-window counter held in memory (per process).
function rateLimiter({ limit, windowMs }) {
  const hits = new Map();
  const timer = setInterval(() => {
    const t = Date.now();
    for (const [k, v] of hits) if (v.reset <= t) hits.delete(k);
  }, windowMs);
  timer.unref();

  function consume(key, res) {
    const t = Date.now();
    let entry = hits.get(key);
    if (!entry || entry.reset <= t) {
      entry = { count: 0, reset: t + windowMs };
      hits.set(key, entry);
    }
    entry.count += 1;
    if (entry.count > limit) {
      res.set('Retry-After', String(Math.ceil((entry.reset - t) / 1000)));
      throw new HttpError(429, 'Too many requests');
    }
  }

  // Gives back one slot, so that only failed attempts add up.
  consume.refund = (key) => {
    const entry = hits.get(key);
    if (entry && entry.count > 0) entry.count -= 1;
  };
  return consume;
}

function createAudit(db) {
  const insert = db.prepare(
    'INSERT INTO audit_log (ts, actor, tenant_id, action, target, ip) VALUES (?, ?, ?, ?, ?, ?)');
  return (req, action, { target = '', tenantId = null, actor } = {}) => {
    insert.run(now(), actor ?? req?.actor ?? 'anonymous', tenantId, action, target, req?.ip ?? 'cli');
  };
}

// Wraps sync or async handlers so every failure reaches the error handler.
const handle = (fn) => (req, res, next) => {
  new Promise((resolve) => { resolve(fn(req, res, next)); }).catch(next);
};

function errorHandler(err, req, res, next) {
  if (res.headersSent) return next(err);
  if (err instanceof HttpError) {
    return res.status(err.status).json({ error: err.message, ...err.extra });
  }
  if (err.type === 'entity.parse.failed') return res.status(400).json({ error: 'Malformed JSON body' });
  if (err.type === 'entity.too.large') return res.status(413).json({ error: 'Request body too large' });
  if (err.status >= 400 && err.status < 500) return res.status(err.status).json({ error: 'Bad request' });
  if (err.code === 'SQLITE_CONSTRAINT_UNIQUE' || err.code === 'SQLITE_CONSTRAINT_PRIMARYKEY') {
    return res.status(409).json({ error: 'Already exists' });
  }
  process.stderr.write(`${JSON.stringify({ ts: now(), level: 'error', message: err.message, stack: err.stack })}\n`);
  return res.status(500).json({ error: 'Internal server error' });
}

module.exports = { securityHeaders, requestLogger, rateLimiter, createAudit, handle, errorHandler };
