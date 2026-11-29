'use strict';

const path = require('path');
const express = require('express');
const { ROOT } = require('./config');
const { createStore } = require('./store');
const { createUpdater } = require('./updater');
const {
  securityHeaders, requestLogger, createAudit, errorHandler,
} = require('./security');
const { createAuth } = require('./routes/auth');
const { createAdminRouter } = require('./routes/admin');
const { createApiRouter } = require('./routes/api');

// `restart` stops the process so that its supervisor starts it again.
function createApp({
  config, ctx, log = true, restart,
}) {
  const app = express();
  app.disable('x-powered-by');
  app.set('env', 'production');
  if (config.tlsMode === 'proxy') app.set('trust proxy', config.trustProxy);

  app.use(securityHeaders);
  if (log) app.use(requestLogger);

  // Liveness check for load balancers: unauthenticated, reveals nothing.
  app.get('/health', (req, res) => {
    try {
      ctx.db.prepare('SELECT 1').get();
      res.json({ status: 'ok' });
    } catch {
      res.status(503).json({ status: 'unavailable' });
    }
  });

  // Nothing else is served unless the request arrived over TLS. The one exception
  // is the optional plain HTTP listener, which offers the application API alone;
  // the console and its sign-in are never available there.
  app.use((req, res, next) => {
    if (req.plainHttp) {
      return req.path.startsWith('/api/v1/')
        ? next() : res.status(403).json({ error: 'This address serves only /api/v1. Use HTTPS for everything else' });
    }
    return req.secure ? next() : res.status(403).json({ error: 'HTTPS is required' });
  });

  const store = createStore(ctx);
  const audit = createAudit(ctx.db);
  const auth = createAuth({ ctx, audit, config });

  app.use('/api/v1', createApiRouter({ ctx, store, audit }));
  const updater = createUpdater({
    root: ROOT, ctx, config, restart,
  });
  app.use('/api/admin', createAdminRouter({
    ctx, store, audit, auth, config, updater,
  }));
  app.use(express.static(path.join(ROOT, 'public'), { cacheControl: false }));

  app.use((req, res) => res.status(404).json({ error: 'Not found' }));
  app.use(errorHandler);
  return app;
}

module.exports = { createApp };
