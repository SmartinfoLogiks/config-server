'use strict';

// Software updates and restarts. Superadmin only; changing the server also
// needs ALLOW_WEB_UPDATE=true and the administrator's password.
const express = require('express');
const { check } = require('../util');
const { handle } = require('../security');

function createUpdateRouter({
  updater, audit, auth, config,
}) {
  const router = express.Router();

  router.use('/update', (req, res, next) => (req.user.role === 'superadmin'
    ? next() : res.status(403).json({ error: 'Superadmin access required' })));

  router.get('/update', handle(async (req, res) => res.json(await updater.status())));

  router.post('/update/check', handle(async (req, res) => res.json(await updater.checkForUpdates())));

  async function authorise(req, res) {
    check(config.allowWebUpdate, 'Updating from the console is turned off (ALLOW_WEB_UPDATE=false)', 403);
    await auth.confirmPassword(req, res, req.body?.password);
  }

  router.post('/update/apply', handle(async (req, res) => {
    await authorise(req, res);
    const who = { actor: req.actor, ip: req.ip };
    const job = await updater.startUpdate(who.actor, (done) => {
      audit(who, 'system.update', {
        target: `${done.status} ${done.from.slice(0, 7)} -> ${(done.to || done.from).slice(0, 7)}`,
      });
    });
    audit(req, 'system.update_start', { target: job.from.slice(0, 7) });
    res.status(202).json({ job });
  }));

  router.post('/update/restart', handle(async (req, res) => {
    await authorise(req, res);
    await updater.startRestart();
    audit(req, 'system.restart');
    res.status(202).json({ restarting: true });
  }));

  return router;
}

module.exports = { createUpdateRouter };
