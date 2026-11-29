'use strict';

// Updating the running server from its Git remote, and restarting it. Every
// command is fixed: nothing a request sends reaches a command line.
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { execFile, execFileSync } = require('child_process');
const { check, now } = require('./util');

// Exit code for a requested restart. Non-zero, so that "restart on failure"
// supervisors start the server again.
const RESTART_EXIT_CODE = 75;
const OUTPUT_LIMIT = 4000;
const MAX_INCOMING = 50;

// Remote URLs can carry credentials.
const scrub = (text) => String(text).replace(/\/\/[^/@\s]+@/g, '//');

function detectSupervisor(env, config) {
  if (env.pm_id !== undefined) return 'PM2';
  if (env.INVOCATION_ID && (env.SYSTEMD_EXEC_PID === String(process.pid) || process.ppid === 1)) return 'systemd';
  return config.supervised ? 'a process manager' : null;
}

function createUpdater({
  root, ctx, config, restart,
}) {
  const jobFile = path.join(config.dataDir, 'update.json');
  const supervisor = restart ? detectSupervisor(process.env, config) : null;

  // The same Node.js that runs the server installs the packages, so native
  // modules always match it.
  const nodeDir = path.dirname(process.execPath);
  const npmCli = path.resolve(nodeDir, '../lib/node_modules/npm/bin/npm-cli.js');
  const childEnv = {
    ...config.baseEnv,
    PATH: `${nodeDir}${path.delimiter}${config.baseEnv.PATH || ''}`,
    GIT_TERMINAL_PROMPT: '0',
    GIT_SSH_COMMAND: config.baseEnv.GIT_SSH_COMMAND || 'ssh -o BatchMode=yes',
    LC_ALL: 'C',
  };

  function run(command, args, timeout = 60_000) {
    return new Promise((resolve, reject) => {
      execFile(command, args, {
        cwd: root, env: childEnv, timeout, maxBuffer: 10 * 1024 * 1024,
      }, (err, stdout, stderr) => {
        if (!err) return resolve(scrub(stdout).trimEnd());
        const detail = err.killed ? 'timed out' : (`${stderr}\n${stdout}`.trim() || err.message);
        return reject(new Error(scrub(detail).slice(-OUTPUT_LIMIT)));
      });
    });
  }
  const git = (...args) => run('git', args);
  const manage = (command) => run(process.execPath, [path.join(root, 'scripts/manage.js'), command]);
  const npm = (...args) => (fs.existsSync(npmCli)
    ? run(process.execPath, [npmCli, ...args], 300_000) : run('npm', args, 300_000));

  let bootCommit = null;
  try {
    bootCommit = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: root, stdio: ['ignore', 'pipe', 'ignore'] })
      .toString().trim();
  } catch { /* not a Git checkout */ }
  const boot = { id: crypto.randomBytes(8).toString('hex'), startedAt: now(), commit: bootCommit };

  function saveJob(job) {
    fs.writeFileSync(jobFile, JSON.stringify(job), { mode: 0o600 });
  }
  function loadJob() {
    try { return JSON.parse(fs.readFileSync(jobFile, 'utf8')); } catch { return null; }
  }
  // A job still "running" at startup was cut off by a crash or a stop.
  const previous = loadJob();
  if (restart && previous?.status === 'running') {
    saveJob({
      ...previous, status: 'failed', finishedAt: now(), error: 'Interrupted: the server stopped during the update',
    });
  }

  let busy = false;
  let lastChecked = null;

  const COMMIT_FORMAT = '--format=%H%x1f%h%x1f%s%x1f%an%x1f%cI';
  const parseCommits = (text) => text.split('\n').filter(Boolean).map((line) => {
    const [hash, short, subject, author, date] = line.split('\x1f');
    return {
      hash, short, subject, author, date,
    };
  });

  // What is installed and how it compares with the last fetched upstream.
  async function repository() {
    let top;
    try {
      top = await git('rev-parse', '--show-toplevel');
    } catch (err) {
      return { ok: false, problem: `Not a usable Git checkout: ${err.message}` };
    }
    if (fs.realpathSync(top) !== fs.realpathSync(root)) {
      return { ok: false, problem: 'The application folder is not the top of its own Git checkout' };
    }
    const [current] = parseCommits(await git('log', '-1', COMMIT_FORMAT));
    const branch = await git('rev-parse', '--abbrev-ref', 'HEAD');
    const dirty = (await git('status', '--porcelain', '--untracked-files=no'))
      .split('\n').filter(Boolean).map((line) => line.slice(3));
    const info = {
      ok: true, current, branch, dirty, upstream: null, remote: null, ahead: 0, behind: 0, incoming: [],
    };
    try {
      info.upstream = await git('rev-parse', '--abbrev-ref', '--symbolic-full-name', '@{upstream}');
    } catch {
      return { ...info, problem: 'This branch does not track a remote branch, so there is nothing to update from' };
    }
    info.remote = await git('remote', 'get-url', info.upstream.split('/')[0]).catch(() => null);
    [info.ahead, info.behind] = (await git('rev-list', '--left-right', '--count', 'HEAD...@{upstream}'))
      .split(/\s+/).map(Number);
    info.incoming = parseCommits(await git('log', 'HEAD..@{upstream}', COMMIT_FORMAT, `--max-count=${MAX_INCOMING}`));
    return info;
  }

  async function status() {
    const repo = await repository();
    return {
      boot,
      supervisor,
      allowed: config.allowWebUpdate,
      busy,
      lastChecked,
      restartNeeded: Boolean(repo.current && boot.commit && repo.current.hash !== boot.commit),
      repository: repo,
      job: loadJob(),
    };
  }

  async function fetchUpstream() {
    try {
      await git('fetch', '--prune', '--quiet');
    } catch (err) {
      check(false, `Could not reach the Git remote: ${err.message}`, 502);
    }
    lastChecked = now();
  }

  // One check, update or restart at a time.
  async function exclusive(fn) {
    check(!busy, 'Another update operation is in progress', 409);
    busy = true;
    try {
      return await fn();
    } finally {
      busy = false;
    }
  }

  const checkForUpdates = () => exclusive(async () => {
    await fetchUpstream();
  }).then(status);

  async function apply(job, onDone) {
    const modules = path.join(root, 'node_modules');
    const saved = path.join(root, '.node_modules.rollback');
    const step = async (name, fn) => {
      const entry = { name, status: 'running', output: '' };
      job.steps.push(entry);
      saveJob(job);
      try {
        entry.output = scrub((await fn()) || '').slice(-OUTPUT_LIMIT);
        entry.status = 'done';
      } catch (err) {
        entry.output = err.message;
        entry.status = 'failed';
        throw new Error(`${name} failed`);
      } finally {
        saveJob(job);
      }
    };
    let moved = false;
    try {
      await step('Back up the database', async () => {
        const dir = path.join(config.dataDir, 'backups');
        fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
        const file = path.join(dir, `before-update-${job.startedAt.replace(/[:.]/g, '-')}.db`);
        await ctx.db.backup(file);
        fs.chmodSync(file, 0o600);
        return file;
      });
      await step('Download the new code', async () => {
        const output = await git('merge', '--ff-only', '@{upstream}');
        moved = true;
        job.to = await git('rev-parse', 'HEAD');
        return output;
      });
      await step('Install dependencies', async () => {
        const changed = await git('diff', '--name-only', job.from, 'HEAD', '--', 'package.json', 'package-lock.json');
        if (!changed) return 'Packages are unchanged; nothing to install';
        fs.rmSync(saved, { recursive: true, force: true });
        if (fs.existsSync(modules)) fs.cpSync(modules, saved, { recursive: true, verbatimSymlinks: true });
        return npm('ci', '--omit=dev', '--no-audit', '--no-fund');
      });
      await step('Migrate the database and verify', () => manage('migrate'));
    } catch (err) {
      job.error = err.message;
      if (moved) {
        await step('Return to the previous version', async () => {
          // --keep refuses to discard local changes.
          await git('reset', '--keep', job.from);
          if (fs.existsSync(saved)) {
            fs.rmSync(modules, { recursive: true, force: true });
            fs.renameSync(saved, modules);
          }
          return `Now at ${job.from.slice(0, 7)}`;
        }).catch(() => { job.error += '. Returning to the previous version also failed: repair it on the server'; });
      }
    }
    fs.rmSync(saved, { recursive: true, force: true });
    // Set only now: while it says "running", a rollback may still be under way.
    job.status = job.error ? 'failed' : 'succeeded';
    job.restarting = job.status === 'succeeded' && Boolean(supervisor);
    if (job.status === 'succeeded' && !supervisor) {
      job.note = 'No process manager was detected. Restart the server yourself to run the new version.';
    }
    job.finishedAt = now();
    saveJob(job);
    onDone(job);
    // Leave a moment for the console to read the result.
    if (job.restarting) setTimeout(restart, 1500);
    else busy = false;
  }

  // Checks the preconditions, then carries on in the background.
  async function startUpdate(actor, onDone) {
    check(!busy, 'Another update operation is in progress', 409);
    busy = true;
    try {
      await fetchUpstream();
      const repo = await repository();
      check(repo.ok && repo.upstream, repo.problem, 409);
      check(!repo.dirty.length, `Files were changed on the server, so updating is blocked: ${repo.dirty.join(', ')}`, 409);
      check(!repo.ahead, 'The server has commits that the remote does not, so it cannot be fast-forwarded', 409);
      check(repo.behind > 0, 'Already up to date', 409);
      const job = {
        status: 'running', by: actor, startedAt: now(), from: repo.current.hash, steps: [],
      };
      saveJob(job);
      apply(job, onDone).catch((err) => {
        busy = false;
        saveJob({
          ...job, status: 'failed', error: err.message, finishedAt: now(),
        });
      });
      return job;
    } catch (err) {
      busy = false;
      throw err;
    }
  }

  // Refuses to restart into a server that could not start.
  async function startRestart() {
    check(supervisor, 'No process manager was detected, so nothing would start the server again. '
      + 'Run it under PM2 or systemd, or set SUPERVISED=true if another tool restarts it', 409);
    check(!busy, 'Another update operation is in progress', 409);
    busy = true;
    try {
      await manage('check');
    } catch (err) {
      busy = false;
      check(false, `Not restarting, because the server would fail to start: ${err.message}`, 409);
    }
    setTimeout(restart, 500);
  }

  return {
    status, checkForUpdates, startUpdate, startRestart,
  };
}

module.exports = { createUpdater, RESTART_EXIT_CODE };
