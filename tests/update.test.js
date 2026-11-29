'use strict';

// Updating and restarting, against a throwaway Git repository: a copy of this
// project with its own remote. The real checkout is never touched.
const test = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync } = require('child_process');
const fs = require('fs');
const path = require('path');
const h = require('./helpers');

const PASSWORD = 'correct-horse-battery-1';
let box;
let dev; // where new commits are made
let installed; // the checkout the server runs from
let server;
let root;

const git = (dir, ...args) => execFileSync('git', args, {
  cwd: dir,
  encoding: 'utf8',
  stdio: 'pipe',
  env: {
    ...process.env,
    GIT_AUTHOR_NAME: 'Test',
    GIT_AUTHOR_EMAIL: 'test@example.invalid',
    GIT_COMMITTER_NAME: 'Test',
    GIT_COMMITTER_EMAIL: 'test@example.invalid',
    GIT_CONFIG_GLOBAL: '/dev/null',
  },
}).trim();

function publish(message, files) {
  for (const [name, change] of Object.entries(files)) {
    const file = path.join(dev, name);
    const before = fs.existsSync(file) ? fs.readFileSync(file, 'utf8') : '';
    fs.writeFileSync(file, change(before));
  }
  git(dev, 'add', '-A');
  git(dev, 'commit', '-qm', message);
  git(dev, 'push', '-q');
  return git(dev, 'rev-parse', 'HEAD');
}

const head = () => git(installed, 'rev-parse', 'HEAD');
const ok = (res, status = 200) => {
  assert.equal(res.status, status, `expected ${status}, got ${res.status}: ${res.text}`);
  return res.body;
};

async function start(extra = {}) {
  server = await h.startServer(box, { ALLOW_WEB_UPDATE: 'true', SUPERVISED: 'true', ...extra }, installed);
  root = await h.login(server, 'root', PASSWORD);
}

const apply = () => root.call('POST', '/update/apply', { password: PASSWORD });

async function finished() {
  const file = path.join(box.env.DATA_DIR, 'update.json');
  for (let i = 0; i < 600; i += 1) {
    const job = JSON.parse(fs.readFileSync(file, 'utf8'));
    if (job.status !== 'running') return job;
    await new Promise((resolve) => { setTimeout(resolve, 100); });
  }
  throw new Error('update did not finish');
}

test.before(async () => {
  box = h.sandbox();
  const source = path.join(box.dir, 'source');
  const files = execFileSync('git', ['ls-files', '-z', '--cached', '--others', '--exclude-standard'],
    { cwd: h.ROOT, encoding: 'utf8' }).split('\0').filter((f) => f && fs.existsSync(path.join(h.ROOT, f)));
  for (const file of files) fs.cpSync(path.join(h.ROOT, file), path.join(source, file));
  git(source, 'init', '-q', '-b', 'main');
  git(source, 'add', '-A');
  git(source, 'commit', '-qm', 'initial');
  git(box.dir, 'clone', '-q', '--bare', source, 'origin.git');
  dev = path.join(box.dir, 'dev');
  installed = path.join(box.dir, 'installed');
  git(box.dir, 'clone', '-q', 'origin.git', dev);
  git(box.dir, 'clone', '-q', 'origin.git', installed);
  fs.cpSync(path.join(h.ROOT, 'node_modules'), path.join(installed, 'node_modules'),
    { recursive: true, verbatimSymlinks: true });

  const temp = h.createSuperadmin(box);
  server = await h.startServer(box, {}, installed);
  root = await h.activate(server, 'root', temp, PASSWORD);
});

test.after(async () => {
  await server?.stop();
  fs.rmSync(box.dir, { recursive: true, force: true });
});

test('off by default, and for superadmins only', async () => {
  const info = ok(await root.call('GET', '/update'));
  assert.equal(info.allowed, false);
  assert.equal(info.repository.current.hash, head());
  assert.equal(info.repository.upstream, 'origin/main');
  ok(await apply(), 403);
  ok(await root.call('POST', '/update/restart', { password: PASSWORD }), 403);

  ok(await root.call('POST', '/tenants', { slug: 'acme' }), 201);
  const user = ok(await root.call('POST', '/users', { username: 'alice', tenant: 'acme' }), 201);
  const alice = await h.activate(server, 'alice', user.temporaryPassword, PASSWORD);
  for (const [method, url] of [['GET', '/update'], ['POST', '/update/check'], ['POST', '/update/apply'],
    ['POST', '/update/restart']]) {
    ok(await alice.call(method, url, method === 'POST' ? { password: PASSWORD } : undefined), 403);
  }
  assert.equal((await h.request(server, 'GET', '/api/admin/update')).status, 401);
});

test('checking finds new commits; changes need the password and a clean checkout', async () => {
  await server.stop();
  await start();
  ok(await apply(), 409); // already up to date
  publish('add a page', { 'public/new.txt': () => 'new' });
  const info = ok(await root.call('POST', '/update/check'));
  assert.equal(info.repository.behind, 1);
  assert.equal(info.repository.incoming[0].subject, 'add a page');
  ok(await root.call('POST', '/update/apply', { password: 'wrong-password-000' }), 403);
  ok(await root.call('POST', '/update/apply', {}), 403);

  const readme = path.join(installed, 'README.md');
  const original = fs.readFileSync(readme);
  fs.appendFileSync(readme, 'local edit\n');
  const blocked = await apply();
  ok(blocked, 409);
  assert.match(blocked.body.error, /README\.md/);
  assert.ok(fs.readFileSync(readme, 'utf8').endsWith('local edit\n'), 'local edit kept');
  fs.writeFileSync(readme, original);
});

test('an update is applied, recorded and restarts the server', async () => {
  const from = head();
  ok(await apply(), 202);
  const job = await finished();
  assert.equal(job.status, 'succeeded', JSON.stringify(job));
  assert.equal(job.restarting, true);
  assert.deepEqual(job.steps.map((s) => s.status), ['done', 'done', 'done', 'done']);
  assert.match(job.steps[2].output, /unchanged/);
  assert.ok(fs.existsSync(job.steps[0].output), 'backup written');
  assert.notEqual(head(), from);
  assert.equal(await server.exited, 75);

  await start();
  const info = ok(await root.call('GET', '/update'));
  assert.equal(info.restartNeeded, false);
  assert.equal(info.boot.commit, head());
  assert.equal(info.job.status, 'succeeded');
  const { entries } = ok(await root.call('GET', '/audit?action=system.'));
  assert.deepEqual(entries.map((e) => e.action).sort(), ['system.update', 'system.update_start']);
});

test('code that cannot start is rolled back and the server keeps running', async () => {
  const good = head();
  publish('break the code', { 'src/store.js': (s) => `${s}\nthis is not javascript(\n` });
  ok(await apply(), 202);
  const job = await finished();
  assert.equal(job.status, 'failed');
  assert.equal(job.restarting, false);
  assert.equal(job.steps.find((s) => s.status === 'failed').name, 'Migrate the database and verify');
  assert.equal(job.steps.at(-1).name, 'Return to the previous version');
  assert.equal(head(), good);
  ok(await h.request(server, 'GET', '/health'));
  assert.equal(ok(await root.call('GET', '/update')).busy, false);
  publish('repair the code', { 'src/store.js': (s) => s.replace('\nthis is not javascript(\n', '') });
});

test('a failed package install leaves the installed packages as they were', async () => {
  const good = head();
  publish('unlocked dependency', {
    'package.json': (s) => {
      const pkg = JSON.parse(s);
      pkg.dependencies['not-in-the-lock-file'] = 'file:./does-not-exist';
      return JSON.stringify(pkg, null, 2);
    },
  });
  ok(await apply(), 202);
  const job = await finished();
  assert.equal(job.status, 'failed');
  assert.equal(job.steps.find((s) => s.status === 'failed').name, 'Install dependencies');
  assert.equal(head(), good);
  execFileSync('node', ['-e', "require('better-sqlite3')(':memory:')"], { cwd: installed });
  assert.ok(!fs.existsSync(path.join(installed, '.node_modules.rollback')));
});

test('local commits block a fast-forward', async () => {
  const before = head();
  fs.writeFileSync(path.join(installed, 'public/local.txt'), 'local');
  git(installed, 'add', '-A', 'public/local.txt');
  git(installed, 'commit', '-qm', 'local only');
  const res = await apply();
  ok(res, 409);
  assert.match(res.body.error, /fast-forward/);
  git(installed, 'reset', '-q', '--hard', before);
});

test('restart needs a process manager, a startable server and the password', async () => {
  await server.stop();
  await start({ SUPERVISED: 'false' });
  const info = ok(await root.call('GET', '/update'));
  // The test runner itself may run under a process manager.
  if (!info.supervisor) ok(await root.call('POST', '/update/restart', { password: PASSWORD }), 409);

  await server.stop();
  await start();
  const store = path.join(installed, 'src/store.js');
  const original = fs.readFileSync(store);
  fs.appendFileSync(store, '\nbroken(\n');
  const refused = await root.call('POST', '/update/restart', { password: PASSWORD });
  ok(refused, 409);
  assert.match(refused.body.error, /would fail to start/);
  fs.writeFileSync(store, original);

  ok(await root.call('POST', '/update/restart', { password: 'wrong-password-000' }), 403);
  ok(await root.call('POST', '/update/restart', { password: PASSWORD }), 202);
  assert.equal(await server.exited, 75);
});
