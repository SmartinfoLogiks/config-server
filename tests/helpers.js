'use strict';

// Starts a real server in a temporary directory. Nothing here reads or writes
// the project's data folder, certificates or .env.
const { spawn, execFileSync } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');
const http = require('http');
const https = require('https');

const ROOT = path.join(__dirname, '..');

function sandbox(hosts = []) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'config-server-test-'));
  execFileSync('bash', [path.join(ROOT, 'scripts/gen-cert.sh'), ...hosts], {
    env: { ...process.env, CERT_DIR: path.join(dir, 'certs') }, stdio: 'pipe',
  });
  const env = {
    PATH: process.env.PATH,
    CONFIG_ENV_FILE: path.join(dir, 'no-env-file'),
    CONFIG_MASTER_KEY: 'test-master-key-0123456789-abcdefghijklmnop',
    DATA_DIR: path.join(dir, 'data'),
    TLS_CERT_FILE: path.join(dir, 'certs/server.pem'),
    TLS_KEY_FILE: path.join(dir, 'certs/server.key'),
    HOST: '127.0.0.1',
    PORT: '0',
  };
  return { dir, env, caFile: path.join(dir, 'certs/ca.pem') };
}

const manage = (box, args, extra = {}) => execFileSync('node', [path.join(ROOT, 'scripts/manage.js'), ...args], {
  env: { ...box.env, ...extra }, encoding: 'utf8', stdio: 'pipe',
});

function createSuperadmin(box, username = 'root') {
  return /sign-in\): (\S+)/.exec(manage(box, ['create-superadmin', username]))[1];
}

function startServer(box, extra = {}, root = ROOT) {
  const env = { ...box.env, ...extra };
  const child = spawn('node', [path.join(root, 'server.js')], { env });
  const exited = new Promise((done) => { child.once('exit', done); });
  let output = '';
  return new Promise((resolve, reject) => {
    const onData = (chunk) => {
      output += chunk;
      const match = /listening on .*:(\d+)\n/.exec(output);
      const plain = /plain HTTP enabled[^\n]*?:(\d+) \(/.exec(output);
      if (match && !child.port && (env.ALLOW_HTTP !== 'true' || plain)) {
        child.port = Number(match[1]);
        const scheme = env.TLS_MODE === 'proxy' ? 'http' : 'https';
        resolve({
          url: `${scheme}://127.0.0.1:${child.port}`,
          httpUrl: plain ? `http://127.0.0.1:${plain[1]}` : null,
          ca: fs.readFileSync(box.caFile),
          logs: () => output,
          exited,
          stop: () => new Promise((done) => {
            if (child.exitCode !== null) return done();
            child.once('exit', done);
            child.kill('SIGTERM');
          }),
        });
      }
    };
    child.stdout.on('data', onData);
    child.stderr.on('data', onData);
    child.once('exit', (code) => reject(new Error(`server exited ${code}: ${output}`)));
  });
}

function request(server, method, urlPath, { body, headers = {}, raw } = {}) {
  const payload = raw ?? (body === undefined ? undefined : JSON.stringify(body));
  const lib = server.url.startsWith('https') ? https : http;
  return new Promise((resolve, reject) => {
    const req = lib.request(`${server.url}${urlPath}`, {
      method,
      ca: server.ca,
      headers: {
        ...(payload === undefined ? {} : {
          'content-type': 'application/json', 'content-length': Buffer.byteLength(payload),
        }),
        ...headers,
      },
    }, (res) => {
      let text = '';
      res.setEncoding('utf8');
      res.on('data', (d) => { text += d; });
      res.on('end', () => {
        let json;
        try { json = JSON.parse(text); } catch { json = undefined; }
        resolve({ status: res.statusCode, headers: res.headers, body: json, text });
      });
    });
    req.on('error', reject);
    req.end(payload);
  });
}

// A signed-in browser-like session.
async function login(server, username, password, code) {
  const res = await request(server, 'POST', '/api/admin/auth/login', { body: { username, password, code } });
  const cookie = res.headers['set-cookie']?.[0].split(';')[0];
  const session = {
    res,
    cookie,
    csrf: res.body?.csrfToken,
    async call(method, urlPath, body) {
      const out = await request(server, method, `/api/admin${urlPath}`, {
        body, headers: { cookie: session.cookie, 'x-csrf-token': session.csrf },
      });
      if (out.headers['set-cookie']) session.cookie = out.headers['set-cookie'][0].split(';')[0];
      if (out.body?.csrfToken) session.csrf = out.body.csrfToken;
      return out;
    },
  };
  return session;
}

// Signs in with a one-time password and sets a permanent one.
async function activate(server, username, temporary, permanent) {
  const session = await login(server, username, temporary);
  const res = await session.call('POST', '/auth/password', { currentPassword: temporary, newPassword: permanent });
  if (res.status !== 200) throw new Error(`activate failed: ${res.text}`);
  return session;
}

const api = (server, token) => (method, urlPath, body) => request(server, method, `/api/v1${urlPath}`, {
  body, headers: { authorization: `Bearer ${token}` },
});

module.exports = {
  ROOT, sandbox, manage, createSuperadmin, startServer, request, login, activate, api,
};
