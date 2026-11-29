'use strict';

const assert = require('node:assert/strict');
const fs = require('fs');
const https = require('https');
const { ConfigClient } = require('../../clients/node/configClient');

(async () => {
  const { CONFIG_URL: baseUrl, CONFIG_TOKEN: token, CONFIG_READ_TOKEN: readToken } = process.env;
  let axios;
  const statuses = [];
  if (process.env.USE_AXIOS) {
    axios = require('axios').create({ httpsAgent: new https.Agent({ ca: fs.readFileSync(process.env.CONFIG_CA) }) });
    axios.interceptors.response.use((r) => { statuses.push(r.status); return r; });
  } else {
    const real = global.fetch;
    global.fetch = async (...args) => { const r = await real(...args); statuses.push(r.status); return r; };
  }
  const options = { baseUrl, axios, cacheTtlMs: 0 };
  const client = new ConfigClient({ ...options, token });
  const value = { nested: [1, 2.5, true, null, 'ü'] };

  await client.set('billing', 'node.value', value, { secret: true, expectedVersion: 0 });
  await assert.rejects(client.set('billing', 'node.value', 1, { expectedVersion: 0 }), { status: 409 });
  assert.deepEqual(await client.get('billing', 'node.value'), value);
  statuses.length = 0;
  assert.deepEqual((await client.getModule('billing'))['node.value'], value);
  assert.deepEqual(statuses, [304]);
  assert.deepEqual((await client.getAll()).billing['node.value'], value);
  assert.equal(await client.get('billing', 'toString', 'fallback'), 'fallback');
  assert.equal(await client.get('nomodule', 'x', 7), 7);
  await assert.rejects(client.get('billing', 'absent'), { status: 404 });

  const reader = new ConfigClient({ ...options, token: readToken });
  await assert.rejects(reader.set('billing', 'x', 1), { status: 403 });

  // Serve cached data while unreachable, but not after maxStale of zero.
  let stale = 0;
  const flaky = new ConfigClient({ ...options, token, onStale: () => { stale += 1; } });
  await flaky.getModule('billing');
  flaky.base = 'https://localhost:1/api/v1';
  assert.deepEqual((await flaky.getModule('billing'))['node.value'], value);
  assert.equal(stale, 1);
  flaky.maxStaleMs = 0;
  await assert.rejects(flaky.getModule('billing'), (e) => e.status === null && !String(e.stack).includes(token));

  await client.delete('billing', 'node.value');
  await assert.rejects(new ConfigClient({ ...options, token: `${token.slice(0, -2)}xx` }).getAll(), { status: 401 });
  assert.throws(() => new ConfigClient({ baseUrl: 'http://localhost', token }), /https/);
  console.log('ALL OK');
})().catch((err) => { console.error(err); process.exit(1); });
