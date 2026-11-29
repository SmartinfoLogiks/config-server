'use strict';

/*
 * Config Server client. Single file, no required dependencies, Node.js 18+.
 * Uses the built-in fetch, or an axios instance if you pass one.
 *
 *   const { ConfigClient } = require('./configClient');
 *   const config = new ConfigClient({ baseUrl: 'https://config.example.com', token: process.env.CONFIG_TOKEN });
 *   const currency = await config.get('billing', 'currency', 'USD');
 *
 * For a private CA:
 *   fetch: start Node with NODE_EXTRA_CA_CERTS=/path/to/ca.pem
 *   axios: axios.create({ httpsAgent: new https.Agent({ ca: fs.readFileSync('/path/to/ca.pem') }) })
 *
 * Server-side use only: never ship a token to a browser. Values are cached in
 * memory only and are never written to disk.
 *
 * Application settings on the server:
 *   Encrypt responses on: pass responseKey: process.env.CONFIG_RESPONSE_KEY
 *   Allow plain HTTP (test environments): an http:// URL also needs allowHttp: true
 *
 * To decrypt a response fetched with curl:
 *   curl ... | CONFIG_RESPONSE_KEY=cfgk_... node configClient.js decrypt /config/billing
 */

const crypto = require('crypto');

class ConfigError extends Error {
  /** @param {number|null} status HTTP status, or null if the server was unreachable */
  constructor(message, status = null) {
    super(message);
    this.name = 'ConfigError';
    this.status = status;
  }
}

const MISSING = Symbol('missing');

function parseKey(responseKey) {
  const match = /^cfgk_([A-Za-z0-9_-]{43})$/.exec(responseKey || '');
  if (!match) throw new TypeError('responseKey must look like cfgk_...');
  return Buffer.from(match[1], 'base64url');
}

/**
 * Opens an encrypted response. `path` is the part of the URL after /api/v1
 * (without a query string) and `nonce` the X-Config-Nonce header that was sent.
 * Throws if the key is wrong, the data was altered, or it answers another request.
 */
function decryptResponse(envelope, responseKey, { method = 'GET', path, nonce = '' }) {
  const iv = Buffer.from(String(envelope?.iv ?? ''), 'base64');
  const tag = Buffer.from(String(envelope?.tag ?? ''), 'base64');
  if (envelope?.alg !== 'A256GCM' || iv.length !== 12 || tag.length !== 16) {
    throw new Error('Not an encrypted config response');
  }
  const decipher = crypto.createDecipheriv('aes-256-gcm', parseKey(responseKey), iv, { authTagLength: 16 });
  decipher.setAAD(Buffer.from(`config-response-v1\n${method}\n${path}\n${nonce}`));
  decipher.setAuthTag(tag);
  const data = Buffer.from(String(envelope.data), 'base64');
  return JSON.parse(Buffer.concat([decipher.update(data), decipher.final()]).toString('utf8'));
}

function segment(name) {
  if (typeof name !== 'string' || name === '' || name === '.' || name === '..') {
    throw new TypeError('Invalid module or key name');
  }
  return encodeURIComponent(name);
}

class ConfigClient {
  #token;

  #responseKey;

  #cache = new Map();

  /**
   * @param {object} options
   * @param {string} options.baseUrl     https URL of the server
   * @param {boolean} [options.allowHttp] permit an http:// URL (test environments only)
   * @param {string} [options.responseKey] cfgk_... key, for "encrypted response" applications
   * @param {string} options.token       API token (cfg_...)
   * @param {number} [options.timeoutMs]  per request (default 5000)
   * @param {number} [options.cacheTtlMs] reuse a response without asking the server (default 60000)
   * @param {number} [options.maxStaleMs] how long past the TTL cached data may be used while the
   *                                      server is unreachable (default 3600000; 0 disables)
   * @param {(err: ConfigError) => void} [options.onStale] called when stale data is served
   * @param {object} [options.axios]      axios instance to use instead of fetch
   */
  constructor({
    baseUrl, token, timeoutMs = 5000, cacheTtlMs = 60_000, maxStaleMs = 3_600_000, onStale, axios,
    allowHttp = false, responseKey,
  } = {}) {
    const protocol = baseUrl ? new URL(baseUrl).protocol : '';
    if (protocol !== 'https:' && !(allowHttp === true && protocol === 'http:')) {
      throw new TypeError('baseUrl must start with https:// (http:// needs allowHttp: true)');
    }
    if (!token) throw new TypeError('token is required');
    if (responseKey) parseKey(responseKey);
    this.#token = token;
    this.#responseKey = responseKey || null;
    this.base = `${baseUrl.replace(/\/+$/, '')}/api/v1`;
    Object.assign(this, {
      timeoutMs, cacheTtlMs, maxStaleMs, onStale, axios,
    });
  }

  /** { module: { key: value } } for every module the token may read. */
  async getAll() {
    return (await this.#cached('/config')).modules;
  }

  /** { key: value } for one module. */
  async getModule(module) {
    return (await this.#cached(`/config/${segment(module)}`)).values;
  }

  /** One value. Returns `fallback` (if given) when it does not exist. */
  async get(module, key, fallback = MISSING) {
    let values;
    try {
      values = await this.getModule(module);
    } catch (err) {
      if (err.status === 404 && fallback !== MISSING) return fallback;
      throw err;
    }
    if (Object.prototype.hasOwnProperty.call(values, key)) return values[key];
    if (fallback !== MISSING) return fallback;
    throw new ConfigError(`Key '${key}' not found in module '${module}'`, 404);
  }

  /**
   * Create or update a key (needs write permission). `expectedVersion`
   * (0 = must not exist) makes the call fail with status 409 on a conflict.
   */
  async set(module, key, value, { secret, expectedVersion } = {}) {
    return this.#write('PUT', module, key, { value, secret, expectedVersion });
  }

  async delete(module, key) {
    return this.#write('DELETE', module, key);
  }

  clearCache() {
    this.#cache.clear();
  }

  async #write(method, module, key, body) {
    const path = `/config/${segment(module)}/${segment(key)}`;
    try {
      return (await this.#send(method, path, body)).data;
    } finally {
      this.clearCache();
    }
  }

  async #cached(path) {
    const entry = this.#cache.get(path);
    const age = entry ? performance.now() - entry.at : Infinity;
    if (entry && age < this.cacheTtlMs) return structuredClone(entry.data);

    let res;
    try {
      res = await this.#send('GET', path, undefined, entry?.etag);
    } catch (err) {
      const temporary = err.status === null || err.status === 429 || err.status >= 500;
      if (temporary && entry && age < this.cacheTtlMs + this.maxStaleMs) {
        this.onStale?.(err);
        return structuredClone(entry.data);
      }
      if (err.status === 401) this.clearCache(); // revoked or expired: forget everything
      else this.#cache.delete(path);
      throw err;
    }
    const fresh = res.status === 304
      ? { ...entry, at: performance.now() }
      : { at: performance.now(), etag: res.etag, data: res.data };
    this.#cache.set(path, fresh);
    return structuredClone(fresh.data);
  }

  async #send(method, path, body, etag) {
    const headers = { Authorization: `Bearer ${this.#token}`, Accept: 'application/json' };
    const payload = body === undefined ? undefined : JSON.stringify(body);
    if (payload !== undefined) headers['Content-Type'] = 'application/json';
    if (etag) {
      headers['If-None-Match'] = etag;
      // Without this, fetch adds "no-cache" and the server never answers 304.
      headers['Cache-Control'] = 'max-age=0';
    }
    const url = this.base + path;
    // Ties an encrypted answer to this particular request, so old ones cannot be replayed.
    const nonce = this.#responseKey ? crypto.randomBytes(16).toString('base64url') : '';
    if (nonce) headers['X-Config-Nonce'] = nonce;

    let status;
    let responseEtag;
    let data;
    try {
      // Redirects are refused so the token is never sent to another host.
      if (this.axios) {
        const res = await this.axios.request({
          url, method, headers, data: payload, timeout: this.timeoutMs, maxRedirects: 0, validateStatus: () => true,
        });
        ({ status, data } = res);
        responseEtag = res.headers.etag;
      } else {
        const res = await fetch(url, {
          method, headers, body: payload, redirect: 'error', signal: AbortSignal.timeout(this.timeoutMs),
        });
        status = res.status;
        responseEtag = res.headers.get('etag');
        const text = await res.text();
        try { data = JSON.parse(text); } catch { data = text; }
      }
    } catch (err) {
      // The original error is not attached: axios errors carry the token.
      throw new ConfigError(`Cannot reach the config server: ${err.cause?.code || err.code || err.message}`);
    }

    if (status === 304 && etag) return { status };
    if (status < 200 || status >= 300) throw new ConfigError(data?.error || `HTTP ${status}`, status);
    if (typeof data !== 'object' || data === null) {
      throw new ConfigError('The config server returned an invalid response', 502);
    }
    if (this.#responseKey) {
      // A readable answer is refused: it did not come from an encrypting server.
      try {
        data = decryptResponse(data, this.#responseKey, { method, path, nonce });
      } catch {
        throw new ConfigError('Cannot decrypt the response: check responseKey and the application settings', 422);
      }
    } else if (data.encrypted === true) {
      throw new ConfigError('This application returns encrypted responses: set responseKey', 422);
    }
    return { status, etag: responseEtag, data };
  }
}

module.exports = { ConfigClient, ConfigError, decryptResponse };

if (require.main === module) {
  const [command, path, method = 'GET'] = process.argv.slice(2);
  if (command !== 'decrypt' || !path) {
    process.stderr.write('Usage: node configClient.js decrypt <path after /api/v1> [method] < response.json\n'
      + 'Needs CONFIG_RESPONSE_KEY, and CONFIG_NONCE if you sent X-Config-Nonce.\n');
    process.exit(2);
  }
  let input = '';
  process.stdin.setEncoding('utf8').on('data', (d) => { input += d; }).on('end', () => {
    try {
      const body = JSON.parse(input);
      if (body.error) throw new Error(`Server said: ${body.error}`);
      const options = { method, path: path.split('?')[0], nonce: process.env.CONFIG_NONCE || '' };
      console.log(JSON.stringify(decryptResponse(body, process.env.CONFIG_RESPONSE_KEY, options), null, 2));
    } catch (err) {
      process.stderr.write(`Cannot decrypt: ${err.message}\n`);
      process.exit(1);
    }
  });
}
