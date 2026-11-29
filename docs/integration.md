# Integrating with Config Server

This guide is for developers whose applications read configuration from Config Server. It covers getting access, the HTTP API, and the Python, Node.js and PHP clients.

## 1. How configuration is organised

```
tenant            your organisation
└── app           one application, e.g. "shop"
    └── module    a group of related settings, e.g. "billing"
        └── key   one value: any JSON (string, number, boolean, object, array, null)
```

An **API token** belongs to exactly one app. It can be limited to some of that app's modules, and is either read-only or read and write. The token determines the tenant and app, so they never appear in request URLs.

## 2. What to ask your administrator for

| Item | Example |
|---|---|
| Server URL | `https://config.example.com` |
| Application settings | Whether responses are encrypted and whether plain HTTP is allowed. See [section 3](#3-application-settings) |
| Response key | `cfgk_…`, only if responses are encrypted |
| API token | `cfg_1a2b3c4d5e6f7a8b_…` (shown only once, when created) |
| CA certificate | `ca.pem`, only if the server uses a private CA that your machine does not already trust |
| Module names | `billing`, `mail` |

Ask for the narrowest token that works: read-only, and only the modules you need. Tokens expire (one year by default, two at most), so note the expiry date and plan the replacement.

### Handling the token

- Supply it through an environment variable or your secrets manager, for example `CONFIG_TOKEN`. Do not commit it.
- Use it only in server-side code. Never put it in a browser, mobile app or other distributed binary.
- Do not log it, or the values you fetch.
- Use a separate token for each application and environment, so one can be revoked without affecting others.
- If a token may have leaked, ask for it to be revoked immediately and replace it.

**To rotate a token without downtime:** have a second token created, deploy it, confirm it is in use (the console shows "Last used"), then revoke the old one.

## 3. Application settings

Your administrator sets these for each app. They apply to all of the app's tokens.

| Setting | Off (default) | On |
|---|---|---|
| Encrypt responses | successful responses are plain JSON | successful responses are encrypted with the app's response key |
| Allow plain HTTP | HTTPS only; HTTP requests get 403 | HTTP also works, if the server has it enabled |

The two are independent:

| Encrypt responses | Allow plain HTTP | Over HTTPS | Over HTTP |
|---|---|---|---|
| off | off | read, write | refused |
| on | off | read, write, encrypted | refused |
| off | on | read, write | read, write |
| on | on | read, write, encrypted | read only, encrypted |

Use `https://` in production. HTTP works only if the server operator has enabled it, normally on a separate port in a test environment such as UAT. Over HTTP your token travels unencrypted, and without response encryption so do the values, so use test credentials and test data only.

### Encrypted responses

Successful responses look like this, and errors stay readable:

```json
{ "encrypted": true, "alg": "A256GCM", "iv": "…", "tag": "…", "data": "…" }
```

The clients decrypt them when you supply the response key. To implement it yourself:

- **Algorithm:** AES-256-GCM, 12-byte IV, 16-byte tag. `iv`, `tag` and `data` are base64.
- **Key:** the part of `cfgk_…` after the prefix, base64url-decoded (32 bytes).
- **Additional authenticated data:** four lines joined by `\n`, without a trailing newline: `config-response-v1`, the HTTP method, the path after `/api/v1` without its query string (for example `/config/billing`), and the value you sent in `X-Config-Nonce` (empty if none).
- **Plaintext:** the JSON returned when encryption is off.

Send a new random `X-Config-Nonce` (up to 64 characters of `A-Z a-z 0-9 - _`) with each request, so that an old response cannot be replayed to you. If you hold a response key, reject any successful response that is not encrypted. A `304` has no body and is not authenticated: someone controlling the network could use it to keep you on cached values.

Encryption protects the values you receive. It does not hide the token or the URL, which contains module and key names.

### Decryption samples

The simplest way is to let a client library do it ([section 5](#5-client-libraries)). To decrypt in your own code, use these complete examples. They read `CONFIG_URL`, `CONFIG_TOKEN` and `CONFIG_RESPONSE_KEY`, and fetch the `billing` module. For another request, change `path`; for another method, change `GET` in the additional authenticated data too.

#### Node.js

```js
// Node.js 18+, no dependencies
const crypto = require('crypto');

const path = '/config/billing';
const nonce = crypto.randomBytes(16).toString('base64url');

async function main() {
  const res = await fetch(`${process.env.CONFIG_URL}/api/v1${path}`, {
    headers: { Authorization: `Bearer ${process.env.CONFIG_TOKEN}`, 'X-Config-Nonce': nonce },
    redirect: 'error',
  });
  const body = await res.json();
  if (!res.ok) throw new Error(body.error);

  const key = Buffer.from(process.env.CONFIG_RESPONSE_KEY.replace(/^cfgk_/, ''), 'base64url');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(body.iv, 'base64'),
    { authTagLength: 16 });
  decipher.setAAD(Buffer.from(`config-response-v1\nGET\n${path}\n${nonce}`));
  decipher.setAuthTag(Buffer.from(body.tag, 'base64'));
  const plain = Buffer.concat([decipher.update(Buffer.from(body.data, 'base64')), decipher.final()]);
  console.log(JSON.parse(plain).values);
}

main();
```

#### Python

```python
# Python 3.8+, needs: pip install cryptography
import base64, json, os, secrets, urllib.request
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

path = "/config/billing"
nonce = secrets.token_urlsafe(16)
request = urllib.request.Request(os.environ["CONFIG_URL"] + "/api/v1" + path, headers={
    "Authorization": "Bearer " + os.environ["CONFIG_TOKEN"], "X-Config-Nonce": nonce})
with urllib.request.urlopen(request, timeout=5) as response:
    body = json.load(response)

key = base64.urlsafe_b64decode(os.environ["CONFIG_RESPONSE_KEY"][len("cfgk_"):] + "=")
iv, tag, data = (base64.b64decode(body[name]) for name in ("iv", "tag", "data"))
if len(tag) != 16:
    raise ValueError("bad tag")
context = "config-response-v1\nGET\n%s\n%s" % (path, nonce)
plain = AESGCM(key).decrypt(iv, data + tag, context.encode())
print(json.loads(plain)["values"])
```

#### PHP

```php
<?php
// PHP 8.1+, ext-curl and ext-openssl
$path = '/config/billing';
$nonce = bin2hex(random_bytes(16));

$curl = curl_init(getenv('CONFIG_URL') . '/api/v1' . $path);
curl_setopt_array($curl, [
    CURLOPT_RETURNTRANSFER => true,
    CURLOPT_TIMEOUT => 5,
    CURLOPT_HTTPHEADER => ['Authorization: Bearer ' . getenv('CONFIG_TOKEN'), 'X-Config-Nonce: ' . $nonce],
]);
$body = json_decode((string) curl_exec($curl), true);
if (curl_getinfo($curl, CURLINFO_RESPONSE_CODE) !== 200) {
    throw new RuntimeException($body['error'] ?? 'Request failed');
}

$key = base64_decode(strtr(substr(getenv('CONFIG_RESPONSE_KEY'), 5), '-_', '+/') . '=');
$tag = base64_decode($body['tag']);
if (strlen($tag) !== 16) {
    throw new RuntimeException('Bad tag'); // openssl_decrypt would accept a shorter one
}
$plain = openssl_decrypt(base64_decode($body['data']), 'aes-256-gcm', $key, OPENSSL_RAW_DATA,
    base64_decode($body['iv']), $tag, "config-response-v1\nGET\n$path\n$nonce");
if ($plain === false) {
    throw new RuntimeException('Cannot decrypt the response');
}
print_r(json_decode($plain, true)['values']);
```

## 4. Quick start

```bash
export CONFIG_URL=https://config.example.com
export CONFIG_TOKEN=cfg_...

curl -H "Authorization: Bearer $CONFIG_TOKEN" "$CONFIG_URL/api/v1/config/billing"
# {"module":"billing","values":{"currency":"EUR"}}
```

No certificate file is needed when the machine trusts the server's certificate. For an untrusted private CA, add `--cacert /path/to/ca.pem` or [install the CA](bootstrap.md#c-generated-certificate-development-or-internal-network) once.

If responses are encrypted, pipe the output through the Node.js client:

```bash
curl -s -H "Authorization: Bearer $CONFIG_TOKEN" "$CONFIG_URL/api/v1/config/billing" \
  | CONFIG_RESPONSE_KEY=$CONFIG_RESPONSE_KEY node configClient.js decrypt /config/billing
```

## 5. Client libraries

Each client is one file. Copy it into your project. All three:

- require `https://` unless you explicitly allow HTTP, and always verify HTTPS certificates;
- decrypt encrypted responses when given the response key, and refuse unencrypted ones;
- refuse redirects, so the token is not sent elsewhere;
- cache responses **in memory** (60 seconds by default) and revalidate with ETags;
- keep serving cached values for up to one more hour if the server is unreachable or returns 429 or 5xx;
- stop using cached values when the server rejects the token (401);
- clear their cache after writing.

A change made in the console therefore reaches your application within the cache lifetime. Keep the default unless you need faster updates. During a server outage, a revoked token cannot be detected, so cached values remain in use until the stale limit passes.

### HTTP and encrypted responses

| Option | Python | Node.js | PHP |
|---|---|---|---|
| Allow an `http://` URL | `allow_http=True` | `allowHttp: true` | `'allow_http' => true` |
| Response key | `response_key=...` | `responseKey: ...` | `'response_key' => ...` |
| Extra requirement for the key | `pip install cryptography` | none | `ext-openssl` |

A decryption failure (wrong or replaced key, or encryption switched off for the app) raises an error with status `422`; cached values are not used for it.

```python
config = ConfigClient(os.environ["CONFIG_URL"], os.environ["CONFIG_TOKEN"],
                      allow_http=os.environ.get("APP_ENV") == "uat",
                      response_key=os.environ.get("CONFIG_RESPONSE_KEY"))
```

### Python (3.8+, no dependencies for plain responses)

File: [`clients/python/config_client.py`](../clients/python/config_client.py)

```python
import os
from config_client import ConfigClient, ConfigError

config = ConfigClient(
    os.environ["CONFIG_URL"],
    os.environ["CONFIG_TOKEN"],
    ca_file=os.environ.get("CONFIG_CA"),   # only for a private CA
    cache_ttl=60,
    max_stale=3600,
)

currency = config.get("billing", "currency", default="USD")
billing = config.get_module("billing")     # {"currency": "EUR", ...}
everything = config.get_all()              # {"billing": {...}, "mail": {...}}

# Write tokens only
config.set("billing", "currency", "GBP")
config.set("billing", "gateway.key", "sk_...", secret=True)
config.delete("billing", "currency")

try:
    config.get("billing", "required.setting")
except ConfigError as err:
    print(err.status, err)                 # status is None if unreachable
```

### Node.js (18+, fetch or axios)

File: [`clients/node/configClient.js`](../clients/node/configClient.js) (CommonJS; ES modules can import it too)

```js
const { ConfigClient, ConfigError } = require('./configClient');

const config = new ConfigClient({
  baseUrl: process.env.CONFIG_URL,
  token: process.env.CONFIG_TOKEN,
  cacheTtlMs: 60_000,
  maxStaleMs: 3_600_000,
});

const currency = await config.get('billing', 'currency', 'USD');
const billing = await config.getModule('billing');
const everything = await config.getAll();

// Write tokens only
await config.set('billing', 'currency', 'GBP');
await config.set('billing', 'gateway.key', 'sk_...', { secret: true });
await config.delete('billing', 'currency');
```

Private CA with the built-in `fetch`: set the variable before Node starts.

```bash
NODE_EXTRA_CA_CERTS=/path/to/ca.pem node app.js
```

With axios (`npm install axios`):

```js
const fs = require('fs');
const https = require('https');
const axios = require('axios');

const config = new ConfigClient({
  baseUrl: process.env.CONFIG_URL,
  token: process.env.CONFIG_TOKEN,
  axios: axios.create({ httpsAgent: new https.Agent({ ca: fs.readFileSync('/path/to/ca.pem') }) }),
});
```

Do not add logging interceptors to that axios instance that record request headers: they contain the token.

### PHP (8.1+, ext-curl)

File: [`clients/php/ConfigClient.php`](../clients/php/ConfigClient.php)

```php
require __DIR__ . '/ConfigClient.php';

$config = new ConfigClient(getenv('CONFIG_URL'), getenv('CONFIG_TOKEN'), [
    'ca_file'   => getenv('CONFIG_CA') ?: null,  // only for a private CA
    'cache_ttl' => 60,
    'max_stale' => 3600,
    'apcu'      => true,                         // recommended under PHP-FPM
]);

$currency   = $config->get('billing', 'currency', 'USD');
$billing    = $config->getModule('billing');
$everything = $config->getAll();

// Write tokens only
$config->set('billing', 'currency', 'GBP');
$config->set('billing', 'gateway.key', 'sk_...', secret: true);
$config->delete('billing', 'currency');
```

Without `apcu`, the cache lasts only for the current PHP request, so a busy site calls the server on every page load and can hit the rate limit. APCu holds values in shared memory, readable by other code in the same PHP-FPM pool; do not share a pool between applications that must not see each other's secrets. JSON objects come back as associative arrays; pass `new stdClass()` to store an empty object.

## 6. HTTP API

Base path: `/api/v1`. Send `Authorization: Bearer <token>` on every request. Bodies and responses are JSON. HTTPS (TLS 1.2 or later), except as described in [application settings](#3-application-settings).

| Method and path | Token | Response (200) |
|---|---|---|
| `GET /config` | read | `{"tenant":"acme","app":"shop","modules":{"billing":{"currency":"EUR"}}}` |
| `GET /config/{module}` | read | `{"module":"billing","values":{"currency":"EUR"}}` |
| `GET /config/{module}/{key}` | read | `{"module":"billing","key":"currency","value":"EUR","version":1}` |
| `PUT /config/{module}/{key}` | write | `{"module":"billing","key":"currency","value":"GBP","version":2}` |
| `DELETE /config/{module}/{key}` | write | `{"module":"billing","deleted":"currency"}` |

Secret values are returned to tokens like any other value. "Secret" only affects how the console displays them.

### Writing

```json
{ "value": "GBP", "secret": false, "expectedVersion": 1 }
```

- `value` is required.
- `secret` is optional; if omitted, an existing key keeps its setting.
- `expectedVersion` is optional. The write succeeds only if the key is at that version (`0` means it must not exist). Otherwise you get `409` with `currentVersion`. Use it when more than one writer can change a key.

Writing creates keys, not modules. An administrator creates modules.

### Caching

`GET` responses carry an `ETag`. Send it back as `If-None-Match`; an unchanged resource returns `304` with no body. Responses are marked `Cache-Control: no-store`, so do not let proxies or disks keep them.

### Errors

Errors look like `{"error":"message"}`.

| Status | Meaning | What to do |
|---|---|---|
| 400 | Invalid key, body or JSON | Fix the request |
| 401 | Token missing, wrong, expired or revoked, or tenant suspended | Do not retry; contact your administrator |
| 403 | Read-only token used to write, HTTP not allowed for this app, or writing over HTTP to an app with encrypted responses | Fix the token or URL. If the token went over HTTP by mistake, replace it |
| 404 | Module or key not found, **or the token may not access that module** | Check names and token scope |
| 409 | Version conflict | Read again, then retry |
| 413 | Value or storage limit exceeded | Reduce the size |
| 429 | Rate limit | Wait for the `Retry-After` seconds |
| 5xx | Server problem | Retry with backoff; use cached values |

### Limits

| Limit | Value |
|---|---|
| Requests per token | 1,200 per minute |
| Failed authentications per IP address | 30 per minute |
| One value (as JSON) | 64 KB |
| Keys per app | 5,000 |
| Modules per app | 200 |
| Stored values per app | 5 MB |
| Module names | 1–63 of `a-z 0-9 - _`, starting with a letter or digit |
| Key names | 1–128 of `A-Z a-z 0-9 _ . -`, not starting with `.` or `-` |

`__proto__`, `constructor` and `prototype` are reserved. Integers above 2^53 lose precision; store them as strings.

## 7. Recommended application behaviour

1. **Fetch required settings at startup** and fail clearly if they are missing.
2. **Fetch whole modules**, not many single keys.
3. **Provide safe defaults** for optional settings.
4. **Plan for outages.** The client caches are in memory, so a process that restarts while the server is down has nothing cached. Decide whether it should wait, exit or use defaults.
5. **Re-read through the client** when you need a value, rather than storing it once, so changes take effect.

## 8. Troubleshooting

| Symptom | Likely cause |
|---|---|
| Certificate verification failed | Private CA not configured, or the hostname is not in the certificate. Do not disable verification. |
| 401 with a token that worked before | Expired, revoked, or the tenant is suspended |
| 404 for a module you can see in the console | The token is limited to other modules, or belongs to another app |
| Cannot decrypt, or status 422 | Wrong or replaced response key, or **Encrypt responses** is off for the app |
| Changes appear late | The client cache lifetime; call `clear_cache()` / `clearCache()` to force a refresh |
| Frequent 429 | Caching disabled, or PHP without APCu |

A full machine-readable description is in [`openapi.yaml`](../openapi.yaml).
