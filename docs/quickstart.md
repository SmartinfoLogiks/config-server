# Quickstart

From a running server to your application reading its first setting, in about five minutes. To install and start the server, see [bootstrap](bootstrap.md); for the `.env` settings, the [configuration reference](configuration.md).

## In a hurry: local setup

Run these from the project folder:

```bash
npm install
cp -n .env.example .env
node scripts/manage.js gen-key
npm run cert
node scripts/manage.js create-superadmin root
npm start
```

`gen-key` only prints a key: paste it into `.env` as `CONFIG_MASTER_KEY`. If `.env` already has a key, skip that step, and if `certs/` exists, skip `npm run cert`. Note the one-time password printed by `create-superadmin`.

Open `https://127.0.0.1:4000` (use your `PORT` if you changed it). The browser warns about the local certificate until you [trust it](bootstrap.md#c-generated-certificate-development-or-internal-network).

## 1. Sign in

Sign in as `root` with the one-time password and choose a new one (at least 12 characters). Turn on two-factor authentication under **My account**.

## 2. Create a tenant and its administrator

1. **Tenants → New tenant**: identifier `acme`.
2. **Users → New user**: username `alice`, role **Tenant admin**, tenant `acme`. Copy the one-time password.
3. Sign out, then sign in as `alice` and set a password.

A superadmin can view tenant data but not change it. To do steps 3 to 5 as `root` instead, set `SUPERADMIN_TENANT_WRITE=true` in `.env` and restart.

## 3. Add configuration

1. **Applications → New app**: identifier `shop`.
2. Open `shop`, then **New module**: `billing`.
3. Open `billing`, then **New key**: key `currency`, type Text, value `EUR`.

To enter many keys at once, switch the module to **JSON**, paste an object and choose **Review and save**:

```json
{
  "currency": "EUR",
  "retry": { "maxRetries": 3 },
  "gateway.key": "sk_example_123"
}
```

Add `gateway.key` to **Secret keys** to mask it in the console.

## 4. Create a token

On the `shop` page choose **New token**. Keep **Read only** unless the application must write. Copy the token now: it is not shown again.

```bash
export CONFIG_TOKEN=cfg_...
```

## 5. Read it

**Application settings**, at the top of the application page, has two switches (also offered when creating an app) and shows the matching command, ready to copy.

### Default: HTTPS, plain responses

```bash
curl -H "Authorization: Bearer $CONFIG_TOKEN" \
  https://config.example.com/api/v1/config/billing
```

```json
{"module":"billing","values":{"currency":"EUR"}}
```

No certificate file is needed when the machine trusts the server's certificate. With the local development certificate, either [trust it once](bootstrap.md#c-generated-certificate-development-or-internal-network) or add `--cacert certs/ca.pem`.

### Plain HTTP (test environments)

Needs `ALLOW_HTTP=true` on the server and **Allow plain HTTP** on the application.

```bash
curl -H "Authorization: Bearer $CONFIG_TOKEN" \
  http://config.uat.example:4080/api/v1/config/billing
```

### Encrypted responses

Turn on **Encrypt responses** and copy the response key shown. It works over HTTPS; add **Allow plain HTTP** to read over HTTP, as here.

```bash
export CONFIG_RESPONSE_KEY=cfgk_...
curl -s -H "Authorization: Bearer $CONFIG_TOKEN" \
  http://config.uat.example:4080/api/v1/config/billing \
  | node clients/node/configClient.js decrypt /config/billing
```

Without the last line you see only ciphertext. The path after `decrypt` must be the part of the URL after `/api/v1`.

## 6. Use it in your application

Copy one client file into your project:

```python
config = ConfigClient(os.environ["CONFIG_URL"], os.environ["CONFIG_TOKEN"])
currency = config.get("billing", "currency", default="USD")
```

```js
const config = new ConfigClient({ baseUrl: process.env.CONFIG_URL, token: process.env.CONFIG_TOKEN });
const currency = await config.get('billing', 'currency', 'USD');
```

```php
$config = new ConfigClient(getenv('CONFIG_URL'), getenv('CONFIG_TOKEN'));
$currency = $config->get('billing', 'currency', 'USD');
```

HTTP and encrypted responses need extra options. See the [integration guide](integration.md).

## Next

- [Integration guide](integration.md): API, clients, caching and errors
- [Sample requests](../curl.txt), including the management API
- [Production checklist](../README.md#production-checklist)
