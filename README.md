# Config Server

Multi-tenant configuration management: tenants → apps → modules → keys, with a web console, a token-authenticated API, encryption at rest and TLS in transit. All data is stored in a local SQLite database.

- **First steps** are in [docs/quickstart.md](docs/quickstart.md)
- **Installation and startup** are in [docs/bootstrap.md](docs/bootstrap.md)
- **Every `.env` setting** is explained in [docs/configuration.md](docs/configuration.md)
- **Applications** integrate using [docs/integration.md](docs/integration.md)
- **Sample requests** are in [curl.txt](curl.txt)
- **API specification** is in [openapi.yaml](openapi.yaml)
- **Clients** (one file each): [Python](clients/python/config_client.py), [Node.js](clients/node/configClient.js), [PHP](clients/php/ConfigClient.php)

## Quick start

Requires Node.js 22 or later, and `openssl` for the development certificate.

Run these from the project folder:

```bash
npm install
cp -n .env.example .env
node scripts/manage.js gen-key
npm run cert
node scripts/manage.js create-superadmin root
npm start
```

- `cp -n` leaves an existing `.env` untouched.
- `gen-key` only prints a key. Put it in `.env` as `CONFIG_MASTER_KEY`. **Skip this step if `.env` already has one:** changing it makes existing data unreadable.
- `npm run cert` creates a development certificate in `certs/`. Skip it if that folder exists.
- `create-superadmin` prints a one-time password.

Open `https://127.0.0.1:4000` (or your `PORT`). Use `https`; plain HTTP is not served. Browsers warn about the development certificate until you trust `certs/ca.pem`.

On macOS, avoid port 5000: AirPlay Receiver uses it.

## Roles

| Capability | superadmin | tenantadmin |
|---|---|---|
| Create, suspend and delete tenants | yes | no |
| Create superadmins | yes | no |
| Manage tenant admins | all tenants | own tenant |
| View apps, modules, config values and tokens; export | all tenants | own tenant |
| Change apps, modules, config values and tokens; import | only if enabled | own tenant |
| Revoke a token | all tenants | own tenant |
| Search, reports and audit log | everything | own tenant |

Superadmins can read every tenant's values, including secrets. Reveals and exports are audited.

**Acting on behalf of tenants** is off by default. Set `SUPERADMIN_TENANT_WRITE=true` in `.env` and restart to let superadmins create and change a tenant's apps, modules, keys and tokens; those audit entries are marked "on behalf of tenant". The switch prevents accidental changes but is not a hard boundary: a superadmin can still create or reset a tenant admin account.

## Web console

- **Dashboard** with counts, recent activity and items needing attention
- **Configuration:** tenants, applications, key search and all API tokens
- **Module editor** as a table, or as one JSON document with a preview of changes before saving
- **Reports:** usage and quotas, activity, token health and security, with CSV export
- **Administration:** users, filterable audit log, system information, [updates and restart](docs/bootstrap.md#9-update-and-restart-from-the-console)

Applications do not log in as users. They use **API tokens**, each limited to one app, optionally to certain modules, read-only or read/write, with an expiry date.

## Configuration

Summary below; details, examples and troubleshooting are in the [configuration reference](docs/configuration.md).

| Variable | Default | Purpose |
|---|---|---|
| `CONFIG_MASTER_KEY` | required | At least 32 random characters. Protects all encryption keys. |
| `HOST` | `127.0.0.1` | Listen address. Set `0.0.0.0` to accept remote connections. |
| `PORT` | `4000` | Listen port |
| `DATA_DIR` | `./data` | Database directory |
| `SUPERADMIN_TENANT_WRITE` | `false` | Allow superadmins to change tenant data |
| `TLS_MODE` | `native` | `native`: the server serves HTTPS. `proxy`: a reverse proxy terminates TLS. |
| `TLS_CERT_FILE`, `TLS_KEY_FILE` | `./certs/server.pem`, `./certs/server.key` | Used in native mode |
| `ALLOW_HTTP` | `false` | Test environments: also serve the application API over plain HTTP |
| `HTTP_PORT`, `HTTP_HOST` | `4080`, same as `HOST` | Where the plain HTTP listener is |
| `ALLOW_WEB_UPDATE` | `false` | Allow updating and restarting from the console |
| `SUPERVISED` | unset | `true` if a tool other than PM2 or systemd restarts the server |
| `TRUST_PROXY` | `loopback` | Proxy mode: addresses allowed to set `X-Forwarded-*` |
| `ALLOW_PUBLIC_PROXY_BIND` | unset | Proxy mode: permit a non-loopback `HOST` on an isolated network |

## Application settings

Each application has two independent switches, set on its page (with a matching curl command) or when it is created:

- **Encrypt responses:** successful API responses are encrypted with a per-application key, over HTTPS and HTTP.
- **Allow plain HTTP:** off by default. HTTP also needs `ALLOW_HTTP=true` on the server. With encryption on, HTTP is read only.

No certificate file is needed by callers that trust the server's certificate. The console is always HTTPS only. Details: [integration guide](docs/integration.md#3-application-settings).

## Security design

**At rest**

- Each tenant has its own random AES-256-GCM key. Every value is encrypted with it and bound to its tenant, module and key name, so ciphertext copied to another row does not decrypt.
- Tenant keys, the two-factor key and the token-hashing key are stored only after being encrypted ("wrapped") with a key derived from `CONFIG_MASTER_KEY` using scrypt.
- Passwords are hashed with scrypt. API tokens and session ids are stored as HMAC-SHA256 values.
- The database is created readable by its owner only.

**What is not encrypted:** tenant, app, module and key *names*, usernames, token names, timestamps, value sizes and the audit log. Do not put secrets in names. Use full-disk encryption if this metadata is sensitive.

**In transit:** TLS 1.2 or later, HSTS, and requests not received over TLS are refused (except `/health`). The clients always verify certificates.

**The exception** is `ALLOW_HTTP=true`, for test environments. Tokens sent over HTTP are readable on the network. Without response encryption so are values; encrypted responses keep values unreadable and blocks writes, but not token theft or interference with `304` revalidation. Response keys are stored encrypted with the tenant key.

**Accounts:** one-time passwords that must be changed, 12-character minimum, optional TOTP two-factor authentication, lockout for 15 minutes after 5 failures, rate limiting, sessions that expire after 30 idle minutes or 8 hours, `__Host-` cookies (`Secure`, `HttpOnly`, `SameSite=Strict`), CSRF tokens and a strict Content Security Policy.

**Limits of this design**

- The server holds the keys in memory. Anyone with the master key and the database, or control of the running host, can read everything.
- Two-factor authentication is available but not enforced.
- Account lockout can be used by someone who knows a username to lock that user out temporarily.
- Rate limits are per process and reset on restart.
- The audit log is not tamper-evident and is never pruned.
- This code has automated tests but no independent security audit. Get one before storing high-value secrets.

## Production checklist

1. Use a certificate from a trusted CA, or a TLS proxy (`TLS_MODE=proxy`).
2. Supply `CONFIG_MASTER_KEY` from a secrets manager or service credential, not a file next to the data.
3. Keep `ALLOW_HTTP=false`, and leave `ALLOW_WEB_UPDATE` off unless you need it.
4. Run as a dedicated unprivileged user under a process supervisor (systemd, a container runtime).
5. Restrict network access to the console and API.
6. Enable two-factor authentication for every administrator.
7. Schedule backups, copy them off the host, and test a restore.
8. Ship the JSON logs somewhere central; alert on `auth.failed` and `auth.locked` audit entries.
9. Run `npm audit` regularly.

This is a **single-host** service: SQLite is a local file, so do not place it on a network filesystem or run it on several machines.

## Operations

```bash
node scripts/manage.js backup [directory]               # safe while running
node scripts/manage.js check                            # could the server start?
node scripts/manage.js reset-password <user> [--reset-mfa]
NEW_CONFIG_MASTER_KEY=... node scripts/manage.js rotate-master-key
```

**Restore:** stop the server, replace `data/config.db` with the backup, delete any `config.db-wal` and `config.db-shm` files, and start with the master key that was in use when the backup was made.

**Rotate the master key:** stop the server, back up, run `rotate-master-key`, update `CONFIG_MASTER_KEY`, start. API tokens keep working. Older backups still need the old key.

**Losing the master key makes the data unrecoverable.**

## Testing

```bash
npm test
```

Tests start their own HTTPS server in a temporary directory and never touch your data. The axios and PHP client tests are skipped unless axios can be resolved and PHP is installed (or `PHP_DOCKER_IMAGE=php:8.3-cli` is set).

## Upgrading from version 1

Version 2 is not compatible with version 1:

- `/config` and `/admin` are replaced by `/api/v1` and `/api/admin`.
- `CONFIG_API_KEY` is no longer used. Create API tokens instead.
- The server listens on `127.0.0.1` by default and requires TLS.
- `config-store.enc` is not read. To move old data, export it with version 1 (`GET /admin/export`), then import it into an app as `{"mode":"merge","modules":{"<module>":{"<key>":{"value":...}}}}`.

## License

MIT
