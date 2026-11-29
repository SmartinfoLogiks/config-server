# Configuration reference (`.env`)

Every setting Config Server reads. To install and start the server, see [bootstrap](bootstrap.md).

- [How settings are read](#how-settings-are-read)
- [Summary](#summary)
- [Required](#required)
- [Network and storage](#network-and-storage)
- [TLS](#tls)
- [Reverse proxy](#reverse-proxy)
- [Plain HTTP for test environments](#plain-http-for-test-environments)
- [Administration](#administration)
- [Variables that do not belong in `.env`](#variables-that-do-not-belong-in-env)
- [Complete examples](#complete-examples)
- [Troubleshooting](#troubleshooting)

## How settings are read

- The file is `.env` in the project folder. Start from the template: `cp -n .env.example .env`.
- It holds secrets, so restrict it: `chmod 600 .env`. Never commit it.
- Settings are read **when the process starts**. Restart after every change.
- **A variable already set in the environment wins over `.env`.** This includes variables from your shell, a systemd unit or PM2. PM2 remembers the environment an app was started with, so after removing a variable there, delete the app from PM2 and start it again.

### Syntax

```ini
# A comment
NAME=value
NAME=value            # a trailing comment
NAME="value with a # character"
```

- No `export`, and no spaces needed around `=`.
- An unquoted `#` starts a comment, so quote any value that contains one.
- `true` and `false` switches must be written exactly like that, in lower case. `TRUE`, `1` or `yes` stop the server from starting (`SUPERVISED` instead treats them as off).
- To use a default, remove the line or comment it out. **Do not leave `PORT=` empty:** the server then picks a random port.

### Check before restarting

```bash
node scripts/manage.js check
```

It reads the settings, loads the code and certificates, and prints `The server can start.` or the problem. It changes nothing. It does not test whether the ports are free or whether the master key matches the database.

## Summary

| Variable | Default | Purpose |
|---|---|---|
| [`CONFIG_MASTER_KEY`](#config_master_key) | none, required | Protects all encryption keys |
| [`HOST`](#host) | `127.0.0.1` | Listen address |
| [`PORT`](#port) | `4000` | Listen port |
| [`DATA_DIR`](#data_dir) | `./data` | Database folder |
| [`TLS_MODE`](#tls_mode) | `native` | Who serves HTTPS |
| [`TLS_CERT_FILE`](#tls_cert_file-and-tls_key_file) | `./certs/server.pem` | Certificate |
| [`TLS_KEY_FILE`](#tls_cert_file-and-tls_key_file) | `./certs/server.key` | Private key |
| [`TRUST_PROXY`](#trust_proxy) | `loopback` | Which proxy to believe |
| [`ALLOW_PUBLIC_PROXY_BIND`](#allow_public_proxy_bind) | off | Proxy mode on a network address |
| [`ALLOW_HTTP`](#allow_http) | `false` | Plain HTTP listener for testing |
| [`HTTP_PORT`](#http_port) | `4080` | Plain HTTP port |
| [`HTTP_HOST`](#http_host) | value of `HOST` | Plain HTTP address |
| [`SUPERADMIN_TENANT_WRITE`](#superadmin_tenant_write) | `false` | Superadmins may change tenant data |
| [`ALLOW_WEB_UPDATE`](#allow_web_update) | `false` | Update and restart from the console |
| [`SUPERVISED`](#supervised) | off | Something else restarts the server |

## Required

### `CONFIG_MASTER_KEY`

The secret from which the server derives the key that protects every other key: tenant data keys, the two-factor key and the token-hashing key.

| | |
|---|---|
| Default | none; the server will not start without it |
| Value | at least 32 characters, random |
| Generate | `node scripts/manage.js gen-key` (prints a key, edits nothing) |

```ini
CONFIG_MASTER_KEY=paste-the-generated-key-here
```

- **If you lose it, the stored data cannot be recovered.** Keep a copy away from the server and its backups.
- It must match the database. A different value stops the server with `CONFIG_MASTER_KEY does not match this database`.
- **Do not change it by editing `.env`.** Stop the server, back up, then rotate:

  ```bash
  NEW_CONFIG_MASTER_KEY="the new key" node scripts/manage.js rotate-master-key
  ```

  Then put the new key in `.env` and start. API tokens keep working. Older backups still need the old key.
- Use a different key for each environment.
- In production, prefer supplying it from a secrets manager or a service credential over a file next to the data.

## Network and storage

### `HOST`

The address the server listens on.

| Value | Reachable from |
|---|---|
| `127.0.0.1` (default) | this machine only |
| `0.0.0.0` | any IPv4 interface |
| `::` | any IPv6 interface, and on most systems IPv4 too |
| a specific address, such as `10.0.0.5` | that interface |

`0.0.0.0` is not an address to browse to: callers use the server's IP address or host name, which the certificate must cover. Restrict access with a firewall. In proxy mode, see [`ALLOW_PUBLIC_PROXY_BIND`](#allow_public_proxy_bind).

Some shells set a variable called `HOST` to the machine name. If the server listens somewhere unexpected, check `echo $HOST`, since the environment wins over `.env`.

### `PORT`

Port for HTTPS, or in proxy mode for the proxy's plain HTTP. Default `4000`. Whole number from 1 to 65535 (`0` picks a random port and is meant for tests).

- Ports below 1024 need extra privileges on Linux. Prefer a high port, or a reverse proxy on 443.
- On macOS, avoid `5000`: AirPlay Receiver uses it.

### `DATA_DIR`

Folder for the SQLite database, update backups and the record of the last update. Default `./data`. A relative path is relative to the project folder.

```ini
DATA_DIR=/var/lib/config-server
```

- Created if missing, readable by its owner only. The server's user must be able to write to it.
- Use a local disk, not a network share, and one server per folder.
- Changing it does not move data. Stop the server and move the folder yourself, or you start with an empty database.

## TLS

### `TLS_MODE`

| Value | Meaning |
|---|---|
| `native` (default) | this process serves HTTPS, using the certificate files below |
| `proxy` | a reverse proxy serves HTTPS and forwards plain HTTP here with `X-Forwarded-Proto: https` |

In proxy mode, requests without that header are refused with `403 HTTPS is required`.

### `TLS_CERT_FILE` and `TLS_KEY_FILE`

The certificate and its private key, in PEM format. Used in native mode only. Defaults: `./certs/server.pem` and `./certs/server.key`. Relative paths are relative to the project folder.

```ini
TLS_CERT_FILE=/etc/letsencrypt/live/config.example.com/fullchain.pem
TLS_KEY_FILE=/etc/letsencrypt/live/config.example.com/privkey.pem
```

- Include the intermediate certificates in the certificate file (the "full chain").
- The key must not be encrypted with a passphrase, and the server's user must be able to read both files.
- Restart after renewing a certificate.
- `npm run cert` writes the default files for development or an internal network. See [bootstrap](bootstrap.md#c-generated-certificate-development-or-internal-network).

## Reverse proxy

These apply only with `TLS_MODE=proxy`. A full nginx example is in [bootstrap](bootstrap.md#b-behind-a-tls-reverse-proxy).

### `TRUST_PROXY`

Which connecting addresses may set `X-Forwarded-Proto` and `X-Forwarded-For`. Default `loopback`: a proxy on the same machine.

| Value | Trusts |
|---|---|
| `loopback` | `127.0.0.1` and `::1` |
| `uniquelocal` | private network ranges |
| `10.0.0.2` | one address |
| `10.0.0.0/24` | a subnet |
| `loopback, 10.0.0.2` | several, comma separated |

- Give the proxy's address **as this server sees it**. Containers and load balancers often appear under a different address.
- Be as narrow as possible. A trusted caller can claim any client address, which affects rate limits and the audit log.
- Host names, `true` and hop counts such as `1` do not work.

### `ALLOW_PUBLIC_PROXY_BIND`

In proxy mode the connection to this server is **not encrypted**, so it only accepts `HOST` values of `127.0.0.1`, `::1` or `localhost`. Set `true` to permit another address, for a proxy on a different machine or container.

```ini
TLS_MODE=proxy
HOST=0.0.0.0
ALLOW_PUBLIC_PROXY_BIND=true
TRUST_PROXY=10.0.0.2
```

Do this only on an isolated network, with a firewall that lets nothing but the proxy reach the port.

## Plain HTTP for test environments

### `ALLOW_HTTP`

`true` opens a **second** listener without TLS, for UAT and similar environments. Default `false`. HTTPS keeps working on `PORT`.

It is only the first of two switches. Each application also needs **Allow plain HTTP** under its Application settings.

- The HTTP port serves only the application API (`/api/v1`) and `/health`. The console and sign-in are never available there.
- Applications with **Encrypt responses** on can only read over HTTP.
- **Tokens sent over HTTP are readable on the network**, and without response encryption so are all values. Never enable this in production, and do not reuse test credentials there.

### `HTTP_PORT`

Port of the plain HTTP listener. Default `4080`. Must differ from `PORT`. Ignored unless `ALLOW_HTTP=true`.

### `HTTP_HOST`

Address of the plain HTTP listener. Defaults to the value of `HOST`. Use it to expose the two listeners differently, for example HTTPS locally and test HTTP to the network:

```ini
HOST=127.0.0.1
ALLOW_HTTP=true
HTTP_HOST=0.0.0.0
```

With `HOST=0.0.0.0` and no `HTTP_HOST`, the HTTP port is exposed to the network too.

## Administration

### `SUPERADMIN_TENANT_WRITE`

Default `false`: superadmins manage tenants and users, and can view and export tenant configuration but not change it. Revoking a token is always allowed.

`true` also lets them create and change a tenant's applications, settings, modules, keys and tokens. Those audit entries are marked "on behalf of tenant".

It prevents accidental changes but is not a hard boundary: a superadmin can still create or reset a tenant admin account. Superadmins can read secrets either way.

### `ALLOW_WEB_UPDATE`

Default `false`. `true` enables **Update** and **Restart** on the Updates page, for superadmins who re-enter their password. **Check for updates** works either way.

**With this on, a superadmin account, or anyone who can push to the tracked Git branch, controls the code this server runs.** Requirements and behaviour are in [bootstrap](bootstrap.md#9-update-and-restart-from-the-console).

### `SUPERVISED`

PM2 and systemd are detected automatically. Set `SUPERVISED=true` when **something else** restarts the server after it exits, such as a container restart policy. A restart exits with code `75`, so a "restart on failure" policy works.

Do not set it if nothing restarts the server: **Restart** would stop it for good.

## Variables that do not belong in `.env`

Set these in the environment of the command or service. Writing them in `.env` has no effect or is a bad idea.

| Variable | Used by | Purpose |
|---|---|---|
| `NEW_CONFIG_MASTER_KEY` | `manage.js rotate-master-key` | The new key. Pass it on the command line only; do not leave it in a file |
| `CONFIG_ENV_FILE` | server and `manage.js` | Path of a different settings file, instead of `.env` |
| `CERT_DIR` | `npm run cert` | Folder to write the certificate to |
| `GIT_SSH_COMMAND` | Updates page | Custom SSH command for `git fetch`, for example to choose a deploy key. Set it in the PM2 or systemd environment |
| `pm_id`, `INVOCATION_ID`, `SYSTEMD_EXEC_PID` | Updates page | Set by PM2 and systemd for detection. Do not set them yourself |

Settings for **client applications** (`CONFIG_URL`, `CONFIG_TOKEN`, `CONFIG_RESPONSE_KEY`) belong to those applications; see the [integration guide](integration.md).

`CONFIG_API_KEY` from version 1 is no longer used and can be removed.

## Complete examples

### Local development

```ini
CONFIG_MASTER_KEY=<generated key>
HOST=127.0.0.1
PORT=4000
```

Run `npm run cert` once.

### Test environment (UAT)

```ini
CONFIG_MASTER_KEY=<a key used only in UAT>
HOST=0.0.0.0
PORT=5000
ALLOW_HTTP=true
HTTP_PORT=4080
SUPERADMIN_TENANT_WRITE=true
```

### Production, server holds the certificate

```ini
CONFIG_MASTER_KEY=<production key>
HOST=0.0.0.0
PORT=8443
DATA_DIR=/var/lib/config-server
TLS_CERT_FILE=/etc/config-server/fullchain.pem
TLS_KEY_FILE=/etc/config-server/privkey.pem
SUPERADMIN_TENANT_WRITE=false
ALLOW_HTTP=false
ALLOW_WEB_UPDATE=false
```

### Production, behind a proxy on the same machine

```ini
CONFIG_MASTER_KEY=<production key>
TLS_MODE=proxy
HOST=127.0.0.1
PORT=5000
DATA_DIR=/var/lib/config-server
```

## Troubleshooting

| Message or symptom | Fix |
|---|---|
| `CONFIG_MASTER_KEY must be set to at least 32 characters` | Add a long enough key. Check that `.env` is in the project folder |
| `CONFIG_MASTER_KEY does not match this database` | Restore the original key, or point `DATA_DIR` at the matching database |
| `… must be "true" or "false"` | Use lower-case `true` or `false` |
| `TLS_MODE=proxy serves plain HTTP, so HOST must be loopback` | Use `HOST=127.0.0.1`, or see [`ALLOW_PUBLIC_PROXY_BIND`](#allow_public_proxy_bind) |
| `invalid IP address: …` | `TRUST_PROXY` accepts addresses, subnets and the keywords above only |
| `TLS file not found` | Correct the paths, or run `npm run cert` |
| `EADDRINUSE` | The port is taken; change `PORT` or `HTTP_PORT` |
| A change has no effect | Restart; then check for the same variable in the shell, PM2 or systemd environment |
| The server listens on a random port | `PORT=` is empty |
