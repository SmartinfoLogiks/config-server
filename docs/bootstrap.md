# Install and start

How to set up Config Server on a new machine. Once it is running, continue with the [quickstart](quickstart.md).

## 1. Requirements

- Node.js 22 or later, with npm
- `bash` and `openssl`, only for the generated certificate
- A local disk for the data folder (not a network share)

Config Server is a single process with a local SQLite database. Run one instance per data folder.

## 2. Install

From the project folder:

```bash
npm install
cp -n .env.example .env
chmod 600 .env
```

On a server, use `npm ci --omit=dev` instead of `npm install`. `cp -n` leaves an existing `.env` untouched. Confirm you have version 2: `npm run` should list `start`, `cert` and `manage`.

## 3. Create the master key

Skip this step if `.env` already has a key.

```bash
node scripts/manage.js gen-key
```

The command only prints a key; it does not edit any file. Put the output in `.env`:

```ini
CONFIG_MASTER_KEY=<the generated key>
```

This key protects every stored value. **Store a copy somewhere safe and separate from the data. If it is lost, the data cannot be recovered.** Do not change it by editing `.env`; use [key rotation](#8-maintenance).

## 4. Set up HTTPS

Choose one.

### A. Certificate from a trusted authority (production)

Callers need no certificate file.

```ini
HOST=0.0.0.0
PORT=4000
TLS_CERT_FILE=/etc/config-server/fullchain.pem
TLS_KEY_FILE=/etc/config-server/privkey.pem
```

Restart the server after renewing the certificate.

### B. Behind a TLS reverse proxy

The proxy holds the certificate and forwards plain HTTP to Config Server on the same machine, with the header `X-Forwarded-Proto: https`.

```ini
TLS_MODE=proxy
HOST=127.0.0.1
PORT=4000
```

For a proxy on another host or container network, set:

```ini
TLS_MODE=proxy
HOST=0.0.0.0
PORT=5000
ALLOW_PUBLIC_PROXY_BIND=true
TRUST_PROXY=10.0.0.2
```

`TRUST_PROXY` is the proxy's address as this server sees it (an IP, a subnet, or a comma-separated list). Allow only the proxy to reach the port: this connection is not encrypted.

An nginx example. Serve Config Server at the root of its own host name, not under a path such as `/config/`:

```nginx
server {
    listen 443 ssl;
    server_name config.example.com;

    ssl_certificate     /etc/nginx/certs/fullchain.pem;
    ssl_certificate_key /etc/nginx/certs/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;

    client_max_body_size 11m;              # configuration imports

    location / {
        proxy_pass http://127.0.0.1:5000;  # Config Server address and PORT
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For $remote_addr;
    }
}
```

### C. Generated certificate (development or internal network)

For `localhost` and `127.0.0.1`:

```bash
npm run cert
```

Or, to add the names and IP addresses other machines will use to reach the server:

```bash
npm run cert -- config.internal.example 10.0.0.5
```

Use the address callers type, not `0.0.0.0`. To accept connections from other machines, also set `HOST=0.0.0.0` in `.env`.

This writes `certs/server.pem`, `certs/server.key` and `certs/ca.pem`. The certificate lasts 397 days. To make a new one, delete the `certs` folder and run the command again.

Because nobody else knows this authority, browsers and callers reject the certificate until each machine trusts `ca.pem`. Install it once per machine, and `curl` no longer needs `--cacert`:

| System | Command |
|---|---|
| macOS | `security add-trusted-cert -r trustRoot -k ~/Library/Keychains/login.keychain-db certs/ca.pem` |
| Debian, Ubuntu | `sudo cp certs/ca.pem /usr/local/share/ca-certificates/config-server.crt && sudo update-ca-certificates` |
| RHEL, Fedora | `sudo cp certs/ca.pem /etc/pki/ca-trust/source/anchors/config-server.pem && sudo update-ca-trust` |
| Windows | `certutil -addstore -user Root certs\ca.pem` |

Only trust a `ca.pem` that you copied from your own server. Some tools keep their own list instead of the system's:

- **Node.js:** start the application with `NODE_EXTRA_CA_CERTS=/path/to/ca.pem`.
- **Python:** on some installations, including the python.org build for macOS, pass `ca_file=` to the client.
- **Homebrew curl** and similar builds: pass `--cacert`, or set `CURL_CA_BUNDLE`.

## 5. Plain HTTP for test environments (UAT)

Off by default. To let test applications call the server without TLS, add to `.env`:

```ini
ALLOW_HTTP=true
HTTP_PORT=4080
HTTP_HOST=0.0.0.0    # reachable from other machines; defaults to HOST
```

Then open each application that should use it and turn on **Allow plain HTTP** under **Application settings**. The separate **Encrypt responses** switch decides whether its responses are encrypted:

| Encrypt responses | Allow plain HTTP | Over HTTPS | Over HTTP |
|---|---|---|---|
| off | off (default) | read and write | refused |
| on | off | read and write, encrypted | refused |
| off | on | read and write | read and write |
| on | on | read and write, encrypted | read only, encrypted |

The HTTP port serves only the application API (`/api/v1`) and `/health`. The console and sign-in stay on HTTPS.

> **Warning:** API tokens sent over HTTP can be read by anyone able to watch the network. Without response encryption, so can every value, including secrets. Never set `ALLOW_HTTP=true` in production, and never reuse a test token, key or secret in production.

## 6. Create the first administrator

```bash
node scripts/manage.js create-superadmin root
```

It prints a one-time password.

## 7. Start

```bash
npm start
```

Expected output:

```
Config server listening on https 127.0.0.1:4000
Open https://127.0.0.1:4000 (https, not http)
Superadmin changes to tenant data: disabled
```

Check it, then open the same address in a browser and sign in:

```bash
curl --cacert certs/ca.pem https://127.0.0.1:4000/health   # {"status":"ok"}
```

Leave out `--cacert` if the certificate is trusted by the machine.

### Run as a service (Linux, systemd)

Run it as its own unprivileged user. Adjust the paths:

```ini
# /etc/systemd/system/config-server.service
[Unit]
Description=Config Server
After=network.target

[Service]
User=configserver
WorkingDirectory=/opt/config-server
ExecStart=/usr/bin/node server.js
Restart=on-failure
UMask=0077
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=/opt/config-server/data

[Install]
WantedBy=multi-user.target
```

```bash
sudo mkdir -p /opt/config-server/data && sudo chown configserver: /opt/config-server/data
sudo systemctl enable --now config-server
journalctl -u config-server -f
```

The user must be able to read `.env` and the certificate files.

## 8. Maintenance

```bash
node scripts/manage.js backup [directory]                  # safe while running
node scripts/manage.js reset-password <user> [--reset-mfa]
node scripts/manage.js check                               # could the server start?
NEW_CONFIG_MASTER_KEY=... node scripts/manage.js rotate-master-key   # server stopped
```

- **Upgrade:** back up, stop, update the code, run `npm ci --omit=dev`, start. Database changes are applied at startup.
- **Restore:** stop, replace `data/config.db` with the backup, delete `config.db-wal` and `config.db-shm`, and start with the master key in use when the backup was made.
- **Rotate the master key:** stop, back up, run `rotate-master-key`, put the new key in `.env`, start.

## 9. Update and restart from the console

Superadmins have an **Updates** page that compares the server with its Git remote and offers **Check for updates**, **Update** and **Restart**. Checking is always available. To allow the other two, add to `.env` and restart once by hand:

```ini
ALLOW_WEB_UPDATE=true
```

> **Warning:** with this on, a superadmin, or anyone who can push to the remote branch, controls the code this server runs. Protect both accordingly.

**Requirements**

- The project folder is a Git clone on a branch that tracks the remote.
- The user running the server can fetch without being asked for a password (for example with a read-only deploy key), and can write to the project folder.
- PM2 or systemd restarts the server when it exits. Set `SUPERVISED=true` if another tool does. Without one, Restart is unavailable and you restart manually after an update.
- Under systemd with the unit above, add the project folder to `ReadWritePaths=`, and note that `ProtectHome=true` hides SSH keys kept in a home folder.

**What Update does**

1. Backs up the database to `data/backups/`.
2. Fast-forwards to the remote branch.
3. If `package.json` or the lock file changed, runs `npm ci --omit=dev` with the same Node.js that runs the server.
4. Applies database changes and verifies that the new version loads.
5. Restarts.

If step 3 or 4 fails, the previous code and packages are put back, and the server keeps running. This does not cover a version that passes those checks and then fails while running, and database changes are not undone automatically: use the backup.

Updating is refused if tracked files were edited on the server or the server has its own commits. Keep local settings in `.env` or untracked files. Changes to a PM2 ecosystem file or systemd unit still need to be applied by hand.

## 10. If it does not work

| Symptom | Cause and fix |
|---|---|
| `Missing script: "cert"`, or `Cannot find module '…/scripts/manage.js'` | You are outside the project folder, or this copy of the code is version 1. `grep '"version"' package.json` must show 2.x. Update the code, then run `npm install` |
| `compiled against a different Node.js version` | Packages were installed with another Node.js. Reinstall with the one that runs the server: `rm -rf node_modules && npm ci --omit=dev` |
| Updates page: `Could not reach the Git remote` | The server's user cannot fetch without a prompt. Test with `git fetch` as that user |
| `server.key already exists` | A certificate is already there. Keep it, or delete `certs/` to make a new one |
| `FATAL: CONFIG_MASTER_KEY must be set…` | Add a key of at least 32 characters to `.env` |
| `FATAL: CONFIG_MASTER_KEY does not match this database` | The key differs from the one that created `data/`. Restore the original key |
| `FATAL: TLS file not found` | Run `npm run cert`, or correct `TLS_CERT_FILE` and `TLS_KEY_FILE` |
| `FATAL: … EADDRINUSE` | Another process uses the port. Change `PORT` or `HTTP_PORT` |
| Browser cannot open the address | Use `https://`, not `http://` |
| Hangs on `https://localhost:5000` on macOS | AirPlay uses port 5000. Use another port, or `127.0.0.1` |
| Unreachable from another machine | `HOST` is `127.0.0.1` by default. Set `HOST=0.0.0.0` and open the firewall |
| Certificate error | The machine does not trust the authority, or the name used is not in the certificate |

All settings are explained in the [configuration reference](configuration.md). Before production use, work through its [checklist](../README.md#production-checklist).
