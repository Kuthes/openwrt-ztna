# AppGate Central Server (Rust)

Lightweight centralized management server for OpenWrt AppGate (`appgated`) deployments. Designed for small rental customers (2-3 APs + 1 switch per site) with a single-binary web UI and no CLI access needed for site admins.

## Phase 1 Scope
- Single mini-box per customer site (the SQLite `sites` table already supports Phase 2 multi-site expansion).
- Pull-based `ETag` config sync (`GET /api/v1/ap/config` with `If-None-Match` -> `304 Not Modified`).
- Automatic SHA-256 verified OTA binary delivery (`GET /api/v1/ap/binary`).
- Embedded Web UI compiled into the binary via `include_str!`.
- `accounts.password` at-rest encryption in SQLite via AES-256-GCM when `--master-key` (`APPGATE_MASTER_KEY`) is set (stored in plaintext when unset; `chmod 600` on `appgate.db` recommended either way).

## Build & Run

```powershell
# Run tests
cargo test

# Build optimized release binary (stripped, LTO, opt-level="z")
cargo build --release

# Run server (prints a generated admin password on first launch if --admin-pass is omitted)
.\target\release\appgate-central.exe --listen 0.0.0.0:8443 --db .\appgate.db --site-name "Default Site"
```

### CLI Flags / Environment Variables
| Flag | Env Var | Default | Description |
| --- | --- | --- | --- |
| `--listen` | `APPGATE_LISTEN` | `0.0.0.0:8443` | Bind address |
| `--db` | `APPGATE_DB` | `./appgate.db` | SQLite database path |
| `--admin-user` | `APPGATE_ADMIN_USER` | `admin` | Initial admin username |
| `--admin-pass` | `APPGATE_ADMIN_PASS` | *(auto-generated)* | Initial admin password |
| `--site-name` | `APPGATE_SITE_NAME` | `Default Site` | Initial site name |
| `--secure-cookies` | `APPGATE_SECURE_COOKIES` | `false` | Set `Secure` cookie flag (auto-enabled with TLS) |
| `--tls-cert` | `APPGATE_TLS_CERT` | *(unset)* | PEM certificate path for HTTPS/TLS |
| `--tls-key` | `APPGATE_TLS_KEY` | *(unset)* | PEM private key path for HTTPS/TLS |
| `--master-key` | `APPGATE_MASTER_KEY` | *(unset)* | Master secret to encrypt `accounts.password` (AES-256-GCM) |

## Production Installation Options

### 1. Zero-Touch Multi-AP Onboarding (`ENROLL_KEY`)
1. Start `appgate-central` with `--tls-cert` and `--tls-key` (HTTPS is required in production so `ENROLL_KEY` and `AP_TOKEN` are never sent in plaintext).
2. Open **Access Points** in the Web UI and copy the **Zero-Touch AP Onboarding** `/etc/appgate-sync.conf` snippet (`CENTRAL_URL` + `ENROLL_KEY`).
3. Every AP booted with that snippet calls `POST /api/v1/ap/enroll` with its hardware MAC and hostname, saves its own unique 256-bit `AP_TOKEN` (`chmod 600 /etc/appgate-sync.conf`; only SHA-256 hashed on the server), and starts syncing config and OTA binary updates automatically.
4. Click **Rotate Key** in **Access Points** after onboarding your APs to prevent replay of the `ENROLL_KEY`, and use **Rotate Token** / **Delete** on any AP row to revoke compromised AP tokens.
5. `appgate-sync.sh` defaults to `https://appgate.local:8443` and refuses plain `http://` unless `ALLOW_INSECURE_HTTP=1` is explicitly set for local lab testing (`TLS_CA_CERT` is supported for private CAs).

### 2. Reboot Persistence (`procd` + OpenWrt ImageBuilder)
- Copy `ap-agent/appgate-sync.init` to `/etc/init.d/appgate-sync` (`chmod +x`, `/etc/init.d/appgate-sync enable`) to run the agent under `procd` with automatic respawn.
- To survive power cuts on APs with limited `/overlay` space, use `../ap/scripts/build-openwrt-image.sh` with OpenWrt ImageBuilder to bake `appgated`, `appgate-sync.sh`, `/etc/init.d/appgate-sync`, and `/etc/appgate-sync.conf` directly into SquashFS.

### 3. Security Hardening (HTTPS + Encrypted DB Secrets)
```powershell
.\target\release\appgate-central.exe `
  --listen 0.0.0.0:8443 `
  --db .\appgate.db `
  --tls-cert .\server.crt `
  --tls-key .\server.key `
  --master-key "your-long-random-master-secret"
```

## Enrolling an Access Point (OpenWrt)

1. Sign in to the web UI at `http://<server-ip>:8443`.
2. Open **Access Points** → **+ Enroll AP** and copy the one-time `/etc/appgate-sync.conf` snippet.
3. Copy `ap-agent/appgate-sync.sh` to the AP (e.g. `/usr/bin/appgate-sync.sh`, `chmod +x`).
4. Save `/etc/appgate-sync.conf` on the AP and start the sync loop:

```sh
/usr/bin/appgate-sync.sh &
```

The agent polls `GET /api/v1/ap/config` with `If-None-Match`, validates the JSON before replacing `config.json` atomically, restarts `appgated`, and posts heartbeats to `POST /api/v1/ap/heartbeat`.
