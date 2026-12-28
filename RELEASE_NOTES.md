# AppGate Release Notes — v0.1.0

**Release Date:** 2026-12-28  
**Tag:** `v0.1.0`

AppGate is an open-source, default-deny Wi-Fi access and application control platform for OpenWrt 23.05+ Access Points, paired with a lightweight Rust Central Server, browser extensions (Firefox MV2 and Chrome/Edge/Brave MV3), and single-app enforcer agents.

---

## Highlights in v0.1.0

### 1. Default-Deny OpenWrt AP Enforcement (`appgated`)
- Single static Go binary (`CGO_ENABLED=0`) for `arm64`, `armv7`, `mipsle`, and `amd64`.
- Manages `table inet appgate` (`nftables`, `hook forward priority -10`) to block all unauthorized forward traffic by default while permitting essential DNS/NTP/ICMP/LAN traffic.
- Built-in **Grant API** (`:8080`), **SOCKS5 Proxy** (`:1080`), and **HTTP CONNECT Proxy** (`:3128`) with Policy Profile filtering.

### 2. AppGate Central Server (`appgate-central`)
- Lightweight Rust + SQLite (`axum`) controller with an embedded Web UI (`:8443`).
- **Zero-Touch Multi-AP Onboarding:** Reusable site `ENROLL_KEY` (`POST /api/v1/ap/enroll`), `appgate.local` default discovery, and UI Copy/Rotate controls so 2 to 3+ APs can auto-enroll on boot without manual token setup.
- **Connected Clients & Device Rules:** Live client table (Status, MAC, IP, Manufacturer via OUI lookup, Hostname, SSID, BSSID, Band) with multi-policy assignment per device.
- **Policy & Category Filtering:** Supports application categories, Pi-hole/Hagezi DNS blocklists, Steam App-ID lists, and custom domain/CIDR/port rules.
- **Activity Logs & Export:** Captures allow/block activity logs with device MAC address and CSV/JSON export.

### 3. Reboot Persistence & Firmware Packaging
- Added OpenWrt `procd` init script (`/etc/init.d/appgate-sync`) for automatic startup and respawn of the AP sync agent.
- Added [build-openwrt-image.sh](ap/scripts/build-openwrt-image.sh) to bake `appgated`, `appgate-sync.sh`, `appgate-sync.init`, and `/etc/appgate-sync.conf` into an OpenWrt ImageBuilder SquashFS firmware image.

### 4. Security Hardening
- **Native HTTPS/TLS:** Optional `--tls-cert` and `--tls-key` flags on `appgate-central` (`axum-server` `tls-rustls`), automatically enabling `--secure-cookies`.
- **Encrypted Credentials at Rest:** Optional `--master-key` (`APPGATE_MASTER_KEY`) encrypts `accounts.password` in SQLite using AES-256-GCM (`aes256gcm:v1:...`). When `--master-key` is omitted, `accounts.password` is stored in plaintext (`db_secrets=plaintext` logged at startup).
- **AP Proxy TLS Config:** Central compiler emits `http_proxy_cert` and `http_proxy_key` when `http_proxy_tls` is enabled.

---

## Release Artifacts

| Artifact | Description |
| :--- | :--- |
| `appgated-linux-arm64` | Static OpenWrt AP daemon for 64-bit ARM (`aarch64`) |
| `appgated-linux-armv7` | Static OpenWrt AP daemon for 32-bit ARM (`armv7l`) |
| `appgated-linux-mipsle` | Static OpenWrt AP daemon for MIPS little-endian (`softfloat`) |
| `appgated-linux-amd64` | Static Linux binary for `x86_64` gateways / VMs |
| `appgate-central-v0.1.0-x86_64-pc-windows-msvc.zip` | Windows Central Server binary + README |
| `appgate-central-v0.1.0-x86_64-unknown-linux-gnu.tar.gz` | Linux Central Server binary + README (built via GitHub Actions) |
| `appgate-ap-agent-v0.1.0.tar.gz` | `appgate-sync.sh`, `appgate-sync.init`, and `build-openwrt-image.sh` |
| `appgate-extensions-v0.1.0.zip` | Firefox MV2 (`.xpi`) and Chromium MV3 (`.zip`) browser extensions |
| `SHA256SUMS.txt` | SHA-256 checksums for verifying all downloads |

### Verify Checksums
```sh
sha256sum -c SHA256SUMS.txt
```

---

## Documentation
- [OPENWRT_AP_REQUIREMENTS.md](OPENWRT_AP_REQUIREMENTS.md) — Hardware, firmware, architecture, and network prerequisites
- [INSTALLATION_GUIDE.md](INSTALLATION_GUIDE.md) — Step-by-step setup for Single-AP, Multi-AP Central Server, and Firmware ImageBuilder
- [central-server/README.md](central-server/README.md) — Central Server CLI flags, API endpoints, and security options
- [ap/README.md](ap/README.md) — AP daemon UCI configuration and Policy Profiles reference

---

## Known Limitations / Roadmap
- **Grant API (`:8080`) HTTP Limitation:** The AP local `/cgi-bin/grant` and `/api/v1/grant` endpoint currently uses plain HTTP on the local Wi-Fi/LAN segment (protected only by L2 WPA2/WPA3 encryption; TLS is supported on the HTTP CONNECT proxy). For untrusted L2 segments, use `http_proxy_tls` or Device Rules.
- **Production Transport:** Always enable HTTPS (`--tls-cert` / `--tls-key`) on `appgate-central` and rotate `ENROLL_KEY` after onboarding APs; `appgate-sync.sh` blocks plain `http://` unless `ALLOW_INSECURE_HTTP=1` is explicitly set for local lab testing.
- Multi-site / multi-tenant isolation in Central Server is planned for Phase 2 (currently single-site per server instance).
