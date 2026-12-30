# AppGate – Open-Source Zero Trust Network Access for OpenWrt

[![Release](https://img.shields.io/github/v/release/Kuthes/openwrt-ztna)](https://github.com/Kuthes/openwrt-ztna/releases)
[![Build and Release](https://github.com/Kuthes/openwrt-ztna/actions/workflows/release.yml/badge.svg)](https://github.com/Kuthes/openwrt-ztna/actions/workflows/release.yml)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![OpenWrt](https://img.shields.io/badge/OpenWrt-23.05%2B%20(fw4%2Fnftables)-00B5E2.svg)](OPENWRT_AP_REQUIREMENTS.md)

**Turn any supported OpenWrt access point into a default-deny Zero Trust application access gateway.**

AppGate is an open-source network security platform that combines OpenWrt, `nftables`, application-aware access policies, browser extensions, and centralized management.

Unlike traditional VPN-based remote access, AppGate controls which applications and network destinations each connected device can access.

### Key Features

- 🔐 Default-deny network access enforcement using `nftables`.
- 🌐 Application-level access control for Wi-Fi clients.
- 🛡️ SOCKS5 and authenticated HTTP CONNECT proxies.
- 🖥️ Windows and Linux single-application enforcement agents.
- 🌍 Firefox, Chrome, Edge and Brave browser support.
- 📡 Centralized management for multiple OpenWrt access points.
- 🚀 Zero-touch AP onboarding and policy synchronization.
- 📊 Client monitoring, activity logs and policy management.
- ⚙️ ARM64, ARMv7, MIPS and AMD64 support.

**Built for OpenWrt. Designed for Zero Trust. Open source by default.**

---

## 1. Product Screenshots

**Central Server Dashboard** — AP-wise & user-wise activity graphs, Allow/Block posture, and live Area Chart:

![AppGate Central Dashboard](docs/screenshots/dashboard.png)

**Per-Device Data Consumption (MB) Drill-Down** — Click any device to inspect per-application MB usage, protocols/ports, blocked destinations, and live logs:

![Per-Device Data Consumption Drill-Down](docs/screenshots/dashboard-device-drilldown.png)

**Security Analytics** — Blocked connection analysis, DNS anomaly detection, device risk scores, and unauthorized access attempts:

![AppGate Security Analytics](docs/screenshots/security-analytics.png)

---

## 2. Live Architecture Diagram

```mermaid
flowchart LR
  subgraph Clients["Client Devices (Windows / Linux / macOS / Mobile)"]
    Ext["Browser Extensions\n(Firefox MV2 / Chromium MV3)"]
    Agent["Single-App Agent\n(Tally / Outlook / Teams)"]
    Extless["Extensionless Devices\n(Phones / Laptops via Device Rules)"]
  end

  subgraph AP["OpenWrt 23.05+ AP (appgated + table inet appgate)"]
    NFT["nftables forward hook (-10)\nDefault-Deny + @allow4/@allow5 + @dev_allow_*"]
    Grant["Grant API (:8080)\n/cgi-bin/grant & /api/v1/usage"]
    Proxy["Authenticated Proxies\nSOCKS5 (:1080) & HTTP CONNECT (:3128)"]
    Sync["appgate-sync.sh (procd)\nETag Config + OTA + Telemetry"]
  end

  subgraph Central["AppGate Central Server (Rust + SQLite)"]
    UI["Embedded Web UI (:8443)\nDashboard, Clients, Policies, Logs"]
    API["Zero-Touch Enroll, Config Compiler,\nUsage & Event Ingestion"]
  end

  Ext -->|Grant / Proxy Auth| Grant
  Ext -->|SOCKS5 / HTTP CONNECT| Proxy
  Agent -->|5-Tuple Grant / Proxy| Proxy
  Extless -->|Matched by MAC/IP| NFT
  Grant --> NFT
  Proxy --> NFT
  Sync <-->|HTTPS ETag + Telemetry| API
  API <--> UI
```

All forward traffic from wireless/LAN clients is **blocked by default** (`table inet appgate`, `hook forward priority -10`) except essential infrastructure (DNS, NTP, ICMP diagnostics, LAN/multicast).

---

## 3. 60-Second Quick Start

1. **Run a safe pre-flight check on your OpenWrt 23.05+ AP (no changes made):**
   ```sh
   curl -fsSL https://raw.githubusercontent.com/Kuthes/openwrt-ztna/main/ap/scripts/quick-install.sh | sh -s -- --check-only
   ```
2. **Start AppGate Central** (download from [Releases](https://github.com/Kuthes/openwrt-ztna/releases) or build from `central-server/` with `cargo build --release`), then open `https://<SERVER_IP>:8443` and copy your site's `ENROLL_KEY` from **Access Points**.
3. **Install & auto-enroll your AP in one command** (auto-detects `arm64`/`armv7`/`mipsle`/`amd64`, verifies SHA-256, validates config, and rolls back automatically on error):
   ```sh
   curl -fsSL https://raw.githubusercontent.com/Kuthes/openwrt-ztna/main/ap/scripts/quick-install.sh | sh -s -- \
     --central-url https://<SERVER_IP>:8443 \
     --enroll-key <SITE_ENROLL_KEY>
   ```
   *(For local lab testing over plain HTTP, add `--allow-insecure-http`.)*

Full guides: [INSTALLATION_GUIDE.md](INSTALLATION_GUIDE.md) | [Troubleshooting & Recovery](INSTALLATION_GUIDE.md#troubleshooting--recovery) | [RELEASE_NOTES.md](RELEASE_NOTES.md) | [central-server/README.md](central-server/README.md) | [ap/README.md](ap/README.md)

---

## 4. Feature Comparison

### Platform Comparison

| Capability | Standard OpenWrt (`fw4`) | Enterprise NAC / Cloud ZTNA | **AppGate (`openwrt-ztna`)** |
| :--- | :--- | :--- | :--- |
| **Default-Deny Per-Client / Per-App** | Manual firewall rules | Yes | **Yes (`nftables` + Policy Profiles)** |
| **Extensionless Mobile / Device Rules** | IP/MAC rules only | Agent or RADIUS | **Yes (MAC/IP + DNS learning)** |
| **Browser & Single-App Isolation** | No | Heavy endpoint agent | **Yes (MV2/MV3 extensions + `app-agent`)** |
| **Zero-Cloud Self-Hosted Controller** | Local LuCI per AP | Cloud subscription required | **Yes (Single Rust binary, ~8 MB RAM)** |
| **Per-Device & Per-App MB Telemetry** | No | Paid add-on | **Yes (Built-in)** |

### Client Access Path Comparison

| Path | AP Dataplane | Per-Device Isolation | Same-Device Per-App Isolation | Remote DNS | Works Without Browser Proxy UI |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Device Rules (Central UI)** | `@dev_allow_*` (`nftables`) | Yes | No (per-device policy) | AP dnsmasq | **Yes (Phones, IoT, Laptops)** |
| **Firefox Grant (`4-tuple`)** | `@allow4` (`:8080`, TCP) | Yes | No | No | No (Firefox MV2) |
| **5-Tuple Helper (`appgate_helper.py`)** | `@allow5` (`:8080` w/ `sport`) | Yes | **Yes** (`tuple_mode='5tuple'`) | Optional (`ap-socks5`) | Needs proxy-aware app |
| **AP HTTP CONNECT (`:3128`)** | `appgated` proxy | Yes | **Yes** | **Yes** | Firefox & Chromium MV3 |
| **AP SOCKS5 (`:1080`)** | `appgated` proxy | Yes | **Yes** | **Yes** | Firefox MV2, `curl`, helper |
| **Single-App Agent (`app-agent`)** | `@allow5` &/or `:1080` | Yes | **Yes** (PID/exe/PPID/SHA-256) | **Yes** | **Yes** (Tally, Outlook, Teams) |

---

## 5. Supported Hardware

Requires **OpenWrt 23.05 or newer** with `firewall4` (`fw4` / `nftables`), `curl`, `iw`, and `sha256sum`. See [OPENWRT_AP_REQUIREMENTS.md](OPENWRT_AP_REQUIREMENTS.md) for full details.

| Target Binary | CPU Architecture (`uname -m`) | Status |
| :--- | :--- | :--- |
| `appgated-linux-arm64` | `aarch64` / `arm64` | **Verified live** on OpenWrt 23.05+ (`490,960 kB` RAM, `0` Swap) |
| `appgated-linux-armv7` | `armv7l` / `armhf` | Cross-compiled static release (`GOARM=7`) |
| `appgated-linux-mipsle` | `mips` / `mipsel` | Cross-compiled static release (`GOMIPS=softfloat`) |
| `appgated-linux-amd64` | `x86_64` / `amd64` | Cross-compiled static release |

---

## 6. Security Model

- **Default-Deny Dataplane:** `table inet appgate` (`hook forward priority -10`) drops all non-whitelisted forward traffic before `fw4` and flowtable offload.
- **HTTPS Transport by Default:** `appgate-sync.sh` defaults to `https://appgate.local:8443` and refuses plain `http://` unless `ALLOW_INSECURE_HTTP=1` is explicitly set for local lab testing. `--tls-cert` and `--tls-key` on `appgate-central` enable native TLS and `--secure-cookies`.
- **Encrypted Credentials at Rest:** Passing `--master-key` (`APPGATE_MASTER_KEY`) encrypts `accounts.password` in SQLite using **AES-256-GCM** (`aes256gcm:v1:...`); omitting it stores passwords in plaintext (`db_secrets=plaintext` logged at startup).
- **Unique, Revocable AP Tokens & `ENROLL_KEY` Rotation:** Zero-touch enrollment issues a unique 256-bit `AP_TOKEN` per AP (SHA-256 hashed on server, `chmod 600` on AP, individually rotatable/revocable in UI). Rotate the site `ENROLL_KEY` after onboarding APs to prevent replay.
- **Grant API (`:8080`) HTTP Limitation:** Local `/cgi-bin/grant` and `/api/v1/grant` currently listen over plain HTTP on the local Wi-Fi/LAN segment (relying on WPA2/WPA3 L2 encryption). For untrusted L2 segments, use **HTTP CONNECT with TLS (`http_proxy_tls`)** or **Device Rules**.

---

## 7. Performance Benchmarks & Validation

Measured on live hardware (2026-12-28) running OpenWrt 23.05 (`aarch64`) and AppGate Central:

| Component | Host | Measured Footprint / Latency |
| :--- | :--- | :--- |
| **`appgated`** (Go binary) | OpenWrt 23.05+ AP (`aarch64`) | `19,288 kB` (~`18.8 MB`) `VmRSS`, `9` threads; local `/api/v1/health` latency `1.45 ms` (`0.001450s`) |
| **`appgate-sync.sh`** (BusyBox `ash`) | OpenWrt 23.05+ AP (`aarch64`) | `1,400 kB` VSZ |
| **`appgate-central.exe`** (Rust binary) | Windows 11 (`x86_64`) | `8.09 MB` working-set RAM (`1.42s` cumulative CPU) |

- **Real `nftables` Enforcement:** Observed live `appgate-block-dev` (`149 packets / 8,940 bytes` dropped), `appgate-drop` catch-all (`4,318 packets / 258,568 bytes` dropped), and dynamic per-device sets (`dev_allow_github`, `dev_allow_m365`, `dev_allow_whatsapp`, `dev_allow_youtube`, `allow4`, `allow5`).
- **Multi-Client Validation:** Verified simultaneously with Android (`5 GHz`, `192.60 MB` telemetry) and Windows laptop under separate Device Rules.
- **Automated Test Suites:** Go (`ap`, 5 packages passed), Rust (`central-server`, `6/6` passed), `client-helper` (`7/7` passed), `app-agent` (`16 passed`, `1 skipped` Linux test on Windows, `1 error` on non-elevated Windows `GetExtendedTCPTable` `error=5` requiring Admin). *(Raw `iperf3` throughput and live Linux `cgroup v2`/`NFQUEUE` runtime have not been benchmarked yet.)*

---

## 8. Roadmap

- **Grant API (`:8080`) Native TLS:** Add optional TLS termination for `/cgi-bin/grant` and `/api/v1/grant`.
- **Multi-Site / Multi-Tenant Isolation (Phase 2):** Tenant-scoped admin roles and remote multi-site management in `appgate-central`.
- **Throughput & Linux Agent Benchmarks:** Publish `iperf3` proxy throughput numbers and live Linux `cgroup v2` / `NFQUEUE` client validation.
- **Additional OpenWrt Hardware Profiles:** Expand the verified AP compatibility matrix with community `armv7` and `mipsle` reports.

---

## 9. Community & Contribution Guide

Contributions, bug reports, and tested OpenWrt hardware reports are welcome!

### Repository Structure

```text
open-source-community/
├── ap/                 # OpenWrt 23.05+ AP daemon (Go stdlib), UCI/procd files, quick-install.sh, ImageBuilder
├── central-server/     # Rust + SQLite Central Server, embedded Web UI, ap-agent/ (appgate-sync.sh + init)
├── extensions/         # Firefox MV2 & Chromium MV3 browser extensions + build.py
├── client-helper/      # Zero-dep Python 3 asyncio 5-tuple & auth-bridge helper
├── app-agent/          # Windows & Linux Single-App Enforcer Agent (Tally, Outlook, Teams, M365)
└── browser-prefs/      # Browser hardening configs (disable QUIC/HTTP3, DoH, IPv6)
```

### Run Tests Locally

```sh
# 1. AP Go suite
cd ap && go test ./...

# 2. Central Server Rust suite
cd central-server && cargo test

# 3. Client Helper & Single-App Agent Python suites
python -m unittest discover -s client-helper/tests -v
python -m unittest discover -s app-agent/tests -v
```

### How to Contribute
1. Fork the repo and create a feature branch from `main`.
2. Run the relevant test suite above (`go test ./...`, `cargo test`, `unittest`).
3. Open a Pull Request describing the change and how it was tested, or open an Issue with your OpenWrt model (`uname -m` + OpenWrt version) to add it to Supported Hardware.

Licensed under the [Apache License 2.0](LICENSE).
