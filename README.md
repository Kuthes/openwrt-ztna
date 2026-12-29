# OpenWrt AppGate (Zero-Trust Wi-Fi & Per-App Access Controller)

[![Release](https://img.shields.io/github/v/release/Kuthes/openwrt-ztna)](https://github.com/Kuthes/openwrt-ztna/releases)
[![Build and Release](https://github.com/Kuthes/openwrt-ztna/actions/workflows/release.yml/badge.svg)](https://github.com/Kuthes/openwrt-ztna/actions/workflows/release.yml)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![OpenWrt](https://img.shields.io/badge/OpenWrt-23.05%2B%20(fw4%2Fnftables)-00B5E2.svg)](OPENWRT_AP_REQUIREMENTS.md)

**Turn any OpenWrt 23.05+ access point into a default-deny Zero-Trust Wi-Fi firewall with a single-binary Rust control plane.**

---

### 1. What problem does it solve?
Standard Wi-Fi routers give every app on a connected laptop or phone unrestricted internet access the moment it joins the SSID. Enterprise NAC appliances solve this, but cost thousands and require cloud subscriptions. **AppGate** drops all unauthorized outbound traffic at the AP (`table inet appgate` in `nftables`) and permits only approved browsers, single applications, or per-device policies.

### 2. Why is it different?
- **Tiny, zero-cloud footprint:** Static Go AP daemon (`appgated`, ~19 MB RAM) + single-binary Rust Central Server (`appgate-central`, ~8 MB RAM) with an embedded Web UI and zero external CDN or cloud dependencies.
- **Works with or without client software:** Enforce policies on phones and laptops transparently via **Device Rules** (`nftables` MAC/IP + DNS learning), **Browser Extensions** (Firefox MV2, Chrome/Edge/Brave MV3), or **Single-App Host Agents** (Windows/Linux).
- **Zero-Touch Multi-AP & Per-Device Visibility:** Auto-onboard APs in 15 seconds using a site `ENROLL_KEY`, monitor AP-wise and user-wise traffic graphs, and click any device to inspect **MB data consumption**, protocols, and blocked destinations.

### 3. How can I test it in 60 seconds?

1. **Run a safe pre-flight check on your OpenWrt 23.05+ AP (no changes made):**
   ```sh
   curl -fsSL https://raw.githubusercontent.com/Kuthes/openwrt-ztna/main/ap/scripts/quick-install.sh | sh -s -- --check-only
   ```
2. **Start AppGate Central** (download from [Releases](https://github.com/Kuthes/openwrt-ztna/releases) or build from `central-server/` with `cargo build --release`), then open the Web UI and copy your site's `ENROLL_KEY` from **Access Points**.
3. **Install & auto-enroll your AP in one command** (auto-detects `arm64`/`armv7`/`mipsle`/`amd64`, verifies SHA-256, validates config, and rolls back automatically on error):
   ```sh
   curl -fsSL https://raw.githubusercontent.com/Kuthes/openwrt-ztna/main/ap/scripts/quick-install.sh | sh -s -- \
     --central-url https://<SERVER_IP>:8443 \
     --enroll-key <SITE_ENROLL_KEY>
   ```
   *(For local lab testing over plain HTTP, add `--allow-insecure-http`.)*

---

## Documentation & Release Guides

- **[OPENWRT_AP_REQUIREMENTS.md](OPENWRT_AP_REQUIREMENTS.md):** Hardware, OpenWrt 23.05+ (`fw4`/`nftables`), CPU architecture, and network prerequisites
- **[INSTALLATION_GUIDE.md](INSTALLATION_GUIDE.md):** Step-by-step setup for 1-Step Guided Install, Single-AP, Multi-AP Central Server, and OpenWrt ImageBuilder
- **[RELEASE_NOTES.md](RELEASE_NOTES.md):** `v0.1.0` highlights, binary artifacts, and checksum verification
- **[central-server/README.md](central-server/README.md):** Rust Central Server CLI flags, TLS/encryption options, and API reference

---

## Technical Deep Dive

All forward traffic from wireless/LAN clients is **blocked by default** (`table inet appgate`, `hook forward priority -10`) except essential infrastructure (DNS, NTP, ICMP diagnostics, LAN/multicast). Only authenticated clients using the AppGate extensions, local helper, host `app-agent`, or Central Server **Device Rules** can open outbound connections: either directly via timed `nftables` grants (4-tuple or 5-tuple) or through the AP's authenticated SOCKS5 / HTTP CONNECT proxies, optionally restricted to a single application's domains/CIDRs/ports by **AP Policy Profiles**.

---

## Architecture Overview

```text
+-------------------------------------------------------------------------+
| Client Device (Windows / Linux / macOS)                                 |
|                                                                         |
|  [Firefox MV2]                                                          |
|   ├── grant mode        ──(POST /cgi-bin/grant 4-tuple)────────┐        |
|   ├── socks mode        ──(SOCKS5 :1080 w/ auth)───────────────┼───┐    |
|   ├── http-proxy mode   ──(HTTP CONNECT :3128 w/ 407)──────────┼───┼──┐ |
|   └── helper-5tuple     ──► [appgate_helper.py]                │   │  │ |
|                              :8118 HTTP / :1081 SOCKS5         │   │  │ |
|  [Chrome / Edge / Brave MV3]                                   │   │  │ |
|   ├── http-proxy mode   ──(HTTP CONNECT :3128 w/ 407)──────────┼───┼──┤ |
|   └── helper-* mode     ──► [appgate_helper.py]                │   │  │ |
|                              ├─ grant-5tuple (binds sport)─────┘   │  │ |
|                              └─ ap-socks5 bridge ──────────────────┤  │ |
|  [Single-App Enforcer Agent: app-agent/ (Tally / Outlook / Teams)] │  │ |
|   ├── Windows: win_proc.py (iphlpapi) + WinDivert (pydivert)       │  │ |
|   ├── Linux:   linux_proc.py (/proc) + cgroup v2 REDIRECT / NFQUEUE│  │ |
|   ├── transparent-socks5 ──► local :1081 ──(SOCKS5 :1080 w/ auth)──┘  │ |
|   ├── 5tuple-grant       ──(POST /api/v1/grant TCP/UDP w/ sport)───┐  │ |
|   └── hybrid             ──(TCP -> SOCKS5 :1080; UDP -> @allow5)───┼──┤ |
+--------------------------------------------------------------------+--+--+
                                  │ Wi-Fi / LAN                      │  │
                                  ▼                                  ▼  ▼
+-------------------------------------------------------------------------+
| OpenWrt 23.05+ AP (appgated + table inet appgate)                       |
|                                                                         |
|  appgated (single Go stdlib binary + Policy Profile Engine)             |
|   ├── :8080  Grant API (GET /, /api/v1/health, POST /cgi-bin/grant,     |
|   │          /api/v1/grant, /api/v1/grants/batch -> @allow4 / @allow5)  |
|   ├── :1080  SOCKS5 proxy (RFC 1928/1929 auth + remote DNS)             |
|   ├── :3128  HTTP CONNECT & HTTP proxy (407 Basic + remote DNS)         |
|   └── Policy Profiles: full | tally | outlook | teams | m365 | custom   |
|                                                                         |
|  table inet appgate (hook forward priority -10)                         |
|   ├── Allow: ICMP/ICMPv6 diagnostics, DNS (53), NTP (123), LAN          |
|   ├── Reject: QUIC (UDP 80/443), non-local IPv6 (configurable)          |
|   ├── Allow: @allow4 (4-tuple TCP) and/or @allow5 (5-tuple TCP + UDP)   |
|   └── Default: rate-limited log + drop                                  |
+-------------------------------------------------------------------------+
```

---

## Folder Map

```text
open-source-community/
├── README.md                       # This guide
├── ap/                             # OpenWrt 23.05+ AP daemon & packaging (pure Go stdlib)
│   ├── cmd/appgated/               # Unified Grant API + SOCKS5 + HTTP CONNECT + Policy binary
│   ├── internal/{config,grant,nft,policy,proxy}/
│   ├── files/                      # UCI config, procd init script, hotplug, extra .nft
│   ├── scripts/                    # install.sh, uninstall.sh, build-release.sh
│   ├── Makefile & openapi.yaml
│   └── README.md                   # AP installation, UCI reference, Policy Profiles guide
├── app-agent/                      # Cross-platform Windows & Linux Single-App Enforcer Agent
│   ├── app_agent.py                # Unified CLI & service entrypoint
│   ├── core/                       # config, policy, dns_snoop, grant_client, socks_relay
│   ├── windows/                    # win_proc.py (ctypes), win_enforcer.py, install_service.ps1
│   ├── linux/                      # linux_proc.py, cgroup_enforcer.py, nfqueue_enforcer.py, appgate_run.py, systemd, install.sh
│   ├── presets/apps.json           # Curated tally, outlook, teams, m365 presets
│   ├── tests/                      # Offline unittest suite (zero external deps required)
│   └── README.md                   # Single-App Agent architecture & deployment guide
├── client-helper/                  # Zero-dep Python 3 asyncio 5-tuple & auth-bridge helper
│   ├── appgate_helper.py           # Local HTTP (:8118) + SOCKS5 (:1081) proxy daemon
│   ├── tests/test_appgate_helper.py
│   └── README.md
├── extensions/                     # Browser extensions (shared UI/logic + MV2/MV3 targets)
│   ├── shared/                     # compat, constants, logger, prober, grant-client, pac, popup
│   ├── firefox-mv2/                # Firefox MV2 (Grant 4-tuple, SOCKS5, HTTP CONNECT, Helper)
│   ├── chromium-mv3/               # Chrome/Edge/Brave MV3 (HTTP CONNECT, Helper, Off)
│   └── build.py                    # Builds extensions/dist/{firefox-mv2,chromium-mv3} (.xpi/.zip)
└── browser-prefs/                  # Hardening configs (disable QUIC/HTTP3, DoH, prefetch, IPv6)
    ├── firefox-user.js
    ├── chromium-policies.json
    ├── launch-chromium.ps1
    └── launch-chromium.sh
```

---

## 1. AP Setup (OpenWrt 23.05+)

The AP side compiles to a single static Go binary (`appgated`) with zero external Go dependencies across `arm64`, `armv7`, `mipsle` (`GOMIPS=softfloat`), and `amd64`.

1. **Build or install onto your OpenWrt 23.05+ AP** (see [ap/README.md](ap/README.md) for cross-compile and `install.sh` options):
   - By default, `install.sh` generates a **random password** in `/etc/config/appgate`.
   - For quick PoC lab testing (`appgate` / `appgate123`), pass `--poc-defaults` when running `install.sh`.
   - Default `tuple_mode` is **`both`**, allowing both Firefox 4-tuple Grant Mode (`@allow4`, 300s default, TCP-only by default via `allow_udp_4tuple='0'`) and 5-tuple Mode (`@allow5`, 30s default) simultaneously. For strict same-device per-app isolation (blocking 4-tuple grants), set `uci set appgate.main.tuple_mode='5tuple'`.
2. **Verify AP endpoints** from a connected client (replace `192.168.1.1` with `192.168.0.1` if your AP uses that subnet):
   ```bash
   curl http://192.168.1.1:8080/api/v1/health
   # -> {"service":"appgate","status":"ok","tuple_mode":"both","profiles_enabled":true}
   ```
   Direct outbound traffic without a grant or proxy should now fail/drop, while DNS (`53`) and LAN/AP access remain reachable.

---

## 2. Single-App Isolation & AP Policy Profiles (Tally, Outlook, Teams — Windows & Linux)

When you need a laptop to access **only** one specific business application (for example **Tally**, **Outlook**, **Microsoft Teams**, or **Microsoft 365**) while blocking general web browsing (`chrome.exe`, `msedge.exe`, `firefox`, `curl`) on that same machine—even if the desktop app has no SOCKS5 settings UI—pair **AP Policy Profiles** (`open-source-community/ap/`) with the host **`app-agent`** (`open-source-community/app-agent/`).

### A. AP Policy Profiles (`config profile` & `config account`)

`appgated` ships with built-in presets (`full`, `tally`, `outlook`, `teams`, `m365`) plus custom UCI `config profile` / `config account` definitions enforced uniformly across all three dataplanes (`:8080` Grant API → `403 policy_denied`, `:1080` SOCKS5 → `0x02`/`0x01`, `:3128` HTTP CONNECT → `403 Forbidden`). The legacy top-level `username`/`password` implicitly maps to `full`.

- **`bind_clients`**: Optionally pins an account to specific source IPs or CIDRs so credentials cannot be used from another device.
- **`tuple_mode='5tuple'`**: Recommended whenever pairing with `app-agent` (`5tuple-grant` or `hybrid`) so `@allow4` is omitted and no browser on the same laptop can piggyback on a 4-tuple hole.
- **Teams UDP (`3478-3481`)**: `@allow4` stays TCP-only (`allow_udp_4tuple='0'`) and QUIC (`UDP 80/443`) remains blocked (`403`), while `@allow5` permits `proto: "udp"` 5-tuple grants when enabled by the account's profile (e.g., `teams` allows TCP `80/443` and UDP `3478-3481` across `52.112.0.0/14`, `52.120.0.0/14`, `52.122.0.0/15`, `13.107.64.0/18`).
- **Domain Matching & `dns_learn`**: With `dns_learn='1'` (default), `appgated` records AP-resolved IPs and verifies `dst_host` hints on Grant requests; raw IPs without AP-verified DNS or matching `allowed_cidrs` fail closed.

Example UCI configuration locking laptop `192.168.1.50` to **Microsoft Teams** only:

```sh
uci set appgate.main.tuple_mode='5tuple'
uci set appgate.teams_laptop=account
uci set appgate.teams_laptop.enabled='1'
uci set appgate.teams_laptop.username='teams-user'
uci set appgate.teams_laptop.password='strong-secret'
uci set appgate.teams_laptop.profile='teams'
uci add_list appgate.teams_laptop.bind_clients='192.168.1.50'
uci commit appgate
/etc/init.d/appgate reload
```

Custom server restrictions can also be defined with `config profile '<name>'` (`allowed_domains`, `allowed_cidrs`, `allowed_ports`, `allowed_protos`, `allow_grant`, `allow_socks5`, `allow_http_proxy`); see [ap/README.md](ap/README.md) and [ap/files/appgate.config](ap/files/appgate.config).

### B. Running `app-agent` (Windows & Linux)

`app-agent` supports three enforcement modes configured in `config.json` (paired with presets in [app-agent/presets/apps.json](app-agent/presets/apps.json): `tally`, `outlook`, `teams`, `m365`):

| Mode | TCP Path | UDP Path | Best For |
|---|---|---|---|
| `transparent-socks5` | Local relay (`:1081`) → AP SOCKS5 (`:1080`, `ATYP=0x03`) | Blocked (fail-closed) | Tally, Outlook, pure-TCP apps (AP handles DNS) |
| `5tuple-grant` | Direct 5-tuple (`POST /api/v1/grant` → `@allow5`) | Direct 5-tuple (`@allow5`) | Direct TCP+UDP apps without proxy relay |
| `hybrid` | Local relay (`:1081`) → AP SOCKS5 (`:1080`) | Direct 5-tuple (`@allow5`) | **Microsoft Teams** (TCP via SOCKS5 + UDP `3478-3481` media) |

#### Windows (`win_proc.py` + `pydivert` WinDivert + `install_service.ps1`)
- Uses zero-dependency `ctypes` (`win_proc.py`: `iphlpapi.dll` `GetExtendedTcpTable`/`GetExtendedUdpTable`, `QueryFullProcessImageNameW`, `CreateToolhelp32Snapshot` PPID checks for helper processes like `msedgewebview2.exe`) and WinDivert (`pydivert`) for packet interception, full-flow NAT, and loop avoidance (`AgentPortRegistry`).
- Deploy as a `LocalSystem` Windows Service with strict `icacls` permissions (`SYSTEM` + `Administrators` only on `config.json`):
  ```powershell
  pip install pydivert
  .\open-source-community\app-agent\windows\install_service.ps1 -ConfigPath "C:\ProgramData\AppGateAgent\config.json"
  ```

#### Linux (`cgroup v2` + `appgate_run.py`, `NFQUEUE`, `systemd`)
- **TCP via `cgroup v2` + `nftables REDIRECT` (`SO_ORIGINAL_DST`)**: Requires zero extra Python C-extensions; run target apps inside the enrolled cgroup via `appgate-run <cmd>` (`linux/appgate_run.py` with `SO_PEERCRED` verification) or rely on `/proc` auto-enrollment (`linux_proc.py`).
- **5-tuple TCP/UDP via `NFQUEUE` + `fwmark 0x1a4`**: Required for `5tuple-grant` or `hybrid` (e.g., Teams UDP `3478-3481`); installs `NetfilterQueue`.
- Install files, `0600` root-owned config, `appgate-run`, and `systemd` unit (`appgate-agent.service`):
  ```bash
  sudo sh open-source-community/app-agent/linux/install.sh
  # Optional for 5tuple-grant or hybrid UDP modes:
  sudo pip3 install NetfilterQueue
  # Launch an allowlisted app inside the cgroup v2 slice:
  appgate-run /usr/bin/teams-for-linux
  ```

See [app-agent/README.md](app-agent/README.md) for full `config.json` options, `--check-config`, and presets details.

### C. `app-agent` Offline Verification

All `app-agent` unit tests—including live loopback socket-to-PID verification in `win_proc.py` / `linux_proc.py` and mocked WinDivert/`nftables` tests—run without `pydivert` or `netfilterqueue` installed:

```bash
python -m unittest discover -s open-source-community/app-agent/tests -v
```

---

## 3. Build Browser Extensions

Run the zero-dependency build script from the repository root:

```bash
python open-source-community/extensions/build.py
```

Outputs under `open-source-community/extensions/dist/`:
- `firefox-mv2/` and `appgate-firefox-mv2.xpi`
- `chromium-mv3/` and `appgate-chromium-mv3.zip`

---

## 4. Multi-Browser PoC Setup

All browsers must have **QUIC/HTTP3** and **DNS-over-HTTPS (DoH)** disabled so traffic uses TCP and resolves via the AP's allowed DNS (`UDP/TCP 53`) rather than hitting blocked UDP `443` or an ungranted DoH endpoint.

### Option A: Firefox (MV2 — Full Feature Set)

Supports all modes: **Grant (4-tuple direct)**, **AP Proxy (SOCKS5)**, **AP Proxy (HTTP CONNECT)**, **5-Tuple Helper (HTTP / SOCKS5)**, and **Off (Direct)**.

1. **Apply browser preferences**: Copy [browser-prefs/firefox-user.js](browser-prefs/firefox-user.js) into your Firefox profile directory as `user.js` (find via `about:support` → *Profile Folder*) and restart Firefox. This disables HTTP/3/QUIC, Alt-Svc, DoH (`network.trr.mode=5`), speculative connections/prefetch, and IPv6 DNS.
2. **Load extension**: Open `about:debugging#/runtime/this-firefox` → **Load Temporary Add-on...** → select `open-source-community/extensions/dist/firefox-mv2/manifest.json`.
3. **Configure in popup**:
   - Enter your AP gateway (`192.168.1.1` or `192.168.0.1`), username (`appgate`), and password (or click **Use PoC defaults** if the AP was installed with `--poc-defaults`).
   - Pick **Grant (4-tuple direct)** (`G`), **AP Proxy (SOCKS5)** (`P`), **AP Proxy (HTTP CONNECT)** (`P`), or **5-Tuple Helper** (`H`).

### Option B: Chrome / Edge / Brave (MV3)

#### Why Chromium MV3 differs from Firefox MV2
- **No `grant` mode**: Chrome/Edge/Brave MV3 removed blocking `webRequest` (`webRequestBlocking`) for normal extensions and have no `browser.dns.resolve` API, so MV3 cannot resolve and grant IPv4 destinations synchronously before a socket connects.
- **No direct AP `socks` mode**: Chromium's `chrome.proxy.settings` PAC/fixed-server API does not support SOCKS5 username/password authentication (`RFC 1929`).

#### Two Working Chromium MV3 Modes
1. **AP Proxy (HTTP CONNECT — no local helper needed)**:
   - Uses `chrome.proxy.settings` with a PAC script (IPv4 literal bypass checks before `isInNet` to avoid DNS leaks) pointing to `<activeHost>:3128` (`appgated`'s HTTP CONNECT listener) and answers `407` challenges via `chrome.webRequest.onAuthRequired` (`webRequestAuthProvider`).
2. **5-Tuple Helper (`helper-http` / `helper-socks`)**:
   - Run `appgate_helper.py` locally (`:8118` HTTP CONNECT with `407` Basic auth, `:1081` SOCKS5). Uses `grant-5tuple` (default) for true per-app 5-tuple grants or `--mode ap-socks5` if your AP only exposes SOCKS5 `:1080`. See [client-helper/README.md](client-helper/README.md).

#### Steps for Chrome, Edge, and Brave
1. **Launch with QUIC disabled**:
   - **Windows (PowerShell)**:
     ```powershell
     .\open-source-community\browser-prefs\launch-chromium.ps1 -Browser chrome   # or edge / brave
     ```
   - **Linux / macOS**:
     ```bash
     ./open-source-community/browser-prefs/launch-chromium.sh chrome          # or edge / brave
     ```
   - For persistent enterprise/managed policy enforcement, see [browser-prefs/chromium-policies.json](browser-prefs/chromium-policies.json).
2. **Disable Secure DNS (DoH)** in browser settings:
   - **Chrome**: `chrome://settings/security` → disable **Use secure DNS**
   - **Edge**: `edge://settings/privacy` → disable **Use secure DNS to specify how to lookup the network address for websites**
   - **Brave**: `brave://settings/security` → disable **Use secure DNS**
3. **Load unpacked extension**:
   - Open `chrome://extensions` (or `edge://extensions` / `brave://extensions`).
   - Enable **Developer mode** → click **Load unpacked** → select `open-source-community/extensions/dist/chromium-mv3/`.
4. **Select mode in popup**:
   - Choose **AP Proxy (HTTP CONNECT)** (`:3128` directly on AP), or start `appgate_helper.py` and choose **5-Tuple Helper (HTTP CONNECT)** (`127.0.0.1:8118`).
   - When leaving the AppGate SSID, switch the popup mode to **Off (Direct)** (`OFF`) so `proxy.settings` is cleared cleanly.

---

## 5. Access Path Comparison

| Path | AP Dataplane | Per-Device Isolation | Same-Device Per-App Isolation | Remote DNS | Works Without Browser Proxy UI |
|---|---|---|---|---|---|
| **Firefox Grant (`4-tuple`)** | `@allow4` (`:8080`, TCP) | Yes | No (other local apps can reach granted `dst:dport`) | No (browser resolves) | No (Firefox MV2 only) |
| **5-Tuple Helper (`appgate_helper.py`)** | `@allow5` (`:8080` w/ `sport`) | Yes | **Yes** (`sport` bound before connect; set `tuple_mode='5tuple'`) | No (helper resolves IPv4; or `Yes` w/ `--mode ap-socks5`) | Needs proxy-aware app / browser |
| **AP HTTP CONNECT (`:3128`)** | `appgated` proxy | Yes | **Yes** (forward chain stays deny-all) | **Yes** | Needs HTTP proxy support (Firefox & Chromium MV3) |
| **AP SOCKS5 (`:1080`)** | `appgated` proxy | Yes | **Yes** (forward chain stays deny-all) | **Yes** | Firefox MV2, `curl`, or via `appgate_helper.py` |
| **Single-App Agent (`app-agent`)** | `@allow5` (`:8080`, TCP+UDP) &/or `:1080` | Yes | **Yes** (PID/exe/PPID/SHA-256 enforced on host + `tuple_mode='5tuple'`) | **Yes** (`transparent-socks5` / `hybrid` via DNS/SNI) | **Yes** (Tally, Outlook, Teams, custom apps) |

---

## 6. Verification & Tests

### Client-Helper Unit & Loopback Integration Tests

Tests HTTP `CONNECT` (`407` challenge + exact `sport` 5-tuple grant match), plain HTTP `GET`/`POST` forwarding, SOCKS5 RFC 1929 + `ATYP=0x03`, `ap-socks5` bridge mode, and AP fallback probing:

```bash
python -m unittest discover -s open-source-community/client-helper/tests -v
```

### Single-App Agent Unit & Live Socket-Resolver Tests

```bash
python -m unittest discover -s open-source-community/app-agent/tests -v
```

### AP Go Tests (requires Go 1.21+ toolchain)

```bash
cd open-source-community/ap
go test ./...
```

### End-to-End Verification Against a Live AP

1. Confirm ungranted direct `curl https://example.com` is dropped/timed out by `table inet appgate`.
2. Start `appgate_helper.py --poc-defaults` and verify:
   ```bash
   curl -x http://appgate:appgate123@127.0.0.1:8118 https://example.com -I
   ```
3. Inspect active `nftables` grants on the AP:
   ```sh
   nft list set inet appgate allow4
   nft list set inet appgate allow5
   ```
4. Check the extension popup **Decision Log** for `grant-ok` / `proxy` / `proxy-auth` entries and zero `grant-fail` or `proxy-error` entries.

---

## 7. Real-World Hardware Validation & Measurements

Measured on live lab hardware (2026-12-28) running OpenWrt (`fw4` / `nftables`) and AppGate Central (`v0.1.0`):

### Tested AP Hardware

| AP Platform | CPU Arch | Total RAM | Free RAM (Idle + AppGate) | Status |
| :--- | :--- | :--- | :--- | :--- |
| **OpenWrt 23.05+ AP** | `aarch64` (`arm64`) | `490,960 kB` (~479.5 MB), Swap `0` | `261,416 kB` free (`315,404 kB` available) | Verified live (Wi-Fi + Central Sync + OTA + `nftables`) |

### Real `nftables` Firewall Enforcement (`aarch64` OpenWrt AP)

Observed `nft list chain inet appgate forward` (`hook forward priority filter - 10`):
- **Per-device block counters:** `ether saddr 9a:cc:df:7d:78:04 ip daddr @dev_blk_9a_cc_df_7d_78_04 ... log prefix "appgate-block-dev " counter packets 149 bytes 8940 drop`
- **Default-deny catch-all:** `limit rate 5/second log prefix "appgate-drop " counter packets 4318 bytes 258568 drop`
- **Active dynamic sets:** `allow4`, `allow5`, `web_block4`, `dev_allow_github`, `dev_allow_m365`, `dev_allow_whatsapp`, `dev_allow_youtube`, `dev_allow_reddit`, `dev_allow_slack`, `dev_allow_os_essentials`.

### CPU, RAM & Latency Measurements

| Component | Host | Measured Footprint / Latency |
| :--- | :--- | :--- |
| **`appgated`** (Go binary) | OpenWrt AP (`aarch64`) | `19,288 kB` (~`18.8 MB`) `VmRSS`, `9` threads; local `/api/v1/health` latency `1.45 ms` (`0.001450s`) |
| **`appgate-sync.sh`** (BusyBox `ash`) | OpenWrt AP (`aarch64`) | `1,400 kB` VSZ |
| **`appgate-central.exe`** (Rust binary) | Windows 11 (`x86_64`) | `8.09 MB` working-set RAM (`1.42s` cumulative CPU) |

*(Note: Raw `iperf3` proxy throughput benchmarks have not been measured yet.)*

### Multi-Client Validation

Verified simultaneously on an **OpenWrt 23.05+ AP (`aarch64`)** with two client devices under separate Device Rules:
- **Android (`Saurabh-s-M55`, `9a:cc:df:7d:78:04`, `192.168.0.58`, 5 GHz):** Allowed `os_essentials`, `search_engines`, `social_media`, `whatsapp`, `youtube`, `reddit`; observed `192.60 MB` (`185.39 MB` down / `7.21 MB` up) in live Data Consumption telemetry while unpermitted flows were dropped.
- **Windows Laptop (`LAPTOP-P1F600U7`, `38:8d:3d:56:ec:54`, `192.168.0.24`):** Allowed `github`, `m365`, `slack`, `pinterest` plus browser extension modes.

### Automated Test & Agent Compatibility Results

| Component / Suite | Environment | Result |
| :--- | :--- | :--- |
| **`ap` Go Suite (`go test ./...`)** | Windows (`go1.27.5`) | Passed across all 5 tested packages (`config`, `grant`, `nft`, `policy`, `proxy`) |
| **`central-server` Rust Suite (`cargo test`)** | Windows (`x86_64-pc-windows-msvc`) | `6 passed; 0 failed` |
| **`client-helper` Python Suite** | Windows (`Python 3.15`) | `7 passed; 0 failed` |
| **`app-agent` Python Suite** | Windows (non-elevated shell) | `16 passed`, `1 skipped` (Linux-only test), `1 error` (`test_windows_live_loopback_tcp_and_udp`: `GetExtendedTCPTable` returned `ERROR_ACCESS_DENIED (5)` without Administrator elevation). Live Linux `cgroup v2` / `NFQUEUE` runtime is verified by unit tests only and has not yet been tested on a live Linux client. |
