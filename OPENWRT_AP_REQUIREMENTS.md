# OpenWrt Access Point Requirements

This guide explains what hardware, firmware, packages, and network setup you need on an OpenWrt Access Point (AP) before installing AppGate.

---

## 1. Firmware Requirements

| Requirement | Minimum / Supported | How to Check on AP |
| :--- | :--- | :--- |
| **OpenWrt Version** | **OpenWrt 23.05 or newer** (23.05.x, 24.10.x) | `cat /etc/openwrt_release` |
| **Firewall Engine** | **firewall4 (`fw4`) with `nftables`** (standard in OpenWrt 23.05+) | `which nft && nft list tables` |
| **Kernel `nftables` Support** | `kmod-nft-core` / `kmod-nft-nat` (built into OpenWrt 23.05+ default images) | `opkg list-installed \| grep nft` |
| **Shell & Utilities** | `ash`/`sh`, `curl`, `iw`, `ip` (standard in OpenWrt) | `which curl iw ip` |

> **Important:** Older OpenWrt versions (21.02 or 22.03 with `iptables` / `fw3`) are **not** supported because `appgated` manages `table inet appgate` directly through `nftables`.

---

## 2. Supported CPU Architectures

`appgated` is a single static Go binary with zero external runtime dependencies. Pick the binary that matches your AP's CPU architecture:

| Binary Name | OpenWrt Architecture (`uname -m`) | Common Hardware Examples |
| :--- | :--- | :--- |
| `appgated-linux-arm64` | `aarch64` | MediaTek Filogic 820/830 (GL.iNet MT3000/MT6000, Cudy WR3000), Qualcomm IPQ60xx/IPQ807x, Raspberry Pi 4/5 |
| `appgated-linux-armv7` | `armv7l` | Qualcomm IPQ40xx (Netgear/Linksys/TP-Link AC APs), MediaTek MT7622/ARMv7 |
| `appgated-linux-mipsle` | `mips` / `mipsel` (`GOMIPS=softfloat`) | MediaTek MT7621 / MT7628 routers and entry-level APs |
| `appgated-linux-amd64` | `x86_64` | Mini-PCs, x86 OpenWrt gateways, Proxmox/VM testbeds |

Check your AP's architecture by running:

```sh
uname -m
```

### Tested AP Models

| Target | Architecture | Total RAM | Notes |
| :--- | :--- | :--- | :--- |
| **OpenWrt 23.05+ AP** | `aarch64` (`arm64`) | `490,960 kB` (~479.5 MB) | Verified live with `appgated` (`~18.8 MB` RSS), `nftables` (`table inet appgate`), multi-client Device Rules, OTA updates, and Data Consumption telemetry. |

---

## 3. Hardware Resource Minimums

| Resource | Minimum | Recommended (Multi-Client / Pilot) |
| :--- | :--- | :--- |
| **RAM** | 128 MB | 256 MB or more |
| **Free Flash Storage** | 12 MB (for binary + config) | 32 MB+ (or build a SquashFS image with `build-openwrt-image.sh` for 16 MB flash devices) |
| **CPU** | Single-core 580 MHz+ | Dual-core ARMv7 / ARM64 (better throughput when proxying SOCKS5/HTTP CONNECT traffic) |

> **Note on `/tmp` vs Persistent Storage:** If your AP has tight flash space during testing, you can run `appgated` from `/tmp/appgated` (RAM). However, `/tmp` is wiped on reboot. For production or pilot sites, install to `/usr/bin/appgated` or bake it into a SquashFS firmware image using [build-openwrt-image.sh](ap/scripts/build-openwrt-image.sh).

---

## 4. Network & Firewall Requirements

### AP Interface & Bridging
- Your client Wi-Fi SSID (for example `wlan0`, `wlan1`, or `br-lan`) must pass traffic through the AP's Linux bridge/forward chain (`hook forward`) so `table inet appgate` can inspect and filter forwarded packets.
- **Dumb AP vs Routed AP:**
  - **Routed / NAT AP (recommended):** Works out of the box because all client traffic crosses the AP's forward path.
  - **Bridged / Dumb AP:** Enable `net.bridge.bridge-nf-call-iptables` / `nft` bridge-to-inet filtering (`kmod-br-netfilter` if needed), or run AppGate on the upstream OpenWrt gateway/router.

### Ports Used on the AP
| Port | Protocol | Purpose | Who Needs Access |
| :--- | :--- | :--- | :--- |
| **8080** | TCP | Grant API (`/cgi-bin/grant`, `/api/v1/health`, `/api/v1/grant`) | Connected Wi-Fi clients |
| **1080** | TCP | SOCKS5 Proxy (with username/password auth) | Connected Wi-Fi clients |
| **3128** | TCP | HTTP CONNECT Proxy (with 407 Basic auth) | Connected Wi-Fi clients |

### Ports Used Between AP and Central Server (Multi-AP Mode)
| Direction | Port | Purpose |
| :--- | :--- | :--- |
| **AP -> Central Server** | **8443** (TCP, HTTP or HTTPS) | AP enrollment (`POST /api/v1/ap/enroll`), config sync, heartbeat, client list, and event log upload |

- Make sure the AP can reach the Central Server IP or `appgate.local:8443` over the management LAN/VLAN.
- If using `appgate.local` for zero-touch onboarding, configure local DNS or mDNS (`avahi-daemon` / `dnsmasq` host entry) on the site network to point `appgate.local` to the Central Server's IP.

---

## 5. Pre-Flight Checklist on a New AP

Run these four commands over SSH (`ssh root@<AP_IP>`) before installing:

```sh
cat /etc/openwrt_release | grep DISTRIB_RELEASE   # Should be 23.05 or newer
uname -m                                           # Pick matching appgated binary
which nft curl iw                                  # All three should print a path
df -h /overlay /tmp                                # Check free flash (/overlay) and RAM (/tmp)
```
