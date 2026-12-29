# OpenWrt AppGate Community Edition (AP Side)

Generic OpenWrt 23.05+ AP gatekeeper combining:
- **Default-deny `table inet appgate`** (`hook forward priority -10`) before `fw4` and flowtable offload.
- **Persistent Go Grant API (`:8080`)** supporting both **4-tuple** (`@allow4`, TCP-only by default for browser Grant Mode) and **5-tuple** (`@allow5`, per-app `sport` isolation for TCP and profile-permitted UDP such as Microsoft Teams `3478-3481`), plus `/api/v1/grants/batch`, in-daemon DNS cache, and per-client token-bucket rate limiting.
- **Authenticated SOCKS5 (`:1080`)** (RFC 1928 CONNECT + RFC 1929 user/pass + remote DNS `ATYP=0x03`).
- **Authenticated HTTP CONNECT (`:3128`)** (`407 Basic`), enabling native **Chromium MV3** (Chrome, Edge, Brave) extensions without a local helper.
- **Per-Account Policy Profiles** (`full`, `tally`, `outlook`, `teams`, `m365`, or custom UCI profiles) enforced across all 3 dataplanes (`403 policy_denied` on Grant/HTTP CONNECT, `0x02`/`0x01` on SOCKS5).
- Zero proprietary or vendor-specific dependencies (pure open-source Go stdlib).

## 1. Build Release Binaries

Requires Go 1.21+ on your build machine (zero external Go module dependencies):

```sh
sh open-source-community/ap/scripts/build-release.sh
```

This runs `go test ./...` and writes stripped static binaries to `open-source-community/ap/bin/` for:
- `arm64` (`linux/arm64`)
- `armv7` (`linux/arm`, `GOARM=7`)
- `mipsle` (`linux/mipsle`, `GOMIPS=softfloat`)
- `amd64` (`linux/amd64`)

For OpenWrt SDK / ImageBuilder packaging, copy `open-source-community/ap/` into `package/network/services/appgate/` and select `Network -> appgate`.

## 2. Portable Install on OpenWrt 23.05+

Copy `open-source-community/ap/` (with `bin/appgated-linux-<arch>`) to `/tmp/appgate-ap` on the AP:

```sh
# Quick PoC defaults (username=appgate, password=appgate123):
sh /tmp/appgate-ap/scripts/install.sh --poc-defaults

# Production / custom credentials (random 16-char password generated if --pass omitted):
sh /tmp/appgate-ap/scripts/install.sh
```

`install.sh` checks `/overlay` free space and installs persistently to `/usr/sbin/appgated` (falling back to `/tmp/appgated` only if `< 10 MB` overlay flash is free, or when `--tmpfs` is passed).

## 3. UCI Configuration (`/etc/config/appgate`)

| Option | Default | Notes |
|---|---|---|
| `enabled` | `0` | Master on/off switch |
| `tuple_mode` | `both` | `both` (PoC hybrid: accepts 4-tuple & 5-tuple), **`5tuple`** (recommended for strict single-app isolation with `app-agent`; rejects missing `sport` and omits `@allow4`), `4tuple` |
| `grant_port` | `8080` | `GET /`, `GET /api/v1/health`, `POST /cgi-bin/grant`, `POST /api/v1/grant`, `POST /api/v1/grants/batch` |
| `grant_timeout` | `300` | `@allow4` TTL (seconds) |
| `grant_timeout_5tuple` | `30` | `@allow5` TTL (seconds) |
| `allow_udp_4tuple` | `0` | Keeps `@allow4` TCP-only by default; UDP requires 5-tuple `sport` |
| `dns_learn` | `1` | AP-internal DNS-to-IP learning (`Resolver`, SOCKS5/HTTP CONNECT, startup exact-domain pre-resolve, AP-verified `dst_host` hints) |
| `dnsmasq_log_path` | `''` | Optional opt-in path if `dnsmasq` `log-queries` writes to a readable file (stock jailed `dnsmasq` cannot write to `/var/etc/appgate/`) |
| `socks5_port` | `1080` | RFC 1928/1929 SOCKS5 port |
| `http_proxy_port` | `3128` | Authenticated HTTP CONNECT / HTTP proxy port |
| `ipv6_policy` | `reject` | `reject` (closes IPv6 bypass + fast Happy-Eyeballs IPv4 fallback), `drop`, `proxy_only`, `ignore` |
| `block_quic` | `1` | Rejects `udp dport { 80, 443 }` in `forward` and returns `403 policy_denied` in Grant API |
| `proxy_allow_private` | `0` | Blocks proxying to loopback/link-local/RFC1918/AP IPs (SSRF guard) |
| `listen_zones` | `lan` | UCI firewall zones permitted to reach ports `8080`/`1080`/`3128` (`input_<zone>`) |
| `forward_ifaces` | (empty) | Optional interface list (e.g. `br-guest`) to scope forward blocking to specific interfaces |

### Policy Profiles & Multi-Account Restriction

Built-in presets (`full`, `tally`, `outlook`, `teams`, `m365`) work out of the box and can be customized via `config profile '<name>'` + `config account '<name>'` in `/etc/config/appgate`. The default top-level `username`/`password` implicitly maps to `full` for backwards compatibility.

Example — lock laptop `192.168.1.50` to **Microsoft Teams** only (TCP `80/443` + STUN/TURN UDP `3478-3481`):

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

> **Single-App Isolation Note:** When pairing with `app-agent` (`5tuple-grant` or `hybrid`), set `tuple_mode='5tuple'` so `@allow4` is omitted and no browser or client can create a broad 4-tuple hole for that client IP. If a profile relies on `allowed_domains` without `allowed_cidrs`, clients should pass hostnames (`ATYP=0x03`, `CONNECT`, or `dst_host` in Grant API); raw IPs without AP-verified DNS fail closed.

## 4. Verification & Uninstall

```sh
/etc/init.d/appgate status
nft list table inet appgate
logread | grep appgate

# Probe (unauthenticated)
curl -i http://192.168.1.1:8080/api/v1/health

# 4-tuple grant (when tuple_mode is both or 4tuple)
curl -u appgate:appgate123 -H 'Content-Type: application/json' \
  -d '{"dst":"example.com","dport":443,"proto":"tcp"}' \
  http://192.168.1.1:8080/cgi-bin/grant

# Teams UDP 5-tuple grant (under teams account)
curl -u teams-user:strong-secret -H 'Content-Type: application/json' \
  -d '{"dst":"52.112.1.2","dport":3478,"sport":54321,"proto":"udp"}' \
  http://192.168.1.1:8080/api/v1/grant

# SOCKS5 & HTTP CONNECT proxy test
curl --proxy socks5h://appgate:appgate123@192.168.1.1:1080 -I https://example.com
curl --proxy http://appgate:appgate123@192.168.1.1:3128 -I https://example.com

# Clean uninstall
sh /tmp/appgate-ap/scripts/uninstall.sh
```
