# AppGate Client Helper (`appgate_helper.py`)

Zero-dependency Python 3 `asyncio` local proxy daemon providing **5-tuple per-app isolation** and an **auth-bridge fallback** for browsers and CLI tools on macOS, Linux, and Windows.

## Why It Exists

1. **Per-app isolation (`grant-5tuple`, default)**: On the same laptop, a 4-tuple AP grant (`client_ip, dst_ip, proto, dport`) allows *any* local process to reach that destination while the grant is alive. `appgate_helper.py` binds an ephemeral source port (`sport`) on the AP-facing network interface **before** connecting, requests a 5-tuple grant (`client_ip, sport, dst_ip, proto, dport`) from the AP, and connects from that exact socket. Other local apps cannot reuse that `sport` and remain blocked.
2. **Chromium MV3 auth & SOCKS5 bridge (`ap-socks5`)**: Chromium MV3 cannot use `webRequestBlocking` or supply SOCKS5 username/password credentials via `chrome.proxy.settings`. In `grant-5tuple` or `ap-socks5` mode, `appgate_helper.py` exposes a local HTTP proxy (`127.0.0.1:8118`) with `407 Proxy-Authenticate: Basic` (which Chromium MV3 handles natively via `webRequest.onAuthRequired`) and a local SOCKS5 proxy (`127.0.0.1:1081`).

## Features

- **Zero external dependencies**: Python 3 standard library `asyncio` only.
- **Dual local listeners**:
  - **HTTP proxy (`:8118`)**: Supports both `CONNECT host:port` (HTTPS/WebSockets) and plain HTTP absolute-URI requests (`GET http://...`, `POST http://...`, etc.), stripping `Proxy-Authorization` / `Proxy-Connection` hop-by-hop headers.
  - **SOCKS5 proxy (`:1081`)**: Supports RFC 1928 `CMD_CONNECT` for IPv4 (`ATYP=0x01`) and domain names (`ATYP=0x03`, remote DNS).
- **Exact non-blocking 5-tuple socket lifecycle**:
  `detect_bind_ip` → `socket(AF_INET, SOCK_STREAM)` → `setblocking(False)` → `bind((ssid_ip, 0))` → `getsockname()` → `POST /cgi-bin/grant` (`sport`) → `loop.sock_connect()` → `asyncio.open_connection(sock=sock)` → bidirectional relay.
- **Auto-probing & keep-alive pooling**: Probes `[--ap-host, --ap-alt-host]` (`GET /`) on startup and connection failure, and reuses keep-alive HTTP/1.1 connections to the AP Grant API with bounded concurrency (`--max-inflight-grants`).
- **Safe default auth**:
  - If `--local-pass` is set, enforces HTTP Basic `407` (`:8118`) and SOCKS5 RFC 1929 (`:1081`) using `hmac.compare_digest`.
  - If `--local-pass` is omitted without `--poc-defaults` or `--allow-noauth-loopback`, generates a random per-run local token and prints it at startup.
  - `--poc-defaults` sets `appgate` / `appgate123` for both AP and local credentials (when not explicitly overridden).
  - `--allow-noauth-loopback` disables local proxy auth only when `--listen-host` is a loopback address (`127.0.0.1`, `::1`, `localhost`).

## Quick Start

### PoC defaults (`appgate` / `appgate123`)

```bash
python3 open-source-community/client-helper/appgate_helper.py --poc-defaults
```

### Production / custom AP password (auto-generated local token)

```bash
python3 open-source-community/client-helper/appgate_helper.py \
  --ap-host 192.168.1.1 \
  --ap-alt-host 192.168.0.1 \
  --ap-user appgate \
  --ap-pass "YOUR_AP_PASSWORD"
```

### AP SOCKS5 bridge mode (`ap-socks5`)

Delegates DNS resolution and outbound TCP directly to the AP's SOCKS5 listener (`:1080`):

```bash
python3 open-source-community/client-helper/appgate_helper.py \
  --mode ap-socks5 \
  --poc-defaults
```

### Loopback no-auth mode (convenient for unauthenticated local PAC scripts)

```bash
python3 open-source-community/client-helper/appgate_helper.py \
  --ap-pass "YOUR_AP_PASSWORD" \
  --allow-noauth-loopback
```

## CLI Options

| Flag | Default | Description |
|---|---|---|
| `--listen-host` | `127.0.0.1` | Local bind address |
| `--http-port` | `8118` | Local HTTP proxy port (`-1` disables) |
| `--socks-port` | `1081` | Local SOCKS5 proxy port (`-1` disables) |
| `--ap-host` | `192.168.1.1` | Primary AP gateway IP |
| `--ap-alt-host` | `192.168.0.1` | Fallback AP gateway IP |
| `--ap-port` | `8080` | AP Grant API HTTP port |
| `--ap-socks-port` | `1080` | AP SOCKS5 port (used in `ap-socks5` mode) |
| `--ap-user` | `appgate` | AP username |
| `--ap-pass` | `""` | AP password |
| `--local-user` | `appgate` | Local proxy username |
| `--local-pass` | `""` | Local proxy password (auto-generated if empty unless `--poc-defaults` or `--allow-noauth-loopback`) |
| `--poc-defaults` | `false` | Set `appgate123` as default for empty `--ap-pass` and `--local-pass` |
| `--allow-noauth-loopback` | `false` | Allow unauthenticated loopback access when `--local-pass` is empty |
| `--mode` | `grant-5tuple` | Upstream mode: `grant-5tuple` or `ap-socks5` |
| `--bind-ip` | `auto` | Outbound IPv4 bind address (`auto` detects AP-facing interface IP) |
| `--grant-timeout` | `5.0` | Grant API HTTP timeout (seconds) |
| `--connect-timeout` | `10.0` | Upstream TCP connect timeout (seconds) |
| `--probe-interval` | `30.0` | Periodic AP probe interval (seconds) |
| `--max-inflight-grants` | `4` | Max concurrent Grant API requests |
| `-q`, `--quiet` | `false` | Suppress per-connection logs |

## Smoke-Testing with `curl`

```bash
# HTTPS via local HTTP CONNECT (5-tuple grant)
curl -v -x http://appgate:appgate123@127.0.0.1:8118 https://example.com

# Plain HTTP via local HTTP proxy
curl -v -x http://appgate:appgate123@127.0.0.1:8118 http://example.com

# HTTPS via local SOCKS5 (remote DNS)
curl -v --socks5-hostname appgate:appgate123@127.0.0.1:1081 https://example.com
```

## Running Unit Tests

All tests use standard-library `unittest` with local mock Grant, Echo, HTTP origin, and SOCKS5 servers on ephemeral loopback ports (no live AP required):

```bash
python -m unittest discover -s open-source-community/client-helper/tests -v
```
