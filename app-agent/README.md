# AppGate Single-App Enforcer Agent (`app-agent`)

Cross-platform **Windows & Linux** host enforcement agent paired with **OpenWrt AppGate Policy Profiles**. Grants internet access **only** to explicitly allowlisted desktop applications (such as **Tally**, **Microsoft Outlook**, or **Microsoft Teams**) while blocking browsers (`chrome.exe`, `msedge.exe`, `firefox`, `curl`) on the same device—even when the target application has no SOCKS5 proxy settings UI.

---

## Architecture & Enforcement Modes

| Mode | TCP Path | UDP Path | Windows Mechanism | Linux Mechanism |
|---|---|---|---|---|
| `transparent-socks5` | Local relay (`:1081`) → AP SOCKS5 (`:1080`) | Blocked (fail-closed) | WinDivert full-flow NAT + `win_proc.py` (`iphlpapi.dll`) | `cgroup v2` + `nftables REDIRECT` (`SO_ORIGINAL_DST`) |
| `5tuple-grant` | Direct 5-tuple (`POST /api/v1/grant` → `@allow5`) | Direct 5-tuple (`@allow5`) | WinDivert TCP `SYN` & UDP + `win_proc.py` | `NFQUEUE` + `fwmark 0x1a4` + `linux_proc.py` (`/proc`) |
| `hybrid` | Local relay (`:1081`) → AP SOCKS5 (`:1080`) | Direct 5-tuple (`@allow5`, e.g. Teams `3478-3481`) | WinDivert TCP NAT + UDP 5-tuple | `cgroup v2 REDIRECT` (TCP) + `NFQUEUE` (UDP) |

### Key Security & Anti-Bypass Controls

- **Credential Lockdown (`0600` / `SYSTEM`-only)**: `config.json` contains AP account credentials and is verified at startup (`check_config_permissions`). On Linux, `install.sh` enforces `chown root:root` + `chmod 0600`; on Windows, `install_service.ps1` applies `icacls /inheritance:r` granting only `SYSTEM` and `Administrators`.
- **Loop Prevention**: `GrantClient` and `TransparentSocksRelay` create raw `AF_INET` sockets explicitly and invoke `on_socket_open(sock)` before `connect()`—setting `SO_MARK = 0x1a4` on Linux and registering the ephemeral source port in `AgentPortRegistry` on Windows—so agent-to-AP traffic never re-enters interception.
- **Process Identity & Spoof Resistance**:
  - Supports exact full paths, normalized wildcards (e.g., `MSTeams_*`), optional cached SHA-256 verification, and `require_parent` PPID checks (so helper binaries like `msedgewebview2.exe` are only admitted when spawned by `ms-teams.exe` or `OUTLOOK.EXE`).
  - Rejects Linux processes whose `/proc/<pid>/exe` ends with ` (deleted)`.
- **Domain Recovery (`dns_snoop` + `sni_peek`)**: Passively caches port-`53` DNS A-record responses and peeks TLS `ClientHello` SNI / HTTP `Host:` headers so `transparent-socks5` sends `ATYP=0x03` hostnames to AP `:1080` and `5tuple-grant` attaches AP-verified `dst_host` hints to `POST /api/v1/grant`.
- **QUIC & IPv6 Lockdown**: Drops UDP `80`/`443` locally (`block_quic=true`) and rejects non-local IPv6 (`ipv6_policy="reject"`) so dual-stack applications fail fast to IPv4.

---

## Folder Layout

```text
app-agent/
├── app_agent.py                # Unified CLI & service entrypoint
├── core/
│   ├── config.py               # Config schema, preset merge, 0600/ACL validator
│   ├── policy.py               # AppPolicyEngine (path/glob, PPID, SHA-256, ports)
│   ├── dns_snoop.py            # Passive port-53 A-record cache + TLS SNI/HTTP Host peek
│   ├── grant_client.py         # Keep-alive /api/v1/grant client + flow/negative cache
│   └── socks_relay.py          # Transparent TCP -> AP SOCKS5 (:1080) RFC 1929 relay
├── windows/
│   ├── win_proc.py             # Pure ctypes iphlpapi/kernel32 socket->PID->exe+PPID resolver
│   ├── win_enforcer.py         # WinDivert (pydivert) 5-tuple, NAT redirect & loopback return
│   └── install_service.ps1     # LocalSystem service installer + icacls lockdown
├── linux/
│   ├── linux_proc.py           # Pure stdlib /proc/net/{tcp,udp} + fd/exe/stat resolver
│   ├── cgroup_enforcer.py      # cgroup v2 + nftables REDIRECT + SO_PEERCRED enrollment
│   ├── nfqueue_enforcer.py     # NFQUEUE + fwmark 0x1a4 + periodic UDP refresh
│   ├── appgate_run.py          # `appgate-run <cmd>` launcher for cgroup enrollment
│   ├── appgate-agent.service   # systemd unit (root, CAP_NET_ADMIN, 0600 config)
│   └── install.sh              # Linux installer
├── presets/apps.json           # Curated tally, outlook, teams, m365 presets
└── tests/                      # Offline unittest suite (zero external deps required)
```

---

## Configuration Example (`/etc/appgate-agent/config.json` or `%ProgramData%\AppGateAgent\config.json`)

```json
{
  "ap_host": "192.168.1.1",
  "ap_alt_host": "192.168.0.1",
  "grant_port": 8080,
  "socks5_port": 1080,
  "username": "teams-laptop",
  "password": "REPLACE_WITH_AP_ACCOUNT_PASSWORD",
  "preset": "teams",
  "mode": "hybrid",
  "fail_closed": true
}
```

### Pairing with OpenWrt AP Policy Profiles

1. On the OpenWrt AP (`/etc/config/appgate`), create an account + profile matching your preset (`tally`, `outlook`, `teams`, or `m365`), and set `option tuple_mode '5tuple'` when using `5tuple-grant` or `hybrid` so `@allow4` cannot be opened for that client IP.
2. Validate config and file permissions locally:
   ```bash
   python app_agent.py --config /etc/appgate-agent/config.json --check-config
   ```

---

## Deployment

### Windows

```powershell
# Optional runtime dependency for live packet interception:
pip install pydivert

# Lock config.json to SYSTEM/Administrators and install service:
.\windows\install_service.ps1 -ConfigPath "C:\ProgramData\AppGateAgent\config.json"
```

### Linux

```bash
# Install files, systemd unit, and appgate-run wrapper:
sudo sh linux/install.sh

# Optional dependency if using 5tuple-grant or hybrid mode (Teams UDP):
sudo pip3 install NetfilterQueue

# Launch an application inside the cgroup v2 slice (or rely on auto_enroll_cgroup):
appgate-run /usr/bin/teams-for-linux
```

---

## Offline Verification

All unit and loopback resolver tests run with **zero** third-party dependencies (`pydivert` and `netfilterqueue` are not required for testing):

```bash
python -m unittest discover -s open-source-community/app-agent/tests -v
```
