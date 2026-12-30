# AppGate Installation & Setup Guide

Follow this guide to set up AppGate in three ways:
- **1-Step Guided Installer (Recommended):** Automatic architecture detection, dependency checks, SHA-256 verification, config validation, and automatic rollback on failure
- **Option A:** Single AP standalone setup (manual)
- **Option B:** Central Server + Multiple APs with Zero-Touch Onboarding (recommended for pilot and customer sites)
- **Option C:** Permanent OpenWrt Firmware Image (survives factory/reboot on small flash APs)

Before starting, verify your AP meets [OPENWRT_AP_REQUIREMENTS.md](OPENWRT_AP_REQUIREMENTS.md).

---

## 1-Step Guided AP Installer (Recommended)

Run a single command on your OpenWrt 23.05+ AP (`ssh root@<AP_IP>`) to detect CPU architecture (`arm64` / `armv7` / `mipsle` / `amd64`), check dependencies (`nft`, `curl`, `iw`, `sha256sum`) and free flash/RAM, verify SHA-256 checksums, validate config, and roll back automatically if anything fails:

**Pre-flight check only (no changes):**
```sh
curl -fsSL https://raw.githubusercontent.com/Kuthes/openwrt-ztna/main/ap/scripts/quick-install.sh | sh -s -- --check-only
```

**Zero-Touch Multi-AP install (connects to Central Server over HTTPS):**
```sh
curl -fsSL https://raw.githubusercontent.com/Kuthes/openwrt-ztna/main/ap/scripts/quick-install.sh | sh -s -- \
  --central-url https://<SERVER_IP>:8443 \
  --enroll-key <SITE_ENROLL_KEY>
```
*(Add `--tls-ca-cert /etc/appgate-ca.crt` for a private CA, or `--allow-insecure-http` for local lab testing over plain `http://`.)*

---

## Option A: Single AP Quick Start (Standalone)

Use this when testing one OpenWrt AP without Central Server.

### Step 1: Download the AP binary
Download the matching `appgated-linux-<arch>` binary from the GitHub Release (for example `appgated-linux-arm64` for `aarch64`) and verify its checksum against `SHA256SUMS.txt`.

### Step 2: Copy files to the AP
From your PC:

```sh
scp appgated-linux-arm64 root@<AP_IP>:/usr/bin/appgated
scp ap/files/appgate.init root@<AP_IP>:/etc/init.d/appgate
scp ap/files/appgate.config root@<AP_IP>:/etc/config/appgate
```

Or use the installer script from `ap/scripts/install.sh` (pass `--poc-defaults` for quick lab credentials `appgate` / `appgate123`).

### Step 3: Enable and start `appgated` on the AP
SSH into the AP (`ssh root@<AP_IP>`):

```sh
chmod +x /usr/bin/appgated /etc/init.d/appgate
/etc/init.d/appgate enable
/etc/init.d/appgate start
```

### Step 4: Verify it is running

```sh
curl -s http://127.0.0.1:8080/api/v1/health
nft list table inet appgate
```

---

## Option B: Central Server + Multi-AP Setup (Recommended for Sites)

Use this to manage policies, accounts, connected clients, and activity logs for 1 or more APs from a web dashboard.

### Part 1: Start AppGate Central Server (on Windows or Linux Mini-Box)

1. Download `appgate-central` from the GitHub Release (or build from `central-server/` with `cargo build --release`).
2. Start the server. **HTTPS (`--tls-cert` + `--tls-key`) and `--master-key` are required for production deployments** so enrollment keys, AP bearer tokens, and policy updates are never sent in plaintext:

**Production (Required for Pilot / Customer Sites):**
```sh
./appgate-central \
  --listen 0.0.0.0:8443 \
  --db ./appgate.db \
  --site-name "Customer Site 1" \
  --tls-cert /etc/appgate/server.crt \
  --tls-key /etc/appgate/server.key \
  --master-key "your-strong-secret-passphrase"
```
- `--tls-cert` and `--tls-key` enable native HTTPS and automatically turn on `--secure-cookies`.
- `--master-key` (or `APPGATE_MASTER_KEY`) encrypts `accounts.password` at rest in SQLite using AES-256-GCM.

**Local Lab / Development Only (Plain HTTP):**
```powershell
.\appgate-central.exe --listen 0.0.0.0:8443 --db .\appgate.db --site-name "Default Site"
```

3. Open `https://<SERVER_IP>:8443` in your browser (`http://` for local lab only).
4. Check the server terminal output on first startup for the generated `admin` password (or set `APPGATE_ADMIN_PASS` beforehand).

### Part 2: Onboard One or More APs (Zero-Touch)

1. Log in to the AppGate Central Web UI and open the **Access Points** tab.
2. Under **Zero-Touch AP Onboarding**, click **Copy Config** to copy the site's `ENROLL_KEY` snippet.
3. On each AP (`ssh root@<AP_IP>`):
   - Install `/usr/bin/appgated` (from Option A, Step 2).
   - Extract `appgate-ap-agent-v0.1.0.tar.gz` and install the sync script + `procd` init service:
     ```sh
     cp appgate-sync.sh /usr/bin/appgate-sync.sh
     cp appgate-sync.init /etc/init.d/appgate-sync
     chmod +x /usr/bin/appgate-sync.sh /etc/init.d/appgate-sync
     ```
   - Create `/etc/appgate-sync.conf` using `https://` (set `TLS_CA_CERT` if using an internal/self-signed CA; `ALLOW_INSECURE_HTTP=1` is required if testing over plain `http://` in a lab):
     ```sh
     cat <<'EOF' > /etc/appgate-sync.conf
     CENTRAL_URL=https://<SERVER_IP>:8443
     ENROLL_KEY=<SITE_ENROLL_KEY>
     TLS_CA_CERT=/etc/appgate-ca.crt
     INTERVAL=15
     EOF
     chmod 600 /etc/appgate-sync.conf
     ```
   - Enable and start the sync service:
     ```sh
     /etc/init.d/appgate-sync enable
     /etc/init.d/appgate-sync start
     ```
4. Within 15 seconds, the AP auto-enrolls over HTTPS, replaces `ENROLL_KEY` in `/etc/appgate-sync.conf` (`chmod 600`) with its own unique 256-bit `AP_TOKEN` (stored as a SHA-256 hash on the server), downloads its policy config, and appears **Online** in the Web UI.
5. **Rotate the Site `ENROLL_KEY`:** Once your site's APs are enrolled, click **Rotate Key** under **Zero-Touch AP Onboarding** in the Web UI so a previously distributed `ENROLL_KEY` cannot be replayed by an unauthorized device. You can also rotate or revoke any individual AP's `AP_TOKEN` from the **Access Points** table at any time.

---

## Security & Transport Limitations

- **Central Server <-> AP Transport:** Always use `https://` in production (`--tls-cert` / `--tls-key`). `appgate-sync.sh` refuses plain `http://` unless `ALLOW_INSECURE_HTTP=1` is explicitly set for local lab testing.
- **Grant API (`:8080`) HTTP Limitation:** The local `/cgi-bin/grant` and `/api/v1/grant` listener on the AP currently serves plain HTTP on the local Wi-Fi/LAN segment (`:8080`). On Wi-Fi networks, this traffic relies on WPA2/WPA3 L2 encryption and is not end-to-end TLS-encrypted to the AP daemon. For untrusted or shared L2 segments, prefer **HTTP CONNECT Proxy with TLS (`http_proxy_tls`)** or **Device Rules** (`nftables` MAC/IP policies). Native TLS on the Grant API is tracked on the roadmap.

---

## Option C: Permanent OpenWrt Firmware Image (ImageBuilder)

For production deployments where APs must survive reboots and resets without manual SSH setup:

1. Download the OpenWrt ImageBuilder archive for your AP target (from `downloads.openwrt.org`).
2. Prepare a `/etc/appgate-sync.conf` file containing `CENTRAL_URL` and your site `ENROLL_KEY`.
3. Run [build-openwrt-image.sh](ap/scripts/build-openwrt-image.sh):
   ```sh
   IMAGEBUILDER_DIR=/path/to/openwrt-imagebuilder \
   PROFILE=<your-ap-profile> \
   APPGATED_BIN=/path/to/appgated-linux-arm64 \
   SYNC_CONF=/path/to/appgate-sync.conf \
   ./ap/scripts/build-openwrt-image.sh
   ```
4. Flash the resulting `*sysupgrade.bin` image onto your APs. On first boot, each AP automatically joins the Central Server.

---

## Client Setup (Browser or Device Rules)

### 1. Browser Extension (Firefox / Chrome / Edge / Brave)
1. Download `appgate-extensions-v0.1.0.zip`.
   - **Firefox:** Load `appgate-firefox-mv2.xpi` (or `about:debugging` temporary add-on for testing).
   - **Chrome / Edge / Brave:** Unzip `appgate-chromium-mv3.zip`, open `chrome://extensions`, enable **Developer mode**, and click **Load unpacked**.
2. Open the extension popup, enter the AP IP (usually the Wi-Fi gateway IP, e.g. `192.168.1.1`) and your account credentials, and choose **HTTP Proxy** or **Grant** mode.
3. Apply browser hardening configs from `browser-prefs/` (`firefox-user.js` or `chromium-policies.json`) so QUIC/HTTP3 and DNS-over-HTTPS do not bypass the proxy.

### 2. Extensionless Devices (Mobile Phones, Laptops via Device Rules)
- In the Central Server UI, open **Clients**, find the connected device by MAC/IP/Hostname, and assign one or more **Policies / Application Categories**.
- The AP syncs the updated rules within `POLL_INTERVAL` (default 15 seconds) and allows only the selected apps/domains for that device while blocking all other traffic.

---

## Troubleshooting & Recovery

### 1. AP Shows Offline or Fails to Enroll
- Check sync agent logs and running processes on the AP:
  ```sh
  ps w | grep appgate
  tail -n 30 /tmp/appgate-sync.log
  logread | grep appgate-sync
  ```
- Verify Central Server reachability from the AP:
  ```sh
  curl -fsS https://<SERVER_IP>:8443/health
  # Or with a private CA:
  curl -fsS --cacert /etc/appgate-ca.crt https://<SERVER_IP>:8443/health
  ```
- If testing over plain `http://` in a local lab, make sure `ALLOW_INSECURE_HTTP=1` is set in `/etc/appgate-sync.conf` (plain HTTP is rejected by default).
- If an `ENROLL_KEY` was rotated after copying the config, copy the new `ENROLL_KEY` from **Access Points -> Zero-Touch AP Onboarding**.

### 2. Allowed App / YouTube / Instagram Media Not Loading
- **Check `dnsmasq` query logging** (`appgated` learns CDN IPs from `/tmp/dnsmasq.log`):
  ```sh
  uci show dhcp.@dnsmasq[0] | grep -E "logqueries|logfacility"
  tail -n 15 /tmp/dnsmasq.log
  ```
  If missing or stale, `appgate-sync.sh` restores it on the next poll, or run:
  ```sh
  uci set dhcp.@dnsmasq[0].logqueries='1'
  uci set dhcp.@dnsmasq[0].logfacility='/tmp/dnsmasq.log'
  uci commit dhcp && /etc/init.d/dnsmasq restart
  ```
- **Inspect dropped packets** to see which destination IP/port is being blocked:
  ```sh
  dmesg | grep appgate-drop | tail -n 20
  nft list set inet appgate dev_allow_youtube
  nft list set inet appgate dev_allow_social_media
  ```
  *(If a client uses Private DNS / DoH on Android/iOS or browser DoH, disable Private DNS on the device so queries go through the AP's `dnsmasq`.)*

### 3. Client Cannot Load Any Website
- Confirm `appgated` is listening and `table inet appgate` is active:
  ```sh
  curl -s http://127.0.0.1:8080/api/v1/health
  nft list table inet appgate | head -n 40
  ```
- Verify the client's MAC/IP matches its **Device Rule** (if the phone uses a randomized MAC per SSID, disable MAC randomization for that SSID or match by the randomized MAC shown in **Clients**).
- For browser extension users, apply `browser-prefs/` (`firefox-user.js` or `chromium-policies.json`) so QUIC (`UDP/443`) and DoH do not bypass the proxy.

### 4. Data Consumption (MB) or "By Application" Is Empty
- Verify station counters (`iw`) and `conntrack` byte accounting on the AP:
  ```sh
  iw dev wlan1 station dump | grep -E "Station|rx bytes|tx bytes"
  cat /proc/sys/net/netfilter/nf_conntrack_acct   # should be 1
  curl -s http://127.0.0.1:8080/api/v1/usage
  ```
- Wait 15 to 30 seconds for `appgate-sync.sh` to push the next `/api/v1/ap/usage` batch, then click **Refresh** on the Dashboard.

### 5. AP Loses AppGate After Reboot
- Confirm `appgated` is stored persistently in `/usr/sbin/appgated` (not `/tmp/appgated`) and `procd` is enabled:
  ```sh
  ls -lh /usr/sbin/appgated /etc/init.d/appgate-sync
  /etc/init.d/appgate-sync enable
  ```
- On low-flash APs (`< 12 MB` free `/overlay`), use **Option C** (`build-openwrt-image.sh`) to bake `appgated` into SquashFS, or let `appgate-sync.sh` re-pull `/tmp/appgated` from Central Server on boot.

### 6. Windows `app-agent` Permission Error (`ERROR_ACCESS_DENIED` / `error=5`)
- Run `app_agent.py` or its test suite from an **Administrator** PowerShell prompt (`GetExtendedTCPTable` requires elevated privileges for live socket-to-PID inspection).

### 7. Emergency Bypass / Clean Rollback on the AP
If an AP rule locks out clients during testing and you need immediate recovery over SSH:
```sh
/etc/init.d/appgate-sync stop 2>/dev/null || true
/etc/init.d/appgate stop 2>/dev/null || true
killall appgated 2>/dev/null || true
nft delete table inet appgate 2>/dev/null || true
```
To cleanly uninstall standalone files, run `sh ap/scripts/uninstall.sh`.
