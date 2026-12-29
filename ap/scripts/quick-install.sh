#!/bin/sh
# AppGate Zero-Trust AP — Guided 1-Step Installer for OpenWrt 23.05+
# Features: automatic architecture detection, dependency & space checks,
# SHA-256 verification, config validation, and automatic rollback on failure.
#
# Usage (Zero-Touch Multi-AP with Central Server):
#   sh quick-install.sh --central-url https://<SERVER>:8443 --enroll-key <KEY>
#
# Usage (Lab HTTP mode):
#   sh quick-install.sh --central-url http://<SERVER>:8443 --enroll-key <KEY> --allow-insecure-http
#
# Usage (Pre-flight check only, no changes):
#   sh quick-install.sh --check-only

set -u

REPO="Kuthes/openwrt-ztna"
VERSION="latest"
CENTRAL_URL=""
ENROLL_KEY=""
TLS_CA_CERT=""
ALLOW_INSECURE_HTTP=0
INTERVAL=15
CHECK_ONLY=0
FORCE_TMPFS=0

while [ $# -gt 0 ]; do
	case "$1" in
		--central-url) shift; CENTRAL_URL="${1:-}" ;;
		--enroll-key) shift; ENROLL_KEY="${1:-}" ;;
		--tls-ca-cert) shift; TLS_CA_CERT="${1:-}" ;;
		--allow-insecure-http) ALLOW_INSECURE_HTTP=1 ;;
		--interval) shift; INTERVAL="${1:-15}" ;;
		--version) shift; VERSION="${1:-latest}" ;;
		--tmpfs) FORCE_TMPFS=1 ;;
		--check-only) CHECK_ONLY=1 ;;
		-h|--help)
			sed -n '2,15p' "$0"
			exit 0
			;;
		*) echo "Unknown option: $1" >&2; exit 2 ;;
	esac
	shift
done

say()  { echo "== $*"; }
warn() { echo "!! WARNING: $*"; }

BACKUP_DIR=""
ROLLED_BACK=0

rollback() {
	[ "$ROLLED_BACK" -eq 1 ] && return 0
	ROLLED_BACK=1
	echo "!! Installation failed: rolling back changes..." >&2
	if [ -n "$BACKUP_DIR" ] && [ -d "$BACKUP_DIR" ]; then
		/etc/init.d/appgate-sync stop 2>/dev/null || true
		/etc/init.d/appgate stop 2>/dev/null || true
		killall appgated 2>/dev/null || true
		for rel in usr/sbin/appgated usr/bin/appgated tmp/appgated usr/bin/appgate-sync.sh etc/init.d/appgate-sync etc/appgate-sync.conf etc/appgated/config.json; do
			if [ -f "$BACKUP_DIR/$rel" ]; then
				mkdir -p "/$(dirname "$rel")"
				cp -f "$BACKUP_DIR/$rel" "/$rel"
			elif [ -f "$BACKUP_DIR/absent/$rel" ]; then
				rm -f "/$rel"
			fi
		done
		[ -x /etc/init.d/appgate-sync ] && /etc/init.d/appgate-sync start 2>/dev/null || true
		[ -x /etc/init.d/appgate ] && /etc/init.d/appgate start 2>/dev/null || true
		rm -rf "$BACKUP_DIR"
	fi
	echo "!! Rollback complete." >&2
}

fail() {
	echo "!! ERROR: $*" >&2
	rollback
	exit 1
}

# 1. Dependency & environment checks
say "Checking OpenWrt environment & dependencies..."
[ "$(id -u 2>/dev/null)" = "0" ] || fail "must run as root (ssh root@<AP_IP>)"

MISSING=""
for cmd in nft curl iw ip sha256sum awk sed; do
	command -v "$cmd" >/dev/null 2>&1 || MISSING="$MISSING $cmd"
done
[ -z "$MISSING" ] || fail "missing required utilities:$MISSING"

if [ -f /etc/openwrt_release ]; then
	REL=$(sed -n 's/^DISTRIB_RELEASE=.\([0-9.]*\).*/\1/p' /etc/openwrt_release | head -n1)
	say "Detected OpenWrt release: ${REL:-unknown}"
	case "$REL" in
		19.*|21.*|22.*) warn "OpenWrt $REL detected; 23.05+ with fw4/nftables is required." ;;
	esac
fi

nft list tables >/dev/null 2>&1 || fail "nftables kernel support unavailable (check kmod-nft-core)"

# 2. Automatic architecture detection
detect_arch() {
	case "$(uname -m)" in
		aarch64|arm64) echo "arm64" ;;
		armv7*|armhf)  echo "armv7" ;;
		mipsel*|mips)  echo "mipsle" ;;
		x86_64|amd64)  echo "amd64" ;;
		*)             echo "" ;;
	esac
}

ARCH=$(detect_arch)
[ -n "$ARCH" ] || fail "unsupported CPU architecture: $(uname -m)"
BIN_NAME="appgated-linux-$ARCH"
say "Detected architecture: $(uname -m) -> $BIN_NAME"

# 3. Storage check (/overlay vs /tmp)
FREE_OVERLAY_KB=$(df -k /overlay 2>/dev/null | awk 'NR==2{print $4+0}')
FREE_TMP_KB=$(df -k /tmp 2>/dev/null | awk 'NR==2{print $4+0}')
TARGET_BIN="/usr/sbin/appgated"
if [ "$FORCE_TMPFS" -eq 1 ] || [ "${FREE_OVERLAY_KB:-0}" -lt 12288 ]; then
	TARGET_BIN="/tmp/appgated"
	warn "Free /overlay space (${FREE_OVERLAY_KB:-0} KB) < 12 MB; installing appgated to /tmp/appgated (RAM)."
	[ "${FREE_TMP_KB:-0}" -ge 12288 ] || fail "insufficient RAM in /tmp (${FREE_TMP_KB:-0} KB < 12 MB)"
else
	say "Storage OK (/overlay free: ${FREE_OVERLAY_KB} KB); installing persistently to $TARGET_BIN"
fi

# 4. Validate Central Server URL & transport security
if [ -n "$CENTRAL_URL" ]; then
	case "$CENTRAL_URL" in
		https://*) ;;
		http://*)
			[ "$ALLOW_INSECURE_HTTP" -eq 1 ] || fail "plain HTTP CENTRAL_URL rejected; use https:// or pass --allow-insecure-http for lab testing"
			warn "Using insecure HTTP transport (--allow-insecure-http); lab mode only."
			;;
		*) fail "CENTRAL_URL must start with https:// or http://" ;;
	esac
	[ -n "$ENROLL_KEY" ] || fail "--enroll-key is required when --central-url is set"
fi

if [ "$CHECK_ONLY" -eq 1 ]; then
	say "Pre-flight check passed (--check-only: no files modified)."
	exit 0
fi

# 5. Snapshot existing files for rollback
BACKUP_DIR="/tmp/appgate-backup.$$"
mkdir -p "$BACKUP_DIR" "$BACKUP_DIR/absent"
for rel in usr/sbin/appgated usr/bin/appgated tmp/appgated usr/bin/appgate-sync.sh etc/init.d/appgate-sync etc/appgate-sync.conf etc/appgated/config.json; do
	if [ -f "/$rel" ]; then
		mkdir -p "$BACKUP_DIR/$(dirname "$rel")"
		cp -f "/$rel" "$BACKUP_DIR/$rel"
	else
		mkdir -p "$BACKUP_DIR/absent/$(dirname "$rel")"
		: > "$BACKUP_DIR/absent/$rel"
	fi
done

# 6. Download & SHA-256 verify release artifacts
if [ "$VERSION" = "latest" ]; then
	BASE_URL="https://github.com/$REPO/releases/latest/download"
else
	BASE_URL="https://github.com/$REPO/releases/download/$VERSION"
fi

WORK_DIR="/tmp/appgate-install.$$"
mkdir -p "$WORK_DIR"

say "Downloading SHA256SUMS.txt and $BIN_NAME..."
curl -fsSL -m 30 -o "$WORK_DIR/SHA256SUMS.txt" "$BASE_URL/SHA256SUMS.txt" || fail "failed to download SHA256SUMS.txt"
curl -fsSL -m 120 -o "$WORK_DIR/$BIN_NAME" "$BASE_URL/$BIN_NAME" || fail "failed to download $BIN_NAME"

EXP_SHA=$(awk -v f="$BIN_NAME" '$2==f {print $1}' "$WORK_DIR/SHA256SUMS.txt" | head -n1)
GOT_SHA=$(sha256sum "$WORK_DIR/$BIN_NAME" | awk '{print $1}')
[ -n "$EXP_SHA" ] && [ "$EXP_SHA" = "$GOT_SHA" ] || fail "SHA-256 mismatch for $BIN_NAME"
chmod +x "$WORK_DIR/$BIN_NAME"
"$WORK_DIR/$BIN_NAME" -version >/dev/null 2>&1 || fail "downloaded binary failed -version check"
say "Verified $BIN_NAME (sha256: $(echo "$GOT_SHA" | cut -c1-12))"

# 7. Install binary & sync agent
/etc/init.d/appgate-sync stop 2>/dev/null || true
killall appgated 2>/dev/null || true
mkdir -p "$(dirname "$TARGET_BIN")" /etc/appgated /var/etc/appgate
mv -f "$WORK_DIR/$BIN_NAME" "$TARGET_BIN"

if [ -n "$CENTRAL_URL" ]; then
	AGENT_TGZ=$(awk '$2 ~ /^appgate-ap-agent-.*\.tar\.gz$/ {print $2}' "$WORK_DIR/SHA256SUMS.txt" | head -n1)
	[ -n "$AGENT_TGZ" ] || fail "appgate-ap-agent tarball not listed in SHA256SUMS.txt"
	curl -fsSL -m 30 -o "$WORK_DIR/$AGENT_TGZ" "$BASE_URL/$AGENT_TGZ" || fail "failed to download $AGENT_TGZ"
	EXP_AG=$(awk -v f="$AGENT_TGZ" '$2==f {print $1}' "$WORK_DIR/SHA256SUMS.txt" | head -n1)
	GOT_AG=$(sha256sum "$WORK_DIR/$AGENT_TGZ" | awk '{print $1}')
	[ -n "$EXP_AG" ] && [ "$EXP_AG" = "$GOT_AG" ] || fail "SHA-256 mismatch for $AGENT_TGZ"

	tar -xzf "$WORK_DIR/$AGENT_TGZ" -C "$WORK_DIR" || fail "failed to extract $AGENT_TGZ"
	cp -f "$WORK_DIR/appgate-sync.sh" /usr/bin/appgate-sync.sh
	cp -f "$WORK_DIR/appgate-sync.init" /etc/init.d/appgate-sync
	chmod +x /usr/bin/appgate-sync.sh /etc/init.d/appgate-sync

	{
		echo "CENTRAL_URL=\"$CENTRAL_URL\""
		echo "ENROLL_KEY=\"$ENROLL_KEY\""
		echo "INTERVAL=$INTERVAL"
		[ -n "$TLS_CA_CERT" ] && echo "TLS_CA_CERT=\"$TLS_CA_CERT\""
		[ "$ALLOW_INSECURE_HTTP" -eq 1 ] && echo "ALLOW_INSECURE_HTTP=1"
	} > /etc/appgate-sync.conf
	chmod 600 /etc/appgate-sync.conf

	say "Validating sync configuration and starting procd service..."
	/etc/init.d/appgate-sync enable
	/etc/init.d/appgate-sync start

	# Wait up to 20s for enrollment & config validation
	WAIT=0
	READY=0
	while [ "$WAIT" -lt 20 ]; do
		if [ -f /var/etc/appgate/config.json ] && curl -fsS -m 2 http://127.0.0.1:8080/api/v1/health >/dev/null 2>&1; then
			READY=1
			break
		fi
		sleep 2
		WAIT=$((WAIT + 2))
	done
	[ "$READY" -eq 1 ] || fail "AP failed to enroll or start appgated within 20s (check /tmp/appgate-sync.log)"
	"$TARGET_BIN" -config /var/etc/appgate/config.json -print-nft >/dev/null 2>&1 || fail "synced config validation failed"
fi

rm -rf "$WORK_DIR" "$BACKUP_DIR"
say "Installation complete! appgated is running and validated."
