#!/bin/sh
# AppGate Community Edition - Portable OpenWrt 23.05+ Installer
#
# Usage:
#   sh install.sh                  # random password, auto-detect /overlay vs /tmp
#   sh install.sh --poc-defaults   # set username=appgate, password=appgate123
#   sh install.sh --user u --pass p
#   sh install.sh --tmpfs          # force /tmp/appgated even if /overlay has space
#   sh install.sh --no-enable      # install files without enabling/starting service
#   sh install.sh --tuple-mode 5tuple

set -u

DIR=$(cd "$(dirname "$0")/.." && pwd)
POC_DEFAULTS=0
FORCE_TMPFS=0
ENABLE_SVC=1
OPT_USER=""
OPT_PASS=""
OPT_TUPLE=""
OPT_ZONE=""

while [ $# -gt 0 ]; do
	case "$1" in
		--poc-defaults) POC_DEFAULTS=1 ;;
		--tmpfs) FORCE_TMPFS=1 ;;
		--no-enable) ENABLE_SVC=0 ;;
		--user) shift; OPT_USER="${1:-}" ;;
		--pass) shift; OPT_PASS="${1:-}" ;;
		--tuple-mode) shift; OPT_TUPLE="${1:-}" ;;
		--zone) shift; OPT_ZONE="${1:-}" ;;
		-h|--help)
			sed -n '2,12p' "$0"
			exit 0
			;;
		*) echo "Unknown option: $1" >&2; exit 2 ;;
	esac
	shift
done

say()  { echo "== $*"; }
warn() { echo "!! $*"; }
fail() { echo "!! FAILED: $*" >&2; exit 1; }

[ "$(id -u 2>/dev/null)" = "0" ] || fail "must run as root (ssh root@<ap>)"
command -v uci >/dev/null 2>&1 || fail "uci not found (OpenWrt 23.05+ required)"
command -v nft >/dev/null 2>&1 || fail "nft not found (OpenWrt 23.05+ fw4/nftables required)"

detect_arch() {
	case "$(uname -m)" in
		aarch64|arm64) echo "arm64" ;;
		armv7*|armhf)  echo "armv7" ;;
		mipsel*)       echo "mipsle" ;;
		x86_64|amd64)  echo "amd64" ;;
		*)             echo "$(uname -m)" ;;
	esac
}

gen_password() {
	if [ -r /dev/urandom ]; then
		tr -dc 'A-Za-z0-9' </dev/urandom 2>/dev/null | head -c 16
	else
		date +%s | sha256sum | head -c 16
	fi
}

ARCH=$(detect_arch)
SRC_BIN=""
for cand in \
	"$DIR/bin/appgated-linux-$ARCH" \
	"$DIR/bin/appgated" \
	"$DIR/appgated"
do
	if [ -f "$cand" ]; then
		SRC_BIN="$cand"
		break
	fi
done
[ -n "$SRC_BIN" ] || fail "appgated binary not found for arch '$ARCH' (run scripts/build-release.sh first)"

# Decide persistent (/usr/sbin) vs tmpfs (/tmp) install
TARGET_BIN="/usr/sbin/appgated"
if [ "$FORCE_TMPFS" -eq 1 ]; then
	TARGET_BIN="/tmp/appgated"
else
	OVERLAY_FREE=$(df -k /overlay 2>/dev/null | awk 'NR==2 {print $4}')
	if [ -n "${OVERLAY_FREE:-}" ] && [ "$OVERLAY_FREE" -lt 10240 ] 2>/dev/null; then
		warn "/overlay has only ${OVERLAY_FREE} KB free (<10 MB); installing binary to /tmp/appgated (ephemeral across reboots)"
		TARGET_BIN="/tmp/appgated"
	fi
fi

say "[1/4] Installing appgated binary ($ARCH -> $TARGET_BIN)"
mkdir -p "$(dirname "$TARGET_BIN")"
cp "$SRC_BIN" "$TARGET_BIN" || fail "failed to copy binary to $TARGET_BIN"
chmod 755 "$TARGET_BIN"

say "[2/4] Installing UCI config, procd init, hotplug, and allow file"
mkdir -p /etc/config /etc/init.d /etc/hotplug.d/firewall
if [ ! -f /etc/config/appgate ]; then
	cp "$DIR/files/appgate.config" /etc/config/appgate
else
	echo "  preserving existing /etc/config/appgate"
fi
chmod 600 /etc/config/appgate

if [ ! -f /etc/appgate-allow.nft ]; then
	cp "$DIR/files/appgate-allow.nft" /etc/appgate-allow.nft
	chmod 644 /etc/appgate-allow.nft
fi

cp "$DIR/files/appgate.init" /etc/init.d/appgate
chmod 755 /etc/init.d/appgate
cp "$DIR/files/99-appgate.hotplug" /etc/hotplug.d/firewall/99-appgate
chmod 755 /etc/hotplug.d/firewall/99-appgate

say "[3/4] Configuring credentials and policy in UCI"
CUR_USER=$(uci -q get appgate.main.username)
CUR_PASS=$(uci -q get appgate.main.password)

if [ "$POC_DEFAULTS" -eq 1 ]; then
	[ -n "$OPT_USER" ] || OPT_USER="appgate"
	[ -n "$OPT_PASS" ] || OPT_PASS="appgate123"
fi

if [ -n "$OPT_USER" ]; then
	uci set appgate.main.username="$OPT_USER"
elif [ -z "$CUR_USER" ]; then
	uci set appgate.main.username="appgate"
fi

if [ -n "$OPT_PASS" ]; then
	uci set appgate.main.password="$OPT_PASS"
elif [ -z "$CUR_PASS" ]; then
	GEN_PASS=$(gen_password)
	[ -n "$GEN_PASS" ] || fail "could not generate random password"
	uci set appgate.main.password="$GEN_PASS"
fi

[ -n "$OPT_TUPLE" ] && uci set appgate.main.tuple_mode="$OPT_TUPLE"
if [ -n "$OPT_ZONE" ]; then
	uci -q delete appgate.main.listen_zones
	uci add_list appgate.main.listen_zones="$OPT_ZONE"
fi

if [ "$ENABLE_SVC" -eq 1 ]; then
	uci set appgate.main.enabled='1'
fi
uci commit appgate

say "[4/4] Enabling and starting AppGate service"
if [ "$ENABLE_SVC" -eq 1 ]; then
	/etc/init.d/appgate enable
	/etc/init.d/appgate restart || fail "appgate failed to start (check: logread | grep appgate)"
else
	echo "  installed with enabled=0 (--no-enable); start later via: uci set appgate.main.enabled=1 && uci commit appgate && /etc/init.d/appgate start"
fi

FINAL_USER=$(uci -q get appgate.main.username)
FINAL_PASS=$(uci -q get appgate.main.password)
FINAL_TUPLE=$(uci -q get appgate.main.tuple_mode)
GPORT=$(uci -q get appgate.main.grant_port)
SPORT=$(uci -q get appgate.main.socks5_port)
HPORT=$(uci -q get appgate.main.http_proxy_port)

echo ""
echo "AppGate installed ($TARGET_BIN)."
echo "  tuple_mode  : ${FINAL_TUPLE:-both}"
echo "  username    : $FINAL_USER"
echo "  password    : $FINAL_PASS"
echo "  Grant API   : :${GPORT:-8080} (POST /cgi-bin/grant, /api/v1/grant, /api/v1/grants/batch)"
echo "  SOCKS5      : :${SPORT:-1080}"
echo "  HTTP CONNECT: :${HPORT:-3128}"
echo "  AP IP(s)    :"
for ip in $(ip -4 addr show 2>/dev/null | awk '/inet /{sub(/\/.*/,"",$2); if($2 !~ /^127\./) print $2}'); do
	echo "    http://$ip:${GPORT:-8080}/"
done
if [ "$POC_DEFAULTS" -eq 1 ]; then
	warn "PoC default credentials in use; change password before non-lab deployment!"
fi
if [ "$TARGET_BIN" = "/tmp/appgated" ]; then
	warn "Binary installed in /tmp (tmpfs); re-run install.sh after AP reboot."
fi
