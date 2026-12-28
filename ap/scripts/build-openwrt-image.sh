#!/bin/sh
# Build a persistent OpenWrt SquashFS firmware image with appgated + appgate-sync baked in.
# Run inside an extracted OpenWrt ImageBuilder directory on Linux:
#
#   CENTRAL_URL="http://appgate.local:8443" ENROLL_KEY="<site-key>" \
#   IMAGEBUILDER_DIR=/path/to/openwrt-imagebuilder PROFILE=<board-profile> \
#   sh build-openwrt-image.sh

set -eu

IMAGEBUILDER_DIR="${IMAGEBUILDER_DIR:?Set IMAGEBUILDER_DIR to extracted OpenWrt ImageBuilder path}"
PROFILE="${PROFILE:?Set PROFILE (e.g. glinet_gl-mt3000 or generic)}"
CENTRAL_URL="${CENTRAL_URL:-http://appgate.local:8443}"
ENROLL_KEY="${ENROLL_KEY:-}"
INTERVAL="${INTERVAL:-15}"

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd)"
APPGATED_BIN="$REPO_ROOT/ap/bin/appgated-linux-arm64"
SYNC_SH="$REPO_ROOT/central-server/ap-agent/appgate-sync.sh"
SYNC_INIT="$REPO_ROOT/central-server/ap-agent/appgate-sync.init"

[ -f "$APPGATED_BIN" ] || { echo "Missing $APPGATED_BIN"; exit 1; }
[ -f "$SYNC_SH" ] || { echo "Missing $SYNC_SH"; exit 1; }
[ -f "$SYNC_INIT" ] || { echo "Missing $SYNC_INIT"; exit 1; }

FILES_DIR=$(mktemp -d)
trap 'rm -rf "$FILES_DIR"' EXIT

mkdir -p "$FILES_DIR/usr/sbin" "$FILES_DIR/usr/bin" "$FILES_DIR/etc/init.d" "$FILES_DIR/etc/uci-defaults"

cp "$APPGATED_BIN" "$FILES_DIR/usr/sbin/appgated"
cp "$SYNC_SH" "$FILES_DIR/usr/bin/appgate-sync.sh"
cp "$SYNC_INIT" "$FILES_DIR/etc/init.d/appgate-sync"
chmod 755 "$FILES_DIR/usr/sbin/appgated" "$FILES_DIR/usr/bin/appgate-sync.sh" "$FILES_DIR/etc/init.d/appgate-sync"

cat > "$FILES_DIR/etc/appgate-sync.conf" <<EOF
CENTRAL_URL="$CENTRAL_URL"
ENROLL_KEY="$ENROLL_KEY"
INTERVAL=$INTERVAL
EOF
chmod 600 "$FILES_DIR/etc/appgate-sync.conf"

cat > "$FILES_DIR/etc/uci-defaults/99-appgate-enable" <<'EOF'
#!/bin/sh
uci set dhcp.@dnsmasq[0].logqueries='1'
uci set dhcp.@dnsmasq[0].logfacility='/tmp/dnsmasq.log'
uci commit dhcp
/etc/init.d/appgate-sync enable
exit 0
EOF
chmod 755 "$FILES_DIR/etc/uci-defaults/99-appgate-enable"

make -C "$IMAGEBUILDER_DIR" image PROFILE="$PROFILE" \
  PACKAGES="curl kmod-nft-core nftables conntrack" \
  FILES="$FILES_DIR"
