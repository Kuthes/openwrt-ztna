#!/bin/sh
# AppGate Community Edition - Clean Uninstall & Rollback

set -u

[ "$(id -u 2>/dev/null)" = "0" ] || { echo "must run as root" >&2; exit 1; }

echo "== Stopping and disabling appgate service"
if [ -x /etc/init.d/appgate ]; then
	/etc/init.d/appgate stop >/dev/null 2>&1 || true
	/etc/init.d/appgate disable >/dev/null 2>&1 || true
fi

TBL=$(uci -q get appgate.main.nft_table 2>/dev/null)
[ -n "$TBL" ] || TBL="appgate"
nft delete table inet "$TBL" 2>/dev/null || true

echo "== Removing AppGate fw4 UCI rules"
CHANGED=0
for sec in $(uci -q show firewall 2>/dev/null | sed -n 's/^firewall\.\(appgate_[^.=]*\)=rule.*/\1/p'); do
	uci -q delete firewall."$sec" && CHANGED=1
done
if [ "$CHANGED" -eq 1 ]; then
	uci -q commit firewall
	/etc/init.d/firewall reload >/dev/null 2>&1 || true
fi

echo "== Removing installed files"
rm -f /usr/sbin/appgated /tmp/appgated
rm -f /etc/init.d/appgate /etc/hotplug.d/firewall/99-appgate
rm -f /etc/config/appgate /etc/appgate-allow.nft
rm -rf /var/etc/appgate

echo "AppGate uninstalled cleanly."
