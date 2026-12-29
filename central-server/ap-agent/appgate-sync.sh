#!/bin/sh
# OpenWrt AP pull-sync agent for AppGate Central Server (Phase 1 ETag sync).
#
# Configure /etc/appgate-sync.conf:
#   CENTRAL_URL="http://<central-server>:8443"
#   AP_TOKEN="<token-from-ui>"
#   INTERVAL=30
#
# Run in background or via cron/procd:
#   sh /usr/bin/appgate-sync.sh

set -u

CONF="/etc/appgate-sync.conf"
[ -f "$CONF" ] && . "$CONF"

CENTRAL_URL="${CENTRAL_URL:-https://appgate.local:8443}"
AP_TOKEN="${AP_TOKEN:-}"
ENROLL_KEY="${ENROLL_KEY:-}"
TLS_CA_CERT="${TLS_CA_CERT:-}"
ALLOW_INSECURE_HTTP="${ALLOW_INSECURE_HTTP:-0}"
INTERVAL="${INTERVAL:-30}"
STATE_VER="/var/etc/appgate/config.version"
RUNTIME_CONF="/var/etc/appgate/config.json"

[ -n "$CENTRAL_URL" ] || { logger -t appgate-sync "CENTRAL_URL missing"; exit 1; }

case "$CENTRAL_URL" in
	http://*)
		if [ "$ALLOW_INSECURE_HTTP" != "1" ]; then
			logger -t appgate-sync "Refusing plain HTTP CENTRAL_URL ($CENTRAL_URL). Use https:// in production or set ALLOW_INSECURE_HTTP=1 for local lab testing."
			exit 1
		fi
		logger -t appgate-sync "WARNING: using insecure HTTP transport ($CENTRAL_URL); lab mode only"
		;;
esac

CURL_TLS_ARG=""
[ -n "$TLS_CA_CERT" ] && [ -f "$TLS_CA_CERT" ] && CURL_TLS_ARG="--cacert $TLS_CA_CERT"

# Zero-touch auto-enrollment when AP_TOKEN is empty and ENROLL_KEY is set
if [ -z "$AP_TOKEN" ]; then
	[ -n "$ENROLL_KEY" ] || { logger -t appgate-sync "AP_TOKEN and ENROLL_KEY both missing"; exit 1; }
	AP_MAC=$(cat /sys/class/net/br-lan/address 2>/dev/null || cat /sys/class/net/eth0/address 2>/dev/null || echo "unknown-mac")
	AP_HOST=$(uci -q get system.@system[0].hostname 2>/dev/null || hostname 2>/dev/null || echo "openwrt-ap")
	while [ -z "$AP_TOKEN" ]; do
		ERES=$(curl -sS -m 10 $CURL_TLS_ARG -X POST \
			-H "Content-Type: application/json" \
			-d "{\"enroll_key\":\"$ENROLL_KEY\",\"name\":\"$AP_HOST\",\"serial\":\"$AP_MAC\"}" \
			"$CENTRAL_URL/api/v1/ap/enroll" 2>/dev/null || echo "")
		NEW_TOK=$(printf '%s' "$ERES" | sed -n 's/.*"ap_token":"\([^"]*\)".*/\1/p')
		if [ -n "$NEW_TOK" ]; then
			AP_TOKEN="$NEW_TOK"
			{
				echo "CENTRAL_URL=\"$CENTRAL_URL\""
				echo "AP_TOKEN=\"$AP_TOKEN\""
				echo "INTERVAL=$INTERVAL"
				[ -n "$TLS_CA_CERT" ] && echo "TLS_CA_CERT=\"$TLS_CA_CERT\""
				[ "$ALLOW_INSECURE_HTTP" = "1" ] && echo "ALLOW_INSECURE_HTTP=1"
			} > "$CONF"
			chmod 600 "$CONF"
			logger -t appgate-sync "zero-touch enrolled as $AP_HOST ($AP_MAC)"
			break
		fi
		logger -t appgate-sync "zero-touch enroll failed; retrying in ${INTERVAL}s"
		sleep "$INTERVAL"
	done
fi

find_appgated() {
	if [ -x /usr/sbin/appgated ]; then
		echo /usr/sbin/appgated
	elif [ -x /tmp/appgated ]; then
		echo /tmp/appgated
	else
		return 1
	fi
}

mkdir -p /var/etc/appgate
LOOP_COUNT=0

while true; do
	LOOP_COUNT=$((LOOP_COUNT + 1))

	# Self-heal dnsmasq query logging & rotate /tmp/dnsmasq.log (>2 MB) so wildcard DNS learning never stalls
	if command -v uci >/dev/null 2>&1; then
		if [ "$(uci -q get dhcp.@dnsmasq[0].logqueries)" != "1" ] || [ "$(uci -q get dhcp.@dnsmasq[0].logfacility)" != "/tmp/dnsmasq.log" ]; then
			uci set dhcp.@dnsmasq[0].logqueries='1'
			uci set dhcp.@dnsmasq[0].logfacility='/tmp/dnsmasq.log'
			uci commit dhcp
			/etc/init.d/dnsmasq restart >/dev/null 2>&1 || true
		fi
	fi
	if [ -f /tmp/dnsmasq.log ]; then
		DLOG_SZ=$(wc -c < /tmp/dnsmasq.log 2>/dev/null || echo 0)
		if [ "${DLOG_SZ:-0}" -gt 2097152 ]; then
			: > /tmp/dnsmasq.log
			killall -HUP dnsmasq 2>/dev/null || true
		fi
	fi
	CUR_VER="0"
	[ -f "$STATE_VER" ] && CUR_VER=$(cat "$STATE_VER" 2>/dev/null || echo "0")

	# OTA binary auto-update check (on boot and every 4th loop ~60s)
	PROG=$(find_appgated 2>/dev/null || echo "/tmp/appgated")
	if [ "$LOOP_COUNT" -eq 1 ] || [ $((LOOP_COUNT % 4)) -eq 0 ]; then
		CUR_SHA=""
		[ -x "$PROG" ] && CUR_SHA=$(sha256sum "$PROG" 2>/dev/null | awk '{print $1}')
		BHDR=$(mktemp /tmp/ag-bhdr.XXXXXX)
		BBODY=$(mktemp /tmp/ag-bin.XXXXXX)
		BCODE=$(curl -sS -m 30 $CURL_TLS_ARG -D "$BHDR" -o "$BBODY" -w "%{http_code}" \
			-H "Authorization: Bearer $AP_TOKEN" \
			-H "If-None-Match: \"$CUR_SHA\"" \
			"$CENTRAL_URL/api/v1/ap/binary" 2>/dev/null || echo "000")
		if [ "$BCODE" = "200" ]; then
			EXP_SHA=$(grep -i '^x-appgate-sha256:' "$BHDR" | tr -d '\r ' | cut -d: -f2)
			GOT_SHA=$(sha256sum "$BBODY" 2>/dev/null | awk '{print $1}')
			chmod +x "$BBODY"
			if [ -n "$EXP_SHA" ] && [ "$EXP_SHA" = "$GOT_SHA" ] && "$BBODY" -version >/dev/null 2>&1; then
				killall appgated 2>/dev/null || true
				sleep 1
				mv -f "$BBODY" "$PROG"
				if [ -f "$RUNTIME_CONF" ]; then
					("$PROG" -config "$RUNTIME_CONF" >/tmp/appgated.log 2>&1 </dev/null &)
				fi
				SHORT_SHA=$(echo "$GOT_SHA" | cut -c1-12)
				logger -t appgate-sync "OTA updated appgated ($SHORT_SHA)"
				curl -sS -m 5 $CURL_TLS_ARG -X POST \
					-H "Authorization: Bearer $AP_TOKEN" \
					-H "Content-Type: application/json" \
					-d "{\"events\":[{\"level\":\"info\",\"kind\":\"sync\",\"message\":\"OTA updated appgated ($SHORT_SHA)\"}]}" \
					"$CENTRAL_URL/api/v1/ap/events" >/dev/null 2>&1 || true
			else
				logger -t appgate-sync "OTA binary verification failed; keeping existing binary"
				rm -f "$BBODY"
			fi
		else
			rm -f "$BBODY"
		fi
		rm -f "$BHDR"
	fi

	HDR=$(mktemp /tmp/ag-hdr.XXXXXX)
	BODY=$(mktemp /tmp/ag-body.XXXXXX)
	HTTP_CODE=$(curl -sS -m 10 $CURL_TLS_ARG -D "$HDR" -o "$BODY" -w "%{http_code}" \
		-H "Authorization: Bearer $AP_TOKEN" \
		-H "If-None-Match: \"$CUR_VER\"" \
		"$CENTRAL_URL/api/v1/ap/config" 2>/dev/null || echo "000")

	if [ "$HTTP_CODE" = "200" ]; then
		NEW_VER=$(grep -i '^etag:' "$HDR" | tr -d '\r"' | awk '{print $2}')
		PROG=$(find_appgated 2>/dev/null || echo "")
		VALID=1
		if [ -n "$PROG" ]; then
			"$PROG" -config "$BODY" -print-nft >/dev/null 2>&1 || VALID=0
		else
			jsonfilter -i "$BODY" -e '@.tuple_mode' >/dev/null 2>&1 || VALID=0
		fi
		if [ "$VALID" -eq 1 ]; then
			chmod 600 "$BODY"
			mv -f "$BODY" "$RUNTIME_CONF"
			[ -n "$NEW_VER" ] && echo "$NEW_VER" > "$STATE_VER"
			CUR_VER="${NEW_VER:-$CUR_VER}"
			# Restart appgated with the new config & flush stale conntrack flows for immediate revocation
			if [ -n "$PROG" ]; then
				killall appgated 2>/dev/null || true
				sleep 1
				"$PROG" -config "$RUNTIME_CONF" >/tmp/appgated.log 2>&1 &
			fi
			conntrack -F 2>/dev/null || true
			logger -t appgate-sync "applied config version $CUR_VER"
			curl -sS -m 5 $CURL_TLS_ARG -X POST \
				-H "Authorization: Bearer $AP_TOKEN" \
				-H "Content-Type: application/json" \
				-d "{\"events\":[{\"level\":\"info\",\"kind\":\"sync\",\"message\":\"applied config version $CUR_VER\"}]}" \
				"$CENTRAL_URL/api/v1/ap/events" >/dev/null 2>&1 || true
		else
			logger -t appgate-sync "received invalid config JSON; keeping version $CUR_VER"
			rm -f "$BODY"
		fi
	else
		rm -f "$BODY"
	fi
	rm -f "$HDR"

	# Collect connected Wi-Fi clients (mac, ip, rssi, hostname, ssid, bssid, band)
	CLIENTS_JSON=$(awk '
		function json_esc(s) {
			gsub(/\\/, "\\\\", s)
			gsub(/"/, "\\\"", s)
			return s
		}
		BEGIN {
			# Load DHCP leases: ts mac ip hostname clientid
			while ((getline line < "/tmp/dhcp.leases") > 0) {
				n = split(line, f, " ")
				if (n >= 4) {
					m = tolower(f[2])
					dhcp_ip[m] = f[3]
					if (f[4] != "*" && f[4] != "") dhcp_host[m] = f[4]
				}
			}
			close("/tmp/dhcp.leases")

			# Load ARP table as IP fallback
			while ((getline line < "/proc/net/arp") > 0) {
				n = split(line, f, " ")
				if (n >= 4 && f[4] ~ /:/ && f[4] != "00:00:00:00:00:00") {
					m = tolower(f[4])
					if (!(m in dhcp_ip)) dhcp_ip[m] = f[1]
				}
			}
			close("/proc/net/arp")

			# Discover wireless AP interfaces via iw dev
			cmd = "iw dev 2>/dev/null"
			while ((cmd | getline line) > 0) {
				if (line ~ /Interface /) {
					split(line, f, " ")
					ifaces[++nif] = f[2]
				}
			}
			close(cmd)

			out = ""
			for (i = 1; i <= nif; i++) {
				iface = ifaces[i]
				ssid = ""; bssid = ""; band = ""
				icmd = "iw dev " iface " info 2>/dev/null"
				while ((icmd | getline iline) > 0) {
					if (iline ~ /^[ \t]*ssid /) {
						sub(/^[ \t]*ssid /, "", iline); ssid = iline
					} else if (iline ~ /^[ \t]*addr /) {
						split(iline, f, " "); bssid = tolower(f[2])
					} else if (iline ~ /channel [0-9]+ \([0-9]+ MHz\)/) {
						match(iline, /\([0-9]+ MHz\)/)
						freq = substr(iline, RSTART+1, RLENGTH-6) + 0
						if (freq >= 5925) band = "6 GHz"
						else if (freq >= 4900) band = "5 GHz"
						else if (freq >= 2400) band = "2.4 GHz"
					}
				}
				close(icmd)

				mac = ""; rssi = ""
				scmd = "iw dev " iface " station dump 2>/dev/null"
				while ((scmd | getline sline) > 0) {
					if (sline ~ /^Station /) {
						if (mac != "") {
							ip = (mac in dhcp_ip) ? dhcp_ip[mac] : ""
							host = (mac in dhcp_host) ? dhcp_host[mac] : ""
							entry = "{\"mac\":\"" json_esc(mac) "\",\"ip\":\"" json_esc(ip) "\""
							if (rssi != "") entry = entry ",\"rssi\":" rssi
							entry = entry ",\"hostname\":\"" json_esc(host) "\",\"ssid\":\"" json_esc(ssid) "\",\"bssid\":\"" json_esc(bssid) "\",\"band\":\"" json_esc(band) "\"}"
							out = (out == "") ? entry : out "," entry
						}
						split(sline, f, " "); mac = tolower(f[2]); rssi = ""
					} else if (sline ~ /^[ \t]*signal:[ \t]+/) {
						split(sline, f, " "); rssi = f[2] + 0
					}
				}
				close(scmd)
				if (mac != "") {
					ip = (mac in dhcp_ip) ? dhcp_ip[mac] : ""
					host = (mac in dhcp_host) ? dhcp_host[mac] : ""
					entry = "{\"mac\":\"" json_esc(mac) "\",\"ip\":\"" json_esc(ip) "\""
					if (rssi != "") entry = entry ",\"rssi\":" rssi
					entry = entry ",\"hostname\":\"" json_esc(host) "\",\"ssid\":\"" json_esc(ssid) "\",\"bssid\":\"" json_esc(bssid) "\",\"band\":\"" json_esc(band) "\"}"
					out = (out == "") ? entry : out "," entry
				}
			}
			print "[" out "]"
		}
	' /dev/null 2>/dev/null || echo "[]")

	# Send heartbeat + connected clients snapshot
	G4=$(nft list set inet appgate allow4 2>/dev/null | grep -c '\.' || echo 0)
	G5=$(nft list set inet appgate allow5 2>/dev/null | grep -c '\.' || echo 0)
	curl -sS -m 5 $CURL_TLS_ARG -X POST \
		-H "Authorization: Bearer $AP_TOKEN" \
		-H "Content-Type: application/json" \
		-d "{\"applied_version\":${CUR_VER:-0},\"active_grants4\":${G4:-0},\"active_grants5\":${G5:-0},\"clients\":${CLIENTS_JSON:-[]}}" \
		"$CENTRAL_URL/api/v1/ap/heartbeat" >/dev/null 2>&1 || true

	# Collect per-station Wi-Fi RX/TX bytes + per-app proxy usage and push to Central Server
	WIFI_USAGE=$(awk '
		BEGIN {
			while ((getline line < "/tmp/dhcp.leases") > 0) {
				n = split(line, f, " ")
				if (n >= 4) dhcp_ip[tolower(f[2])] = f[3]
			}
			close("/tmp/dhcp.leases")
			while ((getline line < "/proc/net/arp") > 0) {
				n = split(line, f, " ")
				if (n >= 4 && f[4] ~ /:/ && f[4] != "00:00:00:00:00:00") {
					m = tolower(f[4]); if (!(m in dhcp_ip)) dhcp_ip[m] = f[1]
				}
			}
			close("/proc/net/arp")
			cmd = "iw dev 2>/dev/null"
			while ((cmd | getline line) > 0) {
				if (line ~ /Interface /) { split(line, f, " "); ifaces[++nif] = f[2] }
			}
			close(cmd)
			out = ""
			for (i = 1; i <= nif; i++) {
				mac = ""; rx = 0; tx = 0
				scmd = "iw dev " ifaces[i] " station dump 2>/dev/null"
				while ((scmd | getline sline) > 0) {
					if (sline ~ /^Station /) {
						if (mac != "" && (rx > 0 || tx > 0)) {
							entry = "{\"client_mac\":\"" mac "\",\"client_ip\":\"" dhcp_ip[mac] "\",\"app_name\":\"Wi-Fi Total\",\"rx_bytes\":" rx ",\"tx_bytes\":" tx "}"
							out = (out == "") ? entry : out "," entry
						}
						split(sline, f, " "); mac = tolower(f[2]); rx = 0; tx = 0
					} else if (sline ~ /^[ \t]*rx bytes:[ \t]+/) {
						split(sline, f, " "); tx = f[3] + 0
					} else if (sline ~ /^[ \t]*tx bytes:[ \t]+/) {
						split(sline, f, " "); rx = f[3] + 0
					}
				}
				close(scmd)
				if (mac != "" && (rx > 0 || tx > 0)) {
					entry = "{\"client_mac\":\"" mac "\",\"client_ip\":\"" dhcp_ip[mac] "\",\"app_name\":\"Wi-Fi Total\",\"rx_bytes\":" rx ",\"tx_bytes\":" tx "}"
					out = (out == "") ? entry : out "," entry
				}
			}
			print out
		}
	' /dev/null 2>/dev/null || echo "")

	grep -E ' (reply|cached) ' /tmp/dnsmasq.log 2>/dev/null | tail -n 600 > /tmp/appgate-dnsmap.tmp 2>/dev/null || : > /tmp/appgate-dnsmap.tmp
	CT_USAGE=$(awk -v dnsmap="/tmp/appgate-dnsmap.tmp" '
		function norm_app(h,    n, p) {
			h = tolower(h)
			if (h ~ /(^|\.)(youtube\.com|googlevideo\.com|ytimg\.com|youtu\.be)$/) return "YouTube"
			if (h ~ /(^|\.)(whatsapp\.net|whatsapp\.com)$/) return "WhatsApp"
			if (h ~ /(^|\.)(instagram\.com|cdninstagram\.com)$/) return "Instagram"
			if (h ~ /(^|\.)(facebook\.com|fbcdn\.net)$/) return "Facebook"
			if (h ~ /(^|\.)(github\.com|githubusercontent\.com)$/) return "GitHub"
			if (h ~ /(^|\.)(netflix\.com|nflxvideo\.net)$/) return "Netflix"
			if (h ~ /(^|\.)(tiktok\.com|tiktokcdn\.com)$/) return "TikTok"
			if (h ~ /(^|\.)zoom\.us$/) return "Zoom"
			if (h ~ /(^|\.)teams\.microsoft\.com$/) return "Microsoft Teams"
			if (h ~ /(^|\.)slack\.com$/) return "Slack"
			if (h ~ /(^|\.)(discord\.com|discordapp\.com)$/) return "Discord"
			if (h ~ /(^|\.)(openai\.com|chatgpt\.com)$/) return "OpenAI / ChatGPT"
			if (h ~ /(^|\.)(steampowered\.com|steamstatic\.com)$/) return "Steam"
			if (h ~ /(^|\.)(googleapis\.com|gstatic\.com|google\.com)$/) return "Google"
			n = split(h, p, ".")
			if (n >= 2) return p[n-1] "." p[n]
			return h
		}
		BEGIN {
			while ((getline line < "/tmp/dhcp.leases") > 0) {
				n = split(line, f, " ")
				if (n >= 4) { client_ips[f[3]] = tolower(f[2]) }
			}
			close("/tmp/dhcp.leases")
			while ((getline line < "/proc/net/arp") > 0) {
				n = split(line, f, " ")
				if (n >= 4 && f[4] ~ /:/ && f[4] != "00:00:00:00:00:00" && !(f[1] in client_ips)) {
					client_ips[f[1]] = tolower(f[4])
				}
			}
			close("/proc/net/arp")
			while ((getline dl < dnsmap) > 0) {
				if (match(dl, / (reply|cached) [^ ]+ is [0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/)) {
					seg = substr(dl, RSTART+1, RLENGTH-1)
					split(seg, df, " ")
					if (df[2] != "" && df[4] != "") ip_dom[df[4]] = df[2]
				}
			}
			close(dnsmap)
			while ((getline pl < "/tmp/appgate-ct-prev.tsv") > 0) {
				if (split(pl, pf, "\t") == 3) { prev_tx[pf[1]] = pf[2] + 0; prev_rx[pf[1]] = pf[3] + 0 }
			}
			close("/tmp/appgate-ct-prev.tsv")
			while ((getline tl < "/tmp/appgate-ct-totals.tsv") > 0) {
				if (split(tl, tf, "\t") == 3) { tot_tx[tf[1]] = tf[2] + 0; tot_rx[tf[1]] = tf[3] + 0 }
			}
			close("/tmp/appgate-ct-totals.tsv")

			prev_out = ""
			while ((getline cl < "/proc/net/nf_conntrack") > 0) {
				# Extract first src/dst/sport/dport/bytes and second bytes
				src = ""; dst = ""; sport = ""; dport = ""; b1 = 0; b2 = 0; bcnt = 0
				n = split(cl, cf, " ")
				proto = (n >= 3) ? cf[3] : ""
				for (i = 1; i <= n; i++) {
					if (src == "" && cf[i] ~ /^src=/) src = substr(cf[i], 5)
					else if (dst == "" && cf[i] ~ /^dst=/) dst = substr(cf[i], 5)
					else if (sport == "" && cf[i] ~ /^sport=/) sport = substr(cf[i], 7)
					else if (dport == "" && cf[i] ~ /^dport=/) dport = substr(cf[i], 7)
					else if (cf[i] ~ /^bytes=/) {
						bcnt++
						if (bcnt == 1) b1 = substr(cf[i], 7) + 0
						else if (bcnt == 2) b2 = substr(cf[i], 7) + 0
					}
				}
				if (!(src in client_ips)) continue
				if (dst ~ /^(10\.|127\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|224\.|239\.|255\.)/) continue
				if (!(dst in ip_dom)) continue
				app = norm_app(ip_dom[dst])
				if (app == "") continue
				fk = proto ":" src ":" sport ":" dst ":" dport
				d_tx = (fk in prev_tx && b1 >= prev_tx[fk]) ? (b1 - prev_tx[fk]) : b1
				d_rx = (fk in prev_rx && b2 >= prev_rx[fk]) ? (b2 - prev_rx[fk]) : b2
				ak = src "|" app
				tot_tx[ak] += d_tx
				tot_rx[ak] += d_rx
				cur_tx[fk] = b1; cur_rx[fk] = b2
			}
			close("/proc/net/nf_conntrack")

			for (fk in cur_tx) {
				print fk "\t" cur_tx[fk] "\t" cur_rx[fk] > "/tmp/appgate-ct-prev.tsv"
			}
			close("/tmp/appgate-ct-prev.tsv")

			out = ""
			for (ak in tot_tx) {
				print ak "\t" tot_tx[ak] "\t" tot_rx[ak] > "/tmp/appgate-ct-totals.tsv"
				if (tot_rx[ak] > 0 || tot_tx[ak] > 0) {
					split(ak, ap, "|")
					cip = ap[1]; aname = ap[2]; cmac = client_ips[cip]
					entry = "{\"client_mac\":\"" cmac "\",\"client_ip\":\"" cip "\",\"app_name\":\"" aname "\",\"rx_bytes\":" tot_rx[ak] ",\"tx_bytes\":" tot_tx[ak] "}"
					out = (out == "") ? entry : out "," entry
				}
			}
			close("/tmp/appgate-ct-totals.tsv")
			print out
		}
	' /dev/null 2>/dev/null || echo "")

	PROXY_USAGE=$(curl -sS -m 3 http://127.0.0.1:8080/api/v1/usage 2>/dev/null | sed -n 's/.*"usage":\[\(.*\)\].*/\1/p' || echo "")
	COMBINED_USAGE="$WIFI_USAGE"
	for extra in "$CT_USAGE" "$PROXY_USAGE"; do
		if [ -n "$extra" ]; then
			if [ -n "$COMBINED_USAGE" ]; then
				COMBINED_USAGE="$COMBINED_USAGE,$extra"
			else
				COMBINED_USAGE="$extra"
			fi
		fi
	done
	if [ -n "$COMBINED_USAGE" ]; then
		curl -sS -m 5 $CURL_TLS_ARG -X POST \
			-H "Authorization: Bearer $AP_TOKEN" \
			-H "Content-Type: application/json" \
			-d "{\"usage\":[$COMBINED_USAGE]}" \
			"$CENTRAL_URL/api/v1/ap/usage" >/dev/null 2>&1 || true
	fi

	# Ship recent block/allow nft logs from dmesg (enriched with MAC + resolved domain from dnsmasq.log)
	LAST_LOG_FILE="/tmp/appgate-last-dmesg"
	PREV_LINE=""
	[ -f "$LAST_LOG_FILE" ] && PREV_LINE=$(cat "$LAST_LOG_FILE" 2>/dev/null || echo "")
	DNSMAP_TMP="/tmp/appgate-dnsmap.tmp"
	grep -E ' (reply|cached) ' /tmp/dnsmasq.log 2>/dev/null | tail -n 600 > "$DNSMAP_TMP" 2>/dev/null || : > "$DNSMAP_TMP"
	NEW_EVENTS_JSON=$(dmesg 2>/dev/null | grep -E 'appgate-(drop|block|allow)' | tail -n 60 | awk -v prev="$PREV_LINE" -v dnsmap="$DNSMAP_TMP" '
		function json_esc(s) {
			gsub(/\\/, "\\\\", s)
			gsub(/"/, "\\\"", s)
			return s
		}
		BEGIN {
			while ((getline dl < dnsmap) > 0) {
				if (match(dl, / (reply|cached) [^ ]+ is [0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/)) {
					seg = substr(dl, RSTART+1, RLENGTH-1)
					split(seg, df, " ")
					if (df[2] != "" && df[4] != "") ip_dom[df[4]] = df[2]
				}
			}
			close(dnsmap)
			seen_prev = (prev == ""); count = 0; out = ""; last = prev
		}
		{
			line = $0
			if (!seen_prev) {
				if (line == prev) seen_prev = 1
				next
			}
			last = line
			kind = "drop"; level = "warn"
			if (line ~ /appgate-allow-/) { kind = "allow"; level = "info" }
			else if (line ~ /appgate-block-/) { kind = "block"; level = "warn" }
			else if (line ~ /appgate-drop/) { kind = "block"; level = "warn" }

			src = ""; dst = ""; proto = ""; dpt = ""; tag = ""; smac = ""
			if (match(line, /appgate-[a-zA-Z0-9_-]+/)) tag = substr(line, RSTART, RLENGTH)
			if (match(line, /SRC=[0-9.]+/)) src = substr(line, RSTART+4, RLENGTH-4)
			if (match(line, /DST=[0-9.]+/)) dst = substr(line, RSTART+4, RLENGTH-4)
			if (match(line, /PROTO=[A-Z0-9]+/)) proto = substr(line, RSTART+6, RLENGTH-6)
			if (match(line, /DPT=[0-9]+/)) dpt = substr(line, RSTART+4, RLENGTH-4)
			if (match(line, /MAC=[0-9a-fA-F:]+/)) {
				rawmac = substr(line, RSTART+4, RLENGTH-4)
				if (length(rawmac) >= 35) smac = tolower(substr(rawmac, 19, 17))
			}

			dst_disp = dst
			if (dst != "" && (dst in ip_dom)) dst_disp = ip_dom[dst] " (" dst ")"

			msg = tag " " src
			if (smac != "") msg = msg " (" smac ")"
			msg = msg " -> " dst_disp
			if (proto != "") msg = msg " " proto
			if (dpt != "") msg = msg ":" dpt
			if (src == "" && dst == "") msg = line

			entry = "{\"level\":\"" level "\",\"kind\":\"" kind "\",\"message\":\"" json_esc(msg) "\"}"
			out = (out == "") ? entry : out "," entry
			count++
		}
		END {
			if (last != "") print last > "/tmp/appgate-last-dmesg"
			if (count > 0) print "[" out "]"
		}
	')
	if [ -n "$NEW_EVENTS_JSON" ]; then
		curl -sS -m 5 $CURL_TLS_ARG -X POST \
			-H "Authorization: Bearer $AP_TOKEN" \
			-H "Content-Type: application/json" \
			-d "{\"events\":$NEW_EVENTS_JSON}" \
			"$CENTRAL_URL/api/v1/ap/events" >/dev/null 2>&1 || true
	fi

	sleep "$INTERVAL"
done
