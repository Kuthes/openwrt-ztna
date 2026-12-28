#!/usr/bin/env bash
# Launch Chrome, Edge, or Brave with QUIC/HTTP3 and AsyncDns disabled for AppGate PoC testing.
# Usage: ./launch-chromium.sh [chrome|edge|brave] [extra browser args...]
set -euo pipefail

BROWSER="${1:-chrome}"
shift || true

pick_bin() {
  case "$1" in
    chrome)
      command -v google-chrome || command -v chromium || command -v chromium-browser || true
      ;;
    edge)
      command -v microsoft-edge || command -v microsoft-edge-stable || true
      ;;
    brave)
      command -v brave-browser || command -v brave || true
      ;;
    *)
      echo "Unknown browser '$1'. Use: chrome | edge | brave" >&2
      exit 2
      ;;
  esac
}

BIN="$(pick_bin "$BROWSER")"
if [ -z "$BIN" ]; then
  echo "Could not locate binary for '$BROWSER'." >&2
  exit 1
fi

echo "[appgate] Launching $BIN with --disable-quic --disable-features=AsyncDns"
echo "[appgate] Reminder: also disable 'Use secure DNS' (DoH) in browser Security settings if not using chromium-policies.json."
exec "$BIN" --disable-quic --disable-features=AsyncDns "$@"
