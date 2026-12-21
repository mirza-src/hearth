#!/usr/bin/env bash
set -euo pipefail

URL="${1:-}"
if [[ -z "$URL" ]]; then
  echo "Usage: $0 https://127.0.0.1:8443/#host=<token>" >&2
  exit 1
fi

BROWSER=""
for candidate in chromium google-chrome brave; do
  if command -v "$candidate" >/dev/null 2>&1; then
    BROWSER="$(command -v "$candidate")"
    break
  fi
done

if [[ -z "$BROWSER" ]]; then
  echo "Error: chromium, google-chrome, or brave not found in PATH." >&2
  exit 1
fi

exec "$BROWSER" \
  --kiosk \
  --app="$URL" \
  --autoplay-policy=no-user-gesture-required \
  --ignore-gpu-blocklist \
  --enable-zero-copy \
  --enable-features=VaapiVideoDecodeLinuxGL,AcceleratedVideoDecodeLinuxGL \
  --disable-features=MediaRouter \
  --disable-background-networking \
  --webrtc-ip-handling-policy=default_public_and_private_interfaces \
  --no-first-run
