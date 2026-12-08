#!/usr/bin/env bash
# Builds docs/firmware.factory.bin for the browser flasher (docs/index.html).
#
# The public image must never contain your private include/config.h, so this
# builds from a temporary copy of the tracked sources using config.example.h.
# Such a board has no home Wi-Fi credentials, so it boots into Travel mode:
# join the "Planck" hotspot and configure it from http://192.168.4.1.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/docs/firmware.factory.bin"
OTA_OUT="${OTA_OUT:-}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# Copy tracked files plus new files not yet added, skipping anything git-ignored
# (so include/config.h is never copied) and tracked files deleted locally
(cd "$ROOT" && git ls-files -z --cached --others --exclude-standard) |
    while IFS= read -r -d '' f; do if [[ -e "$ROOT/$f" ]]; then printf '%s\0' "$f"; fi; done |
    rsync -a --from0 --files-from=- "$ROOT/" "$WORK/"
[[ ! -e "$WORK/include/config.h" ]] || { echo "include/config.h must not be copied" >&2; exit 1; }

cp "$WORK/include/config.example.h" "$WORK/include/config.h"
sed -i.bak 's/^#define DEFAULT_OPERATING_MODE .*/#define DEFAULT_OPERATING_MODE   MODE_TRAVEL/' "$WORK/include/config.h"
grep -q '^#define DEFAULT_OPERATING_MODE   MODE_TRAVEL' "$WORK/include/config.h" || {
    echo "Could not set DEFAULT_OPERATING_MODE in config.example.h" >&2
    exit 1
}

pio run -d "$WORK"
BIN="$WORK/.pio/build/seeed_xiao_esp32s3/firmware.factory.bin"
APP_BIN="$WORK/.pio/build/seeed_xiao_esp32s3/firmware.bin"

# Refuse to publish if any private credential from your config.h ended up in the image
if [[ -f "$ROOT/include/config.h" ]]; then
    for key in WIFI_SSID WIFI_PASSWORD ADMIN_PASSWORD TRAVEL_AP_SSID TRAVEL_AP_PASSWORD; do
        private="$(sed -n "s/^#define[[:space:]]*$key[[:space:]]*\"\(.*\)\".*/\1/p" "$ROOT/include/config.h")"
        example="$(sed -n "s/^#define[[:space:]]*$key[[:space:]]*\"\(.*\)\".*/\1/p" "$ROOT/include/config.example.h")"
        if [[ -n "$private" && "$private" != "$example" ]]; then
            if grep -qaF -- "$private" "$BIN" || grep -qaF -- "$private" "$APP_BIN"; then
                echo "Refusing to publish: $key from include/config.h is in the image" >&2
                exit 1
            fi
        fi
    done
fi

cp "$BIN" "$OUT"
echo "Wrote $OUT ($(wc -c < "$OUT" | tr -d ' ') bytes)"
if [[ -n "$OTA_OUT" ]]; then
    mkdir -p "$(dirname "$OTA_OUT")"
    cp "$APP_BIN" "$OTA_OUT"
    echo "Wrote $OTA_OUT ($(wc -c < "$OTA_OUT" | tr -d ' ') bytes)"
fi
