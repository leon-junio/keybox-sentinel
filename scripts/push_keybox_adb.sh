#!/usr/bin/env bash
# Push a keybox.xml to a connected Android device (TrickyStore path).
#
# Usage:
#   scripts/push_keybox_adb.sh <keybox.xml> [serial]
#
# Environment:
#   ADB                 adb executable (default: adb)
#   ANDROID_SERIAL      optional target serial (arg overrides)
#   DEVICE_KEYBOX_PATH  remote destination (default: /data/adb/tricky_store/keybox.xml)
#   SU_BIN              su binary (default: su)
#
# The previous remote keybox is backed up once to <remote>.bak.
set -euo pipefail

ADB="${ADB:-adb}"
SU_BIN="${SU_BIN:-su}"
REMOTE="${DEVICE_KEYBOX_PATH:-/data/adb/tricky_store/keybox.xml}"
TMP_REMOTE="/data/local/tmp/keybox-sentinel-upload.xml"

if [ "$#" -lt 1 ]; then
  echo "usage: $0 <keybox.xml> [serial]" >&2
  exit 2
fi

LOCAL="$1"
SERIAL="${2:-${ANDROID_SERIAL:-}}"

[ -f "$LOCAL" ] || { echo "local file not found: $LOCAL" >&2; exit 2; }
grep -q '<AndroidAttestation' "$LOCAL" || { echo "not an AndroidAttestation keybox: $LOCAL" >&2; exit 2; }

sha_local="$(sha256sum "$LOCAL" | awk '{print $1}')"
adb_cmd=("$ADB")
if [ -n "$SERIAL" ]; then
  adb_cmd+=(-s "$SERIAL")
fi

"${adb_cmd[@]}" get-state >/dev/null 2>&1 || { echo "no authorized adb device (serial=${SERIAL:-auto})" >&2; exit 1; }

"${adb_cmd[@]}" push "$LOCAL" "$TMP_REMOTE" >/dev/null
echo "pushed to $TMP_REMOTE (sha256=$sha_local)"

# Build a remote script and quote it for su -c.
REMOTE_SH="set -e
mkdir -p \"$(dirname "$REMOTE")\"
if [ -f \"$REMOTE\" ] && [ ! -f \"$REMOTE.bak\" ]; then cp \"$REMOTE\" \"$REMOTE.bak\"; fi
cp \"$TMP_REMOTE\" \"$REMOTE\"
chown root:root \"$REMOTE\"
chmod 644 \"$REMOTE\"
rm -f \"$TMP_REMOTE\""
QUOTED_SH="$(printf '%s' "$REMOTE_SH" | sed "s/'/'\\\\''/g")"
"${adb_cmd[@]}" shell "$SU_BIN -c '$QUOTED_SH'"

sha_remote="$("${adb_cmd[@]}" shell "$SU_BIN -c 'sha256sum \"$REMOTE\"'" | awk '{print $1}')"
if [ "$sha_remote" != "$sha_local" ]; then
  echo "checksum mismatch: local=$sha_local remote=$sha_remote" >&2
  exit 1
fi
echo "installed=$REMOTE sha256=$sha_remote"
echo "backup=$REMOTE.bak (created only if a previous keybox existed)"
echo "note: restart TrickyStore / clear Play Integrity cache or reboot for the new keybox to take effect"
