#!/bin/bash
# George Hub - put an encrypted copy of the signing keys on a USB stick (macOS).
# Makes an AES-256 encrypted disk image; macOS asks you for the image's password (use a different one from the key passphrases).
# Usage: bash backup-keys.sh /Volumes/<USB name>
set -euo pipefail
KEY_DIR="${GEORGE_HUB_KEY_DIR:-$HOME/.george-hub-keys}"
DEST="${1:-}"
fail() { echo "STOP: $*" >&2; exit 1; }

[ "$(uname)" = "Darwin" ] || fail "this script is for the Mac"
[ -n "$DEST" ] && [ -d "$DEST" ] || fail "give the USB folder, for example: bash backup-keys.sh /Volumes/BACKUP"
case "$DEST" in "$HOME"*|/Users/*) fail "pick a USB stick, not a folder on this Mac";; esac
ls "$KEY_DIR"/*-private.pem >/dev/null 2>&1 || fail "no keys in $KEY_DIR (run make-keys.sh first)"

IMG="$DEST/george-hub-keys-$(date +%Y%m%d).dmg"
[ -e "$IMG" ] && fail "$IMG already exists"
hdiutil create -encryption AES-256 -stdinpass -srcfolder "$KEY_DIR" -volname "george-hub-keys" -format UDZO "$IMG" < <(
  read -r -s -p "Password for the backup image: " P1; echo >&2
  read -r -s -p "Same password again: " P2; echo >&2
  [ "$P1" = "$P2" ] || { echo "the two passwords are different" >&2; exit 1; }
  printf '%s' "$P1"
)
echo "Backup written: $IMG"
echo "Check it once: double-click it, type the password, and see the .pem files. Then eject the USB and keep it somewhere safe."
