#!/bin/bash
# George Hub - make the two signing keys on George's Mac (run once).
#   main key      (hub-1): signs every switch file
#   recovery key  (hub-r): kept offline; used only if the main key is lost or stolen (see SECURITY-PLAYBOOK.md)
# Both are locked with a passphrase. Use two different passphrases, and keep them off the browser, Drive, mail and chat.
# Usage: bash make-keys.sh
set -euo pipefail
KEY_DIR="${GEORGE_HUB_KEY_DIR:-$HOME/.george-hub-keys}"
fail() { echo "STOP: $*" >&2; exit 1; }

[ -d "$KEY_DIR" ] && find "$KEY_DIR" -name '*.pem' -size 0 -delete 2>/dev/null || true
[ -s "$KEY_DIR/hub-switch-private.pem" ] && fail "a main key already exists in $KEY_DIR. Nothing changed."
[ -s "$KEY_DIR/hub-switch-recovery-private.pem" ] && fail "a recovery key already exists in $KEY_DIR. Nothing changed."
mkdir -p "$KEY_DIR" && chmod 700 "$KEY_DIR"
umask 077

make_one() {   # make_one <name> <label>
  echo
  echo "== $2: choose its passphrase =="
  echo "(Nothing shows on screen while you type. That is normal.)"
  local P1 P2
  while true; do
    read -r -s -p "Passphrase (at least 8 characters): " P1; echo
    read -r -s -p "Same passphrase again: " P2; echo
    if [ "$P1" != "$P2" ]; then echo "The two did not match. Try again."; continue; fi
    if [ "${#P1}" -lt 8 ]; then echo "Too short. Use at least 8 characters."; continue; fi
    break
  done
  HUB_KEY_PASS="$P1" openssl ecparam -name prime256v1 -genkey -noout \
    | HUB_KEY_PASS="$P1" openssl ec -aes256 -passout env:HUB_KEY_PASS -out "$KEY_DIR/$1-private.pem" 2>/dev/null \
    || { rm -f "$KEY_DIR/$1-private.pem"; fail "could not write the $2 private key"; }
  HUB_KEY_PASS="$P1" openssl ec -in "$KEY_DIR/$1-private.pem" -passin env:HUB_KEY_PASS -pubout -out "$KEY_DIR/$1-public.pem" 2>/dev/null \
    || { rm -f "$KEY_DIR/$1-private.pem" "$KEY_DIR/$1-public.pem"; fail "could not write the $2 public key"; }
  unset P1 P2
  chmod 600 "$KEY_DIR/$1-private.pem"; chmod 644 "$KEY_DIR/$1-public.pem"
  echo "$2: done."
}
make_one hub-switch "Main key (hub-1)"
make_one hub-switch-recovery "Recovery key (hub-r)"

echo
echo "Done. Private keys stay in $KEY_DIR."
echo "Put BOTH public keys in the hub (they are not secret):"
for f in hub-switch-public.pem hub-switch-recovery-public.pem; do echo "--- $f"; cat "$KEY_DIR/$f"; done
echo
echo "Next: bash backup-keys.sh /Volumes/<your USB>   (an encrypted copy for a USB stick kept away from the Mac)."
echo "Then move the recovery private key off this Mac:  it is only needed in an emergency."
