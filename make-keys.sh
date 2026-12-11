#!/bin/bash
# George Hub - make the two signing keys on George's Mac (run once).
#   main key      (hub-1): signs every switch file
#   recovery key  (hub-r): kept offline; used only if the main key is lost or stolen (see SECURITY-PLAYBOOK.md)
# Both are locked with a passphrase. Use two different passphrases, and keep them off the browser, Drive, mail and chat.
# Usage: bash make-keys.sh
set -euo pipefail
KEY_DIR="${GEORGE_HUB_KEY_DIR:-$HOME/.george-hub-keys}"
fail() { echo "STOP: $*" >&2; exit 1; }

[ -e "$KEY_DIR/hub-switch-private.pem" ] && fail "a main key already exists in $KEY_DIR. Nothing changed."
[ -e "$KEY_DIR/hub-switch-recovery-private.pem" ] && fail "a recovery key already exists in $KEY_DIR. Nothing changed."
mkdir -p "$KEY_DIR" && chmod 700 "$KEY_DIR"
umask 077

make_one() {   # make_one <name> <label>
  echo
  echo "== $2: choose its passphrase (asked twice) =="
  openssl ecparam -name prime256v1 -genkey -noout | openssl ec -aes256 -out "$KEY_DIR/$1-private.pem"
  echo "== $2: type the same passphrase once more to write the public half =="
  openssl ec -in "$KEY_DIR/$1-private.pem" -pubout -out "$KEY_DIR/$1-public.pem"
  chmod 600 "$KEY_DIR/$1-private.pem"; chmod 644 "$KEY_DIR/$1-public.pem"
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
