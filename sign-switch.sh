#!/bin/bash
# George Hub - sign the switch file on George's Mac.
# Usage:  bash sign-switch.sh [--recovery] [switch-source.json] [hub-switch.json]
#   --recovery   sign with the recovery key (only when the main key is lost or stolen; see SECURITY-PLAYBOOK.md)
# The private keys never leave ~/.george-hub-keys and are never copied into this folder or the repo.
# Every signing adds a line to switch-audit.log (kept on your Mac, never uploaded).
set -euo pipefail

USE_RECOVERY=0
if [ "${1:-}" = "--recovery" ]; then USE_RECOVERY=1; shift; fi
SRC="${1:-switch-source.json}"
OUT="${2:-hub-switch.json}"
KEY_DIR="${GEORGE_HUB_KEY_DIR:-$HOME/.george-hub-keys}"
if [ "$USE_RECOVERY" = 1 ]; then
  PRIV="$KEY_DIR/hub-switch-recovery-private.pem"; PUB="$KEY_DIR/hub-switch-recovery-public.pem"; KEY_ID="hub-r"
else
  PRIV="$KEY_DIR/hub-switch-private.pem"; PUB="$KEY_DIR/hub-switch-public.pem"; KEY_ID="${GEORGE_HUB_KEY_ID:-hub-1}"
fi
AUDIT="$(dirname "$SRC")/switch-audit.log"

fail() { echo "STOP: $*" >&2; exit 1; }

[ -f "$SRC" ]  || fail "source file not found: $SRC"
[ -f "$PRIV" ] || fail "private key not found: $PRIV (see README, step 1)"
[ -f "$PUB" ]  || fail "public key not found: $PUB (see README, step 1)"
case "$(cd "$(dirname "$PRIV")" && pwd)" in
  "$(pwd)"*) fail "the private key must not live inside this folder";;
esac
if [ "$(uname)" = "Darwin" ]; then PERMS="$(stat -f '%Lp' "$PRIV")"; else PERMS="$(stat -c '%a' "$PRIV")"; fi
case "$PERMS" in 600|400) ;; *) fail "the private key can be read by others (permissions $PERMS). Run: chmod 600 \"$PRIV\"";; esac
grep -q "ENCRYPTED" "$PRIV" || fail "the private key has no passphrase. Make it again with README step 1 (it uses -aes256)."

# 1) The source must be valid JSON and must belong to George Hub.
#    The same JavaScript runs in macOS (osascript) or Node. It also prints a short summary of what changed.
JS_CHECK='
function check(o) {
  if (o.format !== "george-hub-switch" || o.app !== "george-hub") throw new Error("not a George Hub switch file");
  if (typeof o.seq !== "number") throw new Error("seq must be a number");
  (o.licenses || []).forEach(function (l, i) { if (!l.lic || !l.client || !l.device) throw new Error("licence line " + (i + 1) + " needs lic, client and device"); });
  return "ok";
}
function summary(a, b) {
  var out = [];
  function st(x) { return x ? (x.status || "active") + (x.until ? " until " + x.until : "") : "none"; }
  if (st(a.global) !== st(b.global)) out.push("all: " + st(a.global) + " -> " + st(b.global));
  var ac = a.clients || {}, bc = b.clients || {};
  Object.keys(bc).forEach(function (k) { if (st(ac[k]) !== st(bc[k])) out.push(k + ": " + st(ac[k]) + " -> " + st(bc[k])); });
  Object.keys(ac).forEach(function (k) { if (!bc[k]) out.push(k + ": removed"); });
  function key(l) { return l.lic + "/" + l.client + "/" + l.device; }
  var al = {}; (a.licenses || []).forEach(function (l) { al[key(l)] = l; });
  (b.licenses || []).forEach(function (l) {
    var o = al[key(l)];
    if (!o) out.push("new licence " + l.lic + " (" + l.client + ")");
    else {
      if (st(o) !== st(l)) out.push(l.lic + " " + l.device + ": " + st(o) + " -> " + st(l));
      if ((o.expires || "") !== (l.expires || "")) out.push(l.lic + " expires " + (o.expires || "-") + " -> " + (l.expires || "-"));
      if ((o.plan || "") !== (l.plan || "")) out.push(l.lic + " plan " + (o.plan || "-") + " -> " + (l.plan || "-"));
    }
    delete al[key(l)];
  });
  Object.keys(al).forEach(function (k) { out.push("licence line removed " + k); });
  var au = a.updates || {}, bu = b.updates || {};
  Object.keys(bu).forEach(function (p) { var x = au[p] || {}, y = bu[p] || {}; if (x.latest !== y.latest || x.min !== y.min) out.push(p + " update latest " + x.latest + "->" + y.latest + ", min " + x.min + "->" + y.min); });
  if ((b.revoke_keys || []).length) out.push("revokes keys: " + b.revoke_keys.join(","));
  return out.length ? out.join("; ") : "no status changes";
}'
run_js() {   # run_js <mode: check|summary> <new.json> [old.json]
  if [ "$(uname)" = "Darwin" ]; then
    osascript -l JavaScript - "$@" <<JXA
ObjC.import('Foundation');
$JS_CHECK
function rd(p) { var s = \$.NSString.stringWithContentsOfFileEncodingError(p, \$.NSUTF8StringEncoding, null); if (!s) throw new Error('cannot read file'); return JSON.parse(s.js); }
function run(argv) { var b = rd(argv[1]); if (argv[0] === 'check') return check(b); return summary(argv[2] ? rd(argv[2]) : {}, b); }
JXA
  elif command -v node >/dev/null 2>&1; then
    node -e "$JS_CHECK
try{const fs=require('fs'),a=process.argv.slice(1);const rd=p=>JSON.parse(fs.readFileSync(p,'utf8'));const b=rd(a[1]);
console.log(a[0]==='check'?check(b):summary(a[2]?rd(a[2]):{},b));}catch(e){console.error(e.message);process.exit(1)}" "$@"
  else
    [ "$1" = "check" ] && python3 -c 'import json,sys;o=json.load(open(sys.argv[1],encoding="utf-8"));assert o.get("format")=="george-hub-switch" and o.get("app")=="george-hub";assert isinstance(o.get("seq"),int);print("ok")' "$2" || echo "no summary (install Node for one)"
  fi
}
run_js check "$SRC" >/dev/null || fail "$SRC is not valid (JSON error, wrong format, or a licence line is missing lic/client/device)"

# 2) Privacy: the file is public, so it must not hold emails, phone numbers or names.
if grep -Eq '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}' "$SRC"; then fail "$SRC has an email address. The file is public: use codes like C-001 only."; fi
if sed -E 's/"(seq|latest|min|grace_days|warn_days|build)"[[:space:]]*:[[:space:]]*[0-9]+//g; s/"(issued_at|until|expires|sha256|url)"[[:space:]]*:[[:space:]]*"[^"]*"//g' "$SRC" | grep -Eq '\+[0-9]{6,}|[0-9]{9,}'; then
  fail "$SRC looks like it has a phone or account number. The file is public: use codes like C-001 only."
fi

get_seq() { grep -o '"seq"[[:space:]]*:[[:space:]]*[0-9]*' | head -1 | grep -o '[0-9]*$'; }
NEW_SEQ="$(get_seq < "$SRC")"
[ -n "$NEW_SEQ" ] || fail "could not read seq from $SRC"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# 3) seq must go up, so an old 'allowed' file can never be replayed.
#    (A recovery-key file may go back in seq only to undo files from a stolen key; the app allows that only with revoke_keys.)
if [ -f "$OUT" ]; then
  OLD_PAYLOAD="$(grep -o '"payload"[[:space:]]*:[[:space:]]*"[^"]*"' "$OUT" | sed 's/.*"\([^"]*\)"$/\1/')"
  if [ -n "$OLD_PAYLOAD" ]; then
    printf '%s' "$OLD_PAYLOAD" | openssl base64 -d -A > "$TMP/old.json"
    OLD_SEQ="$(get_seq < "$TMP/old.json" || true)"
    if [ -n "${OLD_SEQ:-}" ] && [ "$NEW_SEQ" -le "$OLD_SEQ" ] && [ "$USE_RECOVERY" = 0 ]; then
      fail "seq must be bigger than the published one ($OLD_SEQ). Raise seq in $SRC and try again."
    fi
  fi
fi

# 4) Sign the exact bytes of the source file (ECDSA P-256 + SHA-256). openssl asks for the key passphrase.
openssl dgst -sha256 -sign "$PRIV" -out "$TMP/sig.der" "$SRC"

# 5) Check the signature with the public key before publishing anything.
openssl dgst -sha256 -verify "$PUB" -signature "$TMP/sig.der" "$SRC" >/dev/null || fail "signature check failed, nothing written"

PAYLOAD_B64="$(openssl base64 -A -in "$SRC")"
SIG_B64="$(openssl base64 -A -in "$TMP/sig.der")"

cat > "$TMP/out.json" <<JSON
{
  "format": "george-hub-switch-signed",
  "alg": "ES256",
  "key_id": "$KEY_ID",
  "payload": "$PAYLOAD_B64",
  "sig": "$SIG_B64"
}
JSON

# 6) Audit line: when, which seq, which key, the file's fingerprint, and what changed.
if [ -f "$TMP/old.json" ]; then CHANGES="$(run_js summary "$SRC" "$TMP/old.json" 2>/dev/null || echo 'summary failed')"; else CHANGES="$(run_js summary "$SRC" 2>/dev/null || echo 'first file')"; fi
FP="$(openssl dgst -sha256 -r "$TMP/out.json" | cut -c1-16)"
mv "$TMP/out.json" "$OUT"
printf '%s\tseq=%s\tkey=%s\tsha256=%s\t%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$NEW_SEQ" "$KEY_ID" "$FP" "$CHANGES" >> "$AUDIT"
chmod 600 "$AUDIT" 2>/dev/null || true

echo "Signed: $OUT (seq $NEW_SEQ, key $KEY_ID)."
echo "Changes: $CHANGES"
echo "Upload $OUT to the hub-switch repo, and to your mirror if you have one."
