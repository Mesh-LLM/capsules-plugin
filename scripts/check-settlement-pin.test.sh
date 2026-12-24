#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# check-settlement-pin.sh and use-pinned-pack.sh against a made-up evidencebook.
set -euo pipefail
# shellcheck disable=SC2046 # one variable name per word
unset $(git rev-parse --local-env-vars)
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/check-settlement-pin.XXXXXX")
trap 'rm -rf "$work"' EXIT
fail() { echo "check-settlement-pin.test: FAIL: $*" >&2; exit 1; }

rel=compiler/wording/inference-deals-settlement-en.json
home=$work/home
commit() { git -C "$home" add -A && git -C "$home" -c user.name=t -c user.email=t@invalid commit -qm "$1"; }
sha() { python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$1"; }
git init -q -b main "$home"
git -C "$home" config uploadpack.allowAnySHA1InWant true
mkdir -p "$home/compiler/wording"
echo '{"w":"pinned"}' > "$home/$rel"
commit pinned
pinned=$(git -C "$home" rev-parse HEAD) digest=$(sha "$home/$rel")

export PACK_ROOT=$work/root
mkdir -p "$PACK_ROOT/scripts"
pin() { # COMMIT
  printf 'PACK_REL=%s\nPACK_COMMIT=%s\nPACK_DIGEST=%s\n' "$rel" "$1" "$digest" > "$PACK_ROOT/scripts/settlement-report.sh"
  printf '%s %s\n' "$1" "$digest" > "$PACK_ROOT/INSTALL.md"
}
expect() { # STATUS NAME COMMAND...
  local want=$1 name=$2 got=0; shift 2
  "$@" > "$work/out" 2>&1 || got=$?
  [ "$got" = "$want" ] || fail "$name: exit $got, not $want: $(cat "$work/out")"
}
said() { grep -qF "$1" "$work/out" || fail "output does not name $1: $(cat "$work/out")"; }
check() { "$here/check-settlement-pin.sh" "$@"; }

pin "$pinned"
expect 0 "same pack" check "$home"
TMPDIR=/dev/null expect 2 "no temporary file" check "$home"
PACK_ROOT=$work/nowhere expect 2 "no script" check "$home"

echo '{"w":"reworded"}' > "$home/$rel"
commit reworded
changed=$(git -C "$home" rev-parse HEAD)
echo x > "$home/other"
commit unrelated
expect 1 "reworded pack" check "$home"
said "$(sha "$home/$rel")"
said "$changed"
said scripts/settlement-report.sh
said INSTALL.md

git clone -q --depth 1 "file://$home" "$work/shallow"
expect 2 "shallow checkout" check "$work/shallow"
: > "$PACK_ROOT/INSTALL.md"
expect 2 "INSTALL.md without the pin" check "$home"
pin "$pinned"

head=$(git -C "$work/shallow" rev-parse HEAD)
expect 0 "use the pinned pack" "$here/use-pinned-pack.sh" "$work/shallow"
[ "$(sha "$work/shallow/$rel")" = "$digest" ] || fail "the checkout does not hold the pinned pack"
[ "$(git -C "$work/shallow" rev-parse HEAD)" = "$head" ] || fail "HEAD moved"

pin 0000000000000000000000000000000000000000
git clone -q --depth 1 "file://$home" "$work/again"
expect 1 "unfetchable commit" "$here/use-pinned-pack.sh" "$work/again"
[ "$(sha "$work/again/$rel")" != "$digest" ] || fail "a pack was written"

pin "$pinned"
git -C "$home" rm -q "$rel"
commit removed
expect 2 "no pack" check "$home"
echo "check-settlement-pin.test: ok"
