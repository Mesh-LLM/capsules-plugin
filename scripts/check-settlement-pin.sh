#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Whether an evidencebook checkout's settlement wording pack is still the one
# settlement-report.sh pins (#791). The checkout needs its full history, to name
# the commit that changed the pack.
#
# Usage: scripts/check-settlement-pin.sh EVIDENCEBOOK_CHECKOUT
# Exit status: 0 the same, 1 the pack changed, 2 nothing could be compared, or
# INSTALL.md does not carry the pin.
set -euo pipefail
# shellcheck disable=SC2046 # one variable name per word
unset $(git rev-parse --local-env-vars)
root=${PACK_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}
unreadable() { echo "check-settlement-pin: $*" >&2; exit 2; }

[ $# -eq 1 ] || unreadable "usage: check-settlement-pin.sh EVIDENCEBOOK_CHECKOUT"
checkout=$1
script=$root/scripts/settlement-report.sh
value() { sed -n "s/^$1=//p" "$script" 2>/dev/null || true; }
rel=$(value PACK_REL) digest=$(value PACK_DIGEST) commit=$(value PACK_COMMIT)
[ -n "$rel" ] && [[ "$digest" =~ ^[0-9a-f]{64}$ ]] && [[ "$commit" =~ ^[0-9a-f]{40}$ ]] ||
  unreadable "$script has no PACK_REL, PACK_DIGEST or full PACK_COMMIT"
for pin in "$digest" "$commit"; do
  grep -q "$pin" "$root/INSTALL.md" || unreadable "INSTALL.md does not carry $pin, which $script pins"
done

shallow=$(git -C "$checkout" rev-parse --is-shallow-repository) || unreadable "$checkout is not a git checkout"
[ "$shallow" = false ] || unreadable "$checkout is shallow: its history is needed"
tmp=$(mktemp "${TMPDIR:-/tmp}/settlement-pin.XXXXXX") || unreadable "cannot make a temporary file"
trap 'rm -f "$tmp"' EXIT
git -C "$checkout" cat-file blob "HEAD:$rel" > "$tmp" || unreadable "$checkout has no $rel at HEAD"
actual=$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$tmp") ||
  unreadable "cannot hash $rel"
if [ "$actual" = "$digest" ]; then
  echo "check-settlement-pin: ok, $rel is $digest"
  exit 0
fi
changed=$(git -C "$checkout" log -1 --format=%H -- "$rel") && [ -n "$changed" ] ||
  unreadable "cannot find the commit that changed $rel"
cat >&2 <<END
check-settlement-pin: evidencebook's $rel changed.
  new sha256: $actual
  pinned:     $digest
  changed by: $changed
Move PACK_DIGEST and PACK_COMMIT in scripts/settlement-report.sh, and the digest and commit in INSTALL.md.
END
exit 1
