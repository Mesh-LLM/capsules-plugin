#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Put the settlement wording pack that settlement-report.sh pins into an
# evidencebook checkout: the one file, from PACK_COMMIT. The rest of the
# checkout, HEAD included, stays as it was, so the report code under test
# follows evidencebook main while the pack stays pinned (#791). Fails when the
# pinned commit cannot be fetched; it never leaves another pack in place as the
# pinned one.
#
# Usage: scripts/use-pinned-pack.sh EVIDENCEBOOK_CHECKOUT
set -euo pipefail
# shellcheck disable=SC2046 # one variable name per word
unset $(git rev-parse --local-env-vars)
root=${PACK_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}
fail() { echo "use-pinned-pack: $*" >&2; exit 1; }

[ $# -eq 1 ] || fail "usage: use-pinned-pack.sh EVIDENCEBOOK_CHECKOUT"
checkout=$1
[ -e "$checkout/.git" ] || fail "$checkout is not a git checkout"
script=$root/scripts/settlement-report.sh
value() { sed -n "s/^$1=//p" "$script"; }
rel=$(value PACK_REL) commit=$(value PACK_COMMIT) digest=$(value PACK_DIGEST)
[[ "$commit" =~ ^[0-9a-f]{40}$ ]] || fail "$script has no full PACK_COMMIT"
[ -n "$rel" ] && [ -n "$digest" ] || fail "$script has no PACK_REL or PACK_DIGEST"

git -C "$checkout" fetch --quiet --depth 1 origin "$commit" || fail "cannot fetch $commit"
tmp=$(mktemp "${TMPDIR:-/tmp}/pinned-pack.XXXXXX")
trap 'rm -f "$tmp"' EXIT
git -C "$checkout" cat-file blob "$commit:$rel" > "$tmp" || fail "$commit has no $rel"
actual=$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$tmp")
[ "$actual" = "$digest" ] || fail "$rel at $commit has sha256 $actual, not PACK_DIGEST $digest"
cat "$tmp" > "$checkout/$rel"
echo "use-pinned-pack: $rel from $commit ($digest)"
