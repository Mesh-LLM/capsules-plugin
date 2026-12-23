#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# scripts/check-inference-deals-pack.sh against a local stand-in for actionstate:
# no network.
set -euo pipefail
# The fixtures write commits: neither a caller's repository settings (a git hook
# sets GIT_DIR) nor its config may reach them.
# shellcheck disable=SC2046 # one variable name per word
unset $(git rev-parse --local-env-vars)
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/inference-deals-pack-test.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
home=$tmp/home
node=$tmp/node
path=packs/inference-deals/compiled/compiled.json

g() { git -C "$home" -c user.name=t -c user.email=t@example.invalid -c commit.gpgsign=false "$@"; }
git init -q -b main "$home"
g config uploadpack.allowFilter true
g config uploadpack.allowAnySHA1InWant true
g commit -q --allow-empty -m empty
empty=$(g rev-parse HEAD)
mkdir -p "$home/${path%/*}"
digest=$(printf '%064d' 7)
printf '{"pack_source_digest": "%s"}' "$digest" > "$home/$path"
g add . && g commit -q -m pack
good=$(g rev-parse HEAD)
g checkout -q -b side
g commit -q --allow-empty -m unmerged
unmerged=$(g rev-parse HEAD)
g checkout -q main

dir=$node/policies/agreement/inference-deals
mkdir -p "$dir" "$node/crates/evidence-plugin/src"

reset() {
  echo "$good" > "$dir/actionstate.sha"
  printf '{"pack_source_digest": "%s"}' "$digest" > "$dir/compiled.json"
  printf 'pub const INFERENCE_DEALS_DIGEST: &str =\n    "%s";\n' "$digest" > "$node/crates/evidence-plugin/src/agreement.rs"
}

failed=0
expect() { # NAME STATUS MESSAGE [URL]
  local rc=0 out
  out=$(PACK_ROOT=$node PACK_HOME_URL=${4:-file://$home} bash "$here/check-inference-deals-pack.sh" 2>&1) || rc=$?
  if [ "$rc" = "$2" ] && grep -qF -- "$3" <<< "$out"; then
    echo "ok: $1"
  else
    echo "FAIL: $1: exit $rc, want $2 with \"$3\""
    echo "$out"
    failed=1
  fi
}

reset; expect "the pin agrees" 0 "check-inference-deals-pack: ok"
printf '{"a":2}' > "$dir/compiled.json"
expect "one changed byte" 1 "differs from"
reset; printf '\n' >> "$dir/compiled.json"
expect "an added newline" 1 "differs from"
reset; printf 'const INFERENCE_DEALS_DIGEST: &str = "%064d";\n' 0 > "$node/crates/evidence-plugin/src/agreement.rs"
expect "a wrong digest" 1 "INFERENCE_DEALS_DIGEST is"
reset; printf 'const INFERENCE_DEALS_DIGEST: &str = "%s0";\n' "$digest" > "$node/crates/evidence-plugin/src/agreement.rs"
expect "a digest with a trailing character" 1 "no INFERENCE_DEALS_DIGEST"
reset; echo "$unmerged" > "$dir/actionstate.sha"
expect "an unmerged commit" 1 "is not on actionstate main"
reset; echo "$empty" > "$dir/actionstate.sha"
expect "a commit without the file" 1 "has no $path"
reset; echo main > "$dir/actionstate.sha"
expect "a branch name for a pin" 1 "holds no full commit SHA"
reset; expect "an unreachable repository" 3 "nothing was compared" "file://$tmp/none"
# Run as from a git hook: GIT_DIR names the caller's repository.
git init -q "$tmp/caller"
export GIT_DIR=$tmp/caller/.git
reset; expect "under a caller's GIT_DIR" 0 "check-inference-deals-pack: ok"
unset GIT_DIR
exit "$failed"
