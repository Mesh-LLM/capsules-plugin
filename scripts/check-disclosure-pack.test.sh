#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# scripts/check-disclosure-pack.sh against a local stand-in for actionstate:
# no network.
set -euo pipefail
# The fixtures write commits: neither a caller's repository settings (a git hook
# sets GIT_DIR) nor its config may reach them.
# shellcheck disable=SC2046 # one variable name per word
unset $(git rev-parse --local-env-vars)
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/disclosure-pack-test.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
home=$tmp/home
node=$tmp/node
path=packs/mesh-default-disclosure/compiled/compiled.json

g() { git -C "$home" -c user.name=t -c user.email=t@example.invalid -c commit.gpgsign=false "$@"; }
git init -q -b main "$home"
g config uploadpack.allowFilter true
g config uploadpack.allowAnySHA1InWant true
g commit -q --allow-empty -m empty
empty=$(g rev-parse HEAD)
mkdir -p "$home/${path%/*}"
printf '{"a":1}' > "$home/$path"
g add . && g commit -q -m pack
good=$(g rev-parse HEAD)
g checkout -q -b side
g commit -q --allow-empty -m unmerged
unmerged=$(g rev-parse HEAD)
g checkout -q main

mkdir -p "$node/policies/disclosure/mesh-default"

reset() {
  echo "$good" > "$node/policies/disclosure/mesh-default/actionstate.sha"
  printf '{"a":1}' > "$node/policies/disclosure/mesh-default/compiled.json"
}

failed=0
expect() { # NAME STATUS MESSAGE [URL]
  local rc=0 out
  out=$(PACK_ROOT=$node PACK_HOME_URL=${4:-file://$home} bash "$here/check-disclosure-pack.sh" 2>&1) || rc=$?
  if [ "$rc" = "$2" ] && grep -qF -- "$3" <<< "$out"; then
    echo "ok: $1"
  else
    echo "FAIL: $1: exit $rc, want $2 with \"$3\""
    echo "$out"
    failed=1
  fi
}

reset; expect "the pin agrees" 0 "check-disclosure-pack: ok"
printf '{"a":2}' > "$node/policies/disclosure/mesh-default/compiled.json"
expect "one changed byte" 1 "differs from"
reset; printf '\n' >> "$node/policies/disclosure/mesh-default/compiled.json"
expect "an added newline" 1 "differs from"
reset; echo "$unmerged" > "$node/policies/disclosure/mesh-default/actionstate.sha"
expect "an unmerged commit" 1 "is not on actionstate main"
reset; echo "$empty" > "$node/policies/disclosure/mesh-default/actionstate.sha"
expect "a commit without the file" 1 "has no $path"
reset; echo main > "$node/policies/disclosure/mesh-default/actionstate.sha"
expect "a branch name for a pin" 1 "holds no full commit SHA"
reset; expect "an unreachable repository" 3 "nothing was compared" "file://$tmp/none"
# Run as from a git hook: GIT_DIR names the caller's repository.
git init -q "$tmp/caller"
export GIT_DIR=$tmp/caller/.git
reset; expect "under a caller's GIT_DIR" 0 "check-disclosure-pack: ok"
unset GIT_DIR
exit "$failed"
