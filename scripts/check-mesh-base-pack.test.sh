#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# scripts/check-mesh-base-pack.sh against a local stand-in for actionstate:
# no network.
set -euo pipefail
# The fixtures write commits: neither a caller's repository settings (a git hook
# sets GIT_DIR) nor its config may reach them.
# shellcheck disable=SC2046 # one variable name per word
unset $(git rev-parse --local-env-vars)
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/mesh-base-pack-test.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
home=$tmp/home
node=$tmp/node
path=packs/mesh-admission-base/compiled/pack-definition.json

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

mkdir -p "$node/policies/admission/mesh-base" "$node/crates/evidence-plugin/src/admission"
if command -v sha256sum >/dev/null 2>&1; then digest=$(sha256sum < "$home/$path"); else digest=$(shasum -a 256 < "$home/$path"); fi
digest=${digest%% *}

reset() {
  echo "$good" > "$node/policies/admission/mesh-base/actionstate.sha"
  printf '{"a":1}' > "$node/policies/admission/mesh-base/pack-definition.json"
  printf 'pub const DEFINITION_DIGEST: &str =\n    "%s";\n' "$digest" > "$node/crates/evidence-plugin/src/admission/base.rs"
}

failed=0
expect() { # NAME STATUS MESSAGE [URL]
  local rc=0 out
  out=$(PACK_ROOT=$node PACK_HOME_URL=${4:-file://$home} bash "$here/check-mesh-base-pack.sh" 2>&1) || rc=$?
  if [ "$rc" = "$2" ] && grep -qF -- "$3" <<< "$out"; then
    echo "ok: $1"
  else
    echo "FAIL: $1: exit $rc, want $2 with \"$3\""
    echo "$out"
    failed=1
  fi
}

reset; expect "the pin agrees" 0 "check-mesh-base-pack: ok"
printf '{"a":2}' > "$node/policies/admission/mesh-base/pack-definition.json"
expect "one changed byte" 1 "differs from"
reset; printf '\n' >> "$node/policies/admission/mesh-base/pack-definition.json"
expect "an added newline" 1 "differs from"
reset; printf 'const DEFINITION_DIGEST: &str = "%064d";\n' 0 > "$node/crates/evidence-plugin/src/admission/base.rs"
expect "a wrong digest" 1 "DEFINITION_DIGEST is"
reset; echo "$unmerged" > "$node/policies/admission/mesh-base/actionstate.sha"
expect "an unmerged commit" 1 "is not on actionstate main"
reset; echo "$empty" > "$node/policies/admission/mesh-base/actionstate.sha"
expect "a commit without the file" 1 "has no $path"
reset; echo main > "$node/policies/admission/mesh-base/actionstate.sha"
expect "a branch name for a pin" 1 "holds no full commit SHA"
reset; expect "an unreachable repository" 3 "nothing was compared" "file://$tmp/none"
# Run as from a git hook: GIT_DIR names the caller's repository.
git init -q "$tmp/caller"
export GIT_DIR=$tmp/caller/.git
reset; expect "under a caller's GIT_DIR" 0 "check-mesh-base-pack: ok"
unset GIT_DIR
exit "$failed"
