#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# The Mesh base admission pack is owned by the pack home, actionstate's
# packs/mesh-admission-base/. The plugin vendors its compiled definition so the
# build needs no network. This checks, with git alone, that the commit named in
# policies/admission/mesh-base/actionstate.sha is on actionstate's main, and
# that the vendored bytes and base.rs's DEFINITION_DIGEST are those of the
# definition at that commit.
#
# Exit status: 0 they agree, 1 they do not, 3 actionstate could not be read.
#
# PACK_HOME_URL and PACK_ROOT stand in for the repository and this checkout in
# scripts/check-mesh-base-pack.test.sh.
set -euo pipefail
# A caller's repository settings (a git hook sets GIT_DIR) must not redirect
# the git calls below.
# shellcheck disable=SC2046 # one variable name per word
unset $(git rev-parse --local-env-vars)
root=${PACK_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}
url=${PACK_HOME_URL:-https://github.com/action-state-group/actionstate.git}
pinned_file=$root/policies/admission/mesh-base/actionstate.sha
vendored=$root/policies/admission/mesh-base/pack-definition.json
rust=$root/crates/evidence-plugin/src/admission/base.rs
path=packs/mesh-admission-base/compiled/pack-definition.json

fail() { echo "check-mesh-base-pack: $*" >&2; exit 1; }
unreadable() { echo "check-mesh-base-pack: could not read $url ($*); nothing was compared" >&2; exit 3; }
sha256() { if command -v sha256sum >/dev/null 2>&1; then sha256sum; else shasum -a 256; fi | cut -d' ' -f1; }

sha=$(cat "$pinned_file")
[[ "$sha" =~ ^[0-9a-f]{40}$ ]] || fail "$pinned_file holds no full commit SHA"

# The digest is the hex string on the line after the constant's name, or on it.
digest=$(grep -A1 'const DEFINITION_DIGEST' "$rust" | grep -oE '[0-9a-f]{64}') || fail "no DEFINITION_DIGEST in $rust"

tmp=$(mktemp -d "${TMPDIR:-/tmp}/mesh-base-pack.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
# History and trees only; the one file is fetched when it is read.
git clone --quiet --bare --filter=blob:none --single-branch --branch main "$url" "$tmp/home" ||
  unreadable "clone failed"
# rev-list, not cat-file: asking a partial clone for a commit it does not have
# would fetch it, from a branch that is not main too.
git -C "$tmp/home" rev-list main > "$tmp/main" || unreadable "cannot list main"
grep -qx "$sha" "$tmp/main" || fail "pinned commit $sha is not on actionstate main"
blob=$(git -C "$tmp/home" rev-parse --verify --quiet "$sha:$path") || fail "$sha has no $path"
git -C "$tmp/home" cat-file blob "$blob" > "$tmp/definition" || unreadable "cannot fetch $path"

cmp -s "$tmp/definition" "$vendored" || fail "$vendored differs from $path at $sha"
home=$(sha256 < "$tmp/definition")
[ "$home" = "$digest" ] || fail "DEFINITION_DIGEST is $digest, the definition at $sha is $home"
echo "check-mesh-base-pack: ok, $path at $sha ($home)"
