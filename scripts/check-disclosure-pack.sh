#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# The Mesh default disclosure pack is owned by the pack home, actionstate's
# packs/mesh-default-disclosure/. The plugin vendors its compiled pack so the
# build needs no network. This checks, with git alone, that the commit named in
# policies/disclosure/mesh-default/actionstate.sha is on actionstate's main, and
# that the vendored bytes are those of the pack at that commit.
#
# Exit status: 0 they agree, 1 they do not, 3 actionstate could not be read.
#
# PACK_HOME_URL and PACK_ROOT stand in for the repository and this checkout in
# scripts/check-disclosure-pack.test.sh.
set -euo pipefail
# A caller's repository settings (a git hook sets GIT_DIR) must not redirect
# the git calls below.
# shellcheck disable=SC2046 # one variable name per word
unset $(git rev-parse --local-env-vars)
root=${PACK_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}
url=${PACK_HOME_URL:-https://github.com/action-state-group/actionstate.git}
pinned_file=$root/policies/disclosure/mesh-default/actionstate.sha
vendored=$root/policies/disclosure/mesh-default/compiled.json
path=packs/mesh-default-disclosure/compiled/compiled.json

fail() { echo "check-disclosure-pack: $*" >&2; exit 1; }
unreadable() { echo "check-disclosure-pack: could not read $url ($*); nothing was compared" >&2; exit 3; }

sha=$(cat "$pinned_file")
[[ "$sha" =~ ^[0-9a-f]{40}$ ]] || fail "$pinned_file holds no full commit SHA"

tmp=$(mktemp -d "${TMPDIR:-/tmp}/disclosure-pack.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
# History and trees only; the one file is fetched when it is read.
git clone --quiet --bare --filter=blob:none --single-branch --branch main "$url" "$tmp/home" ||
  unreadable "clone failed"
# rev-list, not cat-file: asking a partial clone for a commit it does not have
# would fetch it, from a branch that is not main too.
git -C "$tmp/home" rev-list main > "$tmp/main" || unreadable "cannot list main"
grep -qx "$sha" "$tmp/main" || fail "pinned commit $sha is not on actionstate main"
blob=$(git -C "$tmp/home" rev-parse --verify --quiet "$sha:$path") || fail "$sha has no $path"
git -C "$tmp/home" cat-file blob "$blob" > "$tmp/pack" || unreadable "cannot fetch $path"

cmp -s "$tmp/pack" "$vendored" || fail "$vendored differs from $path at $sha"
echo "check-disclosure-pack: ok, $path at $sha"
