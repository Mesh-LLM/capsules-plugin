#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# The inference-deals pack is owned by the pack home, actionstate's
# packs/inference-deals/. The plugin's session terms cite its digest, and the
# compiled pack is vendored so the build needs no network. This checks, with git
# alone, that the commit named in
# policies/agreement/inference-deals/actionstate.sha is on actionstate's main,
# that the vendored bytes are those of the pack at that commit, and that
# agreement.rs's INFERENCE_DEALS_DIGEST is that pack's pack_source_digest.
#
# Exit status: 0 they agree, 1 they do not, 3 actionstate could not be read.
#
# PACK_HOME_URL and PACK_ROOT stand in for the repository and this checkout in
# scripts/check-inference-deals-pack.test.sh.
set -euo pipefail
# A caller's repository settings (a git hook sets GIT_DIR) must not redirect
# the git calls below.
# shellcheck disable=SC2046 # one variable name per word
unset $(git rev-parse --local-env-vars)
root=${PACK_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}
url=${PACK_HOME_URL:-https://github.com/action-state-group/actionstate.git}
pinned_file=$root/policies/agreement/inference-deals/actionstate.sha
vendored=$root/policies/agreement/inference-deals/compiled.json
rust=$root/crates/evidence-plugin/src/agreement.rs
path=packs/inference-deals/compiled/compiled.json

fail() { echo "check-inference-deals-pack: $*" >&2; exit 1; }
unreadable() { echo "check-inference-deals-pack: could not read $url ($*); nothing was compared" >&2; exit 3; }

sha=$(cat "$pinned_file")
[[ "$sha" =~ ^[0-9a-f]{40}$ ]] || fail "$pinned_file holds no full commit SHA"

# The digest is the whole quoted string on the line after the constant's name,
# or on it.
digest=$(grep -A1 'const INFERENCE_DEALS_DIGEST' "$rust" | grep -oE '"[0-9a-f]{64}"' | tr -d '"') || fail "no INFERENCE_DEALS_DIGEST in $rust"

tmp=$(mktemp -d "${TMPDIR:-/tmp}/inference-deals-pack.XXXXXX")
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
home=$(grep -oE '"pack_source_digest": *"[0-9a-f]{64}"' "$tmp/pack" | grep -oE '[0-9a-f]{64}') || fail "$path at $sha names no pack_source_digest"
[ "$home" = "$digest" ] || fail "INFERENCE_DEALS_DIGEST is $digest, the pack at $sha is $home"
echo "check-inference-deals-pack: ok, $path at $sha ($home)"
