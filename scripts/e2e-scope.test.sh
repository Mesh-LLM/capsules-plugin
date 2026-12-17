#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# scripts/e2e-scope.sh decides whether a pull request gets the two-node run, so
# a path it misses silently skips the run. Each path here is changed alone in a
# throwaway repository:
#
#   scripts/e2e-scope.test.sh
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/e2e-scope-test.XXXXXX")
trap 'rm -rf "$work"' EXIT
fail() { echo "e2e-scope.test: FAIL: $*" >&2; exit 1; }

# A caller's repository settings must not reach the throwaway one.
# shellcheck disable=SC2046 # one variable name per word
unset $(git rev-parse --local-env-vars)
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.invalid GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.invalid

cd "$work"
git init -q
git commit -qm base --allow-empty
base=$(git rev-parse HEAD)

# scope PATH...: what the script prints for a commit that adds those paths.
scope() {
  git reset -q --hard "$base"
  local path
  for path in "$@"; do
    mkdir -p "$(dirname "$path")"
    echo x > "$path"
    git add -- "$path"
  done
  git commit -qm change
  bash "$here/e2e-scope.sh" "$base"
}
expect() { # WANT PATH...
  local want=$1 got
  shift
  got=$(scope "$@")
  [ "$got" = "$want" ] || fail "$*: want $want, got $got"
}

for path in \
  crates/evidence-plugin/src/main.rs crates/evidence-plugin/src/referee/service.rs \
  crates/evidence-plugin/tests/interop.rs crates/evidence-plugin/Cargo.toml crates/evidence-plugin/Cargo.lock \
  web-ui/package.json web-ui/src/page.tsx policies/p.json loop/joins/j.txt loop/reporter/r.txt \
  scripts/e2e-two-node.sh scripts/e2e.sh scripts/e2e-out-dir.sh scripts/e2e-chain-read.sh scripts/e2e-chain-read.test.sh scripts/e2e-cleanup.test.sh scripts/e2e-scope.sh \
  scripts/failed-tests.sh scripts/e2e-inputs.env rust-toolchain.toml derivations/d.json .github/workflows/e2e.yml; do
  expect true "$path"
done

for path in \
  README.md CHANGELOG.md docs/x.md crates/evidence-plugin/README.md crates/evidence-plugin/Cargo.toml.orig \
  loop/README.md loop/tests/t.sh vectors/v.json scripts/check.sh scripts/package.sh scripts/e2e.sh.orig \
  sub/web-ui/x.ts sub/rust-toolchain.toml .github/workflows/ci.yml; do
  expect false "$path"
done

# One selecting path among others is enough.
expect true README.md web-ui/src/page.tsx

# A file moved out of a selecting path selects: git would otherwise name only
# where it went.
git reset -q --hard "$base"
mkdir -p crates/evidence-plugin/tests
printf 'one\ntwo\nthree\n' > crates/evidence-plugin/tests/moved.rs
git add -- crates/evidence-plugin/tests/moved.rs
git commit -qm before
before=$(git rev-parse HEAD)
mkdir -p docs
git mv crates/evidence-plugin/tests/moved.rs docs/moved.rs
git commit -qm move
got=$(bash "$here/e2e-scope.sh" "$before")
[ "$got" = true ] || fail "a file moved out of the tests: want true, got $got"
echo "e2e-scope.test: ok"
