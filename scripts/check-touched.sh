#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# The pre-push check (CONTRIBUTING.md): the lint, format, type check and tests
# of what changed. The pull request's CI runs everything else; .asg-local-check
# names each job.
#
#   scripts/check-touched.sh          check what changed since ASG_CHECK_BASE
#                                     (default: the merge base with origin/main),
#                                     uncommitted and untracked files included
#   scripts/check-touched.sh --plan   print the selected steps and run nothing
#   scripts/check-touched.sh --full   every step: scripts/check.sh
#
# A change to text only runs the key scan and takes seconds.
set -euo pipefail
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$root"
crate=crates/evidence-plugin

die() { echo "check-touched: $*" >&2; exit 2; }

plan_only=0
case "$#:${1:-}" in
  0:) ;;
  1:--plan) plan_only=1 ;;
  1:--full) exec bash scripts/check.sh ;;
  *) die "usage: scripts/check-touched.sh [--plan | --full]" ;;
esac

base=${ASG_CHECK_BASE:-}
if [ -z "$base" ]; then
  base=$(git merge-base HEAD origin/main) || die "no merge base with origin/main; run git fetch origin"
fi
# A name that is not a commit must not be read by git diff as a path.
base=$(git rev-parse --verify -q "$base^{commit}") || die "ASG_CHECK_BASE=${ASG_CHECK_BASE:-} is not a commit"

list=$(mktemp "${TMPDIR:-/tmp}/check-touched.XXXXXX")
trap 'rm -f "$list"' EXIT
git diff --name-only -z --no-renames "$base" -- > "$list" || die "git diff failed"
git ls-files -z --others --exclude-standard >> "$list" || die "git ls-files failed"

# What to run. Each list holds one entry per line, without duplicates.
rust_all=0 rust_lint=0 rust_unit_all=0 rust_mods='' rust_tests=''
web_all=0 web_files='' web_tests=''
vectors=0 pins=0 script_tests=''

add() { # LIST_NAME ENTRY
  local current=${!1}
  case $'\n'"$current"$'\n' in
    *$'\n'"$2"$'\n'*) ;;
    *) printf -v "$1" '%s' "${current:+$current$'\n'}$2" ;;
  esac
}

# The unit-test module of a source file under src/: a/b.rs is a::b, a/mod.rs
# is a, and main.rs is every unit test.
add_module() {
  local m=${1#"$crate"/src/}
  m=${m%.rs}
  m=${m%/mod}
  if [ "$m" = main ]; then rust_unit_all=1; else add rust_mods "${m//\//::}"; fi
}

# Web tests that read a file outside web-ui, found by its name (a Rust source
# by its directory and name, since names like tests.rs repeat).
add_web_readers() {
  local needle=${1##*/} t
  case "$1" in
    *.rs) needle=${1%/*}; needle=${needle##*/}/${1##*/} ;;
    vectors/*/*) needle=${1#vectors/}; needle=vectors/${needle%%/*} ;;
  esac
  [ -d web-ui/src ] || return 0
  while IFS= read -r t; do
    [ -z "$t" ] || add web_tests "${t#web-ui/}"
  done < <(grep -rlF --include='*.test.ts' --include='*.test.tsx' -- "$needle" web-ui/src || true)
}

# Rust tests that read a file inside web-ui.
add_rust_readers() {
  local name=${1##*/} f
  [ -d "$crate/src" ] || return 0
  while IFS= read -r f; do
    if [ -n "$f" ] && grep -qF -- "$name" "$f"; then add_module "$f"; fi
  done < <(grep -rlF --include='*.rs' -- '../../web-ui' "$crate/src" || true)
}

while IFS= read -r -d '' f; do
  # Rust
  case "$f" in
    "$crate"/src/*.rs)
      rust_lint=1
      if [ -f "$f" ]; then add_module "$f"; else rust_unit_all=1; fi
      add_web_readers "$f"
      ;;
    "$crate"/tests/*/*) rust_all=1; add_web_readers "$f" ;;
    "$crate"/tests/*.rs)
      rust_lint=1
      if [ -f "$f" ]; then t=${f##*/}; add rust_tests "${t%.rs}"; fi
      ;;
    # The crate's manifest, the toolchain, and the files the crate embeds or its
    # tests read.
    crates/* | rust-toolchain.toml | plugin.toml | plugin.package.json | policies/* | derivations/* | \
      loop/joins/* | loop/reporter/* | loop/tests/*)
      rust_all=1
      ;;
    vectors/*) rust_all=1; vectors=1; add_web_readers "$f" ;;
    INSTALL.md) add rust_mods doctor ;;
    loop/README.md) add rust_mods network_join ;;
  esac
  # web-ui
  case "$f" in
    web-ui/*.md) ;;
    web-ui/src/*.ts | web-ui/src/*.tsx | web-ui/dev/*.ts)
      if [ -f "$f" ]; then add web_files "${f#web-ui/}"; else web_all=1; fi
      add_rust_readers "$f"
      ;;
    web-ui/*) web_all=1; add_rust_readers "$f" ;;
  esac
  # Workflows, the toolchain pin, and each script's own test.
  case "$f" in .github/workflows/* | rust-toolchain.toml) pins=1 ;; esac
  case "$f" in
    scripts/neutrality-scan*.mjs) add script_tests neutrality ;;
  esac
  case "$f" in
    scripts/mutants.sh | scripts/referee-mutants.sh | scripts/failed-tests.sh | scripts/mutant-shards.test.sh | \
      gates/mutants.json | vectors/parity/referee/mutants.json) add script_tests mutant-shards.test.sh ;;
  esac
  case "$f" in
    scripts/e2e*.sh | scripts/e2e-inputs.env | scripts/failed-tests.sh) add script_tests e2e-cleanup.test.sh ;;
  esac
  case "$f" in
    scripts/e2e-chain-read*.sh | scripts/e2e-two-node.sh) add script_tests e2e-chain-read.test.sh ;;
  esac
  case "$f" in
    scripts/e2e-scope*.sh) add script_tests e2e-scope.test.sh ;;
  esac
  case "$f" in
    scripts/serve-vllm*.sh) add script_tests serve-vllm.test.sh ;;
  esac
  case "$f" in
    scripts/package.sh | scripts/check.sh | scripts/package-cleanup.test.sh) add script_tests package-cleanup.test.sh ;;
  esac
  case "$f" in
    scripts/package.sh | scripts/check-plugin-toml.sh | scripts/plugin-toml.test.sh | plugin.toml) add script_tests plugin-toml.test.sh ;;
  esac
  case "$f" in
    scripts/settlement-report*.sh)
      add script_tests settlement-report-receipts.test.sh
      # Prints "skipped" unless CAPSULECTL and EVIDENCEBOOK are set.
      add script_tests settlement-report.test.sh
      ;;
  esac
  case "$f" in
    scripts/settlement-report.sh | scripts/check-settlement-pin*.sh | scripts/use-pinned-pack.sh)
      add script_tests check-settlement-pin.test.sh
      ;;
  esac
  case "$f" in
    scripts/check.sh | scripts/check-touched.sh | scripts/check-touched.test.sh | .asg-local-check) add script_tests check-touched.test.sh ;;
  esac
  case "$f" in
    scripts/check-mesh-base-pack*.sh) add script_tests check-mesh-base-pack.test.sh ;;
    scripts/check-disclosure-pack*.sh) add script_tests check-disclosure-pack.test.sh ;;
    scripts/check-inference-deals-pack*.sh) add script_tests check-inference-deals-pack.test.sh ;;
  esac
  case "$f" in
    policies/agreement/inference-deals/* | crates/evidence-plugin/src/agreement.rs | scripts/check-inference-deals-pack.sh)
      add script_tests check-inference-deals-pack.sh
      ;;
  esac
  case "$f" in
    policies/disclosure/mesh-default/* | scripts/check-disclosure-pack.sh)
      add script_tests check-disclosure-pack.sh
      ;;
  esac
  case "$f" in
    policies/admission/mesh-base/* | crates/evidence-plugin/src/admission/base.rs | scripts/check-mesh-base-pack.sh)
      add script_tests check-mesh-base-pack.sh
      ;;
  esac
done < "$list"

# A test file that reads files from disk has inputs the import graph does not
# show, so every one of them runs with any web source change.
if [ -n "$web_files" ] && [ -d web-ui/src ]; then
  while IFS= read -r t; do
    [ -z "$t" ] || add web_tests "${t#web-ui/}"
  done < <(grep -rlE --include='*.test.ts' --include='*.test.tsx' 'readFileSync|readdirSync|import\.meta\.glob|\?raw' web-ui/src || true)
fi

lines() { # PREFIX LIST
  local x
  while IFS= read -r x; do
    [ -z "$x" ] || echo "$1 $x"
  done <<< "$2"
}

print_plan() {
  echo "no-keys"
  if [ "$rust_all" = 1 ]; then
    echo "rust: all"
  else
    if [ "$rust_lint" = 1 ]; then echo "rust: fmt, clippy"; fi
    if [ "$rust_unit_all" = 1 ]; then echo "rust: unit (all)"; else lines "rust: unit" "$rust_mods"; fi
    lines "rust: test" "$rust_tests"
  fi
  if [ "$web_all" = 1 ]; then
    echo "web-ui: all"
  else
    if [ -n "$web_files" ]; then echo "web-ui: typecheck"; fi
    lines "web-ui: related" "$web_files"
    lines "web-ui: test" "$web_tests"
  fi
  if [ "$vectors" = 1 ]; then echo "vector checksums"; fi
  if [ "$pins" = 1 ]; then echo "toolchain pins"; fi
  lines "script:" "$script_tests"
}

echo "check-touched: changes since $base"
print_plan
[ "$plan_only" = 0 ] || exit 0

# The unit tests of the changed modules. A module with no test of its own
# widens to its parent, and in the end to every unit test, so a filter that
# matches nothing never passes as a run.
rust_unit() {
  local all=$rust_unit_all tests m found filters=()
  if [ "$all" = 0 ]; then
    tests=$(cargo test --locked --bins -- --list)
    while IFS= read -r m; do
      [ -n "$m" ] || continue
      found=0
      while [ -n "$m" ]; do
        if grep -q "^$m::.*: test\$" <<< "$tests"; then found=1; break; fi
        case "$m" in *::*) m=${m%::*} ;; *) m='' ;; esac
      done
      if [ "$found" = 1 ]; then filters+=("$m::"); else all=1; fi
    done <<< "$rust_mods"
  fi
  if [ "$all" = 1 ]; then
    cargo test --locked --bins
  else
    cargo test --locked --bins -- "${filters[@]}"
  fi
}

run_rust() (
  cd "$crate"
  if [ "$rust_lint" = 1 ]; then
    cargo fmt --check
    cargo clippy --locked --all-targets -- -D warnings
  fi
  if [ "$rust_unit_all" = 1 ] || [ -n "$rust_mods" ]; then rust_unit; fi
  # The integration tests share ports and directories: one at a time.
  while IFS= read -r t; do
    [ -z "$t" ] || cargo test --locked --test "$t" -- --test-threads=1 < /dev/null
  done <<< "$rust_tests"
)

run_web() (
  cd web-ui
  pnpm install --frozen-lockfile
  files=()
  while IFS= read -r x; do [ -z "$x" ] || files+=("$x"); done <<< "$web_files"
  while IFS= read -r x; do [ -z "$x" ] || files+=("$x"); done <<< "$web_tests"
  if [ -n "$web_files" ]; then
    pnpm typecheck
    # `related` runs the tests that import a named file, a named test file included.
    pnpm exec vitest related --run "${files[@]}"
  else
    pnpm exec vitest run "${files[@]}"
  fi
)

run_script_test() {
  case "$1" in
    neutrality) node scripts/neutrality-scan.mjs --self-test && node --test scripts/*.test.mjs ;;
    *) bash "scripts/$1" ;;
  esac
}

# The steps scripts/check.sh already has are run through it.
step() { # NAME COMMAND...
  local name=$1 start=$SECONDS
  shift
  echo "=== $name"
  "$@"
  echo "=== $name: ok ($((SECONDS - start))s)"
}

total=$SECONDS
step no-keys scripts/no-keys.sh
if [ "$vectors" = 1 ]; then step "vector checksums" bash scripts/check.sh vectors; fi
if [ "$pins" = 1 ]; then step "toolchain pins" bash scripts/check.sh pins; fi
while IFS= read -r t <&3; do
  [ -z "$t" ] || step "$t" run_script_test "$t"
done 3<<< "$script_tests"

# `step` calls these outside any `if` or `||`, so `set -e` holds inside them.
if [ "$rust_all" = 1 ]; then
  step rust bash scripts/check.sh rust
elif [ "$rust_lint" = 1 ] || [ "$rust_unit_all" = 1 ] || [ -n "$rust_mods$rust_tests" ]; then
  step rust run_rust
fi
if [ "$web_all" = 1 ]; then
  step web-ui bash scripts/check.sh web-ui
elif [ -n "$web_files$web_tests" ]; then
  step web-ui run_web
fi
echo "check-touched: ok ($((SECONDS - total))s)"
