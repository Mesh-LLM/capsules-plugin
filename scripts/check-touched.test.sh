#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# scripts/check-touched.sh selects the checks a change needs, and fails when
# one of them fails. It runs in a throwaway repository with stand-ins for
# cargo and pnpm, so it needs neither:
#
#   scripts/check-touched.test.sh
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/check-touched-test.XXXXXX")
# Absolute, since the test changes directory and TMPDIR may be relative.
work=$(cd "$work" && pwd)
trap 'rm -rf "$work"' EXIT
export TMPDIR=$work
fail() { echo "check-touched.test: FAIL: $*" >&2; exit 1; }

# A git hook's or caller's repository settings (GIT_DIR, GIT_COMMON_DIR and the
# rest) must not reach the throwaway one: it writes refs.
# shellcheck disable=SC2046 # one variable name per word
unset $(git rev-parse --local-env-vars) ASG_CHECK_BASE
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.invalid GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.invalid

repo=$work/repo
mkdir -p "$repo/scripts" "$repo/docs" "$repo/crates/evidence-plugin/src/a" "$repo/crates/evidence-plugin/tests/fixtures" \
  "$repo/web-ui/src" "$repo/vectors/split-stage"
cp "$here/check-touched.sh" "$here/no-keys.sh" "$repo/scripts/"
cd "$repo"
for f in README.md docs/x.md INSTALL.md crates/evidence-plugin/Cargo.lock crates/evidence-plugin/src/main.rs \
  crates/evidence-plugin/src/a/b.rs crates/evidence-plugin/src/a/mod.rs crates/evidence-plugin/tests/interop.rs \
  crates/evidence-plugin/tests/fixtures/card.json web-ui/package.json web-ui/src/page.tsx web-ui/src/gone.ts \
  vectors/split-stage/cases.json; do
  echo base > "$f"
done
echo 'read("../../web-ui").join("src/entry.tsx")' > crates/evidence-plugin/src/manifest.rs
echo base > web-ui/src/entry.tsx
echo "readFileSync('../crates/evidence-plugin/tests/fixtures/card.json')" > web-ui/src/card.test.ts
echo "resolve('../../vectors/split-stage')" > web-ui/src/stage.test.ts
git init -q
git add -A
git commit -qm base
git update-ref refs/remotes/origin/main HEAD
start=$(git rev-parse HEAD)

reset() { git reset -q --hard "$start"; git clean -qfd; }
# The plan for the working tree, without its header line.
plan() { scripts/check-touched.sh --plan | sed 1d; }
expect() { # CASE LINE...
  local name=$1 got want
  shift
  got=$(plan)
  want=$(printf '%s\n' "$@")
  [ "$got" = "$want" ] || fail "$name: want
$want
got
$got"
  reset
}

expect "no change" no-keys

echo more >> docs/x.md
echo more >> README.md
git commit -qam text
expect "text only" no-keys

echo more >> crates/evidence-plugin/src/a/b.rs
expect "one Rust file" no-keys "rust: fmt, clippy" "rust: unit a::b"

echo more >> crates/evidence-plugin/src/a/mod.rs
echo more >> crates/evidence-plugin/src/main.rs
expect "mod.rs and main.rs" no-keys "rust: fmt, clippy" "rust: unit (all)"

echo more >> crates/evidence-plugin/tests/interop.rs
expect "an integration test" no-keys "rust: fmt, clippy" "rust: test interop"

echo more >> crates/evidence-plugin/Cargo.lock
expect "the lockfile" no-keys "rust: all"

echo more >> crates/evidence-plugin/tests/fixtures/card.json
expect "a fixture a web test reads" no-keys "rust: all" "web-ui: test src/card.test.ts"

echo more >> vectors/split-stage/cases.json
expect "a vector" no-keys "rust: all" "web-ui: test src/stage.test.ts" "vector checksums"

echo more >> INSTALL.md
expect "a document a test embeds" no-keys "rust: unit doctor"

echo more >> web-ui/src/page.tsx
expect "one web file" no-keys "web-ui: typecheck" "web-ui: related src/page.tsx" \
  "web-ui: test src/card.test.ts"

echo more >> web-ui/src/entry.tsx
expect "a web file a Rust test reads" no-keys "rust: unit manifest" "web-ui: typecheck" \
  "web-ui: related src/entry.tsx" "web-ui: test src/card.test.ts"

rm web-ui/src/gone.ts
expect "a deleted web file" no-keys "web-ui: all"

echo more >> web-ui/package.json
expect "web dependencies" no-keys "web-ui: all"

echo new > web-ui/src/new-é.ts
expect "an untracked file with a non-ASCII name" no-keys "web-ui: typecheck" "web-ui: related src/new-é.ts" \
  "web-ui: test src/card.test.ts"

echo '# changed' >> scripts/no-keys.sh
mkdir -p .github/workflows
echo x > .github/workflows/ci.yml
echo x > scripts/e2e.sh
expect "a workflow and a script" no-keys "toolchain pins" "script: e2e-cleanup.test.sh"

mkdir -p policies/admission/mesh-base
echo x > policies/admission/mesh-base/actionstate.sha
expect "the pack pin" no-keys "rust: all" "script: check-mesh-base-pack.sh"

echo x > scripts/check-mesh-base-pack.sh
expect "the pack check" no-keys "script: check-mesh-base-pack.test.sh" "script: check-mesh-base-pack.sh"

echo x > scripts/use-pinned-pack.sh
expect "the pinned pack step" no-keys "script: check-settlement-pin.test.sh"

# ASG_CHECK_BASE narrows the change to what came after it.
echo more >> crates/evidence-plugin/src/a/b.rs
git commit -qam rust
passed=$(git rev-parse HEAD)
echo more >> docs/x.md
git commit -qam text
got=$(ASG_CHECK_BASE=$passed plan)
[ "$got" = no-keys ] || fail "ASG_CHECK_BASE: got $got"
plan | grep -qx 'rust: unit a::b' || fail "without ASG_CHECK_BASE the whole branch is compared"
reset
# A base that is no commit is an error, a file's name included.
for bad in nonsense README.md; do
  if ASG_CHECK_BASE=$bad scripts/check-touched.sh --plan >/dev/null 2>&1; then fail "accepted ASG_CHECK_BASE=$bad"; fi
done
if scripts/check-touched.sh --nonsense >/dev/null 2>&1; then fail "accepted an unknown argument"; fi

# The run itself, with stand-ins that log each call. FAIL_ON makes the call
# whose words contain it exit 1.
mkdir -p "$work/bin"
cat > "$work/bin/cargo" <<'EOF'
#!/usr/bin/env bash
echo "$(basename "$0") $*" >> "$CALLS"
if [ -n "${FAIL_ON:-}" ] && [[ "$*" == *"$FAIL_ON"* ]]; then exit 1; fi
if [[ "$*" == *--list* ]]; then echo "a::tests::one: test"; fi
EOF
cp "$work/bin/cargo" "$work/bin/pnpm"
chmod +x "$work/bin/cargo" "$work/bin/pnpm"
export PATH=$work/bin:$PATH CALLS=$work/calls
run() { : > "$CALLS"; scripts/check-touched.sh > "$work/out" 2>&1; }
called() { grep -qxF -- "$1" "$CALLS" || fail "not called: $1
$(cat "$CALLS")"; }

echo more >> docs/x.md
run || fail "text change: $(cat "$work/out")"
[ ! -s "$CALLS" ] || fail "a text change ran: $(cat "$CALLS")"
reset

# a::b has no test of its own, so its parent's tests run.
echo more >> crates/evidence-plugin/src/a/b.rs
run || fail "Rust change: $(cat "$work/out")"
called "cargo fmt --check"
called "cargo clippy --locked --all-targets -- -D warnings"
called "cargo test --locked --bins -- a::"
for step in fmt clippy --list "-- a::"; do
  if FAIL_ON=$step run; then fail "passed although cargo $step failed"; fi
done
reset

# No module up the path has a test: every unit test runs.
echo more >> INSTALL.md
run || fail "INSTALL.md: $(cat "$work/out")"
called "cargo test --locked --bins"
reset

echo more >> crates/evidence-plugin/tests/interop.rs
run || fail "integration test: $(cat "$work/out")"
called "cargo test --locked --test interop -- --test-threads=1"
if FAIL_ON="--test interop" run; then fail "passed although the integration test failed"; fi
reset

echo more >> web-ui/src/page.tsx
run || fail "web change: $(cat "$work/out")"
called "pnpm typecheck"
called "pnpm exec vitest related --run src/page.tsx src/card.test.ts"
for step in typecheck vitest; do
  if FAIL_ON=$step run; then fail "passed although pnpm $step failed"; fi
done
reset

echo "check-touched.test: ok"
