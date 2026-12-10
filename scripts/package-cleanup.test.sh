#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# package_archives in scripts/check.sh (Mesh-LLM/capsules-plugin#452) against a
# private $TMPDIR and a stand-in scripts/package.sh in a copy of the layout:
#   - the capsules-package.* folder it made is gone after success, failure
#     (exit status kept, what the failing command printed still printed),
#     Ctrl-C (SIGINT to the process group) and SIGTERM;
#   - only that folder goes: an unrelated sibling in $TMPDIR stays;
#   - step_package calls it, and the test stand-in is a real archive writer so
#     the listing and cmp steps run.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fail() { echo "package-cleanup.test: FAIL: $*" >&2; exit 1; }
tmp=$work/tmp
mkdir "$tmp" "$work/layout" "$work/layout/scripts"
cp "$root/scripts/check.sh" "$work/layout/scripts/check.sh"
mkdir "$tmp/capsules-package.keepme"
echo mine > "$tmp/capsules-package.keepme/f"
# A pretend binary: the stand-in only archives it.
echo bin > "$work/bin"

# shellcheck disable=SC2016 # a literal pattern
grep -q 'package_archives "\$version"' "$root/scripts/check.sh" || fail "step_package does not call package_archives"

# The stand-in scripts/package.sh VERSION TARGET BINARY OUT_DIR. STUB picks:
#   ok        a deterministic archive per call;
#   fail      prints a diagnostic and exits 3 on the second call;
#   mismatch  the second call writes different bytes, so cmp fails;
#   slow      prints "ready", then waits a second.
cat > "$work/layout/scripts/package.sh" <<'STUB'
#!/bin/sh
version=$1 target=$2 binary=$3 out=$4
mkdir -p "$out"
n=$(ls "$STUB_STATE" 2>/dev/null | wc -l | tr -d ' ')
touch "$STUB_STATE/$n.$$"
case "$STUB" in
  fail) if [ "$n" = 1 ]; then echo "stub: packaging failed" >&2; exit 3; fi ;;
  slow) echo ready >&2; sleep 1 ;;
  mismatch) [ "$n" = 1 ] && echo different >> "$binary.copy" ;;
esac
src=$binary
[ -f "$binary.copy" ] && [ "$n" = 1 ] && src=$binary.copy
case "$target" in
  *windows*) (cd "$(dirname "$src")" && zip -qX "$out/capsules-$version-$target.zip" "$(basename "$src")") ;;
  *) tar -cf - -C "$(dirname "$src")" "$(basename "$src")" | gzip -n > "$out/capsules-$version-$target.tar.gz" ;;
esac
STUB
chmod +x "$work/layout/scripts/package.sh"
printf '. "%s/layout/scripts/check.sh"\npackage_archives 1.2.3 "%s/bin"\n' "$work" "$work" > "$work/case.sh"

listing() { ls -A "$tmp"; }
# run STUB: its status in $status, output in $work/o. A fresh state folder per run.
run() {
  rm -rf "$work/state" "$work/bin.copy"; mkdir "$work/state"
  set +e
  CHECK_SOURCE_ONLY=1 STUB=$1 STUB_STATE=$work/state TMPDIR=$tmp bash "$work/case.sh" > "$work/o" 2>&1
  status=$?; set -e
}
only_keepme() { [ "$(listing)" = capsules-package.keepme ] && [ -f "$tmp/capsules-package.keepme/f" ]; }

run ok
[ "$status" = 0 ] || { cat "$work/o"; fail "success: status $status"; }
# The tar listing and both unzip listings each print the one member, "bin".
[ "$(grep -cx bin "$work/o")" = 3 ] || { cat "$work/o"; fail "success: archive listings not printed"; }
only_keepme || fail "success: left $(listing)"

run fail
[ "$status" = 3 ] || fail "failure: status $status, wanted 3"
grep -q 'stub: packaging failed' "$work/o" || fail "failure: diagnostic lost"
only_keepme || fail "failure: left $(listing)"

run mismatch
[ "$status" != 0 ] || fail "mismatch: cmp did not fail"
grep -qi 'differ' "$work/o" || fail "mismatch: cmp's message lost"
only_keepme || fail "mismatch: left $(listing)"

# Interrupt: Ctrl-C reaches the whole foreground process group; TERM reaches the script.
for sig in INT TERM; do
  case $sig in INT) want=130 ;; TERM) want=143 ;; esac
  rm -rf "$work/state"; mkdir "$work/state"
  # Own session so killpg hits only this run; SIGINT default so bash can trap it.
  CHECK_SOURCE_ONLY=1 STUB=slow STUB_STATE=$work/state TMPDIR=$tmp python3 -c 'import os, signal, sys
signal.signal(signal.SIGINT, signal.SIG_DFL)
os.setsid()
os.execvp("bash", ["bash", sys.argv[1]])' "$work/case.sh" > "$work/o" 2>&1 &
  pid=$!
  for _ in $(seq 100); do grep -q ready "$work/o" && break; sleep 0.1; done
  grep -q ready "$work/o" || fail "$sig: package.sh never started"
  if [ "$sig" = INT ]; then kill -INT -- "-$pid"; else kill -TERM "$pid"; fi
  set +e; wait "$pid"; status=$?; set -e
  [ "$status" = "$want" ] || fail "$sig: status $status, wanted $want"
  only_keepme || fail "$sig: left $(listing)"
done

# TERM landing while mktemp returns (the window between making the folder and
# naming it): the folder is still removed.
rm -rf "$work/state"; mkdir "$work/state"
printf '. "%s/layout/scripts/check.sh"\nmktemp() { command mktemp "$@"; kill -TERM $$; }\npackage_archives 1.2.3 "%s/bin"\n' "$work" "$work" > "$work/race.sh"
set +e
CHECK_SOURCE_ONLY=1 STUB=ok STUB_STATE=$work/state TMPDIR=$tmp bash "$work/race.sh" > "$work/o" 2>&1
status=$?; set -e
[ "$status" = 143 ] || { cat "$work/o"; fail "mktemp race: status $status, wanted 143"; }
only_keepme || fail "mktemp race: left $(listing)"

echo "package-cleanup: all checks passed"
