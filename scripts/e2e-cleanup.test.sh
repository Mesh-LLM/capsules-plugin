#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# scripts/e2e-out-dir.sh (Mesh-LLM/capsules-plugin#451), which scripts/e2e.sh
# sources for its output folder, against a private $TMPDIR:
#   - a folder it made itself is gone after success, failure (exit status kept,
#     what the script printed still printed), Ctrl-C and SIGTERM;
#   - E2E_KEEP=1 keeps it and prints its path;
#   - a folder named by the caller ($1 or E2E_OUT) is never removed, and an
#     empty E2E_OUT counts as none;
#   - scripts/e2e.sh calls it.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fail() { echo "e2e-cleanup.test: FAIL: $*" >&2; exit 1; }
# The caller's own settings must not reach the cases below.
unset E2E_KEEP E2E_OUT
tmp=$work/tmp
mkdir "$tmp"
listing() { ls -A "$tmp"; }

grep -q 'e2e_out_dir "\${2:-}"' "$root/scripts/e2e.sh" || fail "scripts/e2e.sh does not call e2e_out_dir"

# script BODY: a script that sources the helper, calls e2e_out_dir with its
# first argument, makes a file in the folder, then runs BODY.
script() {
  printf '. "%s/scripts/e2e-out-dir.sh"\ne2e_out_dir "${1:-}"\ntouch "$out/f"\n%s\n' "$root" "$1" > "$work/case.sh"
}
# run [ARGS]: run the script on the private $TMPDIR; its status in $status.
run() { set +e; TMPDIR=$tmp bash "$work/case.sh" "$@" > "$work/o" 2>&1; status=$?; set -e; }

# success
script 'echo "out=$out"'
run
[ "$status" = 0 ] || fail "success: status $status"
grep -q '^out=' "$work/o" || fail "success: no out folder reported"
[ -z "$(listing)" ] || fail "success: left $(listing)"

# failure: status kept, output printed, folder gone
script 'echo diagnostics; exit 3'
run
[ "$status" = 3 ] || fail "failure: status $status, wanted 3"
grep -q diagnostics "$work/o" || fail "failure: output lost"
[ -z "$(listing)" ] || fail "failure: left $(listing)"

# a failing command under set -e
script 'set -e; false; echo not reached'
run
[ "$status" = 1 ] || fail "set -e: status $status, wanted 1"
[ -z "$(listing)" ] || fail "set -e: left $(listing)"

# a relative $TMPDIR and a directory change before the exit, as scripts/e2e.sh does
script 'cd /; exit 0'
set +e; (cd "$work" && TMPDIR=tmp bash case.sh > o 2>&1); status=$?; set -e
[ "$status" = 0 ] || fail "relative TMPDIR: status $status"
[ -z "$(listing)" ] || fail "relative TMPDIR: left $(listing)"

# interrupt and terminate: a real signal to the script while it waits.
for sig in INT TERM; do
  case $sig in INT) want=130 ;; TERM) want=143 ;; esac
  script 'echo ready; while :; do sleep 0.2; done'
  # A shell started with SIGINT ignored (a background job of a script, or
  # under a runner) cannot trap it, so the script starts with the default.
  TMPDIR=$tmp python3 -c 'import os, signal, sys
signal.signal(signal.SIGINT, signal.SIG_DFL)
os.execvp("bash", ["bash", sys.argv[1]])' "$work/case.sh" > "$work/o" 2>&1 &
  pid=$!
  for _ in $(seq 100); do grep -q ready "$work/o" && break; sleep 0.1; done
  grep -q ready "$work/o" || fail "$sig: the script never got ready"
  kill -"$sig" "$pid"
  set +e; wait "$pid"; status=$?; set -e
  [ "$status" = "$want" ] || fail "$sig: status $status, wanted $want"
  [ -z "$(listing)" ] || fail "$sig: left $(listing)"
done

# E2E_KEEP=1 keeps the folder and prints its path
script 'true'
E2E_KEEP=1 run
[ "$status" = 0 ] || fail "keep: status $status"
kept=$(sed -n 's/^e2e: kept output folder //p' "$work/o")
[ -n "$kept" ] && [ -f "$kept/f" ] || fail "keep: path not printed or folder gone ($kept)"
rm -rf "$kept"
[ -z "$(listing)" ] || fail "keep: left $(listing) beyond the kept folder"

# a folder the caller names is never removed: by argument and by E2E_OUT
mkdir "$work/mine"
script 'exit 0'
run "$work/mine"
[ -f "$work/mine/f" ] || fail "argument: the caller's folder was removed"
rm -f "$work/mine/f"
E2E_OUT=$work/mine run
[ -f "$work/mine/f" ] || fail "E2E_OUT: the caller's folder was removed"
[ -z "$(listing)" ] || fail "explicit folder: made a temporary one, left $(listing)"

# an empty E2E_OUT is none: the script makes its own folder and removes it
E2E_OUT='' run
[ -z "$(listing)" ] || fail "empty E2E_OUT: left $(listing)"

echo "e2e-cleanup: all checks passed"
