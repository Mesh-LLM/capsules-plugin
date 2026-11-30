# shellcheck shell=bash
# SPDX-License-Identifier: Apache-2.0
# Sourced by scripts/e2e.sh: the output folder and who removes it.
#
# e2e_out_dir EXPLICIT sets `out`. A folder named by the caller (EXPLICIT, else
# $E2E_OUT) is the caller's and is never removed. With neither, this makes a
# temporary folder of its own and removes it on every exit (success, failure,
# Ctrl-C, SIGTERM), after whatever the exiting script printed; E2E_KEEP=1 keeps
# it and prints its path instead. Only the folder made here is ever removed.
e2e_owned_dir=

e2e_out_cleanup() {
  local status=$?
  if [ -n "$e2e_owned_dir" ]; then
    if [ "${E2E_KEEP:-}" = 1 ]; then
      echo "e2e: kept output folder $e2e_owned_dir"
    else
      rm -rf "$e2e_owned_dir"
    fi
  fi
  exit "$status"
}

e2e_out_dir() {
  if [ -n "${1:-}" ]; then
    # shellcheck disable=SC2034 # read by scripts/e2e.sh
    out=$1
  elif [ -n "${E2E_OUT:-}" ]; then
    # shellcheck disable=SC2034 # read by scripts/e2e.sh
    out=$E2E_OUT
  else
    # INT and TERM exit, so the EXIT trap runs for them too.
    trap e2e_out_cleanup EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    e2e_owned_dir=$(mktemp -d "${TMPDIR:-/tmp}/capsules-e2e.XXXXXX")
    # Absolute, since scripts/e2e.sh changes directory before it exits.
    e2e_owned_dir=$(cd "$e2e_owned_dir" && pwd)
    # shellcheck disable=SC2034 # read by scripts/e2e.sh
    out=$e2e_owned_dir
  fi
}
