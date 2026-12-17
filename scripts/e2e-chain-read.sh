#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# How scripts/e2e-two-node.sh reads a node's chain (Mesh-LLM/capsules-plugin#639).
# Sourced; the caller sets `plugin` (the capsules binary), `out` (the run's
# folder) and plugin_data NODE (a node's data directory).
#
# Every `capsules chain-lines` call rebuilds the node's whole chain, and the
# chain keeps growing while the run goes (checkpoints, service-history
# periods), so a read costs more the longer the run has been going. Each read
# appends one line to $out/chain-reads.tsv, NODE, lines read, seconds, exit
# status, CPU seconds (user + system) of the read process, so a run's log shows
# what grows and whether a slow read computes (CPU close to the seconds) or
# waits (CPU far below them: the machine is busy with something else).

# children_cpu FILE: sets CHILD_CPU to the user + system CPU seconds of the
# child processes this shell has waited for so far (bash `times`, second
# line). It runs `times` in the calling shell, never in a command substitution,
# which would report its own, empty, children; FILE holds the output.
# shellcheck disable=SC2034 # CHILD_CPU is read by chain_read
children_cpu() {
  # A comma-decimal locale makes `times` and awk print and read "0,17".
  local LC_ALL=C
  times > "$1"
  CHILD_CPU=$(awk 'NR == 2 { for (i = 1; i <= 2; i++) { split($i, a, /[ms]/); t += a[1] * 60 + a[2] } printf "%.2f", t }' "$1")
}

# chain_read NODE: NODE's chain, one record per line. Exit 0 with nothing
# printed is an empty chain (capsules chain-lines defines it so); a non-zero
# exit is a failed read, which the caller must not take for zero records.
# shellcheck disable=SC2154 # plugin and out come from the sourcing script
chain_read() {
  local node=$1 started=$SECONDS text rc=0 n=0 cpu0 cpu1 tf
  tf=$(mktemp "$out/times.XXXXXX")
  children_cpu "$tf"; cpu0=$CHILD_CPU
  text=$("$plugin" chain-lines --data-dir "$(plugin_data "$node")") || rc=$?
  children_cpu "$tf"; cpu1=$CHILD_CPU
  rm -f "$tf"
  if [ -n "$text" ]; then n=$(grep -c '' <<<"$text"); printf '%s\n' "$text"; fi
  printf '%s\t%s\t%s\t%s\t%s\n' "$node" "$n" "$((SECONDS - started))" "$rc" \
    "$(LC_ALL=C awk -v a="$cpu0" -v b="$cpu1" 'BEGIN { printf "%.2f", b - a }')" >> "$out/chain-reads.tsv"
  return "$rc"
}

# read_pair NODE: the requester's chain into RCHAIN and NODE's into SCHAIN,
# read at the same time (the two data directories are separate). A failed
# read fails the call with its stderr, never a count of zero.
# shellcheck disable=SC2034,SC2154 # RCHAIN and SCHAIN are read by the sourcing script
read_pair() {
  local dir rs=0 ss=0 pr ps
  dir=$(mktemp -d "$out/read.XXXXXX")
  chain_read requester > "$dir/r" 2> "$dir/r.err" & pr=$!
  chain_read "$1" > "$dir/s" 2> "$dir/s.err" & ps=$!
  wait "$pr" || rs=$?
  wait "$ps" || ss=$?
  if [ "$rs" != 0 ] || [ "$ss" != 0 ]; then
    echo "reading the chains failed (requester: exit $rs, $1: exit $ss)" >&2
    cat "$dir/r.err" "$dir/s.err" >&2
    rm -rf "$dir"
    return 1
  fi
  RCHAIN=$(<"$dir/r")
  SCHAIN=$(<"$dir/s")
  rm -rf "$dir"
}
