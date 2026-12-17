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
# status, so a run's log shows what grows.

# chain_read NODE: NODE's chain, one record per line. Exit 0 with nothing
# printed is an empty chain (capsules chain-lines defines it so); a non-zero
# exit is a failed read, which the caller must not take for zero records.
# shellcheck disable=SC2154 # plugin and out come from the sourcing script
chain_read() {
  local node=$1 started=$SECONDS text rc=0 n=0
  text=$("$plugin" chain-lines --data-dir "$(plugin_data "$node")") || rc=$?
  if [ -n "$text" ]; then n=$(grep -c '' <<<"$text"); printf '%s\n' "$text"; fi
  printf '%s\t%s\t%s\t%s\n' "$node" "$n" "$((SECONDS - started))" "$rc" >> "$out/chain-reads.tsv"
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
