#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# scripts/e2e-chain-read.sh (Mesh-LLM/capsules-plugin#639) against a fake
# `capsules`: read_pair gives each side's chain, counts an empty chain (exit 0,
# no output) as zero records, fails with the reader's stderr when either read
# exits non-zero (never as zero), and chain_read logs every read, retries
# included, to chain-reads.tsv.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fail() { echo "e2e-chain-read.test: FAIL: $*" >&2; exit 1; }
out=$work/out
mkdir -p "$out"
plugin=$work/capsules
# The fake reads the node's name from the data directory it is given and
# prints that node's file, or fails when a FAIL-<node> file exists.
cat > "$plugin" <<'FAKE'
#!/usr/bin/env bash
[ "$1" = chain-lines ] && [ "$2" = --data-dir ] || exit 64
node=$(basename "$3")
if [ -f "$FAKE_DIR/FAIL-$node" ]; then echo "boom: $node" >&2; exit 3; fi
[ -f "$FAKE_DIR/BURN" ] && awk 'BEGIN { for (i = 0; i < 40000000; i++) x += i }'
[ -f "$FAKE_DIR/$node" ] && cat "$FAKE_DIR/$node"
exit 0
FAKE
chmod +x "$plugin"
export FAKE_DIR=$work/fake
mkdir -p "$FAKE_DIR"
plugin_data() { echo "$work/data/$1"; }
mkdir -p "$work/data/requester" "$work/data/provider"
# shellcheck source=scripts/e2e-chain-read.sh
# shellcheck disable=SC1091
. "$root/scripts/e2e-chain-read.sh"

count() { if [ -z "$1" ]; then echo 0; else grep -c '' <<<"$1"; fi; }

printf '{"a":1}\n{"a":2}\n' > "$FAKE_DIR/requester"
printf '{"b":1}\n' > "$FAKE_DIR/provider"
read_pair provider
[ "$(count "$RCHAIN")" = 2 ] || fail "requester chain: $RCHAIN"
[ "$(count "$SCHAIN")" = 1 ] || fail "provider chain: $SCHAIN"

: > "$FAKE_DIR/provider"
read_pair provider
[ "$(count "$SCHAIN")" = 0 ] || fail "an empty chain read as: $SCHAIN"
rm "$FAKE_DIR/provider"
read_pair provider
[ "$(count "$SCHAIN")" = 0 ] || fail "no chain read as: $SCHAIN"

touch "$FAKE_DIR/FAIL-provider"
if msg=$(read_pair provider 2>&1); then fail "a failed provider read passed"; fi
grep -q 'boom: provider' <<<"$msg" || fail "the reader's stderr was lost: $msg"
rm "$FAKE_DIR/FAIL-provider"
touch "$FAKE_DIR/FAIL-requester"
if read_pair provider >/dev/null 2>&1; then fail "a failed requester read passed"; fi
rm "$FAKE_DIR/FAIL-requester"
for d in "$out"/read.*; do [ -e "$d" ] && fail "a read left its folder behind"; done

# Every read is logged: node, records, seconds, exit status, CPU seconds; a retry logs again.
# A read that burns CPU shows it in the last column.
before=$(wc -l < "$out/chain-reads.tsv")
chain_read requester >/dev/null
chain_read requester >/dev/null
[ "$(( $(wc -l < "$out/chain-reads.tsv") - before ))" = 2 ] || fail "reads not logged each time"
tail -n 1 "$out/chain-reads.tsv" | grep -Eq $'^requester\t2\t[0-9]+\t0\t[0-9]+\.[0-9]{2}$' || fail "log line: $(tail -n 1 "$out/chain-reads.tsv")"
grep -Eq $'^provider\t[0-9]+\t[0-9]+\t3\t[0-9]+\.[0-9]{2}$' "$out/chain-reads.tsv" || fail "a failed read is not logged with its status"
# The CPU column is the read process's own CPU time: a read that burns CPU shows
# it, one that only waits shows about none.
chain_read requester >/dev/null
[ "$(tail -n 1 "$out/chain-reads.tsv" | cut -f5 | awk '{ print ($1 < 0.10) }')" = 1 ] || fail "an idle read shows CPU: $(tail -n 1 "$out/chain-reads.tsv")"
touch "$FAKE_DIR/BURN"
chain_read requester >/dev/null
[ "$(tail -n 1 "$out/chain-reads.tsv" | cut -f5 | awk '{ print ($1 >= 0.10) }')" = 1 ] || fail "a busy read shows no CPU: $(tail -n 1 "$out/chain-reads.tsv")"
# A comma-decimal locale must not break the column (it printed "0,17").
LC_ALL=de_DE.UTF-8 chain_read requester >/dev/null
tail -n 1 "$out/chain-reads.tsv" | grep -Eq $'\t[0-9]+\.[0-9]{2}$' || fail "CPU column under a comma locale: $(tail -n 1 "$out/chain-reads.tsv")"
[ "$(tail -n 1 "$out/chain-reads.tsv" | cut -f5 | awk '{ print ($1 >= 0.10) }')" = 1 ] || fail "a busy read under a comma locale shows no CPU: $(tail -n 1 "$out/chain-reads.tsv")"
rm "$FAKE_DIR/BURN"
echo "e2e-chain-read.test: ok"
