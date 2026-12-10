#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# The mutant shards (scripts/mutants.sh and scripts/referee-mutants.sh,
# --shard K/N) together hold every table row exactly once, for every N from
# 1 to one more than the table's rows; every row that names an
# integration test is in shard 1; and a bad K/N or a shard combined with
# named features is refused. A row in no shard would be a mutant CI never
# runs; a row in two would run twice.
# And a mutant is judged by libtest's failure summary (scripts/failed-tests.sh),
# so a child process's stderr cannot split what is matched. Every mutant
# feature only gates code: the scripts pass it to the compiler, not to cargo,
# which would not turn on the features or dependencies it listed.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
fail() { echo "FAIL: $*" >&2; exit 1; }

count_rows() { python3 -c 'import json,sys; print(len(json.load(open(sys.argv[1]))["mutants"]))' "$1"; }

check_script() {
  local script=$1 table=$2 rows n k got want
  rows=$(count_rows "$table")
  [ "$rows" -gt 0 ] || fail "$table lists no mutant"
  want=$(seq 0 $((rows - 1)))
  for n in $(seq 1 $((rows + 1))); do
    got=$(for k in $(seq 1 "$n"); do bash "$root/scripts/$script" --shard "$k/$n" --list | cut -f1; done | sort -n)
    [ "$got" = "$want" ] || fail "$script: the $n shards do not hold each of the $rows rows exactly once"
  done
  for bad in 0/1 2/1 1/0 x 1/ /1 1/2/3; do
    if bash "$root/scripts/$script" --shard "$bad" --list >/dev/null 2>&1; then
      fail "$script accepted --shard $bad"
    fi
  done
  if bash "$root/scripts/$script" --shard 1/2 "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["mutants"][0]["feature"])' "$table")" >/dev/null 2>&1; then
    fail "$script accepted --shard with a named feature"
  fi
}

for table in "$root/gates/mutants.json" "$root/vectors/parity/referee/mutants.json"; do
  while read -r feature; do
    grep -qxF -- "$feature = []" "$root/crates/evidence-plugin/Cargo.toml" \
      || fail "$table: $feature is not declared as '$feature = []' in Cargo.toml"
  done < <(python3 -c 'import json,sys; [print(m["feature"]) for m in json.load(open(sys.argv[1]))["mutants"]]' "$table")
done

check_script mutants.sh "$root/gates/mutants.json"
check_script referee-mutants.sh "$root/vectors/parity/referee/mutants.json"

# Integration-test rows start the plugin on fixed ports: all in shard 1, so
# parallel shards never run two of them at once.
integration=$(python3 -c 'import json,sys; [print(i) for i, m in enumerate(json.load(open(sys.argv[1]))["mutants"]) if m.get("test")]' "$root/gates/mutants.json")
for n in 2 3 5 8; do
  first=$(bash "$root/scripts/mutants.sh" --shard "1/$n" --list | cut -f1)
  for i in $integration; do
    grep -qx "$i" <<<"$first" || fail "integration row $i is not in shard 1 of $n"
  done
  for k in $(seq 2 "$n"); do
    others=$(bash "$root/scripts/mutants.sh" --shard "$k/$n" --list | cut -f1)
    for i in $integration; do
      ! grep -qx "$i" <<<"$others" || fail "integration row $i is in shard $k of $n"
    done
  done
done

# The real scripts/mutants.sh over a stand-in cargo, which plays a failing run:
# $FAKE_STDOUT and $FAKE_STDERR are what it writes, stderr in the middle of a
# "test ... FAILED" line.
fake=$(mktemp -d)
trap 'rm -rf "$fake"' EXIT
cat > "$fake/cargo" <<'EOF'
#!/usr/bin/env bash
# The mutant build: report the stand-in test binary, which is this script.
# With $FAKE_BUILD_FAIL the build reports that binary and then fails.
case " $* " in *" rustc "*)
  printf '{"reason":"compiler-artifact","executable":"%s"}\n' "$0"
  [ -z "${FAKE_BUILD_FAIL:-}" ] || exit 101
  exit 0 ;;
esac
case " $* " in *" --no-run "*) exit 0 ;; esac
echo ran >> "$(dirname "$0")/ran"
printf 'test %s ... ' "$FAKE_NAME"
printf '%s\n' "$FAKE_STDERR" >&2
printf 'FAILED\n%s\n' "$FAKE_STDOUT"
exit 101
EOF
chmod +x "$fake/cargo"
summary() { printf '\nfailures:\n'; printf '    %s\n' "$@"; printf '\ntest result: FAILED. 0 passed; 1 failed\n'; }
# judged WANT_STATUS FEATURE NAME STDERR STDOUT WHY
judged() {
  local got=0
  FAKE_NAME=$3 FAKE_STDERR=$4 FAKE_STDOUT=$5 PATH="$fake:$PATH" \
    bash "$root/scripts/mutants.sh" "$2" >"$fake/log" 2>&1 || got=$?
  [ "$got" = "$1" ] || { cat "$fake/log" >&2; fail "$6: mutants.sh exit $got, want $1"; }
}

name=denies_malformed_body_fail_safe feature=mutant-malformed-body-served
# A row of the binary's own tests.
line_free_feature=mutant-answer-ignores-witness-keys
line_free_name=a_receipt_under_its_witnesss_configured_key_is_counted_witnessed
judged 0 "$feature" "$name" 'Error: early eof' "$(summary "$name")" "a split FAILED line"
judged 0 "$feature" "$name" 'Error: early eof' "$(summary "interop::$name")" "a name with its module path"
judged 1 "$feature" other_test '' "$(summary other_test)" "only an unrelated test failed"
judged 1 "$feature" other_test '' "---- other_test stdout ----
failures:
    $name

$(summary other_test)" "the name only in a test's own output"

# Only the summary counts, not the progress lines.
judged 0 "$line_free_feature" other_test '' "$(summary "$line_free_name")" "the name only in the summary"
judged 1 "$line_free_feature" "$line_free_name" '' "$(summary other_test)" "the name only on a progress line"

# A build that fails is an error, and its binary is never run.
for script in mutants.sh:mutant-answer-ignores-witness-keys referee-mutants.sh:mutant-referee-select-mixes-tiers; do
  rm -f "$fake/ran"
  if FAKE_BUILD_FAIL=1 FAKE_NAME=x FAKE_STDERR='' FAKE_STDOUT='' PATH="$fake:$PATH" \
    bash "$root/scripts/${script%%:*}" "${script#*:}" >"$fake/log" 2>&1; then
    cat "$fake/log" >&2; fail "${script%%:*} passed over a failed build"
  fi
  [ ! -e "$fake/ran" ] && ! grep -q '^caught:' "$fake/log" || fail "${script%%:*} ran the binary of a failed build"
done

# A `line` expectation is found on stderr too.
line_row=$(python3 -c 'import json,sys
m=next(m for m in json.load(open(sys.argv[1]))["mutants"] if "line" in m["must_print"] and not m.get("test"))
print(m["feature"], m["must_print"]["line"])' "$root/gates/mutants.json")
judged 0 "${line_row%% *}" other_test "${line_row#* }" "$(summary other_test)" "an expected line on stderr"

# scripts/e2e.sh wants attacks B and D both to fail, not either.
# shellcheck source=failed-tests.sh
. "$root/scripts/failed-tests.sh"
b=two_node_e2e::attack_b_x d=two_node_e2e::attack_d_y
want=('two_node_e2e::attack_b_[a-z_]*' 'two_node_e2e::attack_d_[a-z_]*')
each_failed "$(summary "$b" "$d" | failed_tests)" "${want[@]}" >/dev/null || fail "attacks B and D both listed"
for one in "$b" "$d"; do
  ! each_failed "$(summary "$one" | failed_tests)" "${want[@]}" >/dev/null || fail "only $one failed, yet both were taken as failed"
done

echo "mutant shards: ok"
