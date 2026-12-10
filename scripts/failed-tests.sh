# shellcheck shell=bash
# SPDX-License-Identifier: Apache-2.0
# Sourced by scripts/mutants.sh and scripts/e2e.sh: which tests a cargo test
# run reports as failed.
#
# failed_tests reads the run's stdout and prints one name per line, from the
# summary libtest prints last: `failures:`, the indented names, a blank line,
# `test result: FAILED`. The "test NAME ... FAILED" lines are not read: a
# process a test started writes to stderr whenever it likes, and so can land
# between the name and the verdict (Mesh-LLM/capsules-plugin#477). Give this
# stdout only, with stderr captured apart. A `failures:` block in a test's own
# output is not followed by the result line, so it is not taken.
failed_tests() {
  awk '
    $0 == "failures:" { listed = ""; state = 1; next }
    state == 1 && /^    [^ ]+$/ { listed = listed substr($0, 5) "\n"; next }
    state == 1 && $0 == "" && listed != "" { state = 2; next }
    state == 2 && /^test result: FAILED\./ { summary = listed }
    { state = 0 }
    END { printf "%s", summary }
  '
}

# each_failed LISTED PATTERN... succeeds only if every PATTERN (an extended
# regex for a test name, with or without its module path) matches a name in
# LISTED, as failed_tests prints them. It prints the first that matches none.
each_failed() {
  local listed=$1 pattern
  shift
  for pattern; do
    grep -qxE "(.*::)?${pattern}" <<<"$listed" || { echo "$pattern"; return 1; }
  done
}
