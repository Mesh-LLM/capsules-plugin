#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# scripts/settlement-report.sh --with-receipts (Mesh-LLM/capsules-plugin#336),
# against stand-ins for capsulectl, `capsules` and evidencebook's
# report.sh, so it needs none of them installed:
#
#   scripts/settlement-report-receipts.test.sh
#
# It checks that:
#   - without --with-receipts report.sh is given no --receipts, and
#     `capsules deal-receipts` is never run (the report is built as before);
#   - with it, a carried receipt, a policy-held deal and a not-closed deal reach report.sh in one
#     JSON list, each as `capsules deal-receipts` printed it, keyed by the
#     exchange capsule id, the held one with no bundle;
#   - with it and no deal line, older readers are given no file and newer ones `[]`;
#   - `deal-receipts --unsealed` is passed only when capsulectl, evidencebook and `capsules` take the
#     no_deal and refused lines;
#   - --accept-refused-receipt reaches report.sh each time given, and only with --with-receipts;
#   - a failing `capsules deal-receipts` fails the run and leaves no page;
#   - receipts the page builder ignored are counted in the run log, and the run
#     still succeeds (#96);
#   - a second run with the same --report-dir over a chain that ends in padding
#     records succeeds and publishes nothing again (#471).
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fail() { echo "settlement-report-receipts.test: FAIL: $*" >&2; exit 1; }
command -v openssl >/dev/null || { echo "settlement-report-receipts.test: skipped (no openssl)"; exit 0; }

mkdir -p "$work/data/keys" "$work/bin" "$work/skills/judge" "$work/skills/packs/inference-deals/compiled"
openssl genpkey -algorithm ed25519 -out "$work/data/keys/node-key.pem" 2>/dev/null
echo '{}' >"$work/skills/packs/inference-deals/compiled/compiled.json"
echo '{"entries":{}}' >"$work/pack.json"
digest=$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$work/pack.json")
for i in 1 2 3; do
  printf '{"capsule_id":"%064d","timestamp":"2026-11-01T00:00:0%dZ"}\n' "$i" "$i"
done >"$work/chain.jsonl"

# The script's own checks of what report.sh needs: stand-ins for the Python
# modules, and for jq where there is none, so the test installs nothing.
mkdir -p "$work/py" "$work/py-missing"
touch "$work/py/yaml.py" "$work/py/rfc8785.py"
export PYTHONPATH="$work/py"
command -v jq >/dev/null || { printf '#!/bin/sh\n' >"$work/bin/jq"; chmod +x "$work/bin/jq"; }
export PATH="$PATH:$work/bin"

# capsulectl: just enough for the publish loop and the final check.
cat >"$work/bin/capsulectl" <<'EOF'
#!/usr/bin/env bash
case "$1 $2" in
  "--version ") cat "$(dirname "$0")/../version" 2>/dev/null || true ;;
  "key show-public") echo '{"public_key":"abc123"}' ;;
  "profile list") echo '{"profiles":["settlement"]}' ;;
  "store init") echo '{}' ;;
  "book report")
    if [ "$3 $4" = "build --help" ]; then cat "$(dirname "$0")/../help" 2>/dev/null; else echo '{"page":"match"}'; fi ;;
  "publish --profile") echo "$*" >>"$(dirname "$0")/../publish.calls"; echo "{\"sequence\": $((++n))}" ;;
  *) echo "capsulectl stand-in: unexpected $*" >&2; exit 1 ;;
esac
EOF
# `capsules`: the chain, and deal-receipts as the node prints it.
cat >"$work/bin/capsules" <<EOF
#!/usr/bin/env bash
case "\$1" in
  chain-lines) cat "$work/chain.jsonl" ;;
  deal-receipts)
    if [ "\$2" = --help ]; then cat "$work/capsules.help" 2>/dev/null; exit 0; fi
    case " \$* " in *" --unsealed "*) touch "$work/capsules.unsealed" ;; esac
    echo deal-receipts >>"$work/capsules.calls"
    [ ! -e "$work/deal-receipts.fail" ] || { echo "deal-receipts: the ledger is not readable" >&2; exit 1; }
    # The chain snapshot must be the one the run read, and the report's day is passed.
    case " \$* " in *" --through 2026-11-01 "*) ;; *) echo "deal-receipts: no --through" >&2; exit 8 ;; esac
    cmp -s "\$(printf '%s\n' "\$@" | sed -n '/^--chain\$/{n;p;}')" "$work/chain.jsonl" || exit 7
    cat "$work/deal-receipts.out" ;;
esac
EOF
# report.sh: records what it was given and leaves a page.
cat >"$work/skills/judge/report.sh" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$@" >"$work/report.argv"
out=""; receipts=""
while [ "\$#" -gt 0 ]; do
  case "\$1" in --out) out=\$2; shift 2 ;; --receipts) receipts=\$2; shift 2 ;; *) shift ;; esac
done
[ -z "\$receipts" ] || cp "\$receipts" "$work/report.receipts"
[ ! -e "$work/report.ignored" ] || [ -z "\$receipts" ] || echo '{"ignored_receipts": ["aa", "bb"], "page": "written"}'
echo '<html></html>' >"\$out"
EOF
chmod +x "$work/bin/capsulectl" "$work/bin/capsules" "$work/skills/judge/report.sh"

run() {
  rm -rf "$work/report"
  run_again "$@"
}
# A run in the reporting folder the last one left.
run_again() {
  rm -f "$work/report.argv" "$work/report.receipts" "$work/capsules.unsealed" "$work/capsules.calls" "$work/publish.calls"
  "$here/settlement-report.sh" "$@" --report-dir "$work/report" --capsulectl "$work/bin/capsulectl" \
    --skills "$work/skills" --capsules "$work/bin/capsules" --data-dir "$work/data" \
    --wording "$work/pack.json" --wording-digest "$digest" \
    --date 2026-11-01 --now 2026-11-02T00:00:00Z </dev/null >"$work/run.log" 2>&1
}

held="$(printf '%064d' 1)"
carried="$(printf '%064d' 2)"
open_deal="$(printf '%064d' 3)"
python3 - "$work/deal-receipts.out" "$held" "$carried" "$open_deal" <<'EOF'
import json, sys
with open(sys.argv[1], "w") as f:
    f.write(json.dumps({"exchange_capsule_id": sys.argv[2], "held": True}) + "\n")
    f.write(json.dumps({"exchange_capsule_id": sys.argv[3], "receipt": json.dumps({"bundle": "text"})}) + "\n")
    f.write(json.dumps({"exchange_capsule_id": sys.argv[4], "not_closed": True}) + "\n")
EOF

# 0. What the run needs is checked before anything is written (#840).
refused() { # what the message must say
  if run --with-receipts; then fail "the run went on without: $1"; fi
  grep -q "$1" "$work/run.log" || { cat "$work/run.log"; fail "the refusal does not say: $1"; }
  [ ! -e "$work/report" ] || fail "the refusal ($1) left a report folder"
}
echo 'capsulectl v0.1.26 (commit 0000000)' >"$work/version"
refused "update it to v0.1.27 or later"
echo 'capsulectl v0.1.27 (commit 0000000)' >"$work/version"
run --with-receipts || { cat "$work/run.log"; fail "v0.1.27 itself was refused"; }
rm -rf "$work/report" "$work/version"
for module in yaml rfc8785; do
  echo 'raise ImportError' >"$work/py-missing/$module.py"
  PYTHONPATH="$work/py-missing:$work/py" refused "the Python module $module is missing"
  rm "$work/py-missing/$module.py"
done
mkdir "$work/nojq"
IFS=: read -ra dirs <<<"$PATH"
for dir in "${dirs[@]}"; do
  for tool in "$dir"/*; do
    [ "${tool##*/}" = jq ] || [ ! -x "$tool" ] || ln -s "$tool" "$work/nojq/${tool##*/}" 2>/dev/null || true
  done
done
PATH="$work/nojq" refused "jq is not installed"

# 1. Off by default: nothing is asked of the node and report.sh gets no file.
run || { cat "$work/run.log"; fail "the default run did not seal a page"; }
[ -s "$work/report/settlement.html" ] || fail "no page without --with-receipts"
grep -q -- '--receipts' "$work/report.argv" && fail "report.sh was given --receipts without --with-receipts"
[ ! -e "$work/capsules.calls" ] || fail "deal-receipts ran without --with-receipts"

# 2. Carried and held reach report.sh as printed.
run --with-receipts || { cat "$work/run.log"; fail "the run with receipts did not seal a page"; }
grep -qx -- '--receipts' "$work/report.argv" || fail "report.sh was not given --receipts"
python3 - "$work/report.receipts" "$held" "$carried" "$open_deal" <<'EOF' || fail "the receipts file is not what deal-receipts printed"
import json, sys
got = json.load(open(sys.argv[1]))
want = [{"exchange_capsule_id": sys.argv[2], "held": True},
        {"exchange_capsule_id": sys.argv[3], "receipt": json.dumps({"bundle": "text"})},
        {"exchange_capsule_id": sys.argv[4], "not_closed": True}]
assert got == want, got
assert "receipt" not in got[0], "the held deal carries a bundle"
assert "receipt" not in got[2] and "held" not in got[2], "the open deal is neither"
EOF

# 3. No deal line: no file.
: >"$work/deal-receipts.out"
run --with-receipts || { cat "$work/run.log"; fail "a run with no deals did not seal a page"; }
grep -q -- '--receipts' "$work/report.argv" && fail "report.sh was given a receipts file with no deal"
[ -s "$work/report/settlement.html" ] || fail "no page when no deal has a receipt"

# 4. deal-receipts failing fails the run, with no page.
touch "$work/deal-receipts.fail"
if run --with-receipts; then fail "a failing deal-receipts was accepted"; fi
grep -q "deal-receipts failed" "$work/run.log" || fail "the refusal does not say why"
[ ! -e "$work/report/settlement.html" ] || fail "a failed run left a page"
rm "$work/deal-receipts.fail"

# 5. A second run in the same folder, the chain ending in padding records, which
# carry a capsule_id and no timestamp.
printf '{"capsule_id":"%064d","record_type":"padding"}\n' 4 5 >>"$work/chain.jsonl"
run || { cat "$work/run.log"; fail "the first run over a chain ending in padding did not seal a page"; }
[ "$(wc -l <"$work/publish.calls" | tr -d ' ')" = 3 ] || fail "the first run did not publish the three capsules"
run_again || { cat "$work/run.log"; fail "a second run over a chain ending in padding was refused"; }
[ ! -e "$work/publish.calls" ] || fail "a second run with nothing new published a record again"
# 6. A receipt the page builder could not pair with a deal is named in the run
# log and does not fail the run (one for a deal outside the window is ignored on
# purpose); without any, nothing is said (#96).
touch "$work/report.ignored"
python3 - "$work/deal-receipts.out" "$held" <<'EOF7'
import json, sys
open(sys.argv[1], "w").write(json.dumps({"exchange_capsule_id": sys.argv[2], "held": True}) + "\n")
EOF7
run --with-receipts || { cat "$work/run.log"; fail "a run whose build ignored receipts was refused"; }
grep -q "2 receipts were not paired with a deal" "$work/run.log" || fail "the ignored receipts are not named in the run log"
rm "$work/report.ignored"

# 7. --unsealed (evidencebook#2481): only when every reader takes the lines.
run --with-receipts || { cat "$work/run.log"; fail "a run with older readers did not seal a page"; }
[ ! -e "$work/capsules.unsealed" ] || fail "older readers were given --unsealed"
mkdir -p "$work/skills/compiler/evaluators"
echo '# no_deal' >"$work/skills/compiler/evaluators/inference_deals.py"
echo 'takes "no_deal": true' >"$work/help"
run --with-receipts || { cat "$work/run.log"; fail "a run with an older capsules did not seal a page"; }
[ ! -e "$work/capsules.unsealed" ] || fail "a capsules without --unsealed was given it"
echo 'usage: ... [--unsealed]' >"$work/capsules.help"
run --with-receipts --accept-refused-receipt "$carried" --accept-refused-receipt "$open_deal" \
  || { cat "$work/run.log"; fail "a run with newer readers did not seal a page"; }
[ -e "$work/capsules.unsealed" ] || fail "newer readers were not given --unsealed"
[ "$(grep -A1 -x -- '--accept-refused-receipt' "$work/report.argv" | grep -c -e "^$carried\$" -e "^$open_deal\$")" = 2 ] \
  || fail "report.sh was not given each accepted refusal"
: >"$work/deal-receipts.out"
run --with-receipts || { cat "$work/run.log"; fail "a run with no line did not seal a page"; }
[ "$(cat "$work/report.receipts")" = "[]" ] || fail "newer readers were not given the empty list"
if run --accept-refused-receipt "$carried"; then fail "--accept-refused-receipt without --with-receipts was accepted"; fi
run --with-receipts || { cat "$work/run.log"; fail "the run without ignored receipts did not seal a page"; }
! grep -q "were not paired" "$work/run.log" || fail "a run with no ignored receipt reports one"
echo "settlement-report-receipts.test: ok"
