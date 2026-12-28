#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# The node's EvidenceBook settlement report (Mesh-LLM/capsules-plugin#96,
# button 2): run by the node's owner on the node's machine, by hand or on a
# schedule, while the node runs. The Exchanges tab's "EvidenceBook report
# (sealed and checked)" hands over the page this leaves; the node never
# builds one itself.
#
#   1. Read the node's chain with `capsules chain-lines` (no lock; the node's
#      shelf is never written).
#   2. Publish each record not yet in the reporting book into it: a capsulectl
#      `jsonl` book under the node's own key, one `capsule-seal-request/v1` per
#      record, its payload the record unchanged (the path evidencebook's
#      judge/tests/fresh_env_deals.sh runs, so the inference-deals evaluator reads it
#      as a Mesh node seals it).
#   3. Run evidencebook's judge/report.sh over the inference-deals pack with
#      --seal: the Result and the page's digest are sealed in that book, and
#      report.sh hands over a page only when `book report check` says match.
#   4. Keep the page as <report dir>/settlement.html, with settlement.json
#      naming when it was sealed and the day it reports on, and
#      settlement-bundle.json, the evidence the page embeds.
#
# With --with-receipts, step 3 also hands report.sh each deal's receipt, so the
# page can open it from the deal's line (Mesh-LLM/capsules-plugin#336): the
# node's own `capsules deal-receipts` gives, for each deal whose exchange is on
# the chain read in step 1 (a deal not ready yet fails the run), the receipt bundle only when the node's
# `share_settlement_receipts` allows it, and `held` otherwise. The node
# decides; this script reads no setting, and `capsules deal-receipts` reads it from
# CAPSULES_SHARE_SETTLEMENT_RECEIPTS in this script's environment, not from config.toml
# (without it every receipt is held). The capsulectl folder needs capsulectl-deal too. Receipts carry the deal records'
# contents, the seller's billed token counts and the amount the payer was billed, so the option is off by default, and without it the report is built
# exactly as before.
#
# Usage:
#   scripts/settlement-report.sh --report-dir DIR --capsulectl PATH --skills DIR \
#       [--capsules PATH] [--data-dir DIR] [--date YYYY-MM-DD] [--period-policy FILE] [--now TIME]
#       [--wording FILE --wording-digest SHA256] [--with-receipts]
#       [--accept-refused-receipt EXCHANGE_CAPSULE_ID]...
#
#   --report-dir   the reporting book's directory; the node's "Settlement report folder"
#                  setting (Configuration > Plugins > Capsules > Reports, or CAPSULES_SETTLEMENT_REPORT_DIR)
#   --capsulectl   a capsulectl that loads capsulectl-book v0.1.0-rc31 or later; recorded in
#                  book.json, where the node finds it (CAPSULES_CAPSULECTL overrides it)
#   --skills       an evidencebook checkout (judge/report.sh, packs/inference-deals)
#   --capsules     the plugin binary (default: capsules on PATH)
#   --data-dir     the node's data directory (default: CAPSULES_DATA_DIR)
#   --date         the day the report covers up to (default: yesterday, UTC)
#   --period-policy the node's own period_policy, when it is not the pack's default
#   --now          report.sh's clock (default: the wall clock); for tests
#   --wording, --wording-digest
#                  the 9b wording pack and its sha256, given together. Default: the
#                  pack evidencebook last changed in 99013f904 (#3134), at
#                  <skills>/compiler/wording/inference-deals-settlement-en.json, pinned by
#                  the digest below. The pack's digest is checked before the run
#                  touches the book, so a checkout whose pack differs is refused.
#   --with-receipts hand report.sh the deal receipts (needs a capsulectl whose
#                  `book report build --receipts` takes `not_closed` (evidencebook#786) and an
#                  evidencebook whose judge/report.sh takes --receipts FILE, a JSON list of
#                  {"exchange_capsule_id", "receipt" | "held": true | "not_closed": true}).
#                  With a capsulectl and an evidencebook that also take "no_deal" and "refused" lines
#                  (evidencebook#2481), and a `capsules` with `deal-receipts --unsealed`, the page says
#                  which exchanges have no deal and why, and a deal the node refuses a receipt for fails
#                  the run, naming it; otherwise the report is built as before.
#   --accept-refused-receipt
#                  with --with-receipts: let the deal of this refused exchange through (its line
#                  then reads "Receipt not carried with this page"); repeatable
set -euo pipefail

# The 9b wording pack (action-state-group/evidencebook compiler/wording, as 99013f904 (#3134) left it)
# the sealed report renders in (Mesh-LLM/capsules-plugin#96, button 2).
# PACK_COMMIT is the evidencebook commit the pinned bytes are taken from: CI
# fetches that one file from it (scripts/use-pinned-pack.sh), and
# scripts/check-settlement-pin.sh says when main has reworded it.
PACK_REL=compiler/wording/inference-deals-settlement-en.json
PACK_COMMIT=99013f904d9e9676ad0a5ccdabc954c4ee065f46
PACK_DIGEST=3d6ee326ace0dab9f7d66fa25b30edd4cbfe71fea557291002d134300b16f662

usage() { sed -n '/^# Usage:/,/^set -euo/p' "$0" | sed '$d; s/^# \{0,1\}//' >&2; exit 2; }
fail() { echo "settlement-report: $*" >&2; exit 1; }

REPORT_DIR=${CAPSULES_SETTLEMENT_REPORT_DIR:-}
CAPSULECTL=${CAPSULES_CAPSULECTL:-}
SKILLS="" CAPSULES=capsules DATA_DIR=${CAPSULES_DATA_DIR:-} DATE="" WORDING="" WORDING_DIGEST="" PERIOD_POLICY="" NOW="" WITH_RECEIPTS=0 ACCEPT_REFUSED=()
while [ "$#" -gt 0 ]; do
  case "$1" in
    --report-dir) REPORT_DIR=$2; shift 2 ;;
    --capsulectl) CAPSULECTL=$2; shift 2 ;;
    --skills) SKILLS=$2; shift 2 ;;
    --capsules) CAPSULES=$2; shift 2 ;;
    --data-dir) DATA_DIR=$2; shift 2 ;;
    --date) DATE=$2; shift 2 ;;
    --wording) WORDING=$2; shift 2 ;;
    --wording-digest) WORDING_DIGEST=$2; shift 2 ;;
    --period-policy) PERIOD_POLICY=$2; shift 2 ;;
    --now) NOW=$2; shift 2 ;;
    --with-receipts) WITH_RECEIPTS=1; shift ;;
    --accept-refused-receipt) ACCEPT_REFUSED+=("$2"); shift 2 ;;
    *) usage ;;
  esac
done
[ -n "$REPORT_DIR" ] && [ -n "$CAPSULECTL" ] && [ -n "$SKILLS" ] || usage
if { [ -n "$WORDING" ] && [ -z "$WORDING_DIGEST" ]; } || { [ -z "$WORDING" ] && [ -n "$WORDING_DIGEST" ]; }; then
  fail "--wording and --wording-digest go together"
fi
if [ "${#ACCEPT_REFUSED[@]}" -gt 0 ] && [ "$WITH_RECEIPTS" != 1 ]; then
  fail "--accept-refused-receipt goes with --with-receipts"
fi
if [ -z "$WORDING" ]; then
  WORDING="$SKILLS/$PACK_REL" WORDING_DIGEST=$PACK_DIGEST
fi
[ -x "$CAPSULECTL" ] || fail "no capsulectl at $CAPSULECTL"
# v0.1.27 is the first capsulectl that checks a file from a log in the newer leaf
# format: an earlier one reads it as changed, so the run stops here, naming the
# version needed, before the long publish (capsules-plugin#771, #840). A build
# that names no release passes.
release=$("$CAPSULECTL" --version 2>/dev/null </dev/null | awk 'NR==1 {print $2}') || release=
if [[ $release =~ ^v([0-9]+)\.([0-9]+)\.([0-9]+) ]] &&
  ((BASH_REMATCH[1] == 0 && (BASH_REMATCH[2] < 1 || (BASH_REMATCH[2] == 1 && BASH_REMATCH[3] < 27)))); then
  fail "this capsulectl is $release, which cannot check reports from a newer log: update it to v0.1.27 or later"
fi
# What report.sh needs, checked now: it runs only after the long publish (#840).
command -v jq >/dev/null || fail "jq is not installed: report.sh needs it"
for module in yaml rfc8785; do
  python3 -c "import $module" 2>/dev/null ||
    fail "the Python module $module is missing for $(command -v python3): install PyYAML and rfc8785 (a virtual environment put first on PATH will do)"
done
[ -f "$SKILLS/judge/report.sh" ] || fail "$SKILLS is not an evidencebook checkout (no judge/report.sh)"
SPEC="$SKILLS/packs/inference-deals/compiled/compiled.json"
[ -f "$SPEC" ] || fail "$SKILLS has no inference-deals pack ($SPEC)"
[ -f "$WORDING" ] || fail "no wording pack at $WORDING (the pack is evidencebook's $PACK_REL, last changed in 99013f904 (#3134); check out evidencebook at that commit or later with the pack, or pass --wording FILE --wording-digest SHA256 for another pack)"
ACTUAL=$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$WORDING")
[ "$ACTUAL" = "$WORDING_DIGEST" ] || fail "the wording pack $WORDING has sha256 $ACTUAL, not the expected $WORDING_DIGEST (this script pins the pack last changed in evidencebook 99013f904 (#3134), sha256 $PACK_DIGEST: check out that pack, or pass --wording FILE --wording-digest SHA256 for another)"
DATE=${DATE:-$(python3 -c 'import datetime; print((datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1)).date())')}

[ -n "$DATA_DIR" ] || fail "set --data-dir (or CAPSULES_DATA_DIR) to the node's data directory"
KEY="$DATA_DIR/keys/node-key.pem"
[ -r "$KEY" ] || fail "the node's key is not readable at $KEY"

# Everything the run writes is the owner's alone: the node uses nothing in the
# folder that another user can write (settlement_report.rs).
umask 077
mkdir -p "$REPORT_DIR"
chmod 700 "$REPORT_DIR"
REPORT_DIR=$(cd "$REPORT_DIR" && pwd)
# One run at a time: two runs would publish the same records twice
# (capsulectl publish does not refuse a repeat). mkdir is atomic everywhere.
LOCK="$REPORT_DIR/.lock"
mkdir "$LOCK" 2>/dev/null || fail "another run holds $LOCK (remove it if no run is going)"
WORK=""
SEED="$REPORT_DIR/node.seed"
trap 'rm -rf "$LOCK" "$SEED" ${WORK:+"$WORK"}' EXIT
WORK=$(mktemp -d "$REPORT_DIR/run.XXXXXX")

# capsulectl keeps its profiles under XDG_CONFIG_HOME, and finds capsulectl-book
# under CAPSULECTL_PLUGIN_ROOTS. The node's route runs `book report check` with
# the same two, read from book.json, so both open the same book the same way.
export XDG_CONFIG_HOME="$REPORT_DIR/config"
export CAPSULECTL_PLUGIN_ROOTS=${CAPSULECTL_PLUGIN_ROOTS:-$(cd "$(dirname "$CAPSULECTL")" && pwd)}
PROFILE=settlement
BOOK="$REPORT_DIR/book.json"
# The book's signing seed, the node's own key, as the profile names it. It
# exists only while a run publishes and seals (0600, in this 0700 directory):
# the trap above removes it, and capsulectl-book's `book report check`, which
# the node runs at hand-over, opens the book read-only without it
# (action-state-group/evidencebook#349, capsulectl-book v0.1.0-rc31).

# book.json's fields, read and written in one place.
book() { python3 "$WORK/book.py" "$BOOK" "$@"; }
cat >"$WORK/book.py" <<'EOF'
import json, os, sys
path, op, args = sys.argv[1], sys.argv[2], sys.argv[3:]
book = json.load(open(path)) if os.path.exists(path) else {}
if op == "get":
    value = book.get(args[0])
    print("" if value is None else (json.dumps(value) if isinstance(value, dict) else value))
    sys.exit(0)
# set KEY=JSON or KEY:=TEXT (stored as a string) ...: the file is replaced
# whole, so a run killed mid-write leaves the old one.
for pair in args:
    key, value = pair.split("=", 1)
    if key.endswith(":"):
        book[key[:-1]] = value
    else:
        book[key] = json.loads(value)
tmp = path + ".tmp"
with open(tmp, "w") as f:
    json.dump(book, f, sort_keys=True)
os.replace(tmp, path)
EOF

# The node's key as the 32-byte seed capsulectl reads, first in the run's own
# directory: it replaces the book's seed only once it is the book's key.
python3 - "$KEY" "$WORK/node.seed" <<'EOF'
import base64, os, sys
body = "".join(l for l in open(sys.argv[1]).read().splitlines() if l and not l.startswith("-----"))
der = base64.b64decode(body)
if len(der) != 48:
    sys.exit("settlement-report: the node's key is not an Ed25519 PKCS#8 key")
fd = os.open(sys.argv[2], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, "w") as f:
    f.write(der[16:].hex())
EOF
NODE_PUB=$("$CAPSULECTL" key show-public "$WORK/node.seed" | python3 -c 'import json,sys; print(json.load(sys.stdin)["public_key"])') \
  || fail "capsulectl key show-public failed"
BOOK_KEY=$(book get node_key)
if [ -n "$BOOK_KEY" ] && [ "$BOOK_KEY" != "$NODE_PUB" ]; then
  fail "this reporting book is under key ${BOOK_KEY:0:12}, not this node's (${NODE_PUB:0:12}); use a new --report-dir"
fi
mv "$WORK/node.seed" "$SEED"

if [ -z "$BOOK_KEY" ]; then
  # First run. book.json names the key first, so a run cut short here resumes:
  # an existing profile is kept and `store init` is idempotent.
  book set node_key:="$NODE_PUB" published_lines=0 last_capsule_id=null book_sequence=0 pending=null
fi
# The node's route checks the page with this same capsulectl, found here: the
# console never names a program the plugin runs.
CAPSULECTL_ABS="$(cd "$(dirname "$CAPSULECTL")" && pwd)/$(basename "$CAPSULECTL")"
book set plugin_roots:="$CAPSULECTL_PLUGIN_ROOTS" capsulectl:="$CAPSULECTL_ABS"
if ! "$CAPSULECTL" profile list | python3 -c 'import json,sys; sys.exit(sys.argv[1] not in json.load(sys.stdin)["profiles"])' "$PROFILE"; then
  "$CAPSULECTL" profile create --name "$PROFILE" --type jsonl --jsonl-path "$REPORT_DIR/book" \
    --namespace settlement --log-id "settlement-$NODE_PUB" --log book --operator "$NODE_PUB" \
    --signing-key-file "$SEED" --trusted-key "$NODE_PUB" \
    --checkpoint-signing-key-file "$SEED" --checkpoint-trusted-key "$NODE_PUB" >/dev/null \
    || fail "capsulectl profile create failed"
fi
"$CAPSULECTL" store init --profile "$PROFILE" >/dev/null || fail "capsulectl store init failed"

# A run killed between a publish and its watermark: find out from the book
# whether that record was published, by its ActionID, before going on.
PENDING=$(book get pending)
if [ -n "$PENDING" ]; then
  python3 - "$CAPSULECTL" "$PROFILE" "$(book get book_sequence)" "$PENDING" "$WORK/resolved" <<'EOF' || fail "could not tell whether the last record was published"
import json, subprocess, sys
ctl, profile, after, pending, out = sys.argv[1], sys.argv[2], int(sys.argv[3]), json.loads(sys.argv[4]), sys.argv[5]
want = "urn:mesh-record:" + pending["capsule_id"]
found = None
while found is None:
    page = json.loads(subprocess.run([ctl, "cll", "list", "--profile", profile, "--after", str(after), "--limit", "1000"],
                                     check=True, capture_output=True, text=True).stdout)
    # next_after is a cursor, not has_more (capsule-cli's skills/capsulectl/references/capsule-cli.md):
    # stop on an empty page and refuse a cursor that does not advance.
    if not page["entries"]:
        break
    for entry in page["entries"]:
        if entry.get("record_type") != "own_capsule":
            continue
        got = json.loads(subprocess.run([ctl, "get", "--profile", profile, "--capsule-id", entry["capsule_id"]],
                                        check=True, capture_output=True, text=True).stdout)
        if got.get("capsule", {}).get("action_id") == want:
            found = entry["sequence"]
            break
    if found is None:
        last = max(e["sequence"] for e in page["entries"])
        if last <= after:
            sys.exit("settlement-report: capsulectl cll list did not advance its cursor")
        after = last
with open(out, "w") as f:
    f.write("" if found is None else str(found))
EOF
  if [ -s "$WORK/resolved" ]; then
    book set published_lines="$(( $(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["line"])' "$PENDING") + 1 ))" \
      last_capsule_id="$(python3 -c 'import json,sys; print(json.dumps(json.loads(sys.argv[1])["capsule_id"]))' "$PENDING")" \
      book_sequence="$(cat "$WORK/resolved")" pending=null
  else
    book set pending=null
  fi
fi

# Publish the chain's new records, in order, from the watermark on.
"$CAPSULES" chain-lines --data-dir "$DATA_DIR" >"$WORK/chain.jsonl" || fail "capsules chain-lines could not read the node's chain"
python3 - "$WORK/chain.jsonl" "$BOOK" "$WORK/requests" "$NODE_PUB" <<'EOF' || exit 1
import json, os, sys
lines = [l for l in open(sys.argv[1], encoding="utf-8").read().splitlines() if l]
book = json.load(open(sys.argv[2]))
done, last = book["published_lines"], book["last_capsule_id"]


def publishable(record):
    # A padding record has a capsule_id and no timestamp: it counts as a line of
    # the chain, never as a capsule to report on.
    return isinstance(record.get("capsule_id"), str) and isinstance(record.get("timestamp"), str)


if len(lines) < done:
    sys.exit(f"settlement-report: the chain has {len(lines)} records but {done} are published; the node started a new history, so use a new --report-dir")
prior = [r["capsule_id"] for r in map(json.loads, lines[:done]) if publishable(r)]
if last is not None and (not prior or prior[-1] != last):
    sys.exit("settlement-report: the chain's record at the watermark is not the one published; use a new --report-dir")
os.makedirs(sys.argv[3])
for i, line in enumerate(lines[done:], start=done):
    capsule = json.loads(line)
    if not publishable(capsule):
        continue
    request = {"spec_version": "capsule-seal-request/v1",
               "capsule": {"ActionID": f"urn:mesh-record:{capsule['capsule_id']}", "ActionType": "fyi",
                           "Operator": sys.argv[4], "Developer": "capsules-plugin/settlement-report",
                           "Timestamp": capsule["timestamp"]},
               "payload": capsule}
    with open(os.path.join(sys.argv[3], f"{i:09d}.json"), "w") as f:
        json.dump(request, f, sort_keys=True)
with open(sys.argv[3] + ".total", "w") as f:
    f.write(str(len(lines)))
EOF
for request in "$WORK/requests"/*.json; do
  [ -e "$request" ] || break
  line=$((10#$(basename "$request" .json)))
  id=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["payload"]["capsule_id"])' "$request")
  # The watermark moves one record at a time, around a pending marker, so a
  # run cut short resumes after the last record it published, never twice.
  book set pending="{\"line\": $line, \"capsule_id\": \"$id\"}"
  sequence=$("$CAPSULECTL" publish --profile "$PROFILE" --request "$request" \
    | python3 -c 'import json,sys; print(json.loads(sys.stdin.read().strip().splitlines()[-1])["sequence"])') \
    || fail "capsulectl publish refused record $line; the next run checks whether it landed"
  book set published_lines=$((line + 1)) last_capsule_id:="$id" book_sequence="$sequence" pending=null
done
# Padding records after the last capsule move the watermark too.
book set published_lines="$(cat "$WORK/requests.total")"

# The report, sealed and checked by report.sh; it leaves no page unless
# `book report check` said match.
extra=()
extra+=(--wording "$WORDING" --wording-digest "$WORDING_DIGEST")
[ -z "$PERIOD_POLICY" ] || extra+=(--period-policy "$PERIOD_POLICY")
[ -z "$NOW" ] || extra+=(--now "$NOW")
if [ "$WITH_RECEIPTS" = 1 ]; then
  # One line per deal on the chain read above: the bundle if the node allows it,
  # else `held`; a deal on or before --date with no report is `not_closed`; a deal
  # the node gives no receipt for is `refused`; an exchange with no deal is
  # `no_deal`. A deal on or before --date whose report no checkpoint covers yet
  # fails the run, naming it: the page would otherwise say "Receipt not carried
  # with this page", the viewer's line for a page built wrong. Run again later.
  # A capsulectl, evidencebook or `capsules` from before no_deal and refused
  # lines (evidencebook#2481) does not take them: ask for them only when all do.
  unsealed=()
  build_help=$("$CAPSULECTL" book report build --help 2>&1) || build_help=""
  receipts_help=$("$CAPSULES" deal-receipts --help 2>&1) || receipts_help=""
  if grep -q no_deal <<<"$build_help" && grep -q -e '--unsealed' <<<"$receipts_help" \
      && grep -q no_deal "$SKILLS/compiler/evaluators/inference_deals.py" 2>/dev/null; then
    unsealed=(--unsealed)
  fi
  "$CAPSULES" deal-receipts --data-dir "$DATA_DIR" --chain "$WORK/chain.jsonl" --through "$DATE" ${unsealed[@]+"${unsealed[@]}"} >"$WORK/receipts.jsonl" \
    || fail "capsules deal-receipts failed (its message is above); no page was built"
  python3 -c 'import json,sys; json.dump([json.loads(l) for l in open(sys.argv[1], encoding="utf-8") if l.strip()], open(sys.argv[2], "w"), sort_keys=True)' \
    "$WORK/receipts.jsonl" "$WORK/receipts.json"
  # With readers that take the new lines the file is passed even when empty: every
  # deal on the page must then have a state, or be one the records show no
  # exchange of. Older ones get no file, as before.
  if [ "${#unsealed[@]}" -gt 0 ] || [ -s "$WORK/receipts.jsonl" ]; then
    extra+=(--receipts "$WORK/receipts.json")
  fi
  for id in ${ACCEPT_REFUSED[@]+"${ACCEPT_REFUSED[@]}"}; do
    extra+=(--accept-refused-receipt "$id")
  done
fi
bash "$SKILLS/judge/report.sh" --spec "$SPEC" --profile "$PROFILE" --date "$DATE" \
  --out "$WORK/settlement.html" --capsulectl "$CAPSULECTL" --work "$WORK/report" --seal ${extra[@]+"${extra[@]}"} \
  >"$WORK/report.out" || { cat "$WORK/report.out"; fail "report.sh did not hand over a checked page (its output above says why)"; }
cat "$WORK/report.out"
# A receipt the page builder could not pair with a deal is dropped without an
# error, and its deal then says "Receipt not carried with this page". A receipt
# for a deal outside the report window is ignored on purpose, so this only
# says so; the run does not fail (#96).
if [ "$WITH_RECEIPTS" = 1 ]; then
  ignored=$(python3 -c '
import json, sys
text = open(sys.argv[1], encoding="utf-8", errors="replace").read()
n = 0
dec = json.JSONDecoder()
i = 0
while (i := text.find("{", i)) != -1:
    try:
        doc, end = dec.raw_decode(text, i)
    except ValueError:
        i += 1
        continue
    n = max(n, len(doc.get("ignored_receipts", [])) if isinstance(doc, dict) else 0)
    i = end
print(n)' "$WORK/report.out") || ignored=0
  [ "$ignored" = 0 ] || echo "settlement-report: $ignored receipts were not paired with a deal on the page (report.out above lists their ids); a deal of the page may say \"Receipt not carried\"" >&2
fi
"$CAPSULECTL" book report check --profile "$PROFILE" --page "$WORK/settlement.html" >"$WORK/check.json" \
  || fail "book report check did not pass on the new page"
python3 - "$WORK/check.json" "$DATE" "$WORK/settlement.json" <<'EOF'
import datetime, json, sys
check = json.load(open(sys.argv[1]))
meta = {"date": sys.argv[2],
        "sealed_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "check": check}
json.dump(meta, open(sys.argv[3], "w"), sort_keys=True)
EOF
# The page's bundle, kept beside it: `verify --bundle` on it names a record that
# fails, and the node's refusal gives that command (capsules-plugin#811).
bundle=$(sed -n 's/^sealed and checked: report check says match, embedded evidence VALID; bundle //p' "$WORK/report.out" | tail -n 1)
rm -f "$REPORT_DIR/settlement-bundle.json"
if [ -f "$bundle" ]; then
  mv "$bundle" "$REPORT_DIR/settlement-bundle.json"
else
  echo "settlement-report: report.sh named no bundle, so none is kept beside the page" >&2
fi
# The note first, then the page. The route takes the note's fields only when
# its page digest is the one it just checked, so a page and an older note are
# never shown together.
mv "$WORK/settlement.json" "$REPORT_DIR/settlement.json"
mv "$WORK/settlement.html" "$REPORT_DIR/settlement.html"
echo "settlement-report: sealed and checked, $REPORT_DIR/settlement.html (report up to $DATE)"
