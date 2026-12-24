#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Tier 2: two unmodified mesh-llm nodes on this machine, each running the
# plugin. The provider serves the model; the requester serves nothing, joins
# the provider's mesh, and sends it chat completions over the mesh, then every
# other request type the host names (ask_type, OWN_ENGINE_CASES). A third
# node, the corroborator, joins afterwards, is party to no exchange, and asks
# each of the two for its half of one of them. Once all the nodes have
# stopped, the scenario checks (crates/evidence-plugin/src/two_node_e2e.rs)
# run over what each node wrote, and the History pages built from what each
# node's history-page route served are opened offline
# (web-ui/src/features/capsules/lib/history-page.e2e.test.ts).
#
# Usage: scripts/e2e-two-node.sh MESH_LLM_BIN PLUGIN_BIN MODEL_GGUF OUT_DIR
#
# With E2E_OLLAMA_ONLY=1 (and E2E_OLLAMA_MODEL, E2E_OLLAMA_ARCHIVE: the
# openai-endpoint adapter's archive), only the Ollama leg runs: the provider
# serves E2E_OLLAMA_MODEL through that adapter from a real Ollama server
# (E2E_OLLAMA_URL, default http://127.0.0.1:11434/v1), and the requester asks
# it every path its protocol serves, streamed and not (ollama_leg below).
#
# Run from the repository root, on a machine that may load the model, with
# web-ui's dependencies installed (`pnpm install` in web-ui): the History
# pages the nodes served are opened by web-ui's own test runner. The node
# logs go to OUT_DIR/logs with the mesh's invite token removed. The nodes'
# homes (their keys and the plugin's data) stay under OUT_DIR/nodes and are
# never printed.
set -euo pipefail

if [ "$#" -ne 4 ]; then
  echo "usage: $0 MESH_LLM_BIN PLUGIN_BIN MODEL_GGUF OUT_DIR" >&2
  exit 2
fi
mesh_llm=$(realpath "$1")
plugin=$(realpath "$2")
model=$(realpath "$3")
out=$4
repo=$(pwd)

EXCHANGES=${E2E_EXCHANGES:-3}
MODEL_NAME=e2e-model
PROVIDER_API=9401 PROVIDER_CONSOLE=9411
REQUESTER_API=9402 REQUESTER_CONSOLE=9412
CORROBORATOR_API=9403 CORROBORATOR_CONSOLE=9413

mkdir -p "$out/logs" "$out/nodes"
out=$(realpath "$out")
logs=$out/logs
pids=()
cores="" # where core files go, set below
token=

node_home() { echo "$out/nodes/$1"; }
plugin_data() { echo "$(node_home "$1")/.local/share/capsules"; }
# A node's chain and its checkpoints, in the capsules.jsonl and
# checkpoints.jsonl line formats, read from its shelf while it runs.
# shellcheck source=e2e-chain-read.sh
. "$(dirname "$0")/e2e-chain-read.sh"
chain() { chain_read "$1" 2>/dev/null; }
checkpoints() { "$plugin" chain-checkpoints --data-dir "$(plugin_data "$1")" 2>/dev/null; }

# The token lets anyone join the mesh while it runs; it never reaches a log
# anyone reads. Matched by value, wherever it appears.
redact_logs() {
  [ -n "$token" ] || return 0
  TOKEN=$token perl -pi -e 's/\Q$ENV{TOKEN}\E/<invite-token>/g' "$logs"/*.log
}

stop_nodes() {
  for pid in ${pids[@]+"${pids[@]}"}; do kill -TERM "$pid" 2>/dev/null || true; done
  # The plugin writes a checkpoint on shutdown: give it time.
  for _ in $(seq 60); do
    alive=0
    for pid in ${pids[@]+"${pids[@]}"}; do kill -0 "$pid" 2>/dev/null && alive=1; done
    [ "$alive" = 0 ] && break
    sleep 0.5
  done
  for pid in ${pids[@]+"${pids[@]}"}; do kill -KILL "$pid" 2>/dev/null || true; done
  pids=()
}

on_exit() {
  status=$?
  stop_nodes
  if [ -n "$cores" ]; then
    sudo -n sysctl -qw "kernel.core_pattern=$old_core_pattern" || true
    rm -rf "$cores"
  fi
  redact_logs
  if [ "$status" -ne 0 ]; then
    for log in "$logs"/*.log; do
      echo "::group::$(basename "$log") (last 80 lines)"
      tail -n 80 "$log"
      echo "::endgroup::"
    done
  fi
  exit "$status"
}
trap on_exit EXIT
# Ctrl-C and SIGTERM end the run through on_exit too, so the nodes stop and the
# log tails print before scripts/e2e.sh removes the output folder.
trap 'exit 130' INT
trap 'exit 143' TERM

# Where the nodes' core files go. Only on a GitHub-hosted runner, which is
# thrown away afterwards: the core pattern is the whole machine's. on_exit puts
# the old one back.
if [ "${RUNNER_ENVIRONMENT:-}" = github-hosted ] && [ "$(uname)" = Linux ] && ulimit -c unlimited; then
  if old_core_pattern=$(cat /proc/sys/kernel/core_pattern) && dir=$(mktemp -d); then
    if sudo -n sysctl -qw "kernel.core_pattern=$dir/core.%p"; then cores=$dir; else rmdir "$dir"; fi
  fi
fi

# cargo with the dependencies optimised. A debug build runs every dependency
# unoptimised, and `capsules chain-lines` verifies each record's Ed25519
# signature in curve25519-dalek field arithmetic: on CI's runner a read cost
# about 12 ms per record, CPU-bound (chain-reads.tsv, PR #644), and a run read
# its chains about 120 times while they grew to 1100 records. With every
# dependency at opt-level 3 the same read is about five times faster on
# macOS arm64; the workspace crate stays unoptimised (debug assertions and
# line info kept), and no read or check is changed. Cargo has no environment
# variable for a per-package profile, so each call passes --config. The same
# function is in scripts/e2e.sh; this script also runs on its own.
e2e_cargo() {
  local sub=$1
  shift
  cargo "$sub" --config 'profile.dev.package."*".opt-level=3' "$@"
}

# One node: its own HOME (mesh-llm keeps its key, config and sockets under
# it), and the plugin's data under the same HOME. The plugin reads its console
# settings from the same config file (MESH_LLM_CONFIG), per use; they are
# added with `setting` once the node runs, since mesh-llm refuses to start
# with settings it cannot check against an installed plugin's schema.
# NODE_ENV holds the node's extra environment.
# Every node binds its mesh QUIC socket to 127.0.0.1 (--bind-ip), so a node
# advertises only its loopback address and the nodes, which all run on this
# machine, dial each other there. Without it a node advertises its LAN, VPN and
# IPv6 addresses (relays are off), and on the maintainer's macOS arm64 machine
# the requester could not dial them from the same host: its join timed out at
# "the requester can route" (Mesh-LLM/capsules-plugin#643).
NODE_ENV=()
start_node() {
  local name=$1 api=$2 console=$3
  shift 3
  local home
  home=$(node_home "$name")
  mkdir -p "$home"
  # The grant lets the plugin read the client's nonce from the request: from
  # mesh-llm v0.81.0 the channel envelope no longer carries it (mesh-llm#3252),
  # and without it no half can be joined (Mesh-LLM/capsules-plugin#655).
  cat > "$home/config.toml" <<EOF
version = 1

[[plugin]]
name = "capsules"
enabled = true
command = "$plugin"
args = []

[plugin.openai_exchange_grant]
endpoints = ["chat_completions", "completions", "responses"]
phases = ["request_received", "backend_selected", "exchange_finished"]
admission = true
metadata = true
headers = ["x-plugin-63617073756c6573-exchange-id", "x-capsule-client-nonce", "x-mesh-twin-bracket"]
deadline_ms = 30000
max_body_bytes = 1048576
max_queue_bytes = 4194304
max_in_flight = 32
failure_policy = "required"

[plugin.settings]
EOF
  # Another plugin for this node (the Ollama leg's adapter), after the
  # capsules plugin's settings table.
  if [ -n "${EXTRA_PLUGIN:-}" ]; then printf '\n%s\n' "$EXTRA_PLUGIN" >> "$home/config.toml"; fi
  # The caller's own console URL would hide whether the host's is used.
  env -u CAPSULES_HOST_CONSOLE_URL ${NODE_ENV[@]+"${NODE_ENV[@]}"} HOME="$home" XDG_DATA_HOME="$home/.local/share" \
    MESH_LLM_CONFIG="$home/config.toml" \
    "$mesh_llm" serve --config "$home/config.toml" \
    --port "$api" --console "$console" --headless \
    --disable-iroh-relays --bind-ip 127.0.0.1 --log-format json "$@" \
    > "$logs/$name.log" 2>&1 &
  pids+=("$!")
}

# report_death PID: how a node that exited ended and, for a signal, its
# backtrace when a core file was kept (Mesh-LLM/mesh-llm#3520). gdb prints no
# argument values, so no token reaches the log.
report_death() {
  local pid=$1 status=0
  wait "$pid" 2>/dev/null || status=$?
  if [ "$status" -le 128 ]; then echo "it exited with status $status" >&2; return 0; fi
  echo "it ended with status $status: signal $((status - 128)), unless it exited with that status" >&2
  if [ -z "$cores" ] || [ ! -s "$cores/core.$pid" ]; then echo "no backtrace: no core file was kept" >&2; return 0; fi
  have_gdb || { echo "no backtrace: gdb could not be installed" >&2; return 0; }
  echo "::group::backtrace of the node that died" >&2
  timeout 300 gdb -batch -iex 'set print frame-arguments none' -ex 'thread apply all bt' \
    "$mesh_llm" "$cores/core.$pid" 2>&1 | tail -n 300 >&2 || true
  echo "::endgroup::" >&2
}

have_gdb() {
  command -v gdb > /dev/null \
    || { sudo -n timeout -k 10 60 apt-get -qq update && sudo -n timeout -k 10 120 apt-get -qq install -y gdb; } > /dev/null 2>&1
}

# dump_hang WHAT: a request got no answer. The threads of every live node, of
# the plugins it started and of the Ollama server, and the Ollama server's log
# (the e2e job's, when it started one). Like report_death: on a GitHub-hosted
# runner only, with no argument values. Nothing in it can fail the run, and the
# thread dumps stop after four minutes.
dump_hang() {
  local pid pids_now stop
  echo "no answer: $1" >&2
  if [ -n "${RUNNER_TEMP:-}" ] && [ -s "$RUNNER_TEMP/ollama.log" ]; then
    echo "::group::Ollama server log (last 80 lines)" >&2
    tail -n 80 "$RUNNER_TEMP/ollama.log" >&2 || true
    echo "::endgroup::" >&2
  fi
  [ -n "$cores" ] || { echo "no thread dump: not a GitHub-hosted Linux runner" >&2; return 0; }
  have_gdb || { echo "no thread dump: gdb could not be installed" >&2; return 0; }
  pids_now=$({
    for pid in ${pids[@]+"${pids[@]}"}; do echo "$pid"; pgrep -P "$pid" || true; done
    pgrep -x ollama || true
  } | sort -u) || true
  stop=$((SECONDS + 240))
  for pid in $pids_now; do
    [ "$SECONDS" -lt "$stop" ] || { echo "thread dumps stopped: four minutes used" >&2; break; }
    kill -0 "$pid" 2>/dev/null || sudo -n kill -0 "$pid" 2>/dev/null || continue
    echo "::group::threads of $(cat "/proc/$pid/comm" 2>/dev/null) ($pid)" >&2
    sudo -n timeout -k 10 60 gdb -batch -iex 'set print frame-arguments none' -ex 'thread apply all bt' \
      -p "$pid" 2>&1 | tail -n 200 >&2 || true
    echo "::endgroup::" >&2
  done
}

# wait_for SECONDS DESCRIPTION COMMAND...: retry COMMAND until it succeeds.
wait_for() {
  local seconds=$1 what=$2
  shift 2
  local deadline=$((SECONDS + seconds))
  until "$@" > /dev/null 2>&1; do
    for pid in ${pids[@]+"${pids[@]}"}; do
      kill -0 "$pid" 2>/dev/null && continue
      echo "a node exited while waiting for: $what" >&2
      report_death "$pid"
      return 1
    done
    if [ "$SECONDS" -ge "$deadline" ]; then
      echo "timed out after ${seconds}s waiting for: $what" >&2
      return 1
    fi
    sleep 2
  done
  echo "ready: $what"
}

status_field() { curl -fsS "http://127.0.0.1:$1/api/status" | jq -er "$2"; }
lists_model() { curl -fsS "http://127.0.0.1:$1/v1/models" | jq -e --arg m "$MODEL_NAME" 'any(.data[]; .id == $m)'; }
halves() {
  chain "$1" | jq -c --arg r "$2" 'select(.model_attestation.compute_attestation["x-mesh-poc-v1"].role? == $r)' | wc -l
}
has_halves() { [ "$(halves "$1" "$2")" -ge "$EXCHANGES" ]; }
# node_key NODE: the node plugin's raw Ed25519 public key, hex.
node_key() {
  openssl pkey -pubin -in "$(plugin_data "$1")/keys/node-key.pub.pem" -outform DER \
    | tail -c 32 | od -An -v -tx1 | tr -d ' \n'
}
# has_key NODE: the key reads whole. A loaded model says nothing about the
# plugin having written its keys, and a file that exists may be half written.
has_key() { local key; key=$(node_key "$1") && [ ${#key} = 64 ]; }
# setting NODE LINE: set a line in the node's [plugin.settings] (the last
# table), replacing an earlier line for the same key: TOML refuses duplicates.
setting() {
  local cfg key tmp
  cfg="$(node_home "$1")/config.toml"
  key=${2%%=*}
  tmp=$(mktemp)
  grep -v "^${key}=" "$cfg" > "$tmp" || true
  printf '%s\n' "$2" >> "$tmp"
  cat "$tmp" > "$cfg"
  rm -f "$tmp"
}
# tool CONSOLE OPERATION BODY: POST to one of the plugin's operations.
tool() {
  curl -fsS -X POST -H 'content-type: application/json' -d "$3" \
    "http://127.0.0.1:$1/api/plugins/capsules/tools/$2"
}
# history_page CONSOLE NAME: save what the node's history-page route serves,
# the body the Evidence page builds its saved History page from, as
# history-page-NAME.json.
history_page() {
  curl -fsS "http://127.0.0.1:$1/api/plugins/capsules/http/history-page" > "$out/history-page-$2.json"
}
history_page_answered() { history_page "$1" "$2" && jq -e '.outcome == "answered"' "$out/history-page-$2.json"; }
joined() { tool "$REQUESTER_CONSOLE" join '{}' > "$out/join-after.json" && jq -e '.joined == true' "$out/join-after.json"; }
# holds KIND: the provider, as the reporter, keeps the requester's record.
holds() { [ -f "$(plugin_data provider)/joins/$requester_id.$1.json" ]; }

# --- every request type, asked of the provider, sealed once by each side ----
# A case is "ID PATH STREAMED EXPECT". EXPECT is `sealed` (the host serves it
# and each side seals one half of it, bound to the same request digest and the
# same response digest); `sealed:TAG[,TAG]` (the same, with host gaps the check
# holds to exactly: `request-digest-differs` (Mesh-LLM/capsules-plugin#625), the host
# publishes a different request digest on each side, and
# `requested-response-digest-missing` / `served-response-digest-missing`
# (Mesh-LLM/capsules-plugin#626), that side's half carries none);
# `failed:CODE` (the host answers CODE after the request reached the provider,
# and each side seals a failed-exchange half); or `none:CODE` (the host answers
# CODE and publishes no exchange for it, so nothing is sealed; the reason is
# beside the case). ask_type asks one case, alone, and writes one line to
# request-types.tsv: what the host answered and how many halves each side
# sealed for it, with their request digests. It never fails on what it sees:
# the scenario check (two_node_e2e.rs, every_request_type_...) reads the file
# and fails with every deviation at once, so a host that seals nothing (the
# stock-host baseline of the Ollama leg) still reaches it.
REQUEST_TYPES=$out/request-types.tsv
# case_body ID PATH STREAMED MODEL: the request body; every prompt is unique,
# so every request has its own digest.
case_body() {
  local id=$1 path=$2 s=$3 m=$4 p="Reply with the word $1 and nothing else."
  case "$path" in
    /v1/chat/completions)
      jq -cn --arg m "$m" --arg p "$p" --argjson s "$s" \
        '{model: $m, messages: [{role: "user", content: $p}], max_tokens: 8, temperature: 0}
         + (if $s then {stream: true, stream_options: {include_usage: true}} else {} end)' ;;
    /v1/completions)
      jq -cn --arg m "$m" --arg p "$p" --argjson s "$s" \
        '{model: $m, prompt: $p, max_tokens: 8, temperature: 0}
         + (if $s then {stream: true, stream_options: {include_usage: true}} else {} end)' ;;
    /v1/responses)
      jq -cn --arg m "$m" --arg p "$p" --argjson s "$s" \
        '{model: $m, input: $p, max_output_tokens: 16}
         + (if $s then {stream: true} else {} end)' ;;
    /v1/messages)
      jq -cn --arg m "$m" --arg p "$p" --argjson s "$s" \
        '{model: $m, messages: [{role: "user", content: $p}], max_tokens: 8}
         + (if $s then {stream: true} else {} end)' ;;
    /v1/messages/count_tokens)
      jq -cn --arg m "$m" --arg p "$p" '{model: $m, messages: [{role: "user", content: $p}]}' ;;
    /v1/responses/compact) jq -cn --arg m "$m" --arg p "$p" '{model: $m, input: $p}' ;;
    /v1/embeddings) jq -cn --arg m "$m" --arg p "$p" '{model: $m, input: $p}' ;;
    /v1/rerank) jq -cn --arg m "$m" --arg p "$p" '{model: $m, query: $p, documents: ["a", "b"]}' ;;
    /v1/audio/speech) jq -cn --arg m "$m" --arg p "$p" '{model: $m, input: $p, voice: "alloy"}' ;;
    /v1/audio/transcriptions | /v1/audio/translations)
      printf -- '--e2eboundary\r\nContent-Disposition: form-data; name="model"\r\n\r\n%s\r\n--e2eboundary\r\nContent-Disposition: form-data; name="file"; filename="a.wav"\r\nContent-Type: audio/wav\r\n\r\nRIFF\r\n--e2eboundary--\r\n' "$m" ;;
    /v1/systemone | /systemone)
      jq -cn --arg m "$m" --arg p "$p" \
        '{model: $m, state: $p, questions: {billing: {type: "noul", instructions: "Is this a billing issue?"}}}' ;;
    /v1/decisions)
      jq -cn --arg m "$m" --arg p "$p" \
        '{model: $m, input: $p, questions: [{type: "predicate", name: "urgent", instructions: "Does this need action today?"}]}' ;;
    *) jq -cn --arg m "$m" '{model: $m}' ;;
  esac
}
case_ctype() {
  case "$1" in
    /v1/audio/transcriptions | /v1/audio/translations) echo 'multipart/form-data; boundary=e2eboundary' ;;
    *) echo application/json ;;
  esac
}
# stream_complete PATH FILE: the streamed body ran to its protocol's last event.
stream_complete() {
  case "$1" in
    /v1/chat/completions | /v1/completions) grep -q '^data: \[DONE\]' "$2" ;;
    /v1/responses) grep -q -E '^event: response\.(completed|incomplete)' "$2" ;;
    /v1/messages) grep -q '^event: message_stop' "$2" ;;
    *) return 0 ;;
  esac
}
# usage_of PATH STREAMED FILE: the backend's token counts as the response gave
# them. Chat and completions: the counts, or null when the response gave none.
# The other protocols name them differently and are not compared: "unexamined".
# Always exactly one JSON value.
usage_of() {
  local u='"unexamined"'
  case "$1" in
    /v1/chat/completions | /v1/completions)
      u=null
      if [ "$2" = true ]; then
        u=$(sed -n 's/^data: //p' "$3" | { grep -v '^\[DONE\]' || true; } \
          | jq -sc 'map(select(.usage != null)) | last | .usage // null')
      else
        u=$(jq -c '.usage // null' "$3")
      fi || u=null
      u=$(jq -c 'if . == null then null else {prompt_tokens, completion_tokens, total_tokens} end' <<<"${u:-null}") || u=null ;;
  esac
  echo "${u:-null}"
}
# halves_in CHAIN ROLE: the count of ROLE halves in a chain read once.
halves_in() {
  jq -c --arg r "$2" 'select(.model_attestation.compute_attestation["x-mesh-poc-v1"].role? == $r)' <<<"$1" | wc -l
}
# newest_in CHAIN ROLE JQ_PATH: a field of the newest half of ROLE in a chain
# read once, or empty. (Reading a chain runs the plugin over the whole history,
# so a case reads each node's chain once, not once per field.)
newest_in() {
  jq -r --arg r "$2" \
    "select(.model_attestation.compute_attestation[\"x-mesh-poc-v1\"].role? == \$r) | ($3 // \"\")" <<<"$1" | tail -n 1
}
grew() { [ "$(halves "$1" "$2")" -gt "$3" ]; }
# ask_type ID PATH STREAMED EXPECT: needs ASK_MODEL, ASK_TARGET (the node
# asked), ASK_SERVER (the node that seals the served half) and the requester.
ask_type() {
  local id=$1 path=$2 streamed=$3 expect=$4 body code r0 s0 r1 s1 rd sd complete=n/a usage=null reads0 reads timedout_r= timedout_s=
  body=$(case_body "$id" "$path" "$streamed" "$ASK_MODEL")
  reads0=$(wc -l < "$out/chain-reads.tsv")
  read_pair "$ASK_SERVER"
  r0=$(halves_in "$RCHAIN" requested)
  s0=$(halves_in "$SCHAIN" served)
  local asked=$SECONDS
  code=$(curl -sS -o "$out/request-$id.txt" -w '%{http_code}' --max-time 180 \
    -H "content-type: $(case_ctype "$path")" -H "x-mesh-target: $ASK_TARGET" \
    --data-binary "$body" "http://127.0.0.1:$REQUESTER_API$path") || code=curl-failed
  local sealed_within=60 served_within=30
  if [ "$code" = curl-failed ]; then
    # Into the node logs too: the stock run's output is kept only there.
    dump_hang "$id ($path)" 2>&1 | tee -a "$logs/hang.log" >&2 || true
    # The host may still hold the request: it gives a backend attempt 300 s
    # and makes two. Waiting until 660 s after it was asked, however early
    # curl gave up, keeps its halves in this case, not the next one's.
    sealed_within=$((asked + 660 - SECONDS))
    [ "$sealed_within" -gt 60 ] || sealed_within=60
  fi
  if [ "$code" = 200 ] && [ "$streamed" = true ]; then
    if stream_complete "$path" "$out/request-$id.txt"; then complete=yes; else complete=no; fi
  fi
  [ "$code" = 200 ] && usage=$(usage_of "$path" "$streamed" "$out/request-$id.txt")
  if [ "${expect#none:}" = "$expect" ]; then
    # The provider's wait is short and never fatal: a host that does not name
    # the serving plugin never lets the provider seal it (see ollama_leg).
    wait_for "$sealed_within" "the requester sealed its half of $id" grew requester requested "$r0" || timedout_r=y
    wait_for "$served_within" "the provider sealed its half of $id" grew "$ASK_SERVER" served "$s0" || timedout_s=y
  else
    sleep 6
  fi
  read_pair "$ASK_SERVER"
  # A side whose wait ran out has not been seen to seal: read it again after
  # the other, as the reads once were in turn, so a half that lands as the
  # wait ends still counts for this case.
  [ -z "$timedout_r" ] || RCHAIN=$(chain_read requester)
  [ -z "$timedout_s" ] || SCHAIN=$(chain_read "$ASK_SERVER")
  r1=$(halves_in "$RCHAIN" requested)
  s1=$(halves_in "$SCHAIN" served)
  rd=; sd=; rr=; sr=
  if [ "$r1" -gt "$r0" ]; then
    rd=$(newest_in "$RCHAIN" requested .model_attestation.compute_attestation.agent_input_digest)
    rr=$(newest_in "$RCHAIN" requested .effect.response_digest)
  fi
  if [ "$s1" -gt "$s0" ]; then
    sd=$(newest_in "$SCHAIN" served .model_attestation.compute_attestation.agent_input_digest)
    sr=$(newest_in "$SCHAIN" served .effect.response_digest)
  fi
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$id" "$path" "$streamed" "$code" "$expect" \
    "$complete" "$((r1 - r0))" "$((s1 - s0))" "${rd:--}" "${sd:--}" "${rr:--}" "${sr:--}" "$usage" >> "$REQUEST_TYPES"
  # What this case's chain reads cost (#639): how many, their seconds, and the
  # longest chain read, so a run's log shows what grows.
  reads=$(tail -n +"$((reads0 + 1))" "$out/chain-reads.tsv" \
    | awk -F'\t' '{c++; t += $3; u += $5; if ($2 > m) m = $2} END {printf "%d reads, %ds (%.1fs CPU), longest chain %d records", c, t, u, m}')
  echo "request type $id ($path, streamed=$streamed): HTTP $code, expected $expect, requested +$((r1 - r0)), served +$((s1 - s0)); chain: $reads"
}
# run_cases CASE...: each "ID PATH STREAMED EXPECT", in order.
run_cases() {
  : > "$REQUEST_TYPES"
  touch "$out/chain-reads.tsv"
  local c
  for c in "$@"; do
    # shellcheck disable=SC2086
    set -- $c
    ask_type "$1" "$2" "$3" "$4"
  done
}
# exchange_cases CASE...: how many of them are successful exchanges with a
# record on each side (not `none:` and not `failed:`), which the counts of held
# records are checked against.
exchange_cases() { local n=0 c; for c in "$@"; do case "$c" in *" none:"* | *" failed:"*) ;; *) n=$((n + 1)) ;; esac; done; echo "$n"; }

# The cases the own-engine run asks (serving a chat model), as the first run of
# them on mesh-llm v0.79.0 answered, and responses-compact as on v0.81.0. Chat,
# completions, responses, messages, its token count, System One and decisions
# are served by a chat model and sealed, streamed and not where they stream.
# On the stock release, Anthropic messages are sealed on both sides under
# different request digests (Mesh-LLM/capsules-plugin#625); a streamed completion
# and a streamed message lack a response digest on a side
# (Mesh-LLM/capsules-plugin#626). The tags below are those stock gaps; a mesh-llm
# main build closed them (see E2E_HOST_SEALS_BOTH_HALVES below).
# v0.81.0 serves /v1/responses/compact, so it is sealed like the others (v0.79.0
# had no such route and answered 404). The task paths below need a served
# model advertising their workload (embedding, rerank, speech,
# audio-to-text, document OCR, image similarity, depth), which a chat model
# does not, so the host's admission answers 422 before any exchange exists
# (network/openai/workload_routing.rs:60-70, 299). /v1/realtime is a GET
# WebSocket upgrade handed to a relay that publishes no exchange event
# (ingress/realtime_relay.rs:46-57); it is not asked here.
OWN_ENGINE_CASES=(
  "chat /v1/chat/completions false sealed"
  "chat-stream /v1/chat/completions true sealed"
  "completions /v1/completions false sealed"
  "completions-stream /v1/completions true sealed:requested-response-digest-missing,served-response-digest-missing"
  "responses /v1/responses false sealed"
  "responses-stream /v1/responses true sealed"
  "messages /v1/messages false sealed:request-digest-differs"
  "messages-stream /v1/messages true sealed:request-digest-differs,requested-response-digest-missing"
  "messages-count-tokens /v1/messages/count_tokens false sealed"
  "responses-compact /v1/responses/compact false sealed"
  "systemone /v1/systemone false sealed"
  "systemone-bare /systemone false sealed"
  "decisions /v1/decisions false sealed"
  "embeddings /v1/embeddings false none:422"
  "rerank /v1/rerank false none:422"
  "audio-speech /v1/audio/speech false none:422"
  "audio-transcriptions /v1/audio/transcriptions false none:422"
  "audio-translations /v1/audio/translations false none:422"
  "documents-ocr /mesh/v1/documents/ocr false none:422"
  "images-similarity /mesh/v1/images/similarity false none:422"
  "images-depth /mesh/v1/images/depth false none:422"
)

# The cases the Ollama leg asks (mesh-llm built from its main in CI, an
# openai-endpoint node serving Ollama's qwen2.5:0.5b). The endpoint advertises
# the chat workload, so the host's admission (not the plugin) answers 422 for
# every path that needs another workload (embeddings, rerank, speech, audio
# to text, OCR, images, the typed System One paths); a chat endpoint is
# dispatched the chat family: Ollama answers /v1/responses/compact, and refuses
# /v1/messages/count_tokens with 503, a failed exchange. The tags are the stock
# host gaps of the own-engine run (#625, #626); a main build has none of them
# (E2E_HOST_SEALS_BOTH_HALVES below). These expectations come from reading mesh-llm e437163
# (plugin/inference_routing.rs, network/openai/workload_routing.rs) and are
# confirmed or corrected by the leg's own failure list.
OLLAMA_CASES=(
  "chat /v1/chat/completions false sealed"
  "chat-stream /v1/chat/completions true sealed"
  "completions /v1/completions false sealed"
  "completions-stream /v1/completions true sealed:requested-response-digest-missing,served-response-digest-missing"
  "responses /v1/responses false sealed"
  "responses-stream /v1/responses true sealed"
  "messages /v1/messages false sealed:request-digest-differs"
  "messages-stream /v1/messages true sealed:request-digest-differs,requested-response-digest-missing"
  "messages-count-tokens /v1/messages/count_tokens false failed:503"
  "responses-compact /v1/responses/compact false sealed"
  "systemone /v1/systemone false none:422"
  "systemone-bare /systemone false none:422"
  "decisions /v1/decisions false none:422"
  "embeddings /v1/embeddings false none:422"
  "rerank /v1/rerank false none:422"
  "audio-speech /v1/audio/speech false none:422"
  "audio-transcriptions /v1/audio/transcriptions false none:422"
  "audio-translations /v1/audio/translations false none:422"
  "documents-ocr /mesh/v1/documents/ocr false none:422"
  "images-similarity /mesh/v1/images/similarity false none:422"
  "images-depth /mesh/v1/images/depth false none:422"
  "images-classify /skippy/v1/images/classify false none:422"
)

# A mesh-llm main build no longer has the three host gaps above: since
# Mesh-LLM/mesh-llm#3449 (bbf5aa69b) both halves of /v1/messages bind one
# request digest, and both halves of a streamed completion or message carry a
# response digest. CI sets E2E_HOST_SEALS_BOTH_HALVES=1 on the steps that run
# such a build (and a person running one by hand sets it too), and every
# `sealed:TAG[,TAG]` case is then `sealed`; unset, as for the stock release (the
# baseline of the Ollama leg included, which scripts/e2e.sh forces to 0), the
# tags stay.
if [ "${E2E_HOST_SEALS_BOTH_HALVES:-}" = 1 ]; then
  for i in "${!OWN_ENGINE_CASES[@]}"; do OWN_ENGINE_CASES[i]=${OWN_ENGINE_CASES[i]/ sealed:*/ sealed}; done
  for i in "${!OLLAMA_CASES[@]}"; do OLLAMA_CASES[i]=${OLLAMA_CASES[i]/ sealed:*/ sealed}; done
fi

# --- a backend leg (E2E_OLLAMA_ONLY=1) --------------------------------------
# A node that serves its model through the openai-endpoint adapter, from a real
# server (E2E_BACKEND: ollama, the default, or vllm), and a requester that asks
# it every request type of OLLAMA_CASES. The scenario checks (two_node_e2e.rs) then want one `served`
# half on the provider per sealed request, paired with the requester's
# `requested` half, naming the requester, with the token counts the responses
# reported.
ollama_leg() {
  local url=${E2E_OLLAMA_URL:-http://127.0.0.1:11434/v1}
  local model=${E2E_OLLAMA_MODEL:?E2E_OLLAMA_MODEL names the Ollama model}
  local archive
  archive=$(realpath "${E2E_OLLAMA_ARCHIVE:?E2E_OLLAMA_ARCHIVE is the openai-endpoint adapter archive}")
  MODEL_NAME=$model
  local backend=${E2E_BACKEND:-ollama} server
  # Both backends end each request type alike through the adapter, so they
  # share OLLAMA_CASES.
  case "$backend" in
    ollama) server=Ollama ;;
    vllm) server=vLLM ;;
    *) echo "E2E_BACKEND is ollama or vllm, not $backend" >&2; return 1 ;;
  esac
  curl -fsS "$url/models" | jq -e --arg m "$model" 'any(.data[]; .id == $m)' > /dev/null \
    || { echo "$server at $url does not list $model" >&2; return 1; }
  echo "mesh-llm under test: $("$mesh_llm" --version 2>&1 | head -1)"

  local home
  home=$(node_home ollama)
  mkdir -p "$home"
  HOME=$home "$mesh_llm" plugins install --archive "$archive" --name openai-endpoint \
    > "$logs/install-openai-endpoint.log" 2>&1 \
    || { cat "$logs/install-openai-endpoint.log" >&2; return 1; }
  EXTRA_PLUGIN="[runtime]
mode = \"on_demand\"

[[plugin]]
name = \"openai-endpoint\"
enabled = true

[plugin.settings]
url = \"$url\""
  NODE_ENV=(CAPSULES_CHECKPOINT_CADENCE_SECONDS=5)
  start_node ollama "$PROVIDER_API" "$PROVIDER_CONSOLE"
  wait_for 300 "the Ollama node lists $model" lists_model "$PROVIDER_API"
  token=$(status_field "$PROVIDER_CONSOLE" '.token')
  local ollama_id
  ollama_id=$(curl -fsS "http://127.0.0.1:$PROVIDER_CONSOLE/api/diagnostics/network" | jq -er '.node_id')
  echo "ollama node id: $ollama_id"
  EXTRA_PLUGIN=
  NODE_ENV=(CAPSULES_CHECKPOINT_CADENCE_SECONDS=5)
  start_node requester "$REQUESTER_API" "$REQUESTER_CONSOLE" --client --join "$token"
  wait_for 300 "the requester can route to the Ollama node's model" lists_model "$REQUESTER_API"

  # Every path the openai-endpoint protocol serves, asked of the Ollama node
  # (#618). The host routes a plugin endpoint by path and protocol
  # (protocol_serves_path, mesh-llm plugin/inference_routing.rs): a chat
  # backend is served chat, completions, responses and messages, and, as
  # that function's comment says, embeddings, rerank, speech and audio
  # transcription by chat compatibility; document and image tasks are never
  # served by a chat endpoint. Ollama itself answers what it implements.
  ASK_MODEL=$model ASK_TARGET=$ollama_id ASK_SERVER=ollama
  run_cases "${OLLAMA_CASES[@]}"
  local sealed
  sealed=$(exchange_cases "${OLLAMA_CASES[@]}")

  # The halves of this model on a node, by role.
  model_halves() {
    chain "$1" | jq -c --arg r "$2" --arg m "$model" \
      'select(.model_attestation.compute_attestation["x-mesh-poc-v1"].role? == $r and .model_attestation.model_id == $m)' | wc -l
  }
  has_requested() { [ "$(model_halves requester requested)" -ge "$sealed" ]; }
  has_served() { [ "$(model_halves ollama served)" -ge "$sealed" ]; }
  wait_for 120 "the requester sealed every requested half" has_requested || true
  # Waited for a while only: a host that does not name the serving plugin never
  # lets the provider seal it, and the scenario check says exactly that.
  wait_for 60 "the Ollama node sealed every served half" has_served || true
  sleep 5
  stop_nodes
  mkdir -p "$out/data"
  cp -a "$(plugin_data requester)" "$out/data/requester"
  cp -a "$(plugin_data ollama)" "$out/data/ollama"
  cd "$repo/crates/evidence-plugin"
  E2E_REQUESTER_DIR=$out/data/requester E2E_OLLAMA_DIR=$out/data/ollama E2E_OLLAMA_MODEL=$model E2E_BACKEND=$backend \
    E2E_REQUEST_TYPES=$REQUEST_TYPES \
    e2e_cargo test --locked --bin capsules -- --ignored --test-threads=1 \
    two_node_e2e::an_exchange_served_by_an_openai_endpoint_backend_is_sealed_once_by_each_side \
    two_node_e2e::every_request_type_is_sealed_once_by_each_side_or_not_served_as_declared
}
if [ "${E2E_OLLAMA_ONLY:-}" = 1 ]; then
  ollama_leg
  exit 0
fi

# --- a virtual model (Mesh-LLM/capsules-plugin#619) ---------------------------
# A plugin's virtual model on the requester answers one request by making one
# nested model call, which the host routes to the provider. The fixture plugin
# is examples/e2e_virtual_model.rs (E2E_VIRTUAL_PLUGIN). Only a mesh-llm that
# publishes the virtual-model exchange (mesh-llm#3471) can run it. The records
# each node sealed are printed, then checked by two_node_e2e.rs.
virtual_records() {
  chain "$1" | jq -c '
    .model_attestation.compute_attestation["x-mesh-poc-v1"] as $p
    | select($p != null)
    | {role: $p.role, model: .model_attestation.model_id} + ($p.serving_provenance
      | {dispatch_path, exchange_id, parent_exchange_id, virtual_model_answer, usage})'
}
virtual_leg() {
  export CAPSULES_CHECKPOINT_WITNESS_URLS=off
  NODE_ENV=(CAPSULES_CHECKPOINT_CADENCE_SECONDS=5)
  start_node provider "$PROVIDER_API" "$PROVIDER_CONSOLE" --gguf "$model" --model "$MODEL_NAME"
  wait_for 600 "the provider has loaded the model" status_field "$PROVIDER_CONSOLE" '.llama_ready == true'
  token=$(status_field "$PROVIDER_CONSOLE" '.token')
  EXTRA_PLUGIN="[[plugin]]
name = \"e2e-virtual\"
enabled = true
command = \"$(realpath "$E2E_VIRTUAL_PLUGIN")\"
args = []"
  NODE_ENV=(CAPSULES_CHECKPOINT_CADENCE_SECONDS=5 E2E_VIRTUAL_INNER_MODEL="$MODEL_NAME")
  start_node requester "$REQUESTER_API" "$REQUESTER_CONSOLE" --client --join "$token"
  EXTRA_PLUGIN=
  wait_for 300 "the requester can route to the provider's model" lists_model "$REQUESTER_API"
  lists_virtual() { curl -fsS "http://127.0.0.1:$REQUESTER_API/v1/models" | jq -e 'any(.data[]; .id == "e2e-virtual")'; }
  wait_for 60 "the requester lists the virtual model" lists_virtual

  code=$(curl -sS -o "$out/virtual-response.json" -w '%{http_code}' --max-time 180 \
    -H 'content-type: application/json' \
    -d '{"model":"e2e-virtual","messages":[{"role":"user","content":"Reply with the word virtual and nothing else."}],"max_tokens":8,"temperature":0}' \
    "http://127.0.0.1:$REQUESTER_API/v1/chat/completions") || code=curl-failed
  [ "$code" != curl-failed ] || { dump_hang "the virtual-model request" 2>&1 | tee -a "$logs/hang.log" >&2 || true; }
  [ "$code" = 200 ] || { echo "the virtual-model request answered $code:" >&2; head -c 2000 "$out/virtual-response.json" >&2; exit 1; }
  echo "virtual model: HTTP 200, usage $(jq -c .usage "$out/virtual-response.json")"
  nested_sealed() { [ "$(halves requester requested)" -ge 1 ] && [ "$(halves provider served)" -ge 1 ]; }
  wait_for 120 "each side sealed its half of the nested call" nested_sealed
  # Time for a record of the outer exchange, which ends after its nested call.
  sleep 10
  local node
  for node in requester provider; do
    echo "--- records sealed on the $node ---"
    virtual_records "$node" | tee "$out/virtual-records-$node.jsonl"
  done
  stop_nodes
  mkdir -p "$out/data"
  cp -a "$(plugin_data requester)" "$out/data/requester"
  cp -a "$(plugin_data provider)" "$out/data/provider"
  cd "$repo/crates/evidence-plugin"
  E2E_REQUESTER_DIR=$out/data/requester E2E_PROVIDER_DIR=$out/data/provider \
    e2e_cargo test --locked --bin capsules --features test-period-policy -- --ignored --test-threads=1 \
    virtual_model_e2e::
}
if [ "${E2E_VIRTUAL_ONLY:-}" = 1 ]; then
  virtual_leg
  exit 0
fi

# The referee step's two twins are test keys that both nodes' operators
# announce (crates/evidence-plugin/src/referee_e2e_setup.rs).
# setup TEST: run one of the referee step's setup tests.
setup() {
  (cd "$repo/crates/evidence-plugin" &&
    e2e_cargo test --locked --bin capsules -- --ignored --exact "referee_e2e_setup::$1" > "$logs/setup-$1.log" 2>&1) \
    || { cat "$logs/setup-$1.log" >&2; return 1; }
}
E2E_TWIN_KEYS=$out/twin-keys.json setup write_twin_keys
twin_keys=$(cat "$out/twin-keys.json")

# A Service History counts closed periods and is answered at a period
# boundary. The policy's weekly periods would put a live run's boundary at the
# next Monday 00:00 UTC, so the plugin (built with the test-period-policy
# feature) is given two-minute periods from the same epoch: another
# definition, with its own digest. Both nodes read it, since the requester
# checks the answer against the definition it names. It is
# `inference-service-history/3` (`service_history/5`), served under
# `evidence-interop/1` only, so the request names that profile; both nodes
# are fresh, so each key is minted with its `/3` revision record.
E2E_PERIOD_S=120
export CAPSULES_TEST_PERIOD_LENGTH_S=$E2E_PERIOD_S
SERVICE_HISTORY=$(jq -cS --argjson n "$E2E_PERIOD_S" \
  '.period_policy.length_s = $n | .period_policy.min_length_s = $n' derivations/service-history-5.json \
  | tr -d '\n' | openssl dgst -sha256 -r | cut -d' ' -f1)
echo "service history definition at ${E2E_PERIOD_S}s periods: $SERVICE_HISTORY"

# Record push is on by default; set explicitly at both ends here (a node with it
# off does not take the other side's push either), so the run shows what a
# node holds once the host names the other side.
export CAPSULES_SHARE_RECORD_AT_COMPLETION=counterparty

# No run names a witness (the plugin contacts none unless one is named); `off`
# also keeps an inherited setting from adding one. This run is about the two nodes.
export CAPSULES_CHECKPOINT_WITNESS_URLS=off

# --- the provider: serves the model -----------------------------------------
# It cuts a checkpoint every 5 s once it has a record, so it has one to answer
# a history card under.
# A Service History is Standard History: with share_standard_history off it
# goes only to a proven counterparty. The provider shares it with any node
# whose signed request proves who it is (the requester's key is bound below).
NODE_ENV=(CAPSULES_CHECKPOINT_CADENCE_SECONDS=5 CAPSULES_SHARE_STANDARD_HISTORY=on)
start_node provider "$PROVIDER_API" "$PROVIDER_CONSOLE" --gguf "$model" --model "$MODEL_NAME"
wait_for 600 "the provider has loaded the model" status_field "$PROVIDER_CONSOLE" '.llama_ready == true'
token=$(status_field "$PROVIDER_CONSOLE" '.token')
provider_id=$(curl -fsS "http://127.0.0.1:$PROVIDER_CONSOLE/api/diagnostics/network" | jq -er '.node_id')
echo "provider node id: $provider_id"
# The provider is this mesh's reporter: it takes joins once its console names
# it (read per use, so no restart).
setting provider "join_reporter = \"$provider_id\""
# The requester accepts the provider's record under the provider's own key
# (its raw Ed25519 public key, hex). The requester's is not known yet: a client
# node's id is new each time it starts.
wait_for 120 "the provider's plugin has written its key" has_key provider
provider_key=$(node_key provider)
CAPSULES_PEER_KEYS=$(jq -cn --arg id "$provider_id" --arg k "$provider_key" --argjson twins "$twin_keys" \
  '{($id): $k} + $twins')
# The provider, as referee, names itself by its own key and checks each twin's
# half under that twin's key (read per use, so no restart).
setting provider "peer_keys = '$CAPSULES_PEER_KEYS'"

# --- the requester: serves nothing, joins the provider's mesh ---------------
# The provider is its reporter; it checks its join switch every second and
# cuts a checkpoint every 5 s once it has a record.
NODE_ENV=(CAPSULES_JOIN_REPORTER="$provider_id" CAPSULES_JOIN_TICK_MS=1000
  CAPSULES_CHECKPOINT_CADENCE_SECONDS=5)
start_node requester "$REQUESTER_API" "$REQUESTER_CONSOLE" --client --join "$token"
wait_for 300 "the requester can route to the provider's model" lists_model "$REQUESTER_API"
# Set on the console, not in the environment, so it can be added to below.
setting requester "peer_keys = '$CAPSULES_PEER_KEYS'"
requester_id=$(curl -fsS "http://127.0.0.1:$REQUESTER_CONSOLE/api/diagnostics/network" | jq -er '.node_id')
echo "requester node id: $requester_id"
setting requester 'join_network = "on"'

# --- the History page of a node with no checkpoint: its signed refusal ------
# Saved before anything is exchanged, so the requester has no checkpoint yet
# (join, next, checks the same). Checked once the run is over, with the
# History pages saved below, by two_node_e2e.rs and by web-ui's
# history-page.e2e.test.ts, which builds each page and opens it offline.
wait_for 60 "the requester's history-page route answers" history_page "$REQUESTER_CONSOLE" fresh

# --- join on a fresh node: the first checkpoint is still missing ------------
tool "$REQUESTER_CONSOLE" join '{}' > "$out/join-before.json"
jq -e '.joined == false' "$out/join-before.json" > /dev/null \
  || { echo "join said a fresh node had joined" >&2; exit 1; }
wait_for 120 "the reporter holds the requester's signed join" holds join

# --- the exchanges: each asked of the provider by id ------------------------
# A mesh-llm that sets MESH_LLM_CONSOLE_URL lets each plugin read its peers'
# announced keys (#706). Each reads them every 30 s: two reads pass before the
# first push, so the provider knows the requester's key by then.
host_announces=0
if grep -qa MESH_LLM_CONSOLE_URL "$mesh_llm"; then
  host_announces=1
  sleep 65
fi
for n in $(seq "$EXCHANGES"); do
  body=$(jq -cn --arg m "$MODEL_NAME" --arg p "Reply with the number $n and nothing else." \
    '{model: $m, messages: [{role: "user", content: $p}], max_tokens: 8, temperature: 0}')
  # The first exchange is the one the referee rules on: it asks for the token
  # probabilities the ruling's margin is read from (#155).
  if [ "$n" = 1 ]; then
    body=$(jq -c '. + {logprobs: true, top_logprobs: 2}' <<< "$body")
  fi
  code=$(curl -sS -o "$out/response-$n.json" -D "$out/headers-$n.txt" -w '%{http_code}' \
    --max-time 120 -H 'content-type: application/json' -H "x-mesh-target: $provider_id" \
    -d "$body" "http://127.0.0.1:$REQUESTER_API/v1/chat/completions")
  served_by=$(tr -d '\r' < "$out/headers-$n.txt" | awk -F': ' 'tolower($1) == "x-mesh-served-by" {print $2}')
  echo "exchange $n: HTTP $code, served by ${served_by:-<not said>}"
  [ "$code" = 200 ] || {
    echo "exchange $n failed; response:" >&2
    head -c 2000 "$out/response-$n.json" >&2 || true
    echo >&2
    exit 1
  }
  [ "$served_by" = "$provider_id" ] || { echo "exchange $n was not served by the provider" >&2; exit 1; }
  if [ "$n" = 1 ]; then
    jq -cn --argjson q "$body" --slurpfile a "$out/response-1.json" \
      '{request_body: $q, response_body: $a[0]}' > "$out/first-exchange.json"
  fi
done

# --- each side seals its own half -------------------------------------------
wait_for 120 "the requester sealed $EXCHANGES requested halves" has_halves requester requested
wait_for 120 "the provider sealed $EXCHANGES served halves" has_halves provider served
holds_providers_record() {
  local file
  file=$(plugin_data requester)/ledger/received-capsules.jsonl
  [ -f "$file" ] && [ "$(wc -l < "$file")" -ge "$EXCHANGES" ]
}
wait_for 120 "the requester holds the provider's record of each exchange" holds_providers_record

# --- every other request type (#617) ----------------------------------------
# After the first exchanges, so the steps below that key on them keep their
# inputs. Every sealed case is one more exchange for the counts that follow.
ASK_MODEL=$MODEL_NAME ASK_TARGET=$provider_id ASK_SERVER=provider
run_cases "${OWN_ENGINE_CASES[@]}"
EXCHANGES_TOTAL=$((EXCHANGES + $(exchange_cases "${OWN_ENGINE_CASES[@]}")))
holds_every_record() {
  local file
  file=$(plugin_data requester)/ledger/received-capsules.jsonl
  [ -f "$file" ] && [ "$(wc -l < "$file")" -ge "$EXCHANGES_TOTAL" ]
}
# Not fatal: a request type that was not sealed is the check's finding, with
# its name; the run goes on to produce the rest of its evidence.
wait_for 120 "the requester holds the provider's record of every sealed exchange" holds_every_record || true

# --- node to node: the requester asks the provider for its history card -----
# Answered by evidencebook's builder on the provider (evidencebook#35) and
# checked on the requester under the provider's announced key.
provider_checkpointed() { [ -n "$(checkpoints provider)" ]; }
wait_for 120 "the provider has cut a checkpoint" provider_checkpointed
# The requester holds the provider's commitment first, so its ask records the
# policy a refusal would be checked against.
commitment_held() {
  tool "$REQUESTER_CONSOLE" mesh_commitment_fetch "$(jq -cn --arg p "$provider_id" '{peer_id: $p}')" \
    > "$out/provider-commitment.json" \
    && jq -e '.problems == []' "$out/provider-commitment.json"
}
wait_for 60 "the requester holds the provider's commitment" commitment_held
history_card() {
  tool "$REQUESTER_CONSOLE" mesh_evidence_request "$(jq -cn --arg p "$provider_id" '{peer_id: $p,
    request: {subject: {full_history: null}, coverage: {min_freshness: 1}, derivation: "history_card/1"}}')" \
    > "$out/history-card.json" \
    && jq -e '.verification.state == "artifact" and .answer.derivation == "history_card/1"' "$out/history-card.json"
}
wait_for 60 "the provider served its history card, verified under its key" history_card

# --- node to node: a Service History is declined off a period boundary and
# --- answered on one (PRD T6) ------------------------------------------------
# A Service History (docs/SERVICE-HISTORY.md) is a run of whole closed periods
# at one pinned anchor. The newest checkpoint is pinned first: off a period
# boundary it is a signed policy_declined, on one it is answered. Then a
# checkpoint on a boundary is waited for, a Service History is asked at it,
# and the card it embeds is compared with the direct history_card/1 answer
# at the same pin, byte for byte.
# checkpoint_pin KIND: the digest of the provider's newest checkpoint that is
# on a period boundary (KIND boundary), or its newest checkpoint (KIND newest),
# and its time.
checkpoint_pin() {
  python3 -I - <(checkpoints provider) "$1" "$E2E_PERIOD_S" <<'PY'
import calendar, hashlib, json, sys, time
path, kind, period = sys.argv[1], sys.argv[2], int(sys.argv[3])
pin = None
for line in open(path):
    cp = json.loads(line)
    at = calendar.timegm(time.strptime(cp["timestamp"].split(".")[0].rstrip("Z"), "%Y-%m-%dT%H:%M:%S"))
    # The epoch, 2026-01-05T00:00:00Z, is a whole number of periods.
    if kind == "newest" or at % period == 0:
        pin = (hashlib.sha256(bytes.fromhex(cp["checkpoint_cose"])).hexdigest(), at)
if pin is None:
    sys.exit(1)
print(pin[0], pin[1])
PY
}
service_history_at() {
  tool "$REQUESTER_CONSOLE" mesh_evidence_request "$(jq -cn --arg p "$provider_id" --arg pin "$1" \
    --arg d "$SERVICE_HISTORY" '{peer_id: $p,
    request: {profile: "evidence-interop/1", subject: {full_history: null},
    coverage: {expected_pin: $pin}, derivation: $d}}')" \
    > "$2"
}
service_history_newest() {
  local pin at
  read -r pin at < <(checkpoint_pin newest) || return 1
  service_history_at "$pin" "$out/service-history.json" || return 1
  if [ $((at % E2E_PERIOD_S)) = 0 ]; then
    jq -e '.verification.state == "artifact"' "$out/service-history.json"
  else
    jq -e '.verification.state == "refusal" and .verification.reason == "policy_declined"' \
      "$out/service-history.json"
  fi
}
# A Service History goes only to a node the provider can name. The requester's
# signed ask is refused while its key is bound to no node; then the provider's
# operator binds it (peer_keys, read per use).
service_history_unbound() {
  local pin at
  read -r pin at < <(checkpoint_pin newest) || return 1
  service_history_at "$pin" "$out/service-history-unbound.json" \
    && jq -e '.verification.state == "refusal" and .verification.reason == "request_unauthenticated"' \
      "$out/service-history-unbound.json"
}
# A mesh-llm that sets MESH_LLM_CONSOLE_URL (mesh-llm#3468, after v0.81.0)
# lets each plugin read its peers' announced keys, on any console port and with
# no override: the provider names the requester without a pin (#706).
# Only a period-boundary checkpoint is answered with the history.
service_history_announced() {
  local pin at
  read -r pin at < <(checkpoint_pin boundary) || return 1
  service_history_at "$pin" "$out/service-history-announced.json" \
    && jq -e '.verification.state == "artifact"' "$out/service-history-announced.json"
}
if [ "$host_announces" = 1 ]; then
  wait_for $((E2E_PERIOD_S + 120)) "the provider answers a Service History to the key the requester announced" service_history_announced
else
  echo "skipped: this mesh-llm does not set MESH_LLM_CONSOLE_URL, so the provider learns no announced key (mesh-llm#3468)"
  wait_for 60 "the provider refuses a Service History to a key bound to no node" service_history_unbound
fi
wait_for 120 "the requester's plugin has written its key" has_key requester
requester_key=$(node_key requester)
provider_keys=$(jq -cn --argjson keys "$CAPSULES_PEER_KEYS" --arg r "$requester_id" \
  --arg rk "$requester_key" '$keys + {($r): $rk}')
setting provider "peer_keys = '$provider_keys'"
# A push refused before this pin is sent again, the last time 215 s after the
# refusal, and is taken now (Mesh-LLM/capsules-plugin#775).
provider_holds_a_record() { test -s "$(plugin_data provider)/ledger/received-capsules.jsonl"; }
if [ "$host_announces" != 1 ]; then
  wait_for 240 "the provider takes a record sent again after the pin" provider_holds_a_record
fi
wait_for 60 "the provider answered or declined a Service History at its newest checkpoint, signed" service_history_newest

# A boundary comes within one period; the cadence cuts a checkpoint in its
# minute, with the boundary as its time.
boundary_checkpointed() { checkpoint_pin boundary > "$out/boundary-pin.txt"; }
wait_for $((E2E_PERIOD_S + 60)) "the provider cut a checkpoint on a period boundary" boundary_checkpointed
read -r boundary_pin _ < "$out/boundary-pin.txt"
service_history_at "$boundary_pin" "$out/service-history-boundary.json"
jq -e '.verification.state == "artifact" and (.verification.lines | length > 0)' \
  "$out/service-history-boundary.json" > /dev/null \
  || { echo "no Service History at the boundary checkpoint:" >&2; cat "$out/service-history-boundary.json" >&2; exit 1; }
tool "$REQUESTER_CONSOLE" mesh_evidence_request "$(jq -cn --arg p "$provider_id" --arg pin "$boundary_pin" \
  '{peer_id: $p, request: {subject: {full_history: null}, coverage: {expected_pin: $pin},
  derivation: "history_card/1"}}')" > "$out/history-card-boundary.json"
jq -e '.verification.state == "artifact"' "$out/history-card-boundary.json" > /dev/null \
  || { echo "no history card at the boundary checkpoint:" >&2; cat "$out/history-card-boundary.json" >&2; exit 1; }
# T6: the card inside the Service History is the direct card, byte for byte.
python3 -I - "$out/service-history-boundary.json" "$out/history-card-boundary.json" <<'PY'
import base64, hashlib, json, sys
def octets(path):
    # The envelope's byte fields are unpadded base64url.
    text = json.load(open(path))["answer"]["artifact"]
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
def jcs(v):
    return json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
history_octets, card_octets = octets(sys.argv[1]), octets(sys.argv[2])
history = json.loads(history_octets)
# Byte for byte: the direct card's octets are the embedded card's canonical
# form, and the History's digest of the card is the digest of those octets.
assert jcs(history["history_card"]) == card_octets, "the embedded card is not the direct card"
assert history["history_card_digest"] == hashlib.sha256(card_octets).hexdigest(), \
    "history_card_digest is not the digest of the direct card"
assert history["period_counts"]["periods"], "the Service History lists no closed period"
print("T6: the Service History embeds the direct history card, and lists",
      len(history["period_counts"]["periods"]), "closed period(s)")
PY

# --- the History page of each node, once it has checkpoints ---------------
# The requester shares only its card; the provider, which shares Standard
# History and now has a checkpoint on a period boundary, its Service History.
requester_checkpointed() { [ -n "$(checkpoints requester)" ]; }
wait_for 120 "the requester has cut a checkpoint" requester_checkpointed
wait_for 30 "the requester's history-page route serves its card" history_page_answered "$REQUESTER_CONSOLE" requester
wait_for 30 "the provider's history-page route serves its history" history_page_answered "$PROVIDER_CONSOLE" provider

# --- the ask, recorded: one that nobody answers ends in a sealed absence ----
# Each ask above was sealed as evidence_request before it was sent. Now the
# requester asks a node that is not on the mesh. With its deadline already
# passed, the window closes 60 s after the ask is recorded (the minimum), and
# the requester then seals recorded_absence citing it. The tool call itself
# fails: nothing can be reached. The window does not wait for it.
unanswered_peer=$(printf '%064d' 7)
curl -sS --max-time 90 -X POST -H 'content-type: application/json' \
  "http://127.0.0.1:$REQUESTER_CONSOLE/api/plugins/capsules/tools/mesh_evidence_request" \
  -d "$(jq -cn --arg p "$unanswered_peer" \
  --arg d "$(date -u +%Y-%m-%dT%H:%M:%SZ)" '{peer_id: $p,
    request: {subject: {full_history: null}, coverage: {min_freshness: 1}, derivation: "history_card/1", deadline: $d}}')" \
  > "$out/unanswered.json" 2>&1 || true

# --- the referee: a twin pair put to the provider, its verdict on both chains
# The requester holds two twins' halves of the first exchange and puts the pair
# to the provider over the mesh; the provider's answer to that exchange is the
# referee answer. The provider signs the verdict, seals adjudication_issued,
# and delivers the verdict to the requester, which seals adjudication_received.
E2E_PROVIDER_DIR=$(plugin_data provider) E2E_REQUESTER_DIR=$(plugin_data requester) \
  E2E_FIRST_EXCHANGE=$out/first-exchange.json E2E_ADJUDICATE_REQUEST=$out/adjudicate.json \
  setup put_twin_halves_on_the_requester
tool "$REQUESTER_CONSOLE" mesh_evidence_request "$(jq -cn --arg p "$provider_id" \
  --slurpfile r "$out/adjudicate.json" '{peer_id: $p, request: $r[0], verify: false}')" > "$out/verdict.json"
jq -e '.adjudication_verdict == 1 and (.verdict_capsule.capsule_id | type == "string")' "$out/verdict.json" > /dev/null \
  || { echo "the provider issued no verdict:" >&2; cat "$out/verdict.json" >&2; exit 1; }
echo "referee verdict: $(jq -r .verdict "$out/verdict.json")"
tool "$PROVIDER_CONSOLE" deliver_adjudication "$(jq -cn --arg p "$requester_id" \
  --slurpfile v "$out/verdict.json" '{peer_id: $p, verdict_capsule: $v[0].verdict_capsule}')" > "$out/delivered.json"
jq -e '.status == "received"' "$out/delivered.json" > /dev/null \
  || { echo "the requester did not hold the verdict:" >&2; cat "$out/delivered.json" >&2; exit 1; }
# grep -c reads all of it: a grep -q that stops early would fail chain-lines'
# write, and pipefail would read that as no match.
sealed() { [ "$(chain requester | grep -c '"adjudication_received"')" -gt 0 ]; }
wait_for 30 "the requester sealed its adjudication_received record" sealed

absent() { [ "$(chain requester | grep -c '"recorded_absence"')" -gt 0 ]; }
wait_for 180 "the requester sealed the absence of its unanswered ask" absent

# --- a third node corroborates one exchange with both sides -----------------
# The corroborator (Z) asks the requester (X) for its half of the run's first
# exchange, keyed on the client nonce X's record binds, then the provider (Y)
# for Y's half, and checks each answer under that node's key. It is given
# X's record and both nodes' keys; both nodes now run, so the requester's id
# is known. First with the provider declining (off), then with it
# answering.
# Both defaults are on; the requester's is set anyway so the run does not
# depend on it, and the provider's is turned off for the declined run.
setting requester 'share_exchange_corroboration = "on"'
setting provider 'share_exchange_corroboration = "off"'
NODE_ENV=(CAPSULES_PEER_KEYS="$(jq -cn --arg p "$provider_id" --arg pk "$provider_key" \
  --arg r "$requester_id" --arg rk "$requester_key" '{($p): $pk, ($r): $rk}')")
start_node corroborator "$CORROBORATOR_API" "$CORROBORATOR_CONSOLE" --client --join "$token"
wait_for 300 "the corroborator has joined the mesh" lists_model "$CORROBORATOR_API"
# Both sides answer the corroborator only once its key is bound to its node.
wait_for 120 "the corroborator's plugin has written its key" has_key corroborator
corroborator_key=$(node_key corroborator)
corroborator_id=$(curl -fsS "http://127.0.0.1:$CORROBORATOR_CONSOLE/api/diagnostics/network" | jq -er '.node_id')
with_corroborator() {
  jq -cn --argjson keys "$1" --arg z "$corroborator_id" --arg zk "$corroborator_key" '$keys + {($z): $zk}'
}
setting provider "peer_keys = '$(with_corroborator "$provider_keys")'"
setting requester "peer_keys = '$(with_corroborator "$CAPSULES_PEER_KEYS")'"
# Read the whole chain first: jq's first() stops reading, and a closed pipe
# would fail the pipeline under pipefail.
requester_chain=$(chain requester)
jq -cn 'first(inputs | select(.model_attestation.compute_attestation["x-mesh-poc-v1"].role? == "requested"))' \
  <<<"$requester_chain" > "$out/x-record.json"
[ -s "$out/x-record.json" ] || { echo "no requested half in the requester's chain" >&2; exit 1; }
# corroborate NAME Y_STATE: one historical reference, kept as NAME.json; it
# passes when X's half was obtained and the provider's outcome is Y_STATE.
corroborate() {
  tool "$CORROBORATOR_CONSOLE" historical_reference "$(jq -cn --arg x "$requester_id" \
    --arg y "$provider_id" --slurpfile rec "$out/x-record.json" '{x_peer: $x, x_record: $rec[0],
    ys: [{peer_id: $y, frame: {basis: "x_record_names_y"}}]}')" > "$out/$1.json" \
    && jq -e --arg s "$2" '.x.outcome.state == "half_obtained" and .ys[0].outcome.state == $s' \
      "$out/$1.json"
}
wait_for 60 "the provider declines, under its key" corroborate corroboration-declined signed_refusal
setting provider 'share_exchange_corroboration = "on"'
wait_for 60 "both halves agree, each under its node's key" corroborate corroboration-agreed agree

# --- join again after the first exchange: now it is complete ----------------
wait_for 120 "join on the requester says it has joined" joined

# --- the provider binds its node key to its operator's Nostr key -----------
# join's ceremony, with a test Nostr key standing in for the operator's signer
# (crates/evidence-plugin/src/controller_binding_e2e_setup.rs): join with the
# operator's key returns the event to sign, and join with the signed event
# stores the binding. join refuses a binding of another node's key; the
# requester then finds the binding in the provider's commitment by its
# digest alone.
binding_setup() {
  (cd "$repo/crates/evidence-plugin" &&
    E2E_BINDINGS=$out e2e_cargo test --locked --bin capsules -- --ignored --exact \
      "controller_binding_e2e_setup::$1" > "$logs/setup-$1.log" 2>&1) \
    || { cat "$logs/setup-$1.log" >&2; return 1; }
}
binding_setup write_controller
tool "$PROVIDER_CONSOLE" join "$(jq -cn --arg c "$(cat "$out/controller.txt")" '{controller: $c}')" \
  > "$out/binding-begin.json"
jq -e '.controller_binding_ceremony.event' "$out/binding-begin.json" > "$out/ceremony-event.json"
binding_setup sign_event
tool "$PROVIDER_CONSOLE" join "$(jq -cn --slurpfile e "$out/signed-event.json" '{controller_event: $e[0]}')" \
  > "$out/binding-join.json"
code=$(curl -sS -o "$out/binding-refused.json" -w '%{http_code}' -X POST -H 'content-type: application/json' \
  -d "$(jq -cn --slurpfile b "$out/binding-other.json" '{controller_binding: $b[0]}')" \
  "http://127.0.0.1:$PROVIDER_CONSOLE/api/plugins/capsules/tools/join")
[ "$code" != 200 ] || { echo "join took a binding of another node's key" >&2; exit 1; }
fetched() {
  tool "$REQUESTER_CONSOLE" mesh_commitment_fetch "$(jq -cn --arg p "$provider_id" '{peer_id: $p}')" \
    > "$out/fetched-commitment.json" \
    && jq -e '.commitment.controller_binding.digest | type == "string"' "$out/fetched-commitment.json"
}
wait_for 60 "the requester fetched the provider's commitment, naming its binding" fetched

# --- the switch off: a signed leave -----------------------------------------
sed -i.bak 's/^join_network = "on"$/join_network = "off"/' "$(node_home requester)/config.toml"
wait_for 120 "the reporter holds the requester's signed leave" holds leave
left() { tool "$REQUESTER_CONSOLE" join '{}' | jq -e '.network.acknowledged.kind == "leave/1"'; }
wait_for 60 "the requester recorded the reporter's acknowledgement of its leave" left

stop_nodes

# --- the scenario checks, over copies of what each node wrote ---------------
mkdir -p "$out/data"
cp -a "$(plugin_data requester)" "$out/data/requester"
cp -a "$(plugin_data provider)" "$out/data/provider"
cp -a "$(plugin_data corroborator)" "$out/data/corroborator"
# Built with test-period-policy (CAPSULES_TEST_PERIOD_LENGTH_S is exported
# above), so the checks know the Service History definition the nodes ran.
cd "$repo/crates/evidence-plugin"
E2E_HOST_ANNOUNCES=$host_announces \
  E2E_REQUESTER_DIR=$out/data/requester E2E_PROVIDER_DIR=$out/data/provider E2E_EXCHANGES=$EXCHANGES_TOTAL \
  E2E_REQUEST_TYPES=$REQUEST_TYPES E2E_JOIN_DIR=$out E2E_UNANSWERED_PEER=$unanswered_peer E2E_CORROBORATOR_DIR=$out/data/corroborator \
  e2e_cargo test --locked --bin capsules --features test-period-policy -- --ignored --test-threads=1 two_node_e2e::

# --- the History pages the live nodes served, built and opened offline ------
cd "$repo/web-ui"
E2E_HISTORY_PAGES=$out pnpm exec vitest run src/features/capsules/lib/history-page.e2e.test.ts
