#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Tier 2, the whole run: everything .github/workflows/e2e.yml's two-node job
# checks, in the same order, on this machine. CI and scripts/check.sh both run
# this script, so a local pass covers what the pull request's run checks.
#
#   scripts/e2e.sh [INPUTS_DIR [OUT_DIR]]
#
# INPUTS_DIR (default $E2E_INPUTS, else ~/.cache/capsules-plugin-e2e) keeps the
# pinned mesh-llm release for this host and the model (scripts/e2e-inputs.env).
# Both are checked against their SHA-256 every run: a file that is missing or
# does not match is downloaded again, and a download takes its final name only
# once it matches, so a cache never keeps a wrong file.
# OUT_DIR (default $E2E_OUT, else a new temporary directory) gets the node
# logs (logs/) and their homes (nodes/, data/, holding each node's signing
# key: never upload it). A temporary directory this script made is removed when
# it exits, however it exits, unless E2E_KEEP=1 (then its path is printed); an
# OUT_DIR or E2E_OUT you name is never removed. Needs web-ui's dependencies
# (`pnpm install`).
# The nodes bind fixed ports (9401-9413): one run per machine at a time.
#
# Linux x86_64 (CI's runner) and macOS arm64 have a pinned release.
# E2E_MESH_LLM (an absolute path to a mesh-llm binary, with whatever native
# runtime it needs in the environment) is run instead of the pinned release,
# which is then fetched only for the Ollama leg's baseline.
# E2E_HOST_SEALS_BOTH_HALVES=1 says the mesh-llm under test is a main build that
# seals both halves of an exchange alike (Mesh-LLM/mesh-llm#3449), so the
# request-type declarations drop the stock release's host gaps; set it with
# E2E_MESH_LLM or E2E_OLLAMA_MESH_LLM when that binary is a main build. The
# Ollama leg's stock baseline always runs with it 0.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
# shellcheck source=failed-tests.sh
. "$root/scripts/failed-tests.sh"
# shellcheck source=e2e-inputs.env
. "$root/scripts/e2e-inputs.env"

case "$(uname -s)/$(uname -m)" in
  Linux/x86_64) asset=$MESH_LLM_ASSET_LINUX_X86_64 sha=$MESH_LLM_SHA256_LINUX_X86_64 ;;
  Darwin/arm64) asset=$MESH_LLM_ASSET_DARWIN_ARM64 sha=$MESH_LLM_SHA256_DARWIN_ARM64 ;;
  *) echo "e2e: no pinned mesh-llm release for $(uname -s)/$(uname -m)" >&2; exit 2 ;;
esac

inputs=${1:-${E2E_INPUTS:-$HOME/.cache/capsules-plugin-e2e}}
# shellcheck source=e2e-out-dir.sh
. "$root/scripts/e2e-out-dir.sh"
e2e_out_dir "${2:-}"
mkdir -p "$inputs" "$out"
inputs=$(cd "$inputs" && pwd) out=$(cd "$out" && pwd)
echo "e2e: inputs $inputs, output $out"

sha256() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }

matches() { [ -f "$1" ] && [ "$(sha256 "$1" | cut -d' ' -f1)" = "$2" ]; }
# fetch FILE URL SHA256: keep FILE if it matches, else download and check it.
fetch() {
  local file=$inputs/$1
  matches "$file" "$3" && return
  rm -f "$file"
  "$root/scripts/retry.sh" curl -fsSL --retry 3 --retry-all-errors -o "$file.part" "$2"
  matches "$file.part" "$3" || { rm -f "$file.part"; echo "e2e: $2 does not match SHA-256 $3" >&2; exit 1; }
  mv "$file.part" "$file"
}
fetch "$MODEL_FILE" "$MODEL_URL" "$MODEL_SHA256"

# Fetch and unpack the release. The archive holds one directory,
# mesh-bundle/: the binary and the native runtime it finds beside itself. Keep
# them together.
stock=
if [ -z "${E2E_MESH_LLM:-}" ] || [ -n "${E2E_OLLAMA_MESH_LLM:-}" ]; then
  fetch "$asset" "https://github.com/Mesh-LLM/mesh-llm/releases/download/v$MESH_LLM_VERSION/$asset" "$sha"
  rm -rf "$out/mesh-llm"
  mkdir -p "$out/mesh-llm"
  tar -xzf "$inputs/$asset" -C "$out/mesh-llm"
  stock=$out/mesh-llm/mesh-bundle/mesh-llm
  test -x "$stock"
fi
mesh_llm=${E2E_MESH_LLM:-$stock}
test -x "$mesh_llm"

# cargo with the dependencies optimised. A debug build runs every dependency
# unoptimised, and `capsules chain-lines` verifies each record's Ed25519
# signature in curve25519-dalek field arithmetic: on CI's runner a read cost
# about 12 ms per record, CPU-bound (chain-reads.tsv, PR #644), and a run read
# its chains about 120 times while they grew to 1100 records. With every
# dependency at opt-level 3 the same read is about five times faster on
# macOS arm64; the workspace crate stays unoptimised (debug assertions and
# line info kept), and no read or check is changed. Cargo has no environment
# variable for a per-package profile, so each call passes --config. The same
# function is in scripts/e2e-two-node.sh, which also runs on its own.
e2e_cargo() {
  local sub=$1
  shift
  cargo "$sub" --config 'profile.dev.package."*".opt-level=3' "$@"
}

# Build the plugin and the scenario checks. test-period-policy: the Service
# History step runs two-minute periods instead of weekly ones. No release
# build enables it.
(
  cd crates/evidence-plugin
  e2e_cargo build --locked --features test-period-policy --bin capsules
  e2e_cargo test --locked --bin capsules --no-run
  e2e_cargo test --locked --bin capsules --features test-period-policy --no-run
)

# The virtual-model leg (Mesh-LLM/capsules-plugin#619), when the mesh-llm
# under test publishes a virtual-model exchange (E2E_VIRTUAL_MODEL=1; a main
# build from mesh-llm#3471 on).
if [ "${E2E_VIRTUAL_MODEL:-}" = 1 ]; then
  (cd crates/evidence-plugin && e2e_cargo build --locked --example e2e_virtual_model)
  env E2E_VIRTUAL_ONLY=1 \
    E2E_VIRTUAL_PLUGIN="$root/crates/evidence-plugin/target/debug/examples/e2e_virtual_model" \
    scripts/e2e-two-node.sh "$mesh_llm" "$root/crates/evidence-plugin/target/debug/capsules" \
    "$inputs/$MODEL_FILE" "$out/virtual"
fi

# The Ollama leg, when a mesh-llm that names the serving plugin is given
# (E2E_OLLAMA_MESH_LLM: its binary; a real Ollama server must be listening at
# E2E_OLLAMA_URL, default http://127.0.0.1:11434/v1, and list $OLLAMA_MODEL;
# E2E_OLLAMA_RUNTIME: the native runtime directory that build needs, if any).
# That build must pass; the stock release above must FAIL the same check on the
# provider's missing record, which shows the check tests the host's signal and
# not only the plugin. E2E_ONLY_OLLAMA=1 stops after it.
if [ -n "${E2E_OLLAMA_MESH_LLM:-}" ]; then
  case "$(uname -s)/$(uname -m)" in
    Linux/x86_64) adapter=$ADAPTER_ASSET_LINUX_X86_64 adapter_sha=$ADAPTER_SHA256_LINUX_X86_64 ;;
    Darwin/arm64) adapter=$ADAPTER_ASSET_DARWIN_ARM64 adapter_sha=$ADAPTER_SHA256_DARWIN_ARM64 ;;
  esac
  fetch "$adapter" "https://github.com/Mesh-LLM/openai-endpoint-plugin/releases/download/v$ADAPTER_VERSION/$adapter" "$adapter_sha"
  plugin_bin=$root/crates/evidence-plugin/target/debug/capsules
  ollama_env=(E2E_OLLAMA_ONLY=1 E2E_OLLAMA_MODEL="$OLLAMA_MODEL" E2E_OLLAMA_ARCHIVE="$inputs/$adapter")
  echo "e2e: Ollama leg, mesh-llm $E2E_OLLAMA_MESH_LLM (must pass)"
  env "${ollama_env[@]}" ${E2E_OLLAMA_RUNTIME:+MESH_LLM_NATIVE_RUNTIME_BUNDLE_DIR="$E2E_OLLAMA_RUNTIME"} \
    scripts/e2e-two-node.sh "$E2E_OLLAMA_MESH_LLM" "$plugin_bin" "$inputs/$MODEL_FILE" "$out/ollama-branch"
  echo "e2e: Ollama leg, stock mesh-llm $MESH_LLM_VERSION (must fail on the provider's missing record)"
  if stock_text=$(env "${ollama_env[@]}" E2E_HOST_SEALS_BOTH_HALVES=0 scripts/e2e-two-node.sh "$stock" "$plugin_bin" "$inputs/$MODEL_FILE" "$out/ollama-stock" 2>&1); then
    echo "$stock_text"
    echo "::error::the Ollama leg passed on stock mesh-llm $MESH_LLM_VERSION, which does not name the serving plugin"
    exit 1
  fi
  grep -Fq "the provider sealed 0 served halves of the backend's model" <<< "$stock_text" \
    || { echo "$stock_text"; echo "::error::stock mesh-llm failed the Ollama leg, but not on the provider's missing record"; exit 1; }
  if [ "${E2E_ONLY_OLLAMA:-}" = 1 ]; then echo "e2e: ok (Ollama leg only)"; exit 0; fi
fi

# The vLLM leg (#627), when E2E_VLLM_MESH_LLM names a mesh-llm that names the
# serving plugin: the same checks against a vLLM server already listening at
# E2E_VLLM_URL (default http://127.0.0.1:8000/v1) and serving $VLLM_MODEL.
# E2E_ONLY_OLLAMA=1 stops before it; E2E_ONLY_VLLM=1 stops after it.
if [ -n "${E2E_VLLM_MESH_LLM:-}" ]; then
  case "$(uname -s)/$(uname -m)" in
    Linux/x86_64) adapter=$ADAPTER_ASSET_LINUX_X86_64 adapter_sha=$ADAPTER_SHA256_LINUX_X86_64 ;;
    Darwin/arm64) adapter=$ADAPTER_ASSET_DARWIN_ARM64 adapter_sha=$ADAPTER_SHA256_DARWIN_ARM64 ;;
  esac
  fetch "$adapter" "https://github.com/Mesh-LLM/openai-endpoint-plugin/releases/download/v$ADAPTER_VERSION/$adapter" "$adapter_sha"
  echo "e2e: vLLM leg, mesh-llm $E2E_VLLM_MESH_LLM (must pass)"
  env E2E_OLLAMA_ONLY=1 E2E_BACKEND=vllm E2E_OLLAMA_MODEL="$VLLM_MODEL" \
    E2E_OLLAMA_URL="${E2E_VLLM_URL:-http://127.0.0.1:8000/v1}" E2E_OLLAMA_ARCHIVE="$inputs/$adapter" \
    ${E2E_VLLM_RUNTIME:+MESH_LLM_NATIVE_RUNTIME_BUNDLE_DIR="$E2E_VLLM_RUNTIME"} \
    scripts/e2e-two-node.sh "$E2E_VLLM_MESH_LLM" "$root/crates/evidence-plugin/target/debug/capsules" \
    "$inputs/$MODEL_FILE" "$out/vllm"
  if [ "${E2E_ONLY_VLLM:-}" = 1 ]; then echo "e2e: ok (vLLM leg only)"; exit 0; fi
fi

# Two nodes, three exchanges, a third node corroborates, then the scenario
# checks; the History pages the nodes served are opened by web-ui's runner.
# Without E2E_MESH_LLM this runs the stock release, whatever the flag says (a
# local run with only E2E_OLLAMA_MESH_LLM set reaches here with it 1).
[ -n "${E2E_MESH_LLM:-}" ] || E2E_HOST_SEALS_BOTH_HALVES=0
export E2E_HOST_SEALS_BOTH_HALVES
scripts/e2e-two-node.sh "$mesh_llm" crates/evidence-plugin/target/debug/capsules \
  "$inputs/$MODEL_FILE" "$out"

cd crates/evidence-plugin

# The same checks over the same run, against a receiver built without its
# claim checks: attacks B and D must then FAIL, which shows they test the
# receiver and not only the data. The mutant must build first, so a compile
# error can never pass as "the mutant was caught".
e2e_cargo test --locked --bin capsules --features mutant-record-push-skips-claims --no-run
# The mutant runs' stderr, kept apart from stdout (scripts/failed-tests.sh).
errors=$(mktemp "$out/mutant-stderr.XXXXXX")
if out_text=$(E2E_REQUESTER_DIR="$out/data/requester" E2E_PROVIDER_DIR="$out/data/provider" E2E_EXCHANGES=3 \
    e2e_cargo test --locked --bin capsules --features mutant-record-push-skips-claims \
    -- --ignored --test-threads=1 two_node_e2e::attack_ 2>"$errors"); then
  echo "$out_text"
  cat "$errors"
  echo "::error::the attack checks passed a receiver that skips the claim checks"
  exit 1
fi
missing=$(each_failed "$(failed_tests <<<"$out_text")" 'two_node_e2e::attack_b_[a-z_]*' 'two_node_e2e::attack_d_[a-z_]*') \
  || { echo "$out_text"; cat "$errors"; echo "::error::the mutant was not caught: no failed test matches $missing"; exit 1; }

# The plugin under the real host (tests/host_runtime_e2e.rs, ignored unless
# MESH_LLM_HOST_BIN is set), then a build that serves a blocked model, which
# the real host's routing must not hide: the blocked-model case must FAIL.
# Last, because the mutant build replaces the executable the steps above ran.
export MESH_LLM_HOST_BIN="$mesh_llm"
e2e_cargo test --locked --test host_runtime_e2e -- --ignored --test-threads=1
e2e_cargo test --locked --test host_runtime_e2e --features mutant-blocked-model-served --no-run
if out_text=$(e2e_cargo test --locked --test host_runtime_e2e --features mutant-blocked-model-served \
    -- --ignored --test-threads=1 denies_blocked_model_end_to_end_through_real_host 2>"$errors"); then
  echo "$out_text"
  cat "$errors"
  echo "::error::the real-host tests passed a build that serves a blocked model"
  exit 1
fi
each_failed "$(failed_tests <<<"$out_text")" denies_blocked_model_end_to_end_through_real_host >/dev/null \
  || { echo "$out_text"; cat "$errors"; echo "::error::the mutant failed, but not on the blocked-model case"; exit 1; }
rm -f "$errors" # kept after a failure, whose log is printed above

echo "e2e: ok"
