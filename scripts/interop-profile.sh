#!/usr/bin/env bash
# interop-profile.sh ACTIONSTATE AAC: this node's replies to the evidence
# interoperability profile's requests (src/interop_profile_run.rs), judged by
# the profile's reference verifier. ACTIONSTATE is an actionstate checkout
# (test/interop/python-profile/verify_responder.py), AAC an
# agent-action-capsule checkout (the verifier's library and the vectors);
# neither is changed. PYTHON (default python3) needs `cryptography`.
set -euo pipefail
actionstate=${1:?usage: $0 ACTIONSTATE AAC} aac=${2:?usage: $0 ACTIONSTATE AAC}
actionstate=$(cd "$actionstate" && pwd) aac=$(cd "$aac" && pwd)
here=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
CAPSULES_INTEROP_DIR="$work" cargo test --locked --manifest-path "$here/crates/evidence-plugin/Cargo.toml" \
  --bin capsules -- interop_profile_run
for v in v0 v1; do
  status=0
  "${PYTHON:-python3}" -I "$actionstate/test/interop/python-profile/verify_responder.py" \
    "$aac" "$work/responder-$v.json" > "$work/$v.log" || status=$?
  cat "$work/$v.log"
  node "$here/scripts/interop-profile-check.mjs" \
    "$here/scripts/interop-profile-expected.json" "$v" "$status" "$work/$v.log" \
    "$work/responder-$v.json" "$aac/vectors/interop-profile-$v/vectors.json"
done
