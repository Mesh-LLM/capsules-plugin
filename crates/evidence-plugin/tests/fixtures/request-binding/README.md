# A saved (sent, answer) pair

`sent.json` is the exact octets a requester wrote to a peer (the `sent` member of a
`mesh_evidence_request` reply with `"include_sent": true`, base64-decoded). `answer.json` is the
`answer` member beside it: the refusal the peer signed. The test responder has no mesh id of its
own, so it refuses a signed request `capacity_exceeded`; the refusal still names the SHA-256 of the
octets it read, which is what `request_binding` checks.

`tests/mesh_evidence_bridge_interop.rs` makes the pair
(from the repository root: `CAPSULES_WRITE_FIXTURES=1 cargo test --manifest-path
crates/evidence-plugin/Cargo.toml --test mesh_evidence_bridge_interop include_sent`) and checks the
digest offline. AAC's reference verifier checks it too, offline, from a checkout of
[agent-action-capsule](https://github.com/action-state-group/agent-action-capsule) (stdlib only,
nothing to install). Run from this directory, with `AAC` set to that checkout:

```sh
PYTHONPATH="$AAC/python" python3 - <<'EOF'
import json
from agent_action_capsule.interop_profile import (
    Exchange, InteropVerifier, Message, TrustPolicy, VerificationPolicy)

sent = open("sent.json", "rb").read()
answer = open("answer.json", "rb").read()
trust = TrustPolicy.from_dict({"responder_keys": [json.loads(answer)["key_id"]]})
verifier = InteropVerifier(trust, VerificationPolicy(), json.loads(answer)["issued_at"])
result = verifier.verify([Exchange(Message(sent, "application/json"),
                                   [Message(answer, "application/json")])])
reply = result.exchanges[0].replies[0]
for p in reply.properties:
    print(p.property, p.status)
status = {p.property: p.status for p in reply.properties}
assert status["request_binding"] == status["refusal_signature"] == "PASS", status
EOF
```
