### Added

- **A node answers a deterministic CBOR evidence request, in CBOR (Mesh-LLM/capsules-plugin#242).** The `evidence-request/1` stream reads a request in either encoding and replies in the same one, as agent-action-capsule `spec/interop-profile-v2.md` §11.4.1 says; the request digest is over the octets received. Deployed nodes send JSON and get the same JSON as before. A CBOR reply carries no `witness_receipts`. A node still asks in JSON.
