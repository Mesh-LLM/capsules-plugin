### Fixed

- **A split exchange whose main record fails to sign leaves none of its stage or main records behind (Mesh-LLM/capsules-plugin#697).** The stage-exchange records and the main record are now sealed and signed in memory first and appended together, so a signing failure no longer leaves stage records on the ledger that no exchange cites (a new nonce's subject-root record, written before them, may stay).

### Added

- **A node that signs its records with ML-DSA-65 takes a TEE quote for them, which #465 left out (Mesh-LLM/capsules-plugin#698).** The quote's REPORT_DATA is bound under a second binding version, `x-mesh-poc-v1/tee-binding/v2-ml-dsa`, whose last input is the record key's RFC 9679 thumbprint (the record's `key_id`) in place of the Ed25519 public key. On a host with a TDX quote source it takes one as an Ed25519 node does. The reader checks such a record against the ML-DSA public keys it holds; Ed25519 records keep their first binding and verify as before.
