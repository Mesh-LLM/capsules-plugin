### Added

- **This node answers the evidence interoperability profile's requests in CI (actionstate#131).** Its replies are judged by the profile's reference verifier under `evidence-interop/0` and `/1`. Seven cases per profile do not pass, and under `/1` the policy decline names `not_authorized` where the vector says `policy_declined`. The seven are because a record artifact's inclusion proof covers the `capsule_id` and not the artifact's SHA-256; `scripts/interop-profile-expected.json` records them.
