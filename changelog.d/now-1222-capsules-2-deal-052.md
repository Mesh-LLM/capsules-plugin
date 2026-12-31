### Changed

- The deal record crate is `actionstate-deal` 0.52.2, and the ledger is written with `capsule-evidence` 0.0.22 and `capsule-evidence-store` 0.0.8. Records, checkpoints and proofs already stored are unchanged. A ledger write that breaks a database constraint other than "this record already exists" is now reported as a storage error instead of being taken for an existing record.
