### Changed

- **The released capsule-evidence 0.0.20, store 0.0.6 and artifact 0.0.8 replace the git pin.** With them: checkpointed-local-log 0.13, evidence-request 0.12.0 and agent-action-capsule 0.22.0. Checkpoints keep the form the History page reads. The deal crate (`actionstate-deal` 0.0.1) still builds the older store beside it; the plugin calls only its record functions. One verdict is stricter: a record whose `decision_id` is not a string no longer verifies, as the Capsule draft §5.1 requires (no plugin version writes that member).
