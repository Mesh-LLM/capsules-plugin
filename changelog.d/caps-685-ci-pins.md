### Changed

- **The settlement-report CI job builds `capsulectl` from `capsule-evidence` main, not `capsule-cli`, and fails when a checkout has no commit (Mesh-LLM/capsules-plugin#685).** The job's summary (and the AAC registry step) now record each repository and its full commit SHA; an empty SHA stops the step instead of being printed. The pin comments in `Cargo.toml` name the issues that track the unpublished crates (#464, #52); no pin changed.
