### Changed

- **Agent-facing files (action-state-group/evidencebook#2459).** The repository root has an `AGENTS.md`, and `skills/capsules-evidence/SKILL.md` now lists `--data-dir`, doctor's `--port` and the `--json` error codes, matching `capsules --help`. `checkpointed-local-log` is declared under its package name instead of the `cll` alias (Mesh-LLM/capsules-plugin#494); the build and `Cargo.lock` are unchanged.
