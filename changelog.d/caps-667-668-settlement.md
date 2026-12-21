### Fixed

- **A settlement report check that could not run says so (Mesh-LLM/capsules-plugin#667).** When the check of a report folder returns no verdict (for example, a report made on another machine, which records that machine's capsulectl and plugin folders), the Reports button now says the check could not run, that this does not mean the page or its seal is wrong, and to make the report again on this machine with `scripts/settlement-report.sh`. It no longer says "did not match its seal" for that case; a real mismatch keeps that wording.

### Changed

- **The settlement report script, its tests and CI use evidencebook, not the archived evidencebook-skills (Mesh-LLM/capsules-plugin#668).** `scripts/settlement-report.sh --skills` now takes an evidencebook checkout (`judge/report.sh`, `packs/inference-deals/compiled/compiled.json`) and pins the wording pack at `compiler/wording/inference-deals-settlement-en.json` (sha256 `6893734fc3bde48629507647feda8860a65348af57a0ddb2670bb8c88a686c38`). The real-capsulectl test reads `vectors/skills/inference-deals/payer.jsonl` and takes `EVIDENCEBOOK` instead of `EVIDENCEBOOK_SKILLS`; the CI job clones evidencebook main only and records its SHA. A node that runs the script must pass an evidencebook checkout to `--skills`.
- **INSTALL.md says what `--with-receipts` needs (Mesh-LLM/capsules-plugin#96).** Set `CAPSULES_SHARE_SETTLEMENT_RECEIPTS=on` in the script's environment (`config.toml` alone holds every receipt), and keep `capsulectl-deal` beside `capsulectl`.
