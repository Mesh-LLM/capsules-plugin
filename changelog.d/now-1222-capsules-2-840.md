### Fixed

- `scripts/settlement-report.sh` now stops at once on a capsulectl older than v0.1.27, or without jq,
  PyYAML or rfc8785, instead of failing after it has published the records (Mesh-LLM/capsules-plugin#840).
