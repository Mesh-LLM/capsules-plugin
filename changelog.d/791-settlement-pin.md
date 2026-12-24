### Fixed

- **A reworded settlement wording pack in evidencebook no longer turns CI red here (Mesh-LLM/capsules-plugin#791).** CI takes the report code from evidencebook's main and the wording pack from the commit `scripts/settlement-report.sh` now names beside its sha256. A daily check opens an issue when main's pack differs, with the new sha256 and the places to move.
