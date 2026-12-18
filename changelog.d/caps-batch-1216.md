### Changed

- **A stapled history card in a received deal half is checked through `evidencebook-deal` (Mesh-LLM/capsules-plugin#575).** The receiver calls `standard_history_check::check_staple`, so a `standard_history/1` card with a malformed value is refused, as the Goose node's check does; the `evidencebook-deal` pin moves to evidencebook 3590761f.
