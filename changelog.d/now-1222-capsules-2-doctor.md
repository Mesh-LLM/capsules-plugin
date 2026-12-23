### Changed

- **`capsules doctor` says first when the price rule is off (#392).** On a mesh-llm that sends no prices, the first finding reads `price rule: not checked - inactive: ...` and says what that means for the node; before, only the `--json` output carried the warning.
