### Changed

- **Breaking: The plugin refuses to start while `CAPSULES_ADMISSION_ALLOW`, `CAPSULES_ADMISSION_DENY` or `CAPSULES_ADMISSION_DEFAULT` is set (Mesh-LLM/capsules-plugin#426).** Unset them first: set **Peers to admit** (`admission_allow`) and **Peers on neither list** (`admission_default`) in the console, and block denied peers in mesh-llm's peer blocks. **Do it before upgrading:** under the default `best_effort` grant mesh-llm routes to every peer while the plugin is not running, denied ones included; under a `required` grant it refuses every request.
