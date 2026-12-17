### Fixed

- **The plugin logs why it exits (Mesh-LLM/capsules-plugin#646).** When its runtime returns (the host ended the connection or asked it to shut down, or an error) and when any thread panics, the plugin logs the reason with its process id; before, a restart left no word from the plugin side.
