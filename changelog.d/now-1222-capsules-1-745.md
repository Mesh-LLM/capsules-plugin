### Fixed

- **CI's vLLM server starts without its optional kernel warmup (#745).** Its CPU engine hung there and the two-node job on mesh-llm main failed before testing anything. A start that still does not answer now prints the server's Python stacks.
