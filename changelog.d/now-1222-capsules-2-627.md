### Added

- **A two-node run of a vLLM backend (#627).** The mesh-llm `main` leg of the end-to-end run serves a small model from vLLM through the openai-endpoint adapter and checks the same records as for Ollama: one half on each side per request, with the token counts vLLM reported.
