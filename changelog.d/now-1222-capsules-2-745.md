### Fixed

- **The e2e run retries a vLLM server that hangs at startup (Mesh-LLM/capsules-plugin#745).** `scripts/serve-vllm.sh` gives the server 300 s to answer, stops it and starts it once more, and keeps both logs; the two tries are the 600 s one start had. CI only.
