### Changed

- **The two-node run on mesh-llm main no longer declares host gaps that main has closed (Mesh-LLM/capsules-plugin#704).** mesh-llm main seals one request digest on both halves of `/v1/messages` and a response digest on both halves of streamed completions and messages (Mesh-LLM/mesh-llm#3449, the host side of #625 and #626), so `scripts/e2e.sh` now tells `scripts/e2e-two-node.sh` when it runs such a build and the request-type declarations drop `request-digest-differs`, `requested-response-digest-missing` and `served-response-digest-missing` there. The stock release keeps them.
