### Added

- **A plugin's virtual model is recorded (#619).** With a mesh-llm that publishes `dispatch_path: virtual_model` (mesh-llm#3471), the node seals the answer the plugin's virtual model gave, marked `virtual_model_answer`, with no model facts and no token counts, and each model call made for it records `parent_exchange_id`. The mesh-llm `main` leg of the end-to-end run checks both on two nodes.
