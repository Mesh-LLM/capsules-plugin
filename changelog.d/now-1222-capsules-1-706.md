### Fixed

- **The plugin finds the console of the mesh-llm that started it (Mesh-LLM/capsules-plugin#706).** It reads `CAPSULES_HOST_CONSOLE_URL`, then `MESH_LLM_CONSOLE_URL`, then `http://127.0.0.1:3131`. A node with another `--console` port then reads its peers' announced keys without any setting, and peers no longer refuse its pushed records for a key they do not know. mesh-llm sets the variable from the first release after v0.81.0 (mesh-llm#3468); on v0.81.0 and earlier, set `CAPSULES_HOST_CONSOLE_URL`.
