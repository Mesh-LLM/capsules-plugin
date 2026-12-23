### Added

- **A node says what it can be asked for (Mesh-LLM/capsules-plugin#242).** `GET /api/plugins/capsules/http/evidence-manifest` serves the evidence request manifest: profiles, request drafts, subject forms, derivations (the Service History instance this node's key serves among them) and the `evidence-request/1` binding. It is the same for every caller and holds no count, time or record digest. It is not at `/.well-known/evidence-manifest` because mesh-llm gives a plugin no origin-root route (Mesh-LLM/mesh-llm#3536). Nothing answers an ask over HTTP, so it names no `request_url`.
