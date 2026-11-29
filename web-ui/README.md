# capsules Evidence page (mesh-llm plugin web UI bundle)

The Capsules archive ships the React bundle for **Evidence** at
`/plugins/capsules/evidence` and the Evidence links in Chat and Logs. MeshLLM
loads the bundle from the installed plugin. The links appear when Capsules can
match the exchange to a record.

```bash
pnpm install
pnpm typecheck && pnpm test     # unit suite
pnpm build                      # -> ../bundle/register-mesh-plugin-ui.js (one ES module)
```

## Use Capsules as a reference

1. [The manifest](../plugin.package.json) declares the bundle root, the
   `evidence` page, and the `evidence-chat` and `evidence-logs` contributions.
   The Rust declarations live in
   [`web_ui_manifest.rs`](../crates/evidence-plugin/src/web_ui_manifest.rs).
2. [`register-mesh-plugin-ui.tsx`](src/register-mesh-plugin-ui.tsx) maps those IDs
   to mount functions. Each mount creates a React root inside the element
   provided by the host and tears it down on unmount.
3. [`EvidenceChip.tsx`](src/features/capsules/contributions/EvidenceChip.tsx)
   sends a plugin-relative lookup through `host.network.fetchPlugin`. Logs
   uses the supplied exchange ID, and Chat uses the client nonce. A match
   links directly to its record on the Evidence page. An unavailable or
   unmatched lookup leaves the slot empty.
4. [`vite.config.ts`](vite.config.ts) builds the downloadable JavaScript with
   React included. The [packaging script](../scripts/package.sh) puts that
   module beside the native plugin in the same installable archive. A plugin
   update delivers the UI to a compatible MeshLLM console.

MeshLLM owns its request inspector and the node's diagnostic report. The
Evidence link and its wording live in this bundle. For a smaller starting
point, use the [MeshLLM React starter](https://github.com/Mesh-LLM/mesh-llm/tree/main/mesh/docs/plugins/exemplars/web-ui/react)
and the [plugin web UI contract](https://github.com/Mesh-LLM/mesh-llm/blob/main/mesh/docs/plugins/README.md#plugin-web-ui-projection-contract).

## Fixture mode (no node)

```bash
VITE_EVIDENCE_FIXTURES=/path/to/<captured-fixture-set> pnpm dev
# open http://127.0.0.1:5180/
```

The dev harness (`dev/`) mounts the page the way the console does:
`registerMeshPluginUi(host)` → `pages.evidence({ element, host })`. It uses a
standalone host, and a stand-in for the console's global stylesheet that
compiles **no** utilities, so a class the page's own sheet misses shows up
broken here instead of passing by accident. The fixture sets are the fork
console's captures (`scripts/capture-evidence-fixtures.mjs`). Each plugin
route is answered from the host route that captured the same data
(`dev/plugin-route-fixtures.ts`), and an uncaptured route is a 404, never
invented data. Without `VITE_EVIDENCE_FIXTURES`, `/api` is proxied to
`MESH_UI_API_ORIGIN` (default `http://127.0.0.1:3131`).

- `DATA-ROUTES.md`: the routes the page reads, and what the plugin must serve
- `VENDORED.md`: what came from the mesh-llm console, and what changed
