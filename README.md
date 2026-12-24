# capsules

A [mesh-llm](https://github.com/Mesh-LLM/mesh-llm) plugin that keeps a signed,
hash-chained record of every exchange a node serves or asks for, on that
node's own disk, and adds an **Evidence** page to the mesh-llm console. The
page shows the peers this node exchanged with, each exchange, and whether the
node's log still verifies.

Records follow the [Agent Action Capsule](https://github.com/action-state-group/agent-action-capsule)
format (see also [agentactioncapsule.org](https://agentactioncapsule.org)):
JCS-canonical JSON, Ed25519 COSE_Sign1 signatures (ML-DSA-65 when the operator chooses it), and a checkpointed Merkle log. The plugin is Rust; the
page is a TypeScript bundle the plugin serves through mesh-llm's plugin web UI.

## Who it is for

Operators of a mesh-llm node who want a local record of each exchange the node
serves or asks for, one they can check themselves later. A second node that
also runs the plugin adds an exchange confirmed by both sides (see below).

## The plugin's id

The plugin's id is **`capsules`**: the name it installs under, its data
directory, its settings' prefix (`CAPSULES_*`) and its page route
(`/plugins/capsules/evidence`). Release assets are named
`capsules-<version>-<target>.tar.gz` (`.zip` on Windows). The repository is
`Mesh-LLM/capsules-plugin`; it was `Mesh-LLM/capsules`, and GitHub redirects the
old name for downloads. Use the new name with `gh attestation verify --repo`:
the old one fails.

Until 0.1.3 the plugin was called `capsule-emit-mesh`. A node upgrading from
it keeps its key and records: see "Upgrading from capsule-emit-mesh" in
[`INSTALL.md`](INSTALL.md).

## Install

Needs a mesh-llm node (0.77 or newer; 0.78 or newer for exchanges confirmed by
both sides), on macOS arm64, Linux x86_64/arm64 (glibc 2.35 or newer) or
Windows x86_64 or ARM64. On macOS or Linux, from the download directory
(`VERSION` is the release GitHub marks Latest, without the leading `v`, resolved
here from the redirect of the Latest URL):

```bash
VERSION=$(curl -fsSLI -o /dev/null -w '%{url_effective}' \
  https://github.com/Mesh-LLM/capsules-plugin/releases/latest | sed 's|.*/v||')
test -n "$VERSION" || { echo "could not find the latest release" >&2; exit 1; }
case "$(uname -s)-$(uname -m)" in
  Darwin-arm64)  TARGET=aarch64-apple-darwin ;;
  Linux-x86_64)  TARGET=x86_64-unknown-linux-gnu ;;
  Linux-aarch64) TARGET=aarch64-unknown-linux-gnu ;;
  *) echo "unsupported platform: $(uname -s)-$(uname -m)" >&2; exit 1 ;;
esac
BASE=https://github.com/Mesh-LLM/capsules-plugin/releases/download/v$VERSION
curl -fLO "$BASE/capsules-$VERSION-$TARGET.tar.gz"
curl -fLO "$BASE/SHA256SUMS"
{ sha256sum -c SHA256SUMS --ignore-missing || shasum -a 256 -c SHA256SUMS --ignore-missing; }   # must print OK for your file
mesh-llm plugins install --archive "capsules-$VERSION-$TARGET.tar.gz" \
  --name capsules --version "$VERSION"
mesh-llm plugins info capsules
```

Then restart the node; an installed plugin starts with it, and the console
gets an **Evidence** page. [`INSTALL.md`](INSTALL.md) has the same steps with
the attestation check (`gh attestation verify`), Windows, configuration and
upgrading.

Capsules asks mesh-llm for two request headers (from 0.81.0, so records can be
matched across nodes). The cost, on mesh-llm 0.79.0 up to 0.81.0: this node
can't serve live transcription (`/v1/realtime`) while capsules is on; on 0.79.0
and 0.80.0 that cost buys nothing. `mesh-llm plugins disable capsules` gets it
back and turns off all of capsules. From the release after 0.81.0, capsules
blocks it only if your own grant allows admission or sets
`failure_policy = "required"`; change that grant and restart the node to get it
back.
It refuses no peer unless you grant admission. See
[the grant](INSTALL.md#the-grant-the-install-carries).

## What works today

- The plugin installs on an unmodified mesh-llm, starts with the node, and adds
  the Evidence page.
- Each node seals its own record of every exchange, and the log's checkpoints
  and integrity checks work.
- By default (set `share_record_at_completion = off` to stop it), when mesh-llm identifies the other
  side of an exchange, the node sends it its own record at completion.
- A record pushed by the other side is received and checked in-process: the
  key that signed it (known to this node whatever peer id it arrives under),
  the signature, the claims, and a bundle's proof and
  checkpoint. It is held only if every check passes; anything else gets a
  signed refusal. Record requests are answered in-process too, under the
  sharing policy (see [docs/SHARING-POLICY.md](docs/SHARING-POLICY.md)).
- When you turn it on (off by default), twins that answered the same request
  differently get an independent check: a referee, chosen by yes/no
  eligibility rules, re-answers the twins' request (so it receives the
  prompt) and signs a verdict
  ([docs/TWIN-REFEREE-SELECTION.md](docs/TWIN-REFEREE-SELECTION.md)).
  Every pair with no verdict reads "Not adjudicated" with the reason, and is
  never counted against either twin. A pair exists only when a client marks
  two requests as one (the `x-mesh-twin-bracket` header); otherwise the page
  reads "Not adjudicated: no client marked these as a pair" and nothing is
  called. Asking a referee sends it the twins' request and both their answers.

**An exchange confirmed by both sides** needs mesh-llm 0.78 or later, which
tells the plugin which peer asked and which peer served (see
[Host changes](#host-changes)), and record push turned on at both ends with
each node's key configured (INSTALL.md). Push is on by default; on mesh-llm
0.77, or with it off, each node holds only its own record.

## Host changes

Changes to mesh-llm this plugin depends on or would use. Each is a generic
host feature; none names this plugin.

| Change | What it enables | Status |
| --- | --- | --- |
| Provider-side `payment.lifecycle.v1` events | the serving node's record of a paid exchange | mesh-llm#2108, in 0.78.0 |
| The exchange event on the paid serving path | paid exchanges are visible to plugins | mesh-llm#2109, in 0.78.0 |
| `requested_by_node_id` on the served side; `served_by_node_id` with request/response digests on the routed side | matching the two sides' records | mesh-llm#2138, in 0.78.0 |
| An operator's "stop routing to this peer" as a core router feature a plugin can request (behind the operator's `allow_peer_blocks`), plus a routing-choice event | acting on evidence without the plugin touching the router | mesh-llm#2142, in 0.78.0 |
| A plugin page can ask to be a primary console tab; the operator decides | a stable place for the Evidence page | mesh-llm#2130, in 0.78.0 |
| A plugin page can turn off the host's page header; contributions under a chat answer and in the Logs request inspector | the page's own header; the "sealed on this node" line | mesh-llm#2141 and #2140, in 0.78.0 |
| A built-in or default plugin can serve its web UI bundle | shipping this plugin by default | proposed |
| Per-request `skippy.stage.v1` events from split-inference stages | records for multi-stage requests | proposed |

## Repository layout

| Path | What |
| --- | --- |
| `crates/evidence-plugin/` | the plugin (Rust, `mesh-llm-plugin`) |
| `web-ui/` | the Evidence page, built into one ES module (`bundle/register-mesh-plugin-ui.js`) |
| `vectors/` | pinned test vectors; `vectors/SOURCES.md` says where each set comes from |
| `docs/` | sharing policy, verification chain, split-stage records, protocol notes, real-host tests |
| `plugin.toml`, `plugin.package.json` | the package marker and the reviewed plugin manifest |
| `scripts/` | packaging and repository checks |
| `gates/` | the plugin's mutant table, which `scripts/mutants.sh` runs |

The records are sealed by the [`capsule-evidence`](https://crates.io/crates/capsule-evidence)
crate on top of [`checkpointed-local-log`](https://crates.io/crates/checkpointed-local-log).
The answers to evidence requests and the log of requests made of
this node come from the [`evidencebook`](https://crates.io/crates/evidencebook) crate,
which reads the plugin's own ledger index. Those crates are developed and tested in
their own repositories.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Apache-2.0; every commit needs a DCO
sign-off (`git commit -s`).

## License

Apache-2.0. See [LICENSE](LICENSE).

The same guidance is published as a browsable site in
[docs-site](docs-site/). Run `npm run dev` in that directory to browse it
locally and `npm run build` to produce the static output.
