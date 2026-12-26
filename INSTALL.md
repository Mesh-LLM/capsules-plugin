# Install the capsules plugin on a mesh-llm node

`capsules` is a mesh-llm plugin. It keeps a signed, hash-chained
record of every exchange this node serves or asks for, on this node's disk,
and adds an **Evidence** page to the console: the peers you exchanged with,
each exchange, and whether this node's log still verifies. It installs and
runs on an unmodified mesh-llm release (0.78 or newer). No other runtime is
needed.

## What's new in 0.1.10

**Upgrading from 0.1.9 needs nothing installed on the other node.** A twin pair's referee call
adjudicates again: on 0.1.9 it ended `referee_cannot_sign`, because the asker asked before the
referee had sealed its record of its own re-answer. The asker now asks again for up to about three
seconds while the referee refuses `referee_record_not_found`. Upgrade the node that asks; a referee
on 0.1.9 answers a 0.1.10 asker. A 0.1.10 referee also logs why it refuses an adjudicate request,
and a 0.1.10 asker logs why the referee's reply, or the stream to it, ended a call.

Details in [CHANGELOG.md](https://github.com/Mesh-LLM/capsules-plugin/blob/main/CHANGELOG.md).

## What's new in 0.1.9

**Upgrading from 0.1.8 needs nothing installed on the other node.** One answer changes for peers:
`served_summary/1` is retired (first item). A provider answers an asked exchange half as an Evidence
Bundle only from 0.1.9.

- **Two sharing settings now default to on (#163).** `share_adjudications` defaults to
  `deliver_to_subjects` and `share_exchange_corroboration` to `on`: a node that never set either now
  delivers a referee's verdict to the node it judges (a delivered verdict cannot be recalled) and
  answers a node that asks whether it holds its half of one exchange. Set either to `off` to keep the
  old behavior.
- **`served_summary/1` is no longer answered.** Now that the weekly Service History cells are
  published, the summary minus those cells would reveal a withheld week's count. Every requester is
  refused it: `derivation_unsupported`, or `policy_declined` (as for any gated derivation) from a
  non-counterparty while `share_standard_history` is off. The commitment lists
  `service_history/1` in its place, and `share_standard_history` covers `service_history/1` and no
  longer `served_summary/1`.
  A 0.1.8 or older peer's `served_summary/1` answer is no longer checked here.
- **A provider can answer an asked exchange half as an Evidence Bundle,** and a payer can compose a
  deal's two-sided receipt from its own records and the provider's bundle. The payer keeps each
  ask reply's bytes, with their digest sealed in the `evidence_response` record, so a refusal or
  artifact member carries the reply as it was received. A composition whose interval crosses a
  padding leaf is still refused, until `non_record_leaves` emission is enabled.
- **Serving a half no longer refuses `not_authorized` when another record lands at the same
  moment.** Each served half is sealed and its checkpoint cut under one hold of the ledger.
- **A refused asker can no longer tell how many records match.** The sharing gate now runs before
  the record limit on every answer path, and a record that never leaves the node is in no keyed
  answer's matched set.
- **A deal closed `open` can be completed later:** a payment that settles after the close seals a
  second outcome, close and report. After a node restart, a settlement for an exchange from before it
  cannot arrive yet.
- **Built with agent-action-capsule 0.7.0.**

Details in [CHANGELOG.md](https://github.com/Mesh-LLM/capsules-plugin/blob/main/CHANGELOG.md).

## What's new in 0.1.8

**Upgrading from 0.1.7 needs nothing installed on the other node.** For a pushed terms leg to
carry its proof there, the provider needs a version that reads bundles (any release since bundles
shipped); an older one keeps the leg bare.

- **With the checkpoint cadence on, a payer's settlement terms leg is pushed with its checkpoint
  and inclusion proof,** as other pushed records are, so a provider holds the proof that each leg
  it received was in the payer's log. Legs an earlier version pushed without one are pushed once
  more, under a checkpoint, soon after the payer starts with the cadence on and sending records at
  completion on (at the host's first mesh event or its first channel message, whichever comes
  first): at most 64 per start, to the peer each leg's sealed exchange record names. It re-sends
  sealed records only and moves no money. A provider that reads bundles adds the proof to the leg
  it already holds; an older one keeps the leg bare (recorded as `no_inclusion`), and that leg is
  not re-sent. Each leg also carries this node's controller binding, as its chat halves to that
  peer do.
- **Signed checkpoints over the ledger files.** received-capsules, received-provenance,
  received-inclusion, the three adjudication files and the chain itself each have a node-signed
  checkpoint with a range proof, on the owner console at
  `GET …/http/ledger-checkpoint?file=<name>[&from=i&to=j]`; `capsules ledger-check` checks a copy
  offline. See [docs/LEDGER-CHECKPOINTS.md](docs/LEDGER-CHECKPOINTS.md).
- **The Evidence tab is redesigned** around the three ways a stranger could cheat: the header and
  attack cards, the Peers table and drawer, the Integrity tab, "How we checked", and a paid
  Exchanges row's receipt, checked in the browser.
- **Configuration is regrouped** into "What you show others", "When answers differ" and "Keeping
  records"; no setting changes meaning. The Witnesses field suggests the agentactioncapsule.org
  witness and stores it only when you set it.

Details in [CHANGELOG.md](https://github.com/Mesh-LLM/capsules-plugin/blob/main/CHANGELOG.md).

## What's new in 0.1.7

**Upgrading from 0.1.6 needs nothing on the other node.**

- **An `exchange` request is answered to the node whose half it asks about.** In 0.1.6 a node
  refused it `not_authorized` to every asker under `share_history_segments = counterparties`,
  the half's own sender included. Now the record citing a received half goes to a request signed
  under the key that half verified under, and to no one else. Records already in the ledger are
  read as they are; nothing is re-pushed.
- **Admission's price rule.** With `CAPSULES_ADMISSION_PROFILE` set, a peer the admission lists
  admit is then checked against the input and output rate caps in that `policy-profile/v0` file:
  a rate over a cap, or one that cannot be read, is NO, and the reason names the rule. With no
  profile, shipped caps apply as an outlier guard, and a request that carries no rate is recorded
  `not_checked` rather than refused. The host must list `openai_exchange.backend_pricing.v1` to
  send the rates; no mesh-llm release does yet, and `doctor` flags a host that does not. Until
  one does, a profile you set gives every peer NO, free ones included (it fails closed).

Details in [CHANGELOG.md](https://github.com/Mesh-LLM/capsules-plugin/blob/main/CHANGELOG.md).

## What's new in 0.1.6

**Upgrading from 0.1.5 needs nothing on the other node.** This version answers both interop profile
identifiers and asks under `evidence-interop/1`; a 0.1.5 node refuses that, and the ask is sent once
more under `evidence-interop/0`, which 0.1.5 answers.

- **A refusal says whether it was policy.** Under `evidence-interop/1` (Evidence Request -02) a node
  declines for a limit of its own with `capacity_exceeded`, and refuses a request whose signature
  does not check with `request_unauthenticated`; `policy_declined` and `not_authorized` are then
  policy only, and are checked against the policy the peer's commitment pins.
- **Each ask is recorded,** before it is sent: the request, then the answer, the refusal, or that
  nothing came back in its window.
- **The payer seals a paid exchange as a deal;** the payer's deal and the provider's own receipt
  can each be exported as an Evidence Bundle. The deal's steps go to the counterparty of the
  exchange; the payer's deal report stays on this node.
- **The Service History** (`service_history/1`): what this node served, per period, as a Standard
  History.
- **Service evidence agreements** and their coverage on the Exchanges rows, and the **join switch,
  `doctor` and the operator binding** (loop steps 6, 7 and 12).
- **The Evidence tab says when a peer's answer is not witnessed.**

**Changed defaults and readings:**

- **`share_record_at_completion` is now on by default (`counterparty`).** An upgraded node pushes
  its sealed record of a completed exchange to the counterparty, and accepts the counterparty's,
  without any setting changed. Set `share_record_at_completion = "off"` to keep 0.1.5's behaviour.
- **Pushes and evidence requests are accepted on the sender's evidence key,** not the peer id they
  arrive from.
- **`served_summary/1` counts only witness receipts it can verify:** `coverage.witnessed` can drop,
  and a receipt this node cannot check reads `NOT_CHECKED`.

Details in [CHANGELOG.md](https://github.com/Mesh-LLM/capsules-plugin/blob/main/CHANGELOG.md).

## What's new in 0.1.5

**Upgrade both nodes:** a node on 0.1.4 cannot read this version's evidence answers, and under the
default settings this version refuses its unsigned requests for records and `served_summary/1`.

**Requests are signed only on a host that announces plugin keys** (`plugin_keys.v1`,
Mesh-LLM/mesh-llm#2299, in mesh-llm 0.79.0 or later). On mesh-llm 0.78.1 or older, requests
go out unsigned, and two upgraded nodes answer each other no record, and with the default settings
no `served_summary/1`; see the CHANGELOG for the setting that keeps answering the latter.

**Updating from mesh-llm 0.78.x.** The default `capsules` comes from the mesh-llm release's own
bundled copy. Upgrade mesh-llm to the release that pins capsules 0.1.5, then run:

```bash
mesh-llm plugins install-defaults
```

It installs from that release's bundled copy and never downloads. A `capsules` that the operator
installed themselves (`mesh-llm plugins install`, which is what the steps below
do, or a `[[plugin]]` entry with a `command` or `url`) is operator-managed and is left as it is:
install the 0.1.5 package below instead.

- **Who asks for evidence is proven, not stated.** On a host that announces plugin keys, each
  request is signed with the key mesh-llm announces for the node, and a node that claims to be
  another is refused before anything is looked up.
- **A node gets back the record of the exchange it asked for,** and counts as that record's
  counterparty. On `share_history_segments = peers`, records now also show which node asked.
- **Evidence answers are the interop profile's signed envelope** (`evidence-request` 0.2.0), the
  same envelope the Go, Python and evidencebook implementations sign.
- **Checkpoints (whole, or a range of positions), `history_card/1` and `history_card/2` are answered to any requester;** the rest of Standard History
  (`served_summary/1`) goes only to counterparties by default (`share_standard_history`).
- **Exchange corroboration,** off by default (`share_exchange_corroboration`): another node can ask
  whether this node holds a half of one earlier exchange.

Details in [CHANGELOG.md](https://github.com/Mesh-LLM/capsules-plugin/blob/main/CHANGELOG.md).

## What's new in 0.1.4

- **Paid exchanges on the Evidence page:** what each one charged and who paid, from the records
  this node sealed, and "outcome not reported" where the host reported none. An exchange this node
  served for pay shows its own book as the provider.
- **The referee can take a twin pair's texts from the client,** and **peers' keys from the host**
  when mesh-llm announces them (`CAPSULES_PEER_KEYS` stays the fallback). Neither has run yet on a
  stock mesh-llm release: see the CHANGELOG.
- **The console's navigation stays on the Evidence page,** a served exchange with no other side
  reads LOCAL, and twin pairs show on Peers.

Details in [CHANGELOG.md](https://github.com/Mesh-LLM/capsules-plugin/blob/main/CHANGELOG.md).

## What's new in 0.1.3

- **The plugin is now called `capsules`** (it was `capsule-emit-mesh`), and so is its repository,
  `Mesh-LLM/capsules`. Its settings are `CAPSULES_*`, its page is `/plugins/capsules/evidence`, and
  its data directory is `~/.local/share/capsules`. A node upgrading keeps its key and records: see
  [Upgrading from capsule-emit-mesh](#upgrading-from-capsule-emit-mesh).
- **Settings saved in the console reach the plugin.** mesh-llm keeps them in its config file and
  does not pass them to the plugin, so the plugin reads them there. A node started with
  `--config <path>` must also have
  `MESH_LLM_CONFIG=<path>` in its environment, or the plugin reads `~/.mesh-llm/config.toml`.

- **Quiet by default.** Pushing this node's record to the counterparty, delivering verdicts, and
  asking a referee are now **off by default** (record push is on by default again since #68); turn each on under Configuration › Plugins (see
  [What it sends](#what-it-sends-and-where-it-listens)). Answering a peer that asks for a record is
  unchanged.
- **Stop routing after N goes through the host's plugin path.** The rule now asks mesh-llm to block
  the peer as this plugin's request, which the host refuses unless you set `allow_peer_blocks =
  true` for this plugin. The plugin no longer calls the console's own route.
- **Several witnesses.** **Witnesses** in the console is a list: each witness's URL and, if you have
  it, its public key. With none set, the plugin contacts no witness; the field greys Action State's witness (`https://witness.agentactioncapsule.org`) as a suggestion, whose key ships with the plugin (run by Action State; it sees checkpoint hashes, sizes and times, never content), and you can enter `off` to say so explicitly. The
  Evidence page shows what each witness holds, and counts a witness only once its receipt checks
  against the witness's key. A key you don't give is fetched from the witness once and kept, and
  the page says so. Every witness is contacted at exactly the URL you give, and no redirect is
  followed.
- **Which witness transports work.** A list entry is one of two kinds, chosen by how you write it.
  `https://host` is a CLL witness: the node registers checkpoints with `POST /checkpoints`, and the
  plugin reads its key from `/anchor/authority-pubkey` and what it holds from `/checkpoints/<log>`.
  `scrapi+https://host` (or `scrapi+http://`) is a SCITT Transparency Service that speaks SCRAPI
  (draft-ietf-scitt-scrapi): the node registers each signed checkpoint statement with `POST
  /entries` and keeps the Receipt it returns, which records SHA-256 of that statement as its
  entry. A SCRAPI service keeps what you register in an append-only log: your node's log id and
  public key id, plus checkpoint hashes, sizes and times. Registered statements cannot be removed.
  The `scrapi+` prefix is the one the Action State Go and Python witness clients use, and it
  is removed before the service is called. A SCRAPI service has no key or holdings route, so the
  plugin asks it nothing but the registration: give its public key under **Witnesses** (an Ed25519
  key in hex, as for any witness), and the Evidence page counts its Receipt only once it verifies
  offline under that key for the checkpoint statement it was registered for. With no key the
  Receipt is kept and shown as unchecked, never counted. A service whose Receipts are signed with
  another algorithm (ES256) cannot be checked by this plugin. `scrapi+` is the only prefix: an entry
  with another one, such as `rekor+https://host`, is read as a CLL witness URL, which the plugin
  cannot reach, so the Evidence page shows it as unreachable and nothing is delivered to it. Unset
  still means no witness, and an entry you do not name is never contacted.
- **On mesh-llm 0.78 and later:** the Evidence page can be a primary console tab (your choice, under
  Configuration › Plugins), and a chat answer this node sealed shows "Sealed on this node" with a
  link to its record. An exchange can be confirmed by the other side once you turn record push on
  (see [What works today](#what-works-today)).

## What's new in 0.1.2

- **No models, no provider by default.** 0.1.1 registered an OpenAI-compatible provider on every
  node and listed `blocked-test-model` (it always answers 403) unless `CAPSULE_EMIT_MESH_BLOCKED_MODELS`
  was set. From 0.1.2 the plugin registers no provider and serves no models unless you name blocked
  models in that variable.

## What's new in 0.1.1

- **Settlement-record legs for paid exchanges** (draft-mih-agent-settlement-records-00): both
  sides seal their own legs for each invoice. The provider's leg needs a mesh-llm host whose
  settlement events carry the wallet's credited amount and fee (Mesh-LLM/mesh-llm#2169).
- **A node-unique log id** by default, so a witness accepts every node's checkpoints (see
  [The log's id](#the-logs-id)).
- **A served half is found by its digests** when the host forwarded no nonce. Both nodes need
  0.1.1 for this.
- **The witness indicator** says "off" when no witness is named (unset, empty or `off`).

Details in [CHANGELOG.md](https://github.com/Mesh-LLM/capsules-plugin/blob/main/CHANGELOG.md).

## What it sends, and where it listens

Records are kept on this node. **With the default settings the only thing the
plugin sends to a peer on its own is this node's sealed record of a completed
exchange, to the other side of that exchange**, and, when a referee has judged a
pair, that verdict to the nodes it judges; it also accepts that peer's record
the same way. It sends nothing else while idle or serving, and answers a peer
that asks it for one of its records, or whether it holds its half of one
exchange, when that peer's signed request proves who it is (its key is announced
by the mesh host or listed in `CAPSULES_PEER_KEYS`). An unsigned request gets only the checkpoint
list and the History card. Everything else that reaches a peer is off until you turn it on. Set `share_record_at_completion = "off"` to send
and accept no pushed record. The public checkpoint list shows when this node's
exchanges ended; the record itself goes only to the counterparty:

| What | To whom | Default | To turn it on (or off) |
| --- | --- | --- | --- |
| This node's own sealed record of a completed exchange (a push) | the peer in that exchange | **on** | `share_record_at_completion = "off"` |
| A verdict a referee signed, delivered to the nodes it judges (a delivered verdict cannot be recalled) | those nodes | **on** | `share_adjudications = "off"` |
| Whether this node holds its half of one exchange, when a node asks by the exchange's nonce (ids and digests only, never the other side) | any node whose signed request proves who it is; never an unsigned one | **on** | `share_exchange_corroboration = "off"` |
| Asking a referee when two twins of a client-marked pair answered differently. **This sends the twins' request (the prompt's `messages`) and both twins' answers to the referee peer**, which answers the request with its own inference | one eligible peer | **off** | `adjudicate_differing_twins = "on"` |
| Stopping routing to a peer after N contradictions | (a request to your own host) | **off** | set `stop_routing_after_contradictions`, and `allow_peer_blocks = true` for this plugin in mesh-llm's config |
| One of this node's records, when a peer asks for it by id | the peer that record names as the other side (`peers` is read as `counterparties`) | on: an answer, never a push | `share_history_segments = "off"` |
| This node's Service History (`service_history/3`: exchanges served per model and week, a count under 5 withheld), when a node asks; only under a key minted by a release that serves it (`service_history/5` since this release, `/3` under a key minted before), so a node upgraded with its old key keeps serving what that key was minted for ([SERVICE-HISTORY.md](docs/SERVICE-HISTORY.md)) | a counterparty always; any other proven node only when on; never an unsigned one | **off** for any other node | `share_standard_history = "on"` |
| The verdicts referees delivered to this node about its exchanges (`service_history/4`, or `/6` under a `/3` key: per week and model hash, how many `corroborated`, `contradicted`, `inconclusive` and `not_comparable`; a count under 5 withheld; counted from this node's own log, never from a list it curates), when a node asks | a counterparty always; any other proven node only when on; never an unsigned one | **off** for any other node | `share_standard_history = "on"` (the same switch as `service_history/3`; `/4` is listed in the commitment beside it) |
| Whether this node holds a given referee verdict (`verdict_held/1`, asked by the verdict's id: the record's digest and an inclusion proof, or a signed "not held", which says only that the node holds no record counting that verdict about itself; never the ruling or who asked), when a node asks | a counterparty always; any other proven node only when on; never an unsigned one | **off** for any other node | `share_standard_history = "on"` |
| The receipt audits requesting nodes ran of exchanges this node served and delivered to it (`service_history/7`, served under a `/3` key: per week, how many `passed` and `failed`, each attempt once; a count under 5 withheld; run by the requesting node, a party to the exchange, never added to a verdict count), and whether it holds one (`receipt_audit_held/1`, asked by the audit's id: the record's digest and an inclusion proof, or a signed "not held") | a counterparty always; any other proven node only when on; never an unsigned one | **off** for any other node | `share_standard_history = "on"` |
| A signed count of this node's Lightning settlements (`settlement-disclosure/mesh-v1`: the count and this node's log size, never an amount, payment hash or peer), when a node asks | any node whose signed request proves who it is; never an unsigned one | **on**: an answer, never a push | `share_settlement_count = "off"` |
| A signed checkpoint of the log | the witness services you name (checkpoint hashes, sizes and times; Action State's witness is a suggestion in the field, not a default) | **off**: no witness is contacted until you name one | name a witness under **Witnesses** |

The value this node is acting on is written to `sharing-effective.json` in
its data directory (`share_record_at_completion`: `counterparty` or `off`,
plus `source`: `env`, `console` or `default`, and `written_at`). A value the
plugin does not know is `off`, with the value you set shown as `raw_value`.
The file is the node's own report, unsigned, and is never sent to a peer.

The referee also needs the pair's text on this node. Stock mesh-llm passes no
exchange text to plugins, so the client that marked the pair supplies it
(`referee_supply_twin_texts`: the request and both answers). They are kept
only when the referee is on, each is the body this node's own records sealed,
and the answers differ. Turning the referee on, and supplying a pair's text,
is the decision to send a prompt to a third node.

All peer traffic uses mesh-llm's own peer connections. Nothing goes to any
third party except checkpoint hashes, sizes and times to the witnesses you name under `witness`
(none unless you name one). The switches are under Configuration ›
Plugins › Capsules, and [`docs/SHARING-POLICY.md`](docs/SHARING-POLICY.md)
explains each one. The plugin reads what you save there from mesh-llm's
config file, found the way mesh-llm finds it: the file the node was started
with (`mesh-llm serve --config <path>`; on Linux the plugin reads it from the
node's command line and logs which file it uses), else the file a non-empty
`MESH_LLM_CONFIG` names, else `~/.mesh-llm/config.toml`. On other systems, a
node started with `--config <path>` also needs `MESH_LLM_CONFIG=<path>` in its
environment, or your console settings don't reach the plugin. Settings in the environment win
over the console. The witness and the checkpoint cadence are read when the
plugin starts: restart the node after changing them.

The plugin listens only on `127.0.0.1`, at a random port the node reaches it
through.

## Install

One path, the same on macOS 11 or newer (Apple Silicon) and on Linux with
glibc 2.35 or newer (x86_64 or arm64). Windows x86_64 and ARM64 take the same
steps in PowerShell with a `.zip`, shown after step 3.

**1. Download the package for your machine and the checksum file** from the
[releases page](https://github.com/Mesh-LLM/capsules-plugin/releases),
and set `VERSION` to the release (without the leading `v`):

```bash
VERSION=0.1.29
case "$(uname -s)-$(uname -m)" in
  Darwin-arm64)  TARGET=aarch64-apple-darwin ;;
  Linux-x86_64)  TARGET=x86_64-unknown-linux-gnu ;;
  Linux-aarch64) TARGET=aarch64-unknown-linux-gnu ;;
  *) echo "unsupported platform: $(uname -s)-$(uname -m)" >&2; exit 1 ;;
esac
BASE=https://github.com/Mesh-LLM/capsules-plugin/releases/download/v$VERSION
curl -fLO "$BASE/capsules-$VERSION-$TARGET.tar.gz"
curl -fLO "$BASE/SHA256SUMS"
```

**2. Check the download.** This must print `OK` for your file:

```bash
shasum -a 256 -c SHA256SUMS --ignore-missing
```

With the GitHub CLI you can also check where it was built:

```bash
gh attestation verify "capsules-$VERSION-$TARGET.tar.gz" \
  --repo Mesh-LLM/capsules-plugin
```

The checksum proves your file is the one published. The attestation proves it
was built by this repository's release workflow from the tagged commit.
Neither says the code is safe to run; that is a judgement about the source,
which is public here.

**3. Install it.**

```bash
mesh-llm plugins install --archive "capsules-$VERSION-$TARGET.tar.gz" \
  --name capsules --version "$VERSION"
```

On Windows, set `$VERSION` to a release that lists the ZIP for your
architecture, then run in PowerShell:

```powershell
$TARGET = switch ([System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()) {
  "X64" { "x86_64-pc-windows-msvc" }
  "Arm64" { "aarch64-pc-windows-msvc" }
  default { throw "Unsupported Windows architecture: $_" }
}
$BASE = "https://github.com/Mesh-LLM/capsules-plugin/releases/download/v$VERSION"
Invoke-WebRequest "$BASE/capsules-$VERSION-$TARGET.zip" -OutFile "capsules-$VERSION-$TARGET.zip"
Invoke-WebRequest "$BASE/SHA256SUMS" -OutFile SHA256SUMS
# Must equal the file's line in SHA256SUMS:
(Get-FileHash "capsules-$VERSION-$TARGET.zip" -Algorithm SHA256).Hash.ToLower()
mesh-llm plugins install --archive "capsules-$VERSION-$TARGET.zip" --name capsules --version $VERSION
```

`mesh-llm plugins install Mesh-LLM/capsules` installs a release straight
from GitHub instead, without your own checks in steps 1 and 2. Either way the
command unpacks the
package into the node's plugin directory (`~/.mesh-llm/plugins`, or
`MESH_LLM_PLUGIN_DIR`) and enables it. `mesh-llm plugins info
capsules` shows what was installed.

**4. Restart the node.** An installed, enabled plugin starts with the node; no
config entry is needed. On mesh-llm 0.79.0 or later the install also carries
a request-header grant, so that the two sides' records of an exchange can be
matched (from 0.81.0); the cost, on 0.79.0 up to 0.81.0, is that this node can't
serve live transcription (`/v1/realtime`) while capsules is on. [The grant](#the-grant-the-install-carries)
says what it allows and how to turn it off.

**5. Open the console.** The plugin adds a page labelled **Evidence**. After
the node serves or asks for an exchange, the page shows the peer, the
exchange, and the log's integrity.

## What works today

| | |
| --- | --- |
| Install, start, the Evidence page | works |
| Each node seals its own record of each exchange | works |
| An exchange confirmed by the other side | works on mesh-llm 0.78 and later, once turned on (below) |

A confirmed exchange is the serving node's record and the requesting node's
record, matched and each held by the other side. Since mesh-llm 0.78 the
exchange event names both nodes: `requested_by_node_id` on the event the
serving node sees (which peer asked), and `served_by_node_id` with the request
and response digests on the event the requesting node sees for a request
another peer served. mesh-llm 0.77 (no longer supported) has neither, so there each node holds only
its own record, and nothing is shown as confirmed.

Confirmation needs each node to send its record to the other side, which
`share_record_at_completion` (`counterparty`) does by default: leave it on, on
both nodes, and give each node the other's key (below).

**Each node must know the other node's public key.** The plugin accepts a
record only when it knows the key that signed it, and refuses the rest. The
key is what counts, not the peer id the record arrives under: a known key is
accepted under any id, and a known id with an unknown key is refused. It knows
a key from any of three places:

- **The host,** when mesh-llm announces plugin keys (it lists the
  `plugin_keys.v1` capability): each directly-connected peer's key for this
  plugin, bound to that peer by its node key, read from the host's
  `GET /api/plugin-keys` on the console: `CAPSULES_HOST_CONSOLE_URL`, else
  `MESH_LLM_CONSOLE_URL`, else `http://127.0.0.1:3131`. This plugin announces
  its own key there at start, on a host that lists `plugin_keys.v1`. mesh-llm
  sets `MESH_LLM_CONSOLE_URL` from the first release after v0.81.0. With
  `--console 0` the port is chosen after the plugin has started, so neither
  variable can name it and the plugin asks port 3131, where another node's
  console may answer: give such a node a fixed `--console` port. On v0.81.0
  and earlier, with the console on another port (`--console`), set
  `CAPSULES_HOST_CONSOLE_URL` to it: otherwise a record a peer pushes is
  refused `signature_unverified` unless `CAPSULES_PEER_KEYS` names its key (the
  plugin logs a warning naming the URL it could not read, or that answered
  without this node's key).
- **You:** set `CAPSULES_PEER_KEYS` in the node's environment, not under `[plugin.settings]`.
  With the plugin installed as a package, mesh-llm takes only the console's settings there and refuses
  to start on any other: `plugin 'capsules' does not declare custom setting 'peer_keys' in
  [[plugin]].settings`. Remove that line and set the variable to a JSON object
  mapping a name to a raw Ed25519 public key in hex. The name is a peer's id,
  or any label for a node with no stable id. A node writes its own id to
  `<data dir>/self-peer-id` and its public key to
  `<data dir>/keys/node-key.pub.pem`. This is a stopgap: it rests on your
  word alone, with no host or key vouching for it, and the record of what
  was accepted says so (`accepted_via: operator_stopgap`). A key a host
  announces is known by the host's peer id, not by your label.
- **A controller declaration** the sender carries: a `controller-binding/0`
  record (Controller Binding v0) that both keys signed, binding the sender's
  key to a key known one of the other two ways. Only `same_controller_asserted`
  under `dual_signature/0` is used, and only inside its window. A key that a
  carried declaration binds to this node's own key is refused, however else
  it is known: it is this node's side, never a counterparty.

If the host and `CAPSULES_PEER_KEYS` give a peer different Ed25519 keys, nothing
signed by either key for that peer verifies until you remove the stale entry.

**A peer that signs with ML-DSA** (ML-DSA-65 or ML-DSA-87) names its key
in a record only by its thumbprint, so this node needs the whole public
key: give it in
`CAPSULES_PEER_KEYS` as hex (3904 characters for ML-DSA-65, 5184 for
ML-DSA-87), alone or in a list beside the peer's Ed25519 key:
`{"node-b": ["<Ed25519 key>", "<ML-DSA public key>"]}`. A host announces
Ed25519 keys only, so an ML-DSA key you list under a peer id the host
announces is that peer's second key, not a conflict. Such a peer's
checkpoints are signed with its Ed25519 key: a record it signs with its
ML-DSA key is accepted with its checkpoint only when both keys are that
peer's, listed under one name or the ML-DSA key listed under the peer id
whose Ed25519 key the host announces. A record signed with an ML-DSA key
you have not listed is refused `signature_unverified` (the node log says
`key_not_accepted_by_registry`). List the public key itself: an entry that
names only its 64- or 96-hex thumbprint never verifies a record, which is
refused the same way (the log says `ml_dsa_key_not_configured`, or
`key_not_accepted_by_registry` when the host announces that peer id, since a
thumbprint is not that peer's Ed25519 key). Under a peer id the host
announces, a thumbprint counts as a different key, so none of that peer's
records verify until you replace it with the public key.

**Signing this node's records with ML-DSA-65** is off by default: records
are signed with the node's Ed25519 key. Set `CAPSULES_RECORD_SIGNER=ml-dsa-65`
in mesh-llm's environment (it is not in mesh-llm's console) and restart it to sign them
with ML-DSA-65 instead (`ed25519` or unset keeps Ed25519). With any other
value the plugin does not start and its error names the value; mesh-llm
itself goes on serving, so this node keeps no records until you correct the
value and restart (meanwhile `capsules doctor` says the running node did not
answer).
The first start with `ml-dsa-65` makes the key
`keys/node-key.ml-dsa-65.seed` in the data directory, readable by you only,
and writes its public key beside it as `keys/node-key.ml-dsa-65.pub.hex`:
that hex is what each peer's operator lists for this node in their
`CAPSULES_PEER_KEYS`, beside its Ed25519 key, before they can verify its new
records. Keep the seed as you keep `node-key.pem`; going back to `ed25519`
keeps it, and the node needs it to reopen a ledger with ML-DSA records, so
a seed file that is there but does not read stops the plugin the same way.
The node's identity stays its Ed25519 key: its checkpoints, the key it announces, its
History responder id and its controller binding. While it signs with
ML-DSA-65 a TEE host takes a quote for its records as for Ed25519 ones, bound
under a second binding version (`x-mesh-poc-v1/tee-binding/v2-ml-dsa`) that commits to the record
key's RFC 9679 thumbprint, the record's `key_id`; a reader checks such a quote
against the ML-DSA public keys it holds, this node's and the registry's
(Mesh-LLM/capsules-plugin#698). Its receipt pages and the evidence bundles it
sends carry no ML-DSA key: a bundle never does, and the verifier supplies it
(agent-action-capsule#842). So a receipt page opened offline reports those
records' producer signatures as not checked and reads Incomplete; the
checkpoint that covers them, signed with the node's Ed25519 key, still checks.

**A client-only node (`mesh-llm client`)** gets a new peer id each time it
starts. Name its key in `CAPSULES_PEER_KEYS` under any label, and its pushed
records are accepted whatever id they arrive under.

**A Goose node** is not a mesh peer, so it cannot push its deal half. Its
operator hands you the half's file, and the `receive_deal_half` tool checks
it. Admit the node's two keys (its `loop_join` prints them) in
`CAPSULES_PEER_KEYS` under one name: the signing key under the name, and the
checkpoint key under the name plus `/checkpoint`, for example
`{"goose-seller": "<signing key>", "goose-seller/checkpoint": "<checkpoint key>"}`.
Only these entries count for a Goose half: a key a host announces does not.

## Get your node ready to join

<!-- join-quickstart: generated by `capsules --print-join-quickstart`; do not edit -->
`CONSOLE` is your mesh-llm console, for example `http://127.0.0.1:3131`.

1. **Get ready.** Nothing to set up by hand: the plugin creates its key and its book on
first start, and cuts its first checkpoint after the node's first exchange. `join`
checks all of it and lists what is in place and what is not:

```bash
curl -s -X POST -H 'content-type: application/json' -d '{}' $CONSOLE/api/plugins/capsules/tools/join
```

`joined` is true once this node is ready to be listed: the book has a checkpoint, the
commitment it serves on `commitment/1` verifies, and both stranger probes match. Before
the first exchange, `pending` names the missing checkpoint; run `join` again after it.
Running it again changes nothing.

2. **Check.** `doctor` lists what is self-attested, unwitnessed, unchecked, unbound or
not shared, one finding per line, never a score. With `probe`, it also asks the
node's own responder `checkpoints`, then `history_card/2` (the two questions loop's daily
reporter sends; a node past the size where the whole list fits is asked
`checkpoint_range` instead, since it no longer names `checkpoints`), as a stranger, in process (no
network), and checks that each answer verifies under the key the commitment
advertises (the node's own key when it serves no commitment yet) and that the node
answers under the policy the commitment signs:

```bash
curl -s -X POST -H 'content-type: application/json' -d '{"probe": true}' $CONSOLE/api/plugins/capsules/tools/doctor
```

3. **Bind the node to you (optional).** Give `join` your Nostr public key (64 hex,
the key behind your npub). It signs the node's half and returns, under
`controller_binding_ceremony.event`, a Nostr event for you to sign with your own
signer; the node never sees your secret key:

```bash
curl -s -X POST -H 'content-type: application/json' -d '{"controller": "<your key>"}' $CONSOLE/api/plugins/capsules/tools/join
```

Sign it, do not publish it: never send this event to a relay, which would link your
key to the node. Then pass the signed event back:

```bash
curl -s -X POST -H 'content-type: application/json' -d '{"controller_event": <signed event>}' $CONSOLE/api/plugins/capsules/tools/join
```

`doctor` then reports `controller_binding: bound`, and the commitment names the
binding by its digest alone, never your key. Show the binding record only to the
parties that need it. The binding holds for a year: the plugin does not yet send or
read revocations (Controller Binding §5), so it holds until its `not_after` or until
you run the ceremony again.

4. **Publish the commitment.** This returns the signed commitment and its policy; then
add it to the commitment list by pull request:
https://github.com/evidence-network/loop/blob/main/nodes/README.md

```bash
curl -s -X POST -H 'content-type: application/json' -d '{}' $CONSOLE/api/plugins/capsules/tools/commitment
```

5. **Join the list.** In the console (Configuration, Plugins, capsules), turn on
"Join the evidence network". The statement under the switch is what you agree to. The node then
signs one join with its plugin key, with no handle and no operator name, and sends
it to the network's reporter node; `join` shows under `network` whether the reporter
has it. While no reporter is named yet (`network.reporter` is null), nothing is sent.
To leave, turn the switch off.

`join` and `doctor` seal nothing and contact nobody; `join` writes only a binding or a pending one.
<!-- /join-quickstart -->

The signed commitment promises how soon this node answers an evidence request:
`answers_within`, `PT1M` by default. A peer whose client will not ask through a window that short
needs a longer one: start mesh-llm with `CAPSULES_ANSWERS_WITHIN=PT2M`. It takes an ISO 8601
duration in whole minutes and seconds from `PT1M` to `PT5M` (`PT2M`, `PT1M30S`); any other value
promises `PT1M`.

## Admit or refuse peers

None of this applies until you grant admission: the grant the install carries
asks for none ([The grant the install carries](#the-grant-the-install-carries)).

When this node routes a request to a mesh peer, it can first decide GO or NO for that peer from
your lists, and seal the decision in its book:

Set them in the console, under Configuration > Plugins > "Which peers you route to":

- **Peers to admit** (`admission_allow`): mesh node ids (64 hex characters), comma-separated. Used
  only when the setting below is `no`.
- **Peers on neither list** (`admission_default`): `go` (the default) or `no`.

To refuse a peer, block it in mesh-llm's own peer blocks: a denied peer is configured in one place,
not here.

To ask more of an expensive peer, set **Settled history above this input price** or **... output
price** (`admission_settled_above_input_msat_per_million`,
`admission_settled_above_output_msat_per_million`; unset as shipped). A peer priced above either
gets NO unless this node has a settled exchange with it, or holds its half of one. The price is the
one the host sends; on a host that sends none, the rates this node last accepted from that peer for
that model; a price still unknown asks nothing more.

The plugin builds a `policy-profile/v0` from these, and capsule-engine's evaluator decides it. The
profile holds each peer as a salted fingerprint (`sha256-install-salt-v1`), never as a node id, and
each decision cites the profile's digest (for a profile in a file, by a salted commitment to its
digest, as below). `doctor` shows the profile, its digest and its values.

The environment variables `CAPSULES_ADMISSION_ALLOW`, `CAPSULES_ADMISSION_DENY` and
`CAPSULES_ADMISSION_DEFAULT` are **removed**: the plugin refuses to start while any of them is set,
and names what replaces it. Set **Peers to admit** and **Peers on neither list** in the console;
`CAPSULES_ADMISSION_DENY` has no console setting, so block those peers in mesh-llm's peer blocks.
Do this before you upgrade: a plugin that is not running refuses no one under the default
`best_effort` grant (mesh-llm routes to every peer, the ones you denied included), and under a
`required` grant mesh-llm refuses every request until the plugin is back. After upgrading, check
that the plugin is running: under `best_effort`, a plugin that refused to start looks like normal
routing.

A peer your lists admit then meets the price rule, decided by capsule-engine's `asg/inference`
terms pack, which compares the input and output rates the peer advertised for the model, in msat
per million tokens, with a cap. No mesh-llm release sends this plugin those rates yet.

**Set your rate ceiling in pay-lightning**, the one place for it: its `policy` command takes
`max_input_msat_per_million` and `max_output_msat_per_million`
([ln-payments-plugin README](https://github.com/Mesh-LLM/ln-payments-plugin#buy-inference)).
This plugin's price rule does not read that ceiling. A `rate_cap` in a profile file here is a
second ceiling: on a host that sends no rates it checks nothing, and the file gives every mesh
peer NO.

A profile file is optional, and on current mesh-llm, which sends no rates, **any file set, with a
`rate_cap` or without, gives every mesh peer NO**. To admit or refuse peers, use the console lists
above instead.

- `CAPSULES_ADMISSION_PROFILE`: the path of a `policy-profile/v0` JSON file.

  The file may set the pack's `counterparty_list`. With a file set, the plugin folds the console's
  peers-to-admit list and default into the file's profile, as the pack's `counterparty_list`
  (fingerprints, never node ids), and a sealed decision cites that combined profile's digest, by a salted commitment as for any file.
  If your file sets its own `counterparty_list` while the console default is no, the plugin
  cannot merge two lists: the profile is refused (every peer gets NO, and the log says why)
  until you remove one of them and restart mesh-llm. A rate over a cap, a rate the peer did not
  state, or a peer that list refuses gets NO, naming the rule. On a host that sends rates, a request that names a model and carries no price is a free route, checked at a zero rate.
  With no file set, the shipped caps apply: 100,000,000 input and 250,000,000 output msat per million, far above
  any real price, so they only stop an outlier. A file that does not read gives every peer NO
  until you fix it and restart mesh-llm. Your file is yours: an upgrade never rewrites it.

The rates are the ones mesh-llm routed on, which a host sends with each attempt once it lists
`openai_exchange.backend_pricing.v1`. When the price is not known (an older host, or a request that
names no model, whose route mesh-llm never prices): with your profile set, the peer gets NO,
failing closed; with only the shipped caps, the rule is recorded as not checked, and on an older
host `doctor` warns that it is inactive. Each
decision cites the pack, its definition digest and a salted commitment to your profile's digest
(the profile holds your list in clear), and `doctor` shows the digest with your values. A profile
that sets no `rate_cap` keeps the shipped caps.

Each decision also records what the base policy's rows (policy `base/1`, plus a witnessed-card row) read about the peer,
from its history card and this node's own book. The rows decide nothing: only your settings give a
NO. They record:

- **identity**: the card verifies under the record key the peer announced;
- **key age**: the card's first checkpoint is at least 7 days old. That time is the peer's own
  statement, witnessed or not, so a peer can backdate it: `pass` is not proof of age;
- **performed and settled**: this node has at least one settled exchange with the peer;
- **disputes**: no referee has ruled against the peer (`contradicted`) in the last 30 days, counting
  only verdicts this node asked for or issued; `not_read` while this node holds no verdict about the
  peer at all;
- **corroboration**: this node holds the peer's pushed half of at least one exchange;
- **witnessed card**: the card carries a witness receipt on its latest checkpoint that this node
  verified under a witness key you configured. The row records the card's label: `witnessed`,
  `unknown_witness` (receipts came with the card, none verified) or `unwitnessed`. Only `witnessed`
  passes, and no label changes a decision.

A row that fails stays a record; to refuse such a peer, block it in mesh-llm's peer blocks. The thresholds
are placeholders, fixed in this version.

The lists and these rows are decided by capsule-engine's admission evaluator under the base pack
the plugin ships, `asg/mesh_admission_base/1.0.0`, owned by
[actionstate's pack home](https://github.com/action-state-group/actionstate/tree/main/packs/mesh-admission-base)
(the plugin embeds a pinned copy, `policies/admission/mesh-base/`): of the lists
the console offers, only the allow list's row can give NO, and the six rows are recorded. With
`admission_default = "no"` the allow row refuses a peer on neither list; otherwise no allow
list refuses anyone. The decisions are the ones the lists gave before.

The settings are read once at start; restart mesh-llm after changing them. Nothing is fetched
while a request waits: a peer's card is asked for in the background (at most once an hour per
peer, and again daily), and the book is re-read every minute. Until then the rows read `not_read`.

If a setting does not parse, the plugin keeps running and refuses every
peer (`unreadable_policy` in the log and the records) until you fix it and restart, so a typo
never admits a peer you meant to refuse.

### The grant the install carries

Capsules asks mesh-llm for two request headers, so your record of a request can
be matched with the other node's.

- **The cost:** on mesh-llm 0.79.0 up to 0.81.0, this node can't serve live
  transcription (`/v1/realtime`) while capsules is on. On 0.79.0 and 0.80.0 the
  cost buys nothing, because the host's envelope still carries the nonce there;
  the match needs 0.81.0. From the release after 0.81.0, the node refuses live
  transcription only under a grant that can stop an exchange, such as one that
  allows admission. Live sessions are not recorded.
- **To get it back, up to 0.81.0:** run `mesh-llm plugins disable capsules`.
  This turns off all of capsules, including its records.
- **To get it back, from the release after 0.81.0:** if your own capsules grant
  is what blocks it, remove that grant to return to the install's, or set
  `admission = false` and `failure_policy = "best_effort"` in it, then restart
  the node. Capsules and its records stay on, but admission is no longer
  enforced.
- **Peers:** It does not refuse any peer unless you grant admission. On macOS and
  Windows, also set `MESH_LLM_CONFIG` to the node's config file; without it, some
  records can miss the nonce.

The detail:

mesh-llm asks the plugin only on a build with the OpenAI exchange lifecycle
(Mesh-LLM/mesh-llm#2226, in mesh-llm 0.79.0 or later), and only under a grant.
From mesh-llm 0.81.0 the host no longer puts the client nonce or the twin
bracket on the `openai.exchange.v1` envelope (Mesh-LLM/mesh-llm#3252), so the
plugin reads them from the request headers, which needs a grant that allows
`request_received`, `backend_selected` and those two headers. Without the nonce
every requester half is sealed with none, and corroboration answers `not_joinable`
("host-served with no client nonce", Mesh-LLM/capsules-plugin#655); without the
twin header only the twin bracket id is lost, and the join still works.

The installed package carries that grant, so a plain install on 0.81.0 has it
and needs no config entry: `request_received` and `backend_selected` for the three
chat endpoints, the headers `x-capsule-client-nonce` and `x-mesh-twin-bracket`,
`metadata`, `deadline_ms = 30000`, no admission, and `failure_policy` left at
the host's `best_effort`. With no admission in the grant the plugin refuses no
peer and answers no admission decision; the price caps and the allow and deny
lists then do nothing until you grant admission (below).

**Live transcription (`/v1/realtime`) and the grant.** What the host does
depends on its version:

- **mesh-llm 0.79.0 up to 0.81.0:** mesh-llm refuses a live session on any node
  where a plugin holds an exchange grant, even one that cannot admit or refuse.
  The host rejects an empty grant, so the only supported way to switch the grant
  off is to switch capsules off: set `enabled = false` on its `[[plugin]]` entry
  (or `mesh-llm plugins disable capsules`), then restart. That turns the whole
  plugin off, not only the grant: no records, no Evidence page. 0.79.0 is the
  first host that applies an installed package's grant.
- **From the release after 0.81.0** (Mesh-LLM/mesh-llm#3566): a live session is
  refused only when a plugin can stop an exchange: its grant allows admission,
  its failure policy is `required`, or the grant withholds a permission that the
  plugin declares as required. The installed grant does none of these, so the
  node serves live transcription with capsules on. Live sessions send the plugin
  no events, so they are not recorded. An empty `[plugin.openai_exchange_grant]`
  table now means no grant: capsules keeps running with its hook off, and the
  nonce and the twin bracket id no longer reach it. Remove that empty table
  before you go back to an older mesh-llm, which refuses it.

The plugin reads which grant it runs under from mesh-llm's config file, found as
described under [What it sends, and where it listens](#what-it-sends-and-where-it-listens)
(on Linux, the file the node was started with; elsewhere set `MESH_LLM_CONFIG` to
it, also when the node uses the default path). Where it cannot tell, it answers
admission as it did before the install carried a grant, so a refusal under the
install's grant, which allows none, is dropped by the host, and it sends no
exchange-id header. Three such refusals in a row make the host pause the plugin's
callbacks for 30 seconds, and records made in that window can miss the nonce: on
macOS and Windows, set `MESH_LLM_CONFIG`. (The plugin keeps answering admission
there rather than guess, so an operator who granted admission is never silently
unprotected.)

Your own `[plugin.openai_exchange_grant]` replaces the install's grant, field for
field, so it must carry the join itself. To enforce admission (the price caps
and the lists above), grant it, with the two phases and the two headers the
join needs, under the plugin's `[[plugin]]` entry:

```toml
[plugin.openai_exchange_grant]
endpoints = ["chat_completions", "completions", "responses"]
phases = ["request_received", "backend_selected"]
admission = true
metadata = true
headers = ["x-capsule-client-nonce", "x-mesh-twin-bracket"]
deadline_ms = 250  # only if no other exchange plugin runs on this node; see "Another plugin on the same endpoints"
max_body_bytes = 1048576
max_queue_bytes = 4194304
max_in_flight = 32
failure_policy = "required"
```

**Upgrading from an earlier install.** Reinstall the new archive (`mesh-llm plugins
install --archive ...` as in step 3) and restart. An archive install prints what
the package is granted, but not that it grew since your last version (a GitHub
`plugins update` prints that). The package now asks for the `request_received` and `backend_selected`
phases and the client nonce and twin bracket request headers; it does not ask for
admission, and the response header stays off. If your config keeps the grant this
guide gave before (`phases = ["backend_selected"]`, no headers), that grant still
wins and still loses the nonce: add `request_received` to its phases and
`metadata = true` and the two headers, as in the snippet above. Deleting it instead
hands you the install's grant, which does not enforce admission. `doctor` reports
a grant of yours that lacks the join (check `exchange_grant`).

To have the plugin also return the exchange id to the client, and to get receipt audit
verdicts, grant the third phase and the response header the plugin declares as well,
and turn the header on:

```toml
[plugin.openai_exchange_grant]
endpoints = ["chat_completions", "completions", "responses"]
phases = ["request_received", "backend_selected", "exchange_finished"]
admission = true
metadata = true
headers = ["x-plugin-63617073756c6573-exchange-id", "x-capsule-client-nonce", "x-mesh-twin-bracket"]
deadline_ms = 250  # only if no other exchange plugin runs on this node; see "Another plugin on the same endpoints"
max_body_bytes = 1048576
max_queue_bytes = 4194304
max_in_flight = 32
failure_policy = "required"
```

and set `CAPSULES_EXCHANGE_ID_HEADER=on` in the node's environment. A header the grant does not allow
makes mesh-llm drop the plugin's whole answer (with `failure_policy = "required"` it refuses the
request, 503), so the plugin sends the header only when it reads, in mesh-llm's config file, that
your grant lists it and grants `metadata`; with the install's grant, or where it cannot tell (see
above), the switch has no effect. Each response from the node the client talked to then carries `x-plugin-63617073756c6573-exchange-id`, the id of the
dispatch that served it. A grant that lists only `backend_selected` loses the header and the request
headers (and with them the client nonce on 0.81.0), and admission works as before. Receipt audit verdicts also need `exchange_finished` in the
grant: without it, each pending audit is recorded `unverified` after 12 minutes. Pending audits are held only in memory, so a restart drops each one without writing an `unverified` record. The two request headers are the only source of the client nonce and the twin bracket from mesh-llm 0.81.0, which
no longer reports them on the `openai.exchange.v1` envelope (Mesh-LLM/mesh-llm#3252); earlier
hosts still carry them there.

For a service evidence agreement to cover the exchange the hook admits, set
`CAPSULES_AGREEMENT_HOOK_WAIT_MS` below the shared deadline (next paragraph), with room for the
decision; a `deadline_ms` of 2000 or more leaves room for the full 1750 ms. The plugin caps the hold at 1750 ms, counted from the hook call
(`docs/AGREEMENTS.md`). It declares 30000, the largest value mesh-llm accepts, so your grant is what
bounds the hook.

**Another plugin on the same endpoints.** Each plugin's effective `deadline_ms` is the smaller of
its grant and what the plugin declares, and mesh-llm gives every hook one shared deadline: the
smallest effective `deadline_ms` among the plugins on the phase. A short deadline on any one
plugin therefore limits all of them. (The request's first phase, `request_received`, is also capped
by the smallest grant for the endpoint, whatever phases that grant lists.) On a node that also runs
a payment plugin such as pay-lightning, which waits up to 28 s at `backend_selected` for the
seller, a `deadline_ms = 250` grant here makes paid requests fail with 503 after about 250 ms and
can leave the buyer and seller stuck until a restart (Mesh-LLM/capsules-plugin#536). The two
`deadline_ms = 250` examples above are for a node that runs no other exchange plugin.

On a node that does, make every plugin's effective `deadline_ms` at least what the slowest one
needs, and check the other plugin's own grant and declaration. For this plugin: upgrade it, change
every saved grant it has to `deadline_ms = 30000` (the largest mesh-llm accepts), then restart
mesh-llm. The order matters: a build from before this fix declares 2000, so a 30000 grant on it
still runs at 2000 and the other plugin is still cut off. The admission itself takes milliseconds
either way; with `failure_policy = "required"`, the larger grant only lets a hung hook hold a
request for up to 30 s before it is refused.

A NO makes mesh-llm skip to the next peer (Mesh-LLM/mesh-llm#2925, in 0.79.0 and later, where
the hook runs at all); the request is refused with 403 `plugin_policy_denied` only when every
candidate says no. With `failure_policy = "required"`, a hook that errors or misses
`deadline_ms` also refuses the request (503). With the default, `best_effort`, mesh-llm routes
the request anyway. The same holds while the plugin is stopped or not loaded: with `required`,
mesh-llm refuses every request (503) until the plugin is back; with `best_effort`, it routes to
every peer your admission settings would refuse.

Each decision is an `admission_decision` record: the verdict, which list or the default
gave it, each row's result (`pass`, `fail` or `not_read`) with the evaluator's effect and, where
the row counts, its count and denominator, the digest of the policy it read, the base pack and its
definition digest, and the history card it read, by a commitment like the peer's. The record never names the peer in clear, since records can
be shared with others; it names the peer by a commitment only this node's key can open, so a peer
cannot check a record about itself unless you open it. If the key is lost, so is the way to say
which peer an old record names. If a decision cannot be sealed, the answer is NO and the log says
`admission_seal_failed`, so a broken book stops peer traffic visibly rather than admitting peers
unrecorded.

## Your settlement report

The **Reports** group, under the Evidence page's header, gives one entry per grade of an answer:

- **Narrated.** The dashboard has no agent, so a line says to ask your own agent, with the
  evidencebook-report skill, to read your sealed records.
- **EvidenceBook report (sealed and checked).** This saves your node's latest sealed settlement
  report, a page anyone can check offline. The node never builds the report itself. You build
  it on the node's machine, while the node runs, by hand or on a schedule:

  ```bash
  scripts/settlement-report.sh --report-dir DIR --capsulectl PATH --skills EVIDENCEBOOK_CHECKOUT \
      --data-dir DATA_DIR
  ```

  `--skills` takes the evidencebook checkout.
  The script reads the node's records with `capsules chain-lines`, publishes the new ones into
  a capsulectl book under the node's own key in `DIR`, and runs evidencebook's
  `judge/report.sh --seal` over the inference-deals pack. It keeps the page as `DIR/settlement.html`.
  The page is worded with the 9b wording pack, `compiler/wording/inference-deals-settlement-en.json` in
  the evidencebook checkout (last changed in evidencebook `99013f904d9e9676ad0a5ccdabc954c4ee065f46`, #3134), pinned by
  its sha256 `3d6ee326ace0dab9f7d66fa25b30edd4cbfe71fea557291002d134300b16f662`; the script
  refuses a checkout whose pack differs, before it touches the book. `--wording FILE
  --wording-digest SHA256` name another pack.
  It needs capsulectl with capsulectl-book (v0.1.0-rc31 or later; a report from a newer log also needs capsulectl v0.1.27
  or later), an evidencebook
  checkout (action-state-group/evidencebook; the archived evidencebook-skills no longer gets fixes), and Python with PyYAML and rfc8785, and jq. Only one run goes at a time (a lock in `DIR`), and a run cut
  short resumes where it stopped without publishing a record twice. The node checks the page
  with the same `CAPSULECTL_PLUGIN_ROOTS` the script used, which the script records in `DIR`. The script
  also keeps the page's evidence as `DIR/settlement-bundle.json`; if the node says the records did not pass
  their check, `capsulectl verify --bundle DIR/settlement-bundle.json` names the record. A run keeps a copy of the node's key in `DIR` only while it
  publishes and seals; `book report check` needs no signing secret from capsulectl-book
  v0.1.0-rc31 on. Keep `DIR` as private as the data
  directory.

  **Receipts on the page.** With `--with-receipts`, the page can open each deal's receipt from its
  line. A receipt carries the contents of your deal records, the token counts the seller billed for the exchange and the amount you were billed, in msat (with the exchange's host id and the peer your node routed to and its routing attempt number, your own routing statement, not a verified seller), so it is off by default: the option hands
  `report.sh` a receipt only when the node's `share_settlement_receipts` setting ("Receipts in
  the settlement report", under "What you show others") is `on`. `on` means every deal's
  receipt on the page, for every counterparty on it, goes to whoever gets the page; the words of
  the deal's intent stay closed, only its commitment shows. It is never on while `share_record_at_completion` is `off`. Otherwise every deal with a report
  is marked as held back by your sharing policy, the page carries no receipt, and the command
  says on stderr which setting held it. There is no flag that overrides the setting, and your
  own copy of a receipt is still on the node's local receipt route whatever it says. The script asks the node itself,
  `capsules deal-receipts --chain FILE [--data-dir DIR] [--through DAY]`, which prints one line per deal on the
  chain it was given (a receipt, `held`, or `not_closed` for a deal with no report yet), reads without the node's lock, and exits 0 on
  success, 2 for a bad argument and 1 when the log or the key cannot be read, or when a deal on or
  before the report's day has a report but no signed checkpoint covers it yet (it names the deal,
  and you run again after the next checkpoint), so a page is never built that says "Receipt not
  carried with this page" for a deal that is only not checkpointed. A deal with no report (it had not
  closed) is a `not_closed` entry, whatever the setting, and the page says so; it needs a capsulectl
  that takes `not_closed` (evidencebook#786). It needs an evidencebook whose `judge/report.sh` takes
  `--receipts`.

  Run the script with `CAPSULES_SHARE_SETTLEMENT_RECEIPTS=on` in its environment: the script runs
  `capsules deal-receipts` as its own process, which reads `share_settlement_receipts` from that
  variable and not from `config.toml`, so a run without it holds every receipt even when the node's
  setting is `on` (`share_record_at_completion` still applies). With receipts, the capsulectl folder
  (the one holding capsulectl, also `CAPSULECTL_PLUGIN_ROOTS`) needs `capsulectl-deal` beside
  `capsulectl`, or the script stops with "--receipts needs the deal plugin installed".

  Set **Settlement report folder** to `DIR` under Configuration › Plugins › Capsules › Reports
  (or `CAPSULES_SETTLEMENT_REPORT_DIR=DIR` in the node's environment). The script records the
  capsulectl it ran in `DIR/book.json`, and the node checks the page with that one
  (`CAPSULES_CAPSULECTL=PATH` in the node's environment overrides it); the console never names
  a program the plugin runs. Because the folder decides what runs, the node uses it only when
  the folder, its `book.json` and `config`, and the recorded capsulectl belong to the node's
  user and no other user can write them (the script makes the folder private). Under the
  button, the page says whether a report is ready and when
  it was sealed, or why there is none, before you press it. When you press it, the node runs
  `capsulectl book report check` on the page and hands it over only if it matches its seal.
  Otherwise, or when no report is sealed yet, the page says why, in words, and saves nothing.
- **Stamped: History page.** This saves what your node answers a stranger who asks for its
  history. Each exchange's receipt, where there is one, is saved from its own row ("Save receipt page").

## Where the records are kept

Under the plugin's data directory: `CAPSULES_DATA_DIR` if set in the
node's environment (an absolute path), else `$XDG_DATA_HOME/capsules`,
else `~/.local/share/capsules`. One node uses a data directory at a time: a second mesh-llm
on the same data directory (the same HOME, as Buzz next to a standalone `mesh-llm serve` have) gets its capsules plugin
refused with the holder's pid, and the second host shows that as the plugin's status; give
each node its own `CAPSULES_DATA_DIR`. The sealed log is kept in one SQLite file,
`<data dir>/ledger/shelf.db`: the node's EvidenceBook shelf, which holds each
record's `capsule_id` in order, the log's checkpoints, and each record with its
signed statement. The node's signing key is under `<data dir>/keys/`; it never
leaves the node.

To read the sealed log as one record per line, run
`capsules chain-lines [--data-dir <dir>] [--from <i>] [--to <j>]`. It prints
lines `i` to `j` (0-based, padding records included; the whole log by
default) in the `capsules.jsonl` line format earlier releases wrote, and can
run while the node runs. It exits 0 on success, 2 for a bad argument or a range
outside the log, and 1 when the log cannot be read. `capsules chain-checkpoints
[--data-dir <dir>]` prints the log's checkpoints, oldest first, in the
`checkpoints.jsonl` line format, the same way: it exits 0 (printing nothing
when there is no checkpoint yet), 2 for a bad argument and 1 when they cannot
be read.

**Records and replies received from other nodes (the held store).** What the node
holds that another party produced stays in plain files beside the log, under
`<data dir>/ledger/`: `received-capsules.jsonl`, `received-provenance.jsonl`,
`received-inclusion.jsonl`, `received-split-stage-records.jsonl`,
`received-deal-halves.jsonl`, `received-adjudications.jsonl`,
`checkpoint-equivocations.jsonl` (the two contradicting checkpoints of a sender
that signed both) and `ask-replies/`. Where the node's own signed record cites a
held item, the item is held under the digest that record commits (the cases
below). Nothing is re-keyed or moved.

- A received record: one line of `received-capsules.jsonl`, found by its
  `capsule_id`, which is the SHA-256 digest of its contents and the digest the
  node's `counterparty_half` record cites. Its receipt facts (sender, carrier,
  time, signature verdict) are one line of `received-provenance.jsonl` with the
  same `capsule_id`.
- A bundle's inclusion proof and the sender's signed checkpoint: one line of
  `received-inclusion.jsonl`, found by `inclusion_proof_digest` and
  `checkpoint_digest`, the two digests the node's `counterparty_inclusion`
  record cites. Only the first proof held for a half is cited; a later proof or
  checkpoint for the same half is held on its line and no record of the node cites it.
- A referee's delivered verdict: one line of `received-adjudications.jsonl`,
  found by `verdict_capsule_id`, which the node's `adjudication_received` record
  cites.
- A reply to this node's own ask: the file `ask-replies/<sha256>`, named by the
  SHA-256 of its bytes, which the node's `evidence_response` record seals as
  `response_digest`.
- A split's stage record (`received-split-stage-records.jsonl`), a Goose half's
  checkpoint statement (`received-deal-halves.jsonl`) and the two checkpoints of
  `checkpoint-equivocations.jsonl` are held with no record of the node's own
  citing them. A stage record is named by the coordinator receipt of the foreign
  main record it belongs to, which the node does cite; each step of a Goose half
  is a received record above.

**Retention.** Every held item is kept for the life of the node history that
received it. The plugin deletes and rewrites nothing in `received-*.jsonl`,
`checkpoint-equivocations.jsonl` or `ask-replies/`; it only appends. Starting a
new log (Evidence › Clean up records › Start a new log) moves the whole `ledger/`
directory, these files with it, to `<data dir>/archive/<n>/`. The held items are
kept there on disk, whole, but the node does not serve them from the archive.
The plugin has no way to delete a held item. See [docs/LEDGER-CHECKPOINTS.md](docs/LEDGER-CHECKPOINTS.md) for which
of these files are covered by a signed checkpoint, and the design note
[evidencebook#116, item 8: Mesh's held store](https://github.com/action-state-group/evidencebook/blob/dcef6474/docs/design/116-mesh-held-store.md).

**A node from an earlier release** kept its log in
`<data dir>/ledger/capsules.jsonl`, with `signed-statements/`,
`checkpoints.jsonl`, `mmr_nodes.dat` and `witness-backfill.jsonl` beside it.
At its first start on this release the plugin moves those records and
checkpoints into `shelf.db`, as they were (nothing is signed again),
checks that they match, and then moves only those five to
`<data dir>/archive/pre-store/`. Nothing is deleted. A start cut short
during the move finishes it at the next start. Each start spends at most a
few seconds on the move, so the node starts within mesh-llm's deadline: on a
node with a long log the move takes more than one start, and until it is done
the node keeps using its old files, which still hold every record. If the
files do not match, the node refuses to start, says why, and leaves the old
files where they were;
every start tries again. To run the node on an earlier release instead, stop
it and remove `ledger/shelf.db` and `ledger/import-pending.json`, which hold
only a partial copy. This works only while `archive/pre-store/` holds none of
those five files. If it holds any, start this release again so it finishes the
move. From then on, going back to an earlier release takes `capsules export-flat` (below).

Once the move has finished, do not start an earlier release on that data
directory as it is: it finds no `capsules.jsonl`, starts a new, empty log under
the same log id, and its first checkpoints contradict the ones peers already
hold for that log. Copying the files back from `archive/pre-store/` is not a
way back either: records sealed since the move are only in `shelf.db`.

**Going back to an earlier release.** Stop the node and run
`capsules export-flat [--data-dir <dir>]`. It writes `capsules.jsonl`,
`signed-statements/`, `checkpoints.jsonl` and `mmr_nodes.dat` from the shelf
(every line, padding included, each record's signed statement, and every
checkpoint with its witness receipts; nothing is signed again, so it needs no
key), checks in `ledger/.flat-export/` that the earlier release's own loaders
open them with the same lines, head and latest checkpoint, and only then moves
them into `ledger/`, then moves `shelf.db` (with its `-wal` and `-shm`) and
`archive/pre-store/` to `<data dir>/archive/shelf-export-<time>/`. Nothing is deleted. It takes the
data directory's lock, so it refuses while the node runs; it exits 0 on
success, 2 for a bad argument and 1 when it refuses or fails, leaving the shelf
where it was. A run cut short finishes at the next run; until then an earlier release already reads the flat files.
Then start the earlier release. Starting this release again later moves the
flat files onto a new shelf as at the first upgrade. Backing up `ledger/`
before the first start is still wise, but a restore is no longer the way back.

**Owner-maintenance records from earlier releases.** Releases up to 0.1.8
sealed each owner cleanup (delete stored text, rebuild index, start a new log)
with `disposition.approver: "owner"`, which the Agent Action Capsule format
does not allow. Those records stay as they were sealed and never change, so
an Agent Action Capsule Class 1 check reports them as `approver_invalid`. The shelf only holds
records that pass that check, so a node whose log holds such a record keeps
its log in `capsules.jsonl` as before, and says so at start. The next log
it starts (Start a new log) uses the shelf. Cleanups sealed from this
release on name `approver: "human"` when you ask for them.

## The log's id

Every checkpoint names the log it covers, and a witness keeps one history per
log id, so no two nodes may share one. A node's log id is
`capsules/<key id>`, where the key id is the first 16 hex characters
of the SHA-256 of its public key. It is chosen at the first start and kept in
`<data dir>/log_id`; a later change of key does not change it. To name it
yourself, set `CAPSULES_LOG_ID` before the node's first checkpoint.

A log keeps the id its checkpoints were cut under: changing it would break the
log's checkpoint chain. So the plugin never changes the id of a log that has a
checkpoint, and refuses to start when `CAPSULES_LOG_ID` names a
different one.

**A node from an earlier release** whose log was checkpointed under the old
default, `capsule-emit-mesh` (the same on every node), keeps that id and logs
a warning at start. A witness accepts that id from one node only and refuses
the others' checkpoints as a fork. To take a log id of the node's own, start a
new log (Evidence › Clean up records › Start a new log) and restart the
node: the old log is kept whole under `<data dir>/archive/<n>/` with its old
id, and the new history runs under `capsules/<key id>/h<n+1>` (or
`<CAPSULES_LOG_ID>/h<n+1>` when that is set).

## Upgrading from capsule-emit-mesh

Until 0.1.3 the plugin was called `capsule-emit-mesh`. To upgrade, install
`capsules` as above, then remove the old one: `mesh-llm plugins delete
capsule-emit-mesh` (this leaves its data directory alone). Then restart the
node.

- **Records and key.** `capsules` keeps using the old default directory
  (`$XDG_DATA_HOME/capsule-emit-mesh` or `~/.local/share/capsule-emit-mesh`)
  where it is, under its old name: nothing is moved or copied. A directory you
  chose with `CAPSULES_DATA_DIR` is used as it is. The old
  `CAPSULE_EMIT_MESH_DATA_DIR` is no longer read; with only it set, the plugin
  refuses to start.
- **Stop the old plugin first.** On Linux the plugin refuses to start while
  another process has the log open (capsule-emit-mesh before 0.1.3 takes no
  lock), and says which process; two writers on one log would break its chain.
- **Both directories present.** If the node has a key or a log under both
  names, the plugin refuses to start and names both. Keep the one that is this
  node's, move the other out of the way, and start again.
- **The log id.** A log keeps the id it was checkpointed under, so an existing
  node's witness history continues. A new node's log id is
  `capsules/<key id>`.
- **Settings.** Every setting in the node's environment is now named
  `CAPSULES_*`. The old `CAPSULE_EMIT_MESH_*` names are no longer read, and
  neither are console settings saved under the old plugin name
  `capsule-emit-mesh`; the plugin logs a warning naming each old variable it
  finds and each key saved under the old plugin name. Rename yours to
  `CAPSULES_*` and save console settings again under `capsules`.
- **Bookmarks.** The page moved from `/plugins/capsule-emit-mesh/evidence` to
  `/plugins/capsules/evidence`.

## Turn it off or remove it

```bash
mesh-llm plugins disable capsules   # keeps it installed
mesh-llm plugins delete capsules    # removes the installed files
```

Removing the plugin does not delete its data directory.

## What is in the package

```text
capsules/
  capsules                   the plugin executable
  plugin.toml                         package marker (name, version)
  plugin-manifest.json                settings schema and web UI declaration
  bundle/register-mesh-plugin-ui.js   the Evidence page
  README.md                           this file
  LICENSE
```

## Build it yourself

Only packages built by `.github/workflows/release.yml` are published. The
packaging step (`scripts/package.sh`) is deterministic, so the same executable
always gives the same archive digest. To build a package for your own machine
from a checkout of a release tag (the packaging step needs GNU tar):

```bash
cargo build --locked --release --manifest-path crates/evidence-plugin/Cargo.toml
(cd web-ui && pnpm install --frozen-lockfile && pnpm build)
case "$TARGET" in *-windows-*) EXE=.exe ;; *) EXE= ;; esac
scripts/package.sh "$VERSION" "$TARGET" "crates/evidence-plugin/target/release/capsules$EXE" dist
```

With `make` installed, one command does the same, from any checkout (it needs
`pnpm`, `cargo`, `jq` and GNU tar, which is `gtar` on macOS).
On Windows it also needs GNU touch, `zip` and `unzip`:

```bash
make package    # builds the page and the plugin, writes the platform archive under dist/
make install    # package, then `mesh-llm plugins install --archive ...`
make install MESH_LLM=~/Github/mesh-llm/target/debug/mesh-llm   # a locally built mesh-llm
```

`make` alone lists the targets.

A different compiler or build machine can give a different executable and so a
different digest; `SHA256SUMS` covers the published packages.
