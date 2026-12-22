# Evidence page data routes

The Evidence page is a mesh-llm plugin page. The console's plugin web UI
contract lets a page reach its own plugin's routes, and only those, through
`host.network.fetchPlugin(path)`. The console serves a plugin's declared
HTTP bindings at `/api/plugins/capsules/http/<path>` and its tools at
`/api/plugins/capsules/tools/<name>`, so the page asks for
`http/<path>` and `tools/<name>`. It reads **plugin-owned routes only**, and
no host route beyond the two console reads below.

Plugin HTTP routes (`mesh_llm_plugin::http::get`) answer JSON, so files the
plugin keeps on disk arrive wrapped in JSON.

| Plugin route, under `http/` (GET unless noted) | Answers | Read from (under the plugin's data dir) |
| --- | --- | --- |
| `ledger` | `{ "records": [<capsule>...], "node_pub_key_pem": "<PEM>" \| null, "ml_dsa_keys": ["<hex>"...] }` (`ml_dsa_keys`: this node's ML-DSA public keys, raw, lowercase hex; `[]` when it has none; an older node leaves it out); padding records are never listed; an empty list while nothing is sealed | `ledger/capsules.jsonl` + `ledger/node-key.pub.pem` |
| `ledger/signed-statement?capsule_id=<id>` | `{ "signed_statement_b64": "<COSE_Sign1, base64>" \| null }` | `ledger/signed-statements/<id>.cose` |
| `ledger/disclosure?capsule_id=<id>` | `{ "disclosure": {...} \| null }` | `ledger/disclosures/<id>.json` |
| `panes/pane-a` | pane A JSON (`api/sidecarTypes.ts` `PaneAJson`) | the ledger |
| `panes/pane-b` | pane B JSON (`PaneBJson`) | the ledger |
| `panes/pane-c[?limit=&after_seq=]` | pane C list (`PaneCListJson`) | the ledger |
| `panes/pane-c?exchange_id=<id>` | pane C drilldown (`PaneCDrilldownJson`) | the ledger |
| `history-page` | `{ "form": "history_card/2" \| "service_history/3", "outcome": "answered" \| "refused", "reply": "<the reply's wire bytes, as text, unchanged>", "node_key_id": "<hex>", "sharing": { …what this node shares, with `witnesses` (the configured witness URLs) and `own_witnesses` (the indices of those whose key is Action State's) when a witness is set }, "own_witness_key": "<hex>" }`: what this node answers a stranger who asks for its history (`evidence_answer::answer` over an unsigned `history_card/2` request, in process, or, with `share_standard_history` on and a checkpoint at a period boundary, over the Service History request pinned to the latest such checkpoint; not logged as a request made of this node). The Exchanges tab's "Stamped: History page" embeds `reply` as it is; a node that cannot sign an answer answers a route error | the ledger and the node's signing key |
| `settlement-report` | `{ "state": "report", "page": "<the sealed page, as text>", "sealed_at", "date", "check": <book report check's answer> }` or `{ "state": "refused", "why": "..." }`: the node's latest EvidenceBook settlement report, which `scripts/settlement-report.sh` sealed into the reporting book in the console's "Settlement report folder" (or `CAPSULES_SETTLEMENT_REPORT_DIR`; `settlement_report.rs`). At hand-over the node runs `book report check` with the capsulectl the script recorded in the folder's `book.json` (`CAPSULES_CAPSULECTL` overrides it), and uses nothing in a folder another user can write and serves the page only on `match` with the evidence `VALID`, and only when the bytes it serves are the ones it checked. The Reports group's "EvidenceBook report (sealed and checked)" saves `page` unchanged, or says `why` in words and saves nothing | the reporting book's directory and the owner's capsulectl |
| `settlement-report/status` | `{ "state": "not_set_up" \| "no_report_yet" \| "unreadable", "why": "..." }` or `{ "state": "ready", "sealed_at", "date" }`: what the Reports group's "EvidenceBook report (sealed and checked)" says before it is pressed. The node reads the reporting book's folder and runs no check; `sealed_at` and `date` are given only when the note's `check.page_digest` is the page's own sha256. `ready` is not a promise: pressing still runs the check. The page reads a 404 or any other answer as "not known" and says nothing | the reporting book's directory |
| `referee-margin` | `{ "unit": "nats", "threshold": "<decimal>", "rule": "4.410000", "lowered": <bool> }`: the referee's `split_margin_threshold` in force now, the 4.41 rule, and whether the former is below the latter. The Evidence page's lowered-margin notice; display only (each verdict seals the threshold it was judged by) | the setting / `CAPSULES_SPLIT_MARGIN_THRESHOLD` |
| `peer-key?peer=<64 hex>` | `{ "announced_key_id": "<hex>" \| null, "ml_dsa_keys": ["<hex>", ...] }`: the Ed25519 key that peer is known to sign with (announced by its host, or `CAPSULES_PEER_KEYS`) and its ML-DSA public keys (raw, hex; `[]` when none); "Ask them for their record" judges a reply only under it, never under a key the reply names | the plugin's environment |
| `deal-receipt-bundle?capsule_id=<64 hex>` | `{ "state": "bundle", "bundle": "<the Evidence Bundle's JSON text, the bytes the node serves>" }` or `{ "state": "refused", "why": "..." }`: the payer's receipt for one paid exchange, named by the exchange record's capsule id (`deal_receipt.rs`). Producer-selected, owner-only. The Exchanges row fetches it on a click and checks it in the browser with the agent-action-capsule runtime (`lib/receipt-view.ts`); a refusal reads "no record". "Save receipt page" embeds the text unchanged in the receipt page (`lib/saved-pages.ts`) | the ledger and the deal journal |
| `provider-receipt-bundle?exchange_id=<id>` | the same two answers: the provider's receipt for a paid exchange, served or failed (#399), named by the host's exchange id (`provider_receipt.rs`) | the ledger and `provider-links.jsonl` |
| POST `deal-composition` `{capsule_id, request_records}` | the same two answers: the payer's receipt with the other party's half, a `composed/v1` Evidence Bundle (`deal_receipt/composition.rs`; the reader is evidencebook-deal's). Seals a composition record once per member set, in any order, and cuts a checkpoint over it. Interval-complete and owner-only: every ledger record from the exchange to the checkpoint, with payloads withheld except the deal's and the composition's. Each request record names an ask of this node's whose outcome is a member. The ask must be an `evidence_bundle/1` request for the provider's half (the record the exchange record names, when it names one), asked of the node the deal recorded as serving the exchange. Its recorded absence, or its refusal or bundle answer verified under the peer's announced key, is the member; only the signed members of a refusal or envelope are carried. A padded interval is refused by name: this plugin does not yet put padding in an Evidence Bundle (`non_record_leaves`, Bundle -02), so the receipt waits until the verifiers can check it. No page calls it yet | the ledger, the deal journal and the book of asks |
| POST `tools/mesh_ledger_fetch` (a tool, not under `http/`) | the plugin's `mesh_ledger_fetch` tool: `LedgerFetchResponse` (`found` / `not_found` / `not_authorized` / `error`) | a peer's plugin, over a mesh stream |
| POST `tools/mesh_evidence_request` (a tool) | the plugin's `mesh_evidence_request` tool, `{peer_id, request}`, verifying by default: `{ "answer": <the peer's reply, unchanged: an artifact, or the refusal it signed>, "request_digest": "<64 hex: the bytes the plugin sent>", "verification": { "state": "refusal" \| "artifact" \| "not_evidence" \| "no_announced_key", ... } }` (`evidence_answer::verify_response`, under the peer's announced key; `"verify": false` returns the reply alone). With `"include_sent": true` (off by default; refused with `"verify": false`) the reply also carries `sent`: the standard padded base64 of the request octets sent. The page's "Ask them for their record" sends a -00 `correlation` request by the exchange's client nonce; when the peer answers, signed, that it holds no record of that nonce (a half the peer served carries a placeholder nonce when its host forwarded none), it asks again by both of the exchange's digests, `exchange-digests:<request digest>:<response digest>`. It trusts only a verified reply, and says on the row whether it was verified | a peer's plugin, over a mesh stream |

**Split requests.** A `panes/pane-c` row may carry `split` (`api/sidecarTypes.ts`
`PaneCRow.split`, `lib/split-stage.ts` `SplitRowJson`):
`{ "viewer": "requester" | "coordinator", "main": <capsule>, "stage_records": [<capsule>...] }`,
the coordinator's main record and the stage records it carried (on a requester, from
`received-capsules.jsonl` and `received-split-stage-records.jsonl`), or
`{ "viewer": "stage", "stage_block": <x-mesh-stage-v1> }` on a stage node's own row. The page
runs the hand-off check itself (`verifySplit`) and draws the stage strip under the row. Rows
without `split` render as before. No pane emits it yet.

**Served exchanges (#412).** On a `panes/pane-c` row, and on each `confirmed_siblings` entry of a
`panes/pane-b` row, a `mine` cell whose `role` is `served` carries `requester_key_id`: the key the requesting node announced
through its host (`plugin_keys.v1`), or `null` when it announced none
(`src/evidence_panes.rs` `attach_requester_keys`), and `requester_ml_dsa_keys`: the ML-DSA public keys (raw, hex) the
registry gives that requester, `[]` when none. The ML-DSA keys are given only when the requester's announced key binds
(`requester_key_id` is not `null`), never from the operator's map alone. The requester is the node this node's own record
names (`requesting_party`, set by the host from the connection's authenticated node id). An entry in
the operator's `CAPSULES_PEER_KEYS` alone is not that node's announcement and gives no key
(`src/peer_keys.rs` `key_bound_to`). The page counts
the other side's record of a served exchange as from that node only when its signature holds under
the requester's bound Ed25519 key or one of its `requester_ml_dsa_keys`, a verdict this page reached under
exactly the keys the row carries now (`exchange-row-state.ts` `servedBinding`, `fromServedRequester`).

**The evidence file (#696).** "Save evidence file" and "Export evidence file" write `mesh-ledger-integrity-evidence/1`:
`{ "schema", "sealed": [<pane-a row>...], "card", "ml_dsa_keys": ["<hex>"...], "record_keys": [{ "alg": "ML-DSA-65" | "ML-DSA-87", "public_key": "<hex>", "key_ids": ["<hex>"...] }] }`.
`ml_dsa_keys` is the `ledger` route's list unchanged; `record_keys` names each key the way a record does: `key_ids` are its
RFC 9679 COSE key thumbprints (SHA-256, and for ML-DSA-87 SHA-384 too), the values a record's `key_id` carries. An ML-DSA row
in the file checks from the file alone (`signature` under a key of `ml_dsa_keys`, `key_id` one of that key's `key_ids`). No file
is written while `ledger` is loading or failed, when no thumbprint can be computed here, or when an ML-DSA row's `kid` points at no held key or its `key_id` is not a thumbprint of that key (`lib/exchange-export.ts` `buildIntegrityEvidenceFile`); a file with no ML-DSA rows is written either way, but while the keys are loading or unreadable `ml_dsa_keys` and `record_keys` are left out (not `[]`, which says the node has none), and `record_keys` is left out when no id can be computed here. A key in the file shows the rows were signed with that key,
not whose key it is: the file does not prove which node signed, and a reader gets the node's key another way.

**Payments.** This node's sealed payment-lifecycle records (`x-mesh-settlement-v1`, one per
`payment.lifecycle.v1` event the plugin observed) are this node's own log entries: Pane A lists
them as `kind: "settlement_observation"`, and they are never exchanges. Panes B and C read them
only through their `exchange_id` join (`src/evidence_panes/settlement.rs`):

- each `panes/pane-c` row carries `settlement`, the payer-book summary of the settlement records
  its own exchange ids join (`api/sidecarTypes.ts` `PayerBook`), or `null` when none does. A
  free exchange, payments off, a request that failed before it was invoiced, and a paid request
  refused before any payment (for example a payment protocol version the seller doesn't speak;
  the host emits no event for it) all read `null`: never "unpaid". The book carries
  `who_paid: "this_node"` and `final_accounted_msat`, the payer's own recorded total copied from its
  record (`null` without one). With no final amount, a book in which at
  least one invoice has no matching wallet report is `outcome_not_reported`: the host emits no event when a payment's outcome is uncertain
  (a lost wallet reply) or it failed, so the book can't say which, or whether the exchange was
  interrupted;
- each `panes/pane-c` row of an exchange this node served for pay carries `provider_settlement`,
  its own book as the provider (`observed_by: "provider"`, `who_paid: "requester"`,
  `delivered_tokens`), joined by the exchange id the host names a provider's lifecycle events
  with; `null` otherwise. The list carries `settlement_provider_unjoined`, provider exchange ids no
  row carries, and `settlement_provider_unlisted`, the provider book of each of those ids (the same
  shape as a row's `provider_settlement`, with its `exchange_ids`): money the wallet holds that no
  request lists (the request's record was never sealed, say past the failure-record cap, or is not
  sealed yet). The page's received totals and `capsules summary` include it, each payment dated by
  its own record; the Close card names it on a line of its own. Only wallet-reported settlements in those books count: a
  book holding only an invoice adds nothing;
- each book's `entries` copy the record's own values, and on a settlement the wallet's
  `credited_msat` and `fee_msat` when the host passed them, on `delivered` the `tokens`;
- the list carries `settlement_unjoined` (exchange ids with settlement records that no row
  carries) and `settlement_missing_exchange_id` (records naming no exchange id), so no record is
  dropped;
- when this node holds any settlement record, each `panes/pane-b` row carries `settlement`,
  per-peer counts (`PeerSettlementCounts`) of this node's own facts only, with
  `provider_book: "not_available"`: this node's records cannot see the provider's side, so
  nothing about it is sent.

Amounts are copied from each record and never added up. The panes carry no `payments` field:
whether the host has a payments provider is the host's to say, and the page reads a missing field
as "not known".

Status codes the page tells apart (`LedgerPage.tsx` `describePaneError`):
**404** means this plugin build serves no panes yet, and **503** means the
plugin's pane service isn't running. Any other failure gets the generic
message. A failed peer fetch renders as a transport error, never as a result.

## Where they are served

All of them are the plugin's own code: `src/evidence_routes.rs` declares the
GET bindings, `src/evidence_panes.rs` builds the panes from the plugin's
ledger directory (padding left out of every count), `src/ledger_fetch_bridge.rs` answers `mesh_ledger_fetch`, and
`src/mesh_evidence_bridge.rs` answers `mesh_evidence_request`.
`evidence_routes`'s manifest test pins the bindings. Fixture mode strips the
`http/` prefix and answers from recorded route captures.

## Console routes the page still reads

Two reads are the console's own data, not the plugin's:
`GET /api/status` (the owner link, the peer list for the Peers tab's
"advertised" column, and each peer's hostname, which the page shows before
its short id: `lib/peer-names.ts`) and `GET /api/models`. The page reads them with a
same-origin `fetch`, because the page is served from the console's origin.
They are public console routes, but a plugin page has no contract for them.
The console could withdraw or reshape them without notice, and they are
isolated in `features/network/api/` so the swap is one place. **Upstream ask
(host vocabulary):** a plugin-page read of node status (owner, peers) through
the host object, e.g. `host.node.status()`. The alternative is for the
plugin to serve peers from the mesh events it already subscribes to
(`peer_up`, `mesh_id_updated`).

Console navigation goes through `host.navigation.navigateTo`: `/chat`, and
the per-exchange `/logs?focusExchangeId=<id>`. The `focusExchangeId` search
parameter is not on upstream mesh-llm; there the link opens Logs unfocused.
