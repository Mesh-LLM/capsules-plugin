# Changelog

## Unreleased

## 0.1.33

**Nothing to set or migrate on upgrade.**

### Added

- **A payment that no request is known for is shown and counted (Mesh-LLM/ln-payments-plugin#71).** The Requests tab lists its amount, seller and time, and `capsules summary` counts it once; "Paid today" and "Paid this week" count it when it carries a settlement time, as does a `summary --since`. No request is guessed for it. It needs a pay-lightning that sends `unmatched_payment`; no released one does yet (Mesh-LLM/ln-payments-plugin#72).
- **A check that the operator's passkey signed a standing payment intent, not yet used (Mesh-LLM/capsules-plugin#450).** `person-signature/0` through agent-action-capsule's verifier, with user verification required and the record's signing keys excluded. The plugin enrols no passkey and no page says a signature was checked.

### Fixed

- A paid exchange whose serving model could not be looked up now gets a deal when the request named a model: the
  deal records that model as the one asked for, and its report says that the answering model was not stated. Where
  the request named none (`auto` included) there is still no deal, and the reason is kept (#845).
- `capsules doctor` says how many paid exchanges have no deal, and why (#845).
- `capsules doctor` asks the console the plugin itself uses, not always port 3131, and says which one it asked.
  Where that address is not `http://127.0.0.1:PORT` or `http://localhost:PORT`, it asks for `--port` (#842).
- `capsules show` and `capsules receipt` also match the other node's exchange id, from that node's record once it is here and matched
  to the request (#843). A reply's `X-Exchange-Id` is the id on the node the client sent the request to, not on
  the serving node, so this is how the serving node finds a request by the id the client holds (#849).
- The "Held by an outside witness" row puts the sentence about a witness receipt that does not count under it,
  not in a ragged column beside its label (#844).
- When any amount of a deal (invoiced, paid, the bill the payer's node accounted, or the agreed price) is not a
  whole number of sat, its report's "Invoiced" and "Paid" lines both use msat: with 1,000 msat paid and a bill of
  1,500 msat (1.5 sat) accounted, the paid line reads "1000 msat", not "1 sat". This holds for a deal begun on
  this version; reports already signed keep their text, and a deal still open at the upgrade can still mix the two
  (#837).
- The receipt pages draw with capsule-viewer 0.51.0 (was 0.49.0): a receipt that does not carry its steps'
  records says they were not checked, not that each is (actionstate#3783), and the list of checks at its top adds
  what the signature check shows.
- `scripts/settlement-report.sh` stops at once on a capsulectl older than v0.1.27, or without jq, PyYAML or
  rfc8785, instead of failing after it has published the records (#840).
- A row that shows what your wallet paid no longer says, in the next line, that how much was paid is not said (#853).

### Known issues

- With the payments plugin, a request can be paid and answered while your node keeps no payment record of it, and
  the seller's node then has no receipt for it ("cannot yet name the one payment record"). Seen on the first request
  to a paid seller outside `buy_peers` after pay-lightning started. The money was sent: check your wallet. The fix
  belongs to pay-lightning ([ln-payments-plugin#69](https://github.com/Mesh-LLM/ln-payments-plugin/issues/69), #850).
- A buyer's saved receipt page can say "This receipt does not say how much was paid" on a page that shows what was
  paid, and lists entries reading "not carried in this receipt (by design)" under "Every record in this receipt".
  Both texts come from the report viewer and change with a later release of it (#853).

## 0.1.32

**Nothing to set or migrate on upgrade.** In 0.1.31 and earlier, `capsules show` prints the amount invoiced when a
deal was agreed from an unsigned file, without checking it against the signed record; this release fixes that. A deal
with no signed report yet now shows no amount.

### Added

- An off-by-default setting refuses a peer this node holds contradicted referee verdicts about on 5 or more separate
  occasions (pairs of answers) in the last 30 days; the number is a setting, never below 5, and the sealed decision
  cites the verdicts. A pair with a `corroborated` verdict does not count, and while this node cannot read its own
  record whole the rule refuses no one (#272).

### Changed

- The Evidence page and saved receipt pages use the report viewer in npm `@action-state-group/capsule-viewer` 0.49.0
  (from 0.47.0). The receipt page `capsules receipt` writes is regenerated from it.

### Fixed

- **`capsules show` states the agreed amount only where it matches a record this node signed (#832).** Otherwise it
  says the amount is not shown yet (no signed report), or warns first that the unsigned file does not match the signed
  record, or that the record cannot be checked and why. `--json` always carries `invoiced_when_deal_agreed_check`.
- **A paid row's deposit sentence says only what signed records hold (#826).** It reads "Billed N msat of the M msat
  agreed. This record does not say how much was paid, or what happens to any amount not billed.", and says the terms
  mark the payment as not refundable only where they do. It no longer says the seller keeps the unused part (#828).
  The agreed amount is read only from a deal record whose signature checks (#832).
- A paid row's Technical details label the request id "request", not "payment", and the latest billed token counts are
  shown once, on the latest "Billed tokens" entry (#826).
- The saved History page no longer says the witness registers each checkpoint shortly after it is taken; it says it
  may not have registered it yet (#826).
- A report's amounts are written in one unit: millisatoshi whenever any amount of the exchange is not a whole satoshi.
- `capsules show` and `capsules receipt` accept a local alias copied with its "local alias" label (#826).
- The Evidence page shows the first 12 characters of this node's signing key id; the saved History page carries the
  whole id.
- "Two signed records, one per side" is said only of completed requests to or from another node, and the "other side's
  record" step leaves out requests this node alone served, and failed ones (#826).
- A peer's `history_card/2` whose checkpoints are in the current CLL form is read instead of refused, and the answer
  says which form it was, `checkpoint_form` `cll-04` or `cll-01` (#824). What this node serves is unchanged.
- A witness receipt that is held but does not count is said as that, with the reason, on the Evidence page and in
  `capsules doctor`: "could not be checked" for one this node cannot check, "did not pass the check" for one it checked
  and refused. Before, several places said no witness holds the checkpoint (#827).

## 0.1.31

**One thing to do on upgrade:** if a script reads the Requests tab's "Export view" CSV by column name, change `Exchange ID`
to `Request`. Nothing else needs setting or migrating.

### Changed

- **Breaking: the Requests tab's "Export view" CSV names its second column `Request`, not `Exchange ID`
  (#819).** The values are unchanged: they name the request, and can be a digest of it. A script that
  reads the column by name needs the new one.

### Fixed

- **Witness receipts signed with COSE alg -19 count again (#827).** The hosted witness moved from -8 to
  -19 on December 17, and every receipt since was stored but not counted. Both now verify, so one history
  holds and counts both.
- **The witness read-back is signed with the log's checkpoint key (#827).** A witness answers the
  checkpoint record only to such a read; the unsigned read was reported as "answered, but not as a
  witness", which also hid why receipts did not check. A refused read is
  recorded with its own reason, and never hides why a receipt did not check.
- A saved receipt page, and the page that says there is none, name the request the way `capsules
  receipt` prints it, and no longer call the request's digest an "exchange" (#819).
- A saved receipt page with no exchange id says how to find the request again, `capsules receipt <id>` on its
  own line. The command is left off where the value on the page would not find that request alone: a bare
  digest, or a shared id another request reused (#819).
- A restart that was cut off after "start new history" moved the old log to the archive, and before it
  recorded the move, now finishes the move instead of refusing to start (#553).
- A plugin start waits up to 5 s for another process to let go of the data directory before it
  refuses, so a plugin the host restarts after a timeout is less likely to end up disabled while
  the old process is still exiting (#820).
- INSTALL.md's "What's new" sections, which ended at 0.1.10, are replaced by a link to CHANGELOG.md.

## 0.1.30

This release reads files from logs written in the newer format, which the next Action State release writes. capsulectl v0.1.26 or earlier calls such a file invalid. The file is not invalid: update to capsulectl v0.1.27 or later to read it.

Get it here: [capsulectl v0.1.27](https://github.com/action-state-group/capsule-evidence/releases/tag/capsulectl/v0.1.27).

If you stay on capsules 0.1.29 or earlier: the plugin itself opens no file from another log. It asks a peer for records under `evidence-interop/1` and `/0` only, so it cannot get records from a peer that answers only `/3`. 0.1.30 asks for a single record under `/3` first. No capsules release writes the newer format yet; update before a peer you exchange with moves to it.

### Known issues

- With the payments plugin, you can pay a deposit and get nothing: when the deposit and its fee take all that is left of the daily budget, the deposit is paid, the request is then refused with 402, and the seller keeps the deposit ([ln-payments-plugin#55](https://github.com/Mesh-LLM/ln-payments-plugin/issues/55)). Until it is fixed, keep the daily budget well above what you have spent that day plus one deposit and its fee. That makes it rarer; no budget rules it out, because spending still reaches the limit in the end.
- Such a deposit, paid for a request that is never sent to the model, is not counted in the Paid or Received totals of `capsules summary` and the Evidence page on either node. The money still moves: check the payments plugin's own ledger ([ln-payments-plugin#56](https://github.com/Mesh-LLM/ln-payments-plugin/issues/56)).
- A saved receipt page says "No record" for the other side even when this node holds their record and the Evidence page shows "Confirmed", and it does not name who was paid. 0.1.29 does the same; the fix comes with a later report viewer.

### Added

- A plain `record` ask goes out under `evidence-interop/3` first and, when the peer refuses `/3`, under `/1` and `/0` as before. This node still answers `/0` and `/1` only, and says so in a `/3` refusal; it sends no derived ask under `/3` (#771).

### Changed

- The Evidence page and saved receipts use the report viewer of [actionstate v0.47.0](https://github.com/action-state-group/actionstate/releases/tag/actionstate%2Fv0.47.0) (npm `@action-state-group/capsule-viewer` 0.47.0), which reads bundles from a newer log. A browser with no WebCrypto ML-DSA, Safari for one, now checks ML-DSA record signatures with the library's JavaScript verifier (#771).
- A claim in the saved Evidence Result is graded `witnessed` when every record it cites is under this node's latest checkpoint and a witness receipt over that checkpoint verifies; it names the receipt, and "Save Result proofs" saves it; otherwise it stays `self-attested` (#732). The records were under a checkpoint a witness signed. It does not show that what they say is true.
- On a served request, `capsules receipt` says it can't check the other side's record. When their record matches yours (same serving node, request, answer and model) and is signed with the key their node announced to your running node, the web view's receipt bundle names that record's id, but the saved page does not show it (#798).

### Fixed

- A settlement report that does not pass its check under a capsulectl older than v0.1.27 is refused naming that version, not called changed (#771).
- A settlement report that is refused says what to do, and for records that did not pass their check gives the command that names the record; the report keeps its evidence bundle beside the page (#771, #811).
- "Save receipt page" is not offered for a request with no payment to show, and a page with no receipt is headed "No receipt for this exchange" (#809, #813).
- A saved receipt page no longer scrolls sideways on a narrow phone (#799).
- `capsules summary` and the Requests tab say their totals count only payments the host reported (#796).
- `R-model-stated` reads `not_evaluable`, not `not_met`, when a served half states only a weights digest and the session names its model by an alias or `hf:` id (#794).
- INSTALL.md says `peer_keys` is set with `CAPSULES_PEER_KEYS`, not under `[plugin.settings]`, and shows the refusal mesh-llm prints for such a line (#810).
- **A reworded settlement wording pack in evidencebook no longer turns CI red here (Mesh-LLM/capsules-plugin#791).** CI takes the report code from evidencebook's main and the wording pack from the commit `scripts/settlement-report.sh` now names beside its sha256. A daily check opens an issue when main's pack differs, with the new sha256 and the places to move.
- The crate's tests remove the folders, keys and sockets they make in the temp folder, a failing test's too, and stop the plugin processes they start. CI fails on anything they leave (#804). Test code only.
- CI: the interop profile runs under the toolchain the job installed, so rustup makes no second component install there (#806).

## 0.1.29

### Added

- **A deal receipt carries the payer's billed token counts (Mesh-LLM/capsules-plugin#571, #569).** When the payer's own `billed_usage` settlement record for the exchange is sealed and a signed checkpoint covers it, the `deal-receipt-bundle` route and the settlement report's receipts carry that one record and name it in `extensions["x-mesh-settlement-v1"].billed_usage`, so the receipt page can show the count the seller billed. The record is carried only when it holds exactly the billed counts, their `provider_billed` label and a zero amount; a receipt shows no count until a checkpoint covers the bill, and a host id that two exchange records of the node bind carries none. Nodes that turned `share_settlement_receipts` on now also hand whoever gets the settlement report, for each deal, the seller's billed prompt, completion and cached token counts and the exchange's host `exchange_id`; leave it off (the default) to keep them to yourself. The receipt stays the owner's copy.
- **The saved receipt page shows the billed token count (Mesh-LLM/capsules-plugin#571, capsule-viewer#1475).** The web UI moves to capsule-viewer 0.42.0 and the receipt page templates are regenerated: a Mesh payer's receipt shows "Billed tokens" with the prompt and completion counts, a stated zero as `0`, labelled as the provider's own statement, and `-` where the bundle names no bill.
- **Admission reads a peer's published verdict counts, and a node counts the receipt audits delivered to it (Mesh-LLM/capsules-plugin#289, #613).** Admission asks a peer for its `service_history/4` or `/6` pinned to a period-boundary checkpoint, verifies it and passes the closed periods' `corroborated` and `contradicted` cells to the engine unchanged (withheld stays withheld) for two recorded rows, `verdicts_corroborated` and `verdicts_contradicted`, that never decide anything; the contradicted row's pass means fewer than 5 in each week, not none, and the counts are the peer's own statement. A node accepts a receipt audit delivered by the node that asked for the exchange (`receipt_audit_delivery`; the sender must be the `requesting_party` its own served record names), holds it in `received-receipt-audits.jsonl` and seals `receipt_audit_received`; the new `service_history/7` (`inference-service-history/4`, served under a `/3` key) counts each attempt once beside the referee counts, floor 5, and `receipt_audit_held/1` answers whether an audit is held. `verdict_held/1` is unchanged. The sending half follows.
- **A node serves and checks `inference-service-history/3` (Mesh-LLM/capsules-plugin#599).** A key minted from this release records revision `/3` and serves and lists `service_history/5` and `/6` only; a key with a `/1` record keeps `/3` and `/4`, and each refuses the other's definitions (a key serves one revision, so moving to `/3` takes a new key and a new History). A `/3` History states `witness_named`, the node's own record of whether it named a witness when it cut the anchor's checkpoint, kept per start in the new `witness-named.jsonl` in the ledger directory; a node with no value for that checkpoint answers `policy_declined`. A witness receipt beside a `/3` History that does not verify, covers no checkpoint of its card or is under an unconfigured key is shown, not counted, and fails nothing; a verified one counts once per checkpoint and witness key.
- **Records that peers sign with ML-DSA now verify (Mesh-LLM/capsules-plugin#465).** Every path that checks a peer's record accepts Ed25519 (COSE -8), ML-DSA-65 (-49) and ML-DSA-87 (-50) producer envelopes: pushed records and their split-stage records, deal halves and their history cards, received evidence bundles, settlement counterparty bundles, referee halves and verdicts, receipt audits, agreements and the peer's held records. A peer's ML-DSA public key comes from `CAPSULES_PEER_KEYS`, alone or in a list beside its Ed25519 key, and is matched to a record's `key_id` by its RFC 9679 thumbprint. A pushed or held record whose ML-DSA key is not listed is refused, never accepted unchecked; in a responder's evidence bundle, such records' signatures are reported withheld, and the answer stands on the responder's signed checkpoint as before. The ledger trusts this node's ML-DSA record key when its key file is there, so a chain a later build extends with ML-DSA records still opens. capsule-evidence moves to commit e51c77c9.
- **A node can sign its own records with ML-DSA-65 (Mesh-LLM/capsules-plugin#465).** Set `CAPSULES_RECORD_SIGNER=ml-dsa-65` in mesh-llm's environment; unset or `ed25519` keeps Ed25519, the default, and with any other value the plugin does not start and its error names the value, while mesh-llm goes on serving without records until the value is corrected. The first start with it makes `keys/node-key.ml-dsa-65.seed` (0600, made once) and writes its public key to `keys/node-key.ml-dsa-65.pub.hex`, which peers list in `CAPSULES_PEER_KEYS`. Every record the node seals, with its signed statement, is then signed with that key, and its bundles declare no `producer-key/v1`. Checkpoints, the announced key, the History responder id and the controller binding stay Ed25519. While it signs with ML-DSA-65 the node takes no TEE quote for its records, since the TEE binding covers an Ed25519 key, and each record's TEE slot says so. Its receipt pages and the evidence bundles it sends carry no ML-DSA key: a bundle never does, and the verifier supplies it (agent-action-capsule#842). So a receipt page opened offline reports those records' producer signatures as not checked and reads Incomplete; the checkpoint that covers them, signed with the node's Ed25519 key, still checks. A seed file that is there but does not read now stops the plugin the same way. The Evidence page's agreement rows read such a node's own halves under the session that names it by its Ed25519 key, and the `ledger` route lists its ML-DSA public keys as `ml_dsa_keys` (lowercase hex, `[]` when none) so the page checks its own ML-DSA records.
- **`doctor` says when the plugin cannot tell which grant it runs under (Mesh-LLM/capsules-plugin#657).** On macOS and Windows the plugin cannot read the host's command line, so without `MESH_LLM_CONFIG` every default install starts there. The `exchange_grant` check now reports it (state `NOT_CHECKED`) and names the variable and the file to point it at. Without it, the plugin answers admission as it did before the install carried a grant, the host drops a refusal the install's grant does not allow, and three in a row pause the plugin's callbacks for 30 seconds, so records in that window can miss the nonce.
- **Split-stage events accept per-attempt reports (Mesh-LLM/capsules-plugin#659, part of).** A `skippy.stage.v1` block may now carry `attempt`, a null or missing `return_mode`, and stage 0 may omit `exchange_id` or add `backend_exchange_id`. One request can report several events: the highest stage-0 attempt answers and is the only one planned into the receipt, earlier attempts' stage records are received and cited as before and are never a `conflict`, and the requester-side check (Rust and the web UI) reads the same rules. A stage-0 event with no `exchange_id` seals no split and leaves the exchange to seal as an ordinary one. An event with none of the new fields seals the same bytes as before.
- **A node that signs its records with ML-DSA-65 takes a TEE quote for them, which #465 left out (Mesh-LLM/capsules-plugin#698).** The quote's REPORT_DATA is bound under a second binding version, `x-mesh-poc-v1/tee-binding/v2-ml-dsa`, whose last input is the record key's RFC 9679 thumbprint (the record's `key_id`) in place of the Ed25519 public key. On a host with a TDX quote source it takes one as an Ed25519 node does. The reader checks such a record against the ML-DSA public keys it holds; Ed25519 records keep their first binding and verify as before.
- `capsules deal-receipts --unsealed` writes a `no_deal` line, with why where the records show it (`served`, `no_invoice`, `paid`, `missed`), for each exchange with no sealed deal, and a `refused` line for a deal it gives no receipt for. Without the flag the output is as before. `scripts/settlement-report.sh --with-receipts` passes it when its readers take those lines, and takes `--accept-refused-receipt` (action-state-group/actionstate#2481).
- **A node answers a deterministic CBOR evidence request, in CBOR (Mesh-LLM/capsules-plugin#242).** The `evidence-request/1` stream reads a request in either encoding and replies in the same one, as agent-action-capsule `spec/interop-profile-v2.md` §11.4.1 says; the request digest is over the octets received. Deployed nodes send JSON and get the same JSON as before. A CBOR reply carries no `witness_receipts`. A node still asks in JSON.
- **x-deal-v1 records for a paid exchange, built and proven, not yet used (Mesh-LLM/capsules-plugin#450).** Builders for both roles and a two-node in-process test through the deal crate: offer, admission, agreements, intent, the payer's authorization with its maximum, the first-act gate on the other side's stamp proof, the acts, and each side holding the other's half. The running plugin seals no new record. Two changes reach the chain's store: the chain is found as the shelf's host log when the shelf holds other logs (a shelf that lost it is refused), and x-deal-v1 deal books on it carry no index records. A settlement leg cannot carry its amount yet (action-state-group/actionstate#857).
- **A receipt bundle of a Confirmed exchange names the other side's record (#755).** It carries your node's statement their record's id and your side (payer or provider), nothing else of theirs. A viewer that draws it is a separate change.
- **This node answers the evidence interoperability profile's requests in CI (actionstate#131).** Its replies are judged by the profile's reference verifier under `evidence-interop/0` and `/1`. Seven cases per profile do not pass, and under `/1` the policy decline names `not_authorized` where the vector says `policy_declined`. The seven are because a record artifact's inclusion proof covers the `capsule_id` and not the artifact's SHA-256; `scripts/interop-profile-expected.json` records them.
- **A two-node run of a vLLM backend (#627).** The mesh-llm `main` leg of the end-to-end run serves a small model from vLLM through the openai-endpoint adapter and checks the same records as for Ollama: one half on each side per request, with the token counts vLLM reported.
- **A plugin's virtual model is recorded (#619).** With a mesh-llm that publishes `dispatch_path: virtual_model` (mesh-llm#3471), the node seals the answer the plugin's virtual model gave, marked `virtual_model_answer`, with no model facts and no token counts, and each model call made for it records `parent_exchange_id`. The mesh-llm `main` leg of the end-to-end run checks both on two nodes.
- **What the evidence guarantees show and do not show (Mesh-LLM/mesh-llm#1965).** `docs/EVIDENCE-GUARANTEES.md` states, for signatures, the history, sequence numbers, confirmation, refusals, model and hardware claims, payment states, audits and the twin referee, what each shows and what it does not.
- **The service terms results as one Evidence Result (Mesh-LLM/capsules-plugin#732).** The Requests pane now also carries `evidence_result`, an Evidence Result v0 document with a claim for each of `R-prior`, `R-served` and `R-model-stated` on every request judged under a service terms agreement: the verdicts the rows already show, each with its sufficiency and the records it cites. "Save Evidence Result" on the Requests view saves it as a file. A claim's `proofs` name the inclusion proof of each cited record under this node's latest checkpoint; "Save Result proofs" saves `evidence-result-proofs.json`, with those proofs, the checkpoint statement, and the cited records that have none. The saved file covers every judged request, whatever filter is on. Only records in this node's own log can have a proof: the other node's records and the agreement files have none, so on a requester there are no proofs to save. The pane also carries the proofs as `evidence_result_proofs`, and a row says `served_signature_did_not_verify` when the served record's signature was checked and failed. No verdict changes.

### Changed

- **The evidencebook dependency is the published 0.0.27 (Mesh-LLM/capsules-plugin#430).** It carries the subject convention (evidencebook#1012) and re-exports the published capsule-evidence-store 0.0.2; the crate is deprecated, so it gets no more releases. `PolicyRecordProof.may_be_unservable` is `false`, which keeps the verdict a held record gave before. `evidencebook-deal` and `capsule-engine` stay git dependencies (#464). No plugin behavior changes.
- **The two-node e2e run binds every node to loopback, and each chain read logs its CPU time (Mesh-LLM/capsules-plugin#643, #642).** `scripts/e2e-two-node.sh` starts mesh-llm with `--bind-ip 127.0.0.1`, so on macOS the requester dials the provider at 127.0.0.1 instead of LAN, VPN and IPv6 addresses it could not reach from the same Mac, and a local `scripts/check.sh e2e` passes the routing step. `chain-reads.tsv` gains a CPU-seconds column and the per-request-type line shows it, so a slow read can be told from a busy machine. The e2e scripts build with every dependency at opt-level 3 (`--config 'profile.dev.package."*".opt-level=3'`): on CI a `chain-lines` read was CPU-bound in unoptimised Ed25519 verification and cost about 12 ms per record (Mesh-LLM/capsules-plugin#642).
- **The vendored disclosure-pack vectors move to evidencebook 2df37e5 and the shapes test reads the Service History revision per shape (Mesh-LLM/capsules-plugin#634).** `vectors/disclosure-pack/` gains the shape for a `/3` key, and `the_pack_lists_what_the_profile_reads_from_the_earlier_member` picks `Revision::One` or `Revision::Three` from each shape's `service_history_served` and rejects any other pair. No plugin behavior changes.
- **The plugin moves to the capsule-evidence names (Mesh-LLM/capsules-plugin#604).** `capsule-emit` and `capsule-emit-artifact` become `capsule-evidence` 0.0.18 and `capsule-evidence-artifact` 0.0.6 (with the matching git patch), the `capsule_emit` module becomes `capsule_evidence`, and the install text and docs follow. agent-action-capsule goes to 0.19.0 (a hand bump), CLL to 0.8, and the evidencebook pins and vendored disclosure-pack vectors are moved to the rev that names the renamed store; a signed refusal is checked with the carriage evidence the new checker reads. A model reference of the form `repo@rev/file` is no longer refused by the deal profile scan.
- **The Mesh base admission pack is owned by the pack home (actionstate#1798).** `packs/mesh-admission-base/` in actionstate is now the pack's source; the plugin keeps only its compiled `pack-definition.json`, a byte-exact copy at the commit `policies/admission/mesh-base/actionstate.sha` names, which CI checks. The definition and its digest are unchanged, so a node decides as before.
- **The node's shelf comes from `capsule-evidence-store` 0.0.4 (Mesh-LLM/capsules-plugin#464).** The plugin no longer takes the deprecated `evidencebook` 0.0.27 crate for its shelf; it takes the published store crate directly, with `capsule-evidence` 0.0.19 and `capsule-evidence-artifact` 0.0.7 (both from capsule-evidence commit 271d4062, which adds ML-DSA producer signing, until a release carries it) and `checkpointed-local-log` 0.9, so the ledger and the shelf share one artifact store. `agent-action-capsule` 0.20.0 now comes from crates.io. A data directory an earlier build wrote opens unchanged.
- **Capsules asks mesh-llm for two request headers, so your record of a request can be matched with the other node's (Mesh-LLM/capsules-plugin#655).** From mesh-llm 0.81.0 the host no longer puts the client nonce on the exchange envelope, so a node without a grant for `request_received`, `backend_selected` and the two request headers sealed every requester half with no nonce and corroboration answered `not_joinable`. The package manifest now declares that grant (no admission, no response header, 30000 ms, the host's `best_effort`), so a plain install has it. **The cost:** on mesh-llm 0.79.0 or later, this node can't serve live transcription (`/v1/realtime`) while capsules is on (`ingress/realtime_relay.rs` `admit()`; host fix asked in Mesh-LLM/mesh-llm#3467); on 0.79.0 and 0.80.0 the cost buys nothing, because the envelope still carries the nonce there. **To get it back:** run `mesh-llm plugins disable capsules`, which turns off all of capsules, including its records. It does not refuse any peer unless you grant admission. On macOS and Windows, also set `MESH_LLM_CONFIG` to the node's config file; without it, some records can miss the nonce.
- **Your own grant now needs to carry the join.** A `[plugin.openai_exchange_grant]` of yours replaces the install's grant and must list `request_received`, `backend_selected` and the two request headers; an old grant that lists only `backend_selected` still wins and still loses the nonce, and `doctor` reports it (`exchange_grant`). Under the install's grant the plugin answers no admission decision, and the id response header goes out only when your grant lists it and grants `metadata`. Reinstall the new archive to upgrade (INSTALL.md).
- **The settlement report script, its tests and CI use evidencebook, not the archived evidencebook-skills (Mesh-LLM/capsules-plugin#668).** `scripts/settlement-report.sh --skills` now takes an evidencebook checkout (`judge/report.sh`, `packs/inference-deals/compiled/compiled.json`) and pins the wording pack at `compiler/wording/inference-deals-settlement-en.json` (sha256 `3d6ee326ace0dab9f7d66fa25b30edd4cbfe71fea557291002d134300b16f662`). The real-capsulectl test reads `vectors/skills/inference-deals/payer.jsonl` and takes `EVIDENCEBOOK` instead of `EVIDENCEBOOK_SKILLS`; the CI job clones evidencebook main only and records its SHA. A node that runs the script must pass an evidencebook checkout to `--skills`.
- **INSTALL.md says what `--with-receipts` needs (Mesh-LLM/capsules-plugin#96).** Set `CAPSULES_SHARE_SETTLEMENT_RECEIPTS=on` in the script's environment (`config.toml` alone holds every receipt), and keep `capsulectl-deal` beside `capsulectl`.
- **Agreement terms cite the inference-deals 0.1.4 pack (Mesh-LLM/capsules-plugin#674).** `INFERENCE_DEALS_DIGEST` is now `678aac6674049c5ad06a4fafb0c244068d6fbf0c4f30e40f2945da4d17e214d7`, the `pack_source_digest` of `packs/inference-deals/compiled/compiled.json` at evidencebook main `3805ff83cd768349bd17c6fe6008b0a5ae784540`, in place of 0.1.3's `f110746c…d958` (#459). **A node on this build and a node on an older one refuse each other's inference-deals proposals until both run it** (`Refusal::PackDigest`); the lab nodes roll together. Records sealed under the old digest are still judged: the 0.1.4 pack accepts 0.1.3's digest.
- **The deal receipt carries the amount you were billed (Mesh-LLM/capsules-plugin#681).** A paid exchange's receipt bundle now also carries the payer's own `final_accounted` settlement record, named by `extensions["x-mesh-settlement-v1"].final_accounted` next to `billed_usage`, once a checkpoint covers it. The billed-usage record's amount stays 0 (it states the seller's token counts); the bill is on the `final_accounted` record, in msat. Whoever holds the receipt, or the settlement report page when `share_settlement_receipts` is on, newly learns the final billed amount; both carried records may now also show `target_peer_id` (the peer this node routed to, the payer's own statement, never a verified seller) and `attempt` (its routing attempt number). The `final_accounted` record has its own key list: payment hash, preimage, fee, credit, rate and model are never carried. The latest record of each kind decides; no earlier one stands in for a latest one that may not be carried. The counterparty's copy still waits for #146. The receipt page's reading of the new record is a viewer change tracked in evidencebook.
- **The settlement-report CI job builds `capsulectl` from `capsule-evidence` main, not `capsule-cli`, and fails when a checkout has no commit (Mesh-LLM/capsules-plugin#685).** The job's summary (and the AAC registry step) now record each repository and its full commit SHA; an empty SHA stops the step instead of being printed. The pin comments in `Cargo.toml` name the issues that track the unpublished crates (#464, #52); no pin changed.
- **The Evidence page verifies this node's own ML-DSA records (Mesh-LLM/capsules-plugin#689).** A record this node signed with ML-DSA-65 or ML-DSA-87 now reads as signed, not as failing or unchecked. The page checks the record's producer signature under the keys the node itself serves: its Ed25519 key and its new `ml_dsa_keys` (from `/ledger`), never a key the record names, with the same library call as for peers' records. A browser without WebCrypto ML-DSA says the signature could not be checked; a record with only one of `signature` and `key_id` does not verify. The record's header now names the algorithm its own signature declares (EdDSA, ML-DSA-65 or ML-DSA-87) instead of always EdDSA. Checkpoints and refusals stay Ed25519.
- **"Your records" names every key the node signs its records with (Mesh-LLM/capsules-plugin#695).** Beside the Ed25519 key it now lists each ML-DSA-65 or ML-DSA-87 record key the node holds, by the id its records carry as `key_id`. It says which keys the node holds, not which one signs new records. A node with no ML-DSA key shows today's row.
- **The exported evidence file carries the node's ML-DSA public keys (Mesh-LLM/capsules-plugin#696).** `mesh-ledger-integrity-evidence/1` gains two fields and changes none: `ml_dsa_keys` (the `/ledger` list, hex) and `record_keys` (`{alg, public_key, key_ids}`, the thumbprints a record's `key_id` names the key by), so an ML-DSA row in the file checks without this app. With ML-DSA records in the file, the page writes no file, and says why, while the keys are loading or not served, or when an ML-DSA row names a key the node does not hold. With only Ed25519 records it still writes the file, and while the keys are loading or unreadable it leaves the two fields out rather than writing `[]`. A key in the file shows the rows were signed with that key, not whose key it is.
- **The two-node run on mesh-llm main no longer declares host gaps that main has closed (Mesh-LLM/capsules-plugin#704).** mesh-llm main seals one request digest on both halves of `/v1/messages` and a response digest on both halves of streamed completions and messages (Mesh-LLM/mesh-llm#3449, the host side of #625 and #626), so `scripts/e2e.sh` now tells `scripts/e2e-two-node.sh` when it runs such a build and the request-type declarations drop `request-digest-differs`, `requested-response-digest-missing` and `served-response-digest-missing` there. The stock release keeps them.
- **The Evidence page's unused components are gone (Mesh-LLM/capsules-plugin#733).** `CapsuleCard`, `DeclareBreakDialog` and `ExchangeColumns` were imported by no page. The page draws nothing differently. The facts each evidence pane draws today are now pinned by tests, ahead of moving their drawing to the shared viewer's modules.
- **The released capsule-evidence 0.0.20, store 0.0.6 and artifact 0.0.8 replace the git pin.** With them: checkpointed-local-log 0.13, evidence-request 0.12.0 and agent-action-capsule 0.22.0. Checkpoints keep the form the History page reads. The deal crate (`actionstate-deal` 0.0.1) still builds the older store beside it; the plugin calls only its record functions. One verdict is stricter: a record whose `decision_id` is not a string no longer verifies, as the Capsule draft §5.1 requires (no plugin version writes that member).
- **A stapled history card in a received deal half is checked through `evidencebook-deal` (Mesh-LLM/capsules-plugin#575).** The receiver calls `standard_history_check::check_staple`, so a `standard_history/1` card with a malformed value is refused, as the Goose node's check does; the `evidencebook-deal` pin moves to evidencebook 3590761f.
- **A refusal for a record the responder may never serve reads not-checked, not a mismatch (Mesh-LLM/capsules-plugin#607, action-state-group/capsule-evidence#836).** `policy_check` sets `may_be_unservable` on the proof of a held record that is a request-answered, disclosure or policy record or cites a target this node does not hold; an honest `no_such_subject` for it no longer raises a false `policy_mismatch`. A carriage that did not authenticate the asker still never yields a mismatch.
- **A settlement record seals `target_peer_id` and `attempt`, so its `event_ref` recomputes (Mesh-LLM/capsules-plugin#572).** The payment lifecycle events of a host with the lifecycle branch carry the selected seller and the routing attempt, and their `event_ref` covers them; the plugin now keeps both in the sealed record and the settlement adapter rebuilds the digest with them, so such a record reads Pass instead of Inconclusive. Records sealed before this change are unchanged.
- **Three shown lines of the Evidence pages say what is true (Mesh-LLM/capsules-plugin#503, wording by Sherlock).** The Peers footer no longer says records are never sent to anyone: it says a completed request's sealed record goes to the other party and a referee's verdict to the nodes it judges by default, and where to change that. The seller row's content line says the record does not show whether the requester kept it. A payer's `terms_accepted` entry shows the amount as the node's overall spending limit then, not what the request cost, and a provider's shows none.
- **The saved History page lines its own sections up with the card and names the node in full (action-state-group/capsule-viewer#1539, items 1 and 4).** The witness-receipt form, "The file inside" and the save button start at the card's text inset instead of its outer edge, and the file name stays whole on narrow windows; the page says which signing key it was saved from, so two nodes' pages tell apart. Checked in headless Chrome at 1280 and 393 px. The "Technical details" block inside the card keeps the viewer's own inset.
- **The Evidence page no longer clips a record id at 393 px, no longer flips its header line when the rows load, and its loading bars show (Mesh-LLM/capsules-plugin#551).** Each full record id in a record card's Checks box wraps inside the card; until the rows say which side this node is on, the header line names neither side (it read as buying, then changed to selling); the loading bars use a stronger fill. The "Plugin page mounted" text at the end of the page is mesh-llm's own screen-reader announcement and is unchanged.
- **Two documented limits (Mesh-LLM/capsules-plugin#510, #516).** `docs/SHARING-POLICY.md` describes how an `adjudicate` request with non-integer numbers is signed (`requester_auth_floats`); `INSTALL.md` says a restart drops pending receipt audits without an `unverified` record.
- **Changed: `doctor` takes its checks from evidencebook** (`capsule-evidence-store`), with this node's own
  rows and wording kept (actionstate#192). One behaviour change: the probe accepts an artifact anchored at the
  latest checkpoint or a later one, no longer at any older one.
- **Agent-facing files (action-state-group/evidencebook#2459).** The repository root has an `AGENTS.md`, and `skills/capsules-evidence/SKILL.md` now lists `--data-dir`, doctor's `--port` and the `--json` error codes, matching `capsules --help`. `checkpointed-local-log` is declared under its package name instead of the `cll` alias (Mesh-LLM/capsules-plugin#494); the build and `Cargo.lock` are unchanged.
- **Money reads in the recorded unit first (#424).** The page and `capsules` in a terminal write `3,100 msat · 3.1 sats`; on the page the sats are grey.
- **Check results and times read the same everywhere (#424).** A check reads passed only when this page redid it itself; one this node only reported says "reported, not checked here", with the mark ○ for anything not checked. The "Witnessed" chip is capitalized, and the sealed and log-repair times are in your own time zone, with the zone named.
- **Breaking: The plugin refuses to start while `CAPSULES_ADMISSION_ALLOW`, `CAPSULES_ADMISSION_DENY` or `CAPSULES_ADMISSION_DEFAULT` is set (Mesh-LLM/capsules-plugin#426).** Unset them first: set **Peers to admit** (`admission_allow`) and **Peers on neither list** (`admission_default`) in the console, and block denied peers in mesh-llm's peer blocks. **Do it before upgrading:** under the default `best_effort` grant mesh-llm routes to every peer while the plugin is not running, denied ones included; under a `required` grant it refuses every request.
- **The "Swapped the model" card says whose checks it counts (#723).** It now separates the checks you asked for from the verdicts others asked for about your answers, says what "inconclusive" means, and states the referee margin in words.
- **CI runs the shared Evidence Request cases the plugin did not (#725).** The 19 resolution cases run against the node's own log view (17 run, 2 skipped with their reasons), with the refusal cases that were left out and the cross-language refusal vector.
- **A request that gets no answer in the two-node end-to-end run now leaves evidence.** The run dumps the threads of the live nodes and the Ollama server, keeps the Ollama server log, and waits past the host's 300 s retry so the hung request does not fail the next case.
- **The end-to-end run's downloads are tried three times**, 60 s and 180 s apart, with the checksums kept.
- **A plain `record` answer is the record's `capsule_id` preimage (actionstate#131).** The evidence interoperability profile's own inclusion check now passes on it, so no case of its conformance vectors fails on this. The producer's signature goes beside the envelope as `producer_envelope`, and a requester reports `producer_signature` as `verified`, `unresolved` or `missing`, refusing one that does not verify. Requesters on v0.1.5 and v0.1.28 accept the new form.
- **The two-node run covers a contradicted referee verdict (#253).** Its first exchange asks for `logprobs`, so the referee has a margin at the split and the run expects the second twin to be contradicted and counted against on both nodes.
- **A test pins the import refusal of two distinct checkpoint statements of one size (Mesh-LLM/capsules-plugin#712).** No behavior change.
- **Replies are recorded through the evidence store crate (Mesh-LLM/capsules-plugin#728).** A reply signed under the key this node holds for the responder is now verified and recorded by `ask::record_response`: the response record gains the Go statement members (`key_id`, `checkpoint_key_id`, `artifact_digest`, `anchor`, `reason`, `witness`, `not_checked`, `failure`, as they apply) beside `response_digest` and `verification`. A reply the crate records nothing for (not signed under that key for this request, or no key announced) is still recorded as before, so it is never followed by an absence (action-state-group/capsule-evidence#1160).
- The deal record profiles now come from the released `actionstate-deal` 0.0.1 crate instead of a git revision. What the plugin records and accepts is unchanged.
- The inference-deals pack that session terms cite (0.1.4) is now pinned to a commit of its pack home, with a check that the digest matches. No behavior change.
- The disclosure policy now starts from the "Mesh default disclosure" pack. What a node signs under its settings is byte for byte what it signed before.
- **`capsules doctor` says first when the price rule is off (#392).** On a mesh-llm that sends no prices, the first finding reads `price rule: not checked - inactive: ...` and says what that means for the node; before, only the `--json` output carried the warning.
- The admission rules now come from the released `capsule-engine` 0.1.0 crate instead of a git revision. Decisions and admission records are unchanged.
- **The settlement report takes the wording pack as evidencebook `99013f904` left it** (the report summary now says "could not decide or could not be checked", and the page says the sender's node did the checking). The script accepts only that pack, so an older evidencebook checkout is refused; update it.
- **The checks pane says when a check passed on one record only (Mesh-LLM/capsules-plugin#733).** A line where one side was checked here and passed, and the other has no result, has its own count in the top line and in each group line. The legend says ○ is "not checked here, or checked on one record only", and a record id the other side never gave reads "not held".
- **The twin card claims no more than the check shows (Mesh-LLM/capsules-plugin#782).** It reads “A difference alone doesn’t show which machine is wrong, or that either is.”, “Contradicted by referee” where it read “Swap caught”, and “Referee: did not match” where it read “Referee: wrong answer”.
- **Docs and console wording claim no more than the code does (Mesh-LLM/capsules-plugin#782).** `README.md`: not every exchange gets a record, and mesh-llm 0.78 or newer is needed. `docs/TWIN-REFEREE-SELECTION.md`: the referee margin default is 4.41 nats. `docs/RECEIPT-AUDIT.md`: failed-audit evidence is kept on mesh-llm main, not up to 0.81.0. `docs/VERIFICATION-CHAIN.md`: what a witness receipt shows, and the sealed `weights_digest`. On the Evidence page, the contradicted and inconclusive tooltips and the model-swap card say what the referee compares, and the security checks view reads “did not match” where it read “wrong answer”.
- **Live transcription and the grant, by mesh-llm version (Mesh-LLM/capsules-plugin#783).** `README.md` and `INSTALL.md` say what holds up to mesh-llm 0.81.0 and what holds from the release after it (Mesh-LLM/mesh-llm#3566): only a grant that can stop an exchange refuses live sessions, and an empty grant table is accepted.
- **The Evidence page draws its evidence panes with the shared viewer's pane modules (Mesh-LLM/capsules-plugin#733).** `@action-state-group/capsule-viewer/panes` draws them; what each pane shows is unchanged. The `capsule-viewer` pin moves to 0.45.0, so the saved receipt page styles held deal steps, adds a re-grade line on report rows, spaces open rows, and its Save proof line names `bundle_digest`.

### Fixed

- **A Requests row shows every counted verdict for a half (Mesh-LLM/capsules-plugin#603).** A later "corroborated" no longer hides an earlier "contradicted": the row shows the first counted contradiction and, where more than one verdict counts, "N verdicts in all", as the verdict counts do.
- **The Peers table headers stay on one line at phone width (Mesh-LLM/capsules-plugin#605).** Nothing changes at desktop width.
- **The plugin logs why it exits (Mesh-LLM/capsules-plugin#646).** When its runtime returns (the host ended the connection or asked it to shut down, or an error) and when any thread panics, the plugin logs the reason with its process id; before, a restart left no word from the plugin side.
- **A node says why it cannot read its host's announced keys (Mesh-LLM/capsules-plugin#650).** A mesh-llm console on a port other than 3131 left a record a peer pushed refused `signature_unverified` with nothing in the node log: the plugin read the host's announced plugin keys from `CAPSULES_HOST_CONSOLE_URL` (default `http://127.0.0.1:3131`), logged a failed read only at debug, and took another node's console on that port (the default is shared by every node on a machine) for its own. It now logs one warning naming the URL and the remedy when two polls in a row cannot read the console or find this node's own key in its answer (set `CAPSULES_HOST_CONSOLE_URL`, or `CAPSULES_PEER_KEYS`), and a refused push logs which check refused it (no sender, key not in the registry, key id malformed, or signature that does not verify). The wire reply and `rejected-record-pushes.jsonl` are unchanged. INSTALL.md says to set the console URL when `--console` is not 3131.
- **A second mesh-llm on one data directory tells its host why capsules did not start (Mesh-LLM/capsules-plugin#651).** The refused process answers the host's `initialize` with `startup_disabled` carrying the existing one-line reason (the directory and the holder's pid), touching nothing in the directory, then exits non-zero; before, the host only logged "Timed out waiting for plugin" and ran on without capsules. INSTALL.md says each node needs its own `CAPSULES_DATA_DIR`.
- **The settlement report CI job builds capsulectl-book from its new path (Mesh-LLM/capsules-plugin#663).** evidencebook moved the book plugin to `report/go`; the job now reads its Go version from and builds in that module instead of the old `capsulectl/cmd/capsulectl-book`, so it passes again on every PR.
- **Evidence page: the Checks box column labels stay with their record ids at phone width (Mesh-LLM/capsules-plugin#665).** At 393 px the YOUR RECORD and THEIR RECORD headers wrapped and floated away from the ids and the group rows. Each header cell is now its label stacked over its own record id, in the same grid columns as the check lines, so it lines up with the chips; the ids show with every group collapsed. Wording is unchanged.
- **A settlement report check that could not run says so (Mesh-LLM/capsules-plugin#667).** When the check of a report folder returns no verdict (for example, a report made on another machine, which records that machine's capsulectl and plugin folders), the Reports button now says the check could not run, that this does not mean the page or its seal is wrong, and to make the report again on this machine with `scripts/settlement-report.sh`. It no longer says "did not match its seal" for that case; a real mismatch keeps that wording.
- **A record card's Checks box no longer runs its second-column notes past the box at 393 px (Mesh-LLM/capsules-plugin#670).** With a group open on a narrow window, "· checked here" and "node says" ran past the box's right edge, and "node says" sat over the "not checked" chip of the next column. A result's note now drops under its chip, and the chip's padding is trimmed below 640 px so a one-word chip such as "established" stays inside its column. Wide windows are unchanged. Checked in headless Chrome at 393 and 1280 px.
- **Long ids in the Evidence page's Checks box stay inside it at 393 px (Mesh-LLM/capsules-plugin#672).** The "Served by" node id and the identity, header and exchange-id rows under "The record itself" wrap inside their column instead of running past the box's right edge; the desktop column alignment is unchanged.
- **A truncated value under "what it commits to" shows its whole text on hover (Mesh-LLM/capsules-plugin#676).** The "Served by" node id and the other record rows there are cut with an ellipsis; each cell, yours and theirs, now carries the full value (and its same/differs note) as a tooltip. The layout is unchanged.
- **Plugin-drawn wording that overstated or misled (Mesh-LLM/capsules-plugin#679).** The red over-cap alert names the agreement whose cap it is and says it is not the node's overall limit; a paid row leads with the metered bill when it differs from what the wallet paid, such as a deposit (the wallet payment stays in its small text); the placeholder for an unnamed model is "unnamed model", not "local model", which read as served on this machine; the provider's own row no longer says an agreement is "not cited by the provider"; the payer in the provider's payment steps is named as the row names it; the "requester's own record isn't shared" tooltip now speaks of the requester's wallet records; the History page says which witness is the directory's own.
- **The saved receipt page no longer says linked records were checked when none were followed (Mesh-LLM/capsules-plugin#679).** The web UI moves to capsule-viewer 0.43.1 and the receipt page `capsules receipt` writes is regenerated from it. At closure depth 0 both the payer's and the provider's page say linked records were not followed and count that check as not run. The History page names the directory's own witness as "a witness your directory lists as its own".
- **What the payer's final amount is (#684).** Two code comments called it wallet amounts plus fees; it is the metered bill, without wallet fees. Comments only.
- **The Evidence page checks ML-DSA producer signatures (Mesh-LLM/capsules-plugin#687).** A peer record signed with ML-DSA-65 or ML-DSA-87 is now verified in the browser, beside Ed25519, under the ML-DSA keys this node holds for that peer, matched by the record's `key_id` thumbprint (RFC 9679); it no longer reads as "not signed with the key this node has for them". The `peer-key` route lists a peer's `ml_dsa_keys`, and a row for an exchange this node served carries its requester's. A browser with no ML-DSA in WebCrypto says the signature could not be checked here, never that it failed. The web UI now needs Node 24.7 or later to build and test.
- **The receipt's step text follows the page's unit rule (Mesh-LLM/capsules-plugin#693).** "Invoiced" and "Paid" lines now read whole sats as "N sat" and any other amount as "N msat", the way the receipt page shows the price; before, they always said msat beside a price shown in sats. Reports already signed keep their text.
- **A split exchange whose main record fails to sign leaves none of its stage or main records behind (Mesh-LLM/capsules-plugin#697).** The stage-exchange records and the main record are now sealed and signed in memory first and appended together, so a signing failure no longer leaves stage records on the ledger that no exchange cites (a new nonce's subject-root record, written before them, may stay).
- **The settlement report script says when the page builder dropped receipts (Mesh-LLM/capsules-plugin#96).** `scripts/settlement-report.sh --with-receipts` hands the node's receipts to `capsulectl book report build`, which pairs a receipt with the deal whose claims cite its exchange record and drops, without an error, one it cannot pair, so that deal read "Receipt not carried with this page". The run now prints how many receipts were not paired. The pairing itself is fixed in evidencebook (action-state-group/evidencebook#2443, `capsulectl book report build` pairs a receipt by the exchange payload's capsule id and requires a state per deal); a capsulectl-book older than that still drops every receipt, and the run now says so.
- **The two node CI jobs set `KMP_BLOCKTIME=200`** so a mesh-llm node does not segfault while it starts ([mesh-llm#3520](https://github.com/Mesh-LLM/mesh-llm/issues/3520)). To be removed once their fix is released.
- `capsules deal-receipts --through DAY` no longer prints a line for a deal after DAY that already has a report and a checkpoint (#742).
- **A checkpoint of the same size as the one before it is read (Mesh-LLM/capsules-plugin#306).** A log with nothing new can meet its cadence with a checkpoint of the same size and root (CLL draft-02 check 7). The ledger index, the `checkpoints`, `history_card/1` and checkpoint-range readers and the History page now accept one; a shrinking log, or the same size with another root, is still refused. The doctor's witness finding now goes by the checkpoint itself, not its size, so an unwitnessed one is not read as witnessed.
- **Not yet:** building such a list, and reading a `history_card/2` that holds one in the node's own checker, wait on [capsule-evidence#1111](https://github.com/action-state-group/capsule-evidence/issues/1111).
- **The plugin finds the console of the mesh-llm that started it (Mesh-LLM/capsules-plugin#706).** It reads `CAPSULES_HOST_CONSOLE_URL`, then `MESH_LLM_CONSOLE_URL`, then `http://127.0.0.1:3131`. A node with another `--console` port then reads its peers' announced keys without any setting, and peers no longer refuse its pushed records for a key they do not know. mesh-llm sets the variable from the first release after v0.81.0 (mesh-llm#3468); on v0.81.0 and earlier, set `CAPSULES_HOST_CONSOLE_URL`.
- **A "not comparable" verdict says why (#724).** The page said the answers were sampled in every case; it now states the reason the referee sealed (sampled, different model weights, or weights not recorded), and none when there is none.
- **The e2e run retries a vLLM server that hangs at startup (Mesh-LLM/capsules-plugin#745).** `scripts/serve-vllm.sh` gives the server 300 s to answer, stops it and starts it once more, and keeps both logs; the two tries are the 600 s one start had. CI only.
- **A served model alias no longer reads as not stated (Mesh-LLM/capsules-plugin#750).** When the host's event names no model, the served half now also states the name the host's status lists the model by (`listed_as`, only when this node serves exactly one model, and only for a requester it keeps a session with). `R-model-stated` is met when the session names that alias or the weights digest's `local-gguf/sha256-…` id.
- **No ask is sent or closed over a ledger that cannot be read whole (Mesh-LLM/capsules-plugin#762).** A lost or unreadable entry or record, a line that is no record, or a ledger without the record this node sealed last refuses the request, the reply or the absence with the reason. Before, the unread part was treated as empty.
- **The crate's tests compile again on main.** The two-node deal test opened the deal crate's journal and books on the plugin's shelf; since the move to `capsule-evidence-store` 0.0.6 that is another type than the one `actionstate-deal` 0.0.1 takes. The test now opens a shelf of the deal crate's line beside the plugin's (a test-only dependency). No shipped code changes.
- **CI's vLLM server starts without its optional kernel warmup (#745).** Its CPU engine hung there and the two-node job on mesh-llm main failed before testing anything. A start that still does not answer now prints the server's Python stacks.
- **`capsules doctor --port` is described as the console port (Mesh-LLM/capsules-plugin#774).** The help text called it the API port; the failure message now says which port it takes. No behavior changes.
- **A record push refused before the other node knows this node's key is sent again (Mesh-LLM/capsules-plugin#775).** The push at completion that is refused `signature_unverified` is resent after 35, 60 and 120 seconds, then dropped; at most 64 wait at once, and a restart drops them. The first exchanges after a peer appears no longer stay unconfirmed for that reason alone.
- **A ledger line with a `signature` and no `key_id`, or the reverse, is now logged** when a plain `record` answer is built (actionstate#131). Half a producer envelope is not sent, and before this it was dropped without a word.
- **A pushed half is no longer cited without this node's own half when looking for it was slow (#786).** The look could be given up after 2 s and was never made again, although the own half was in the ledger. A look still running is now awaited up to 3 s, one more is made while the citing record is sealed, and the log says why a half is left untied. An own half sealed after the citing record is still not named.

### Removed

- **The unused `ExchangeIdCell` component of the Evidence page (Mesh-LLM/capsules-plugin#759).**

## 0.1.28

0.1.27 was tagged but never published: its Windows x86_64 build failed the release's build-path check (Mesh-LLM/capsules-plugin#583). Everything in the 0.1.27 section below ships in 0.1.28, with the changes here.

### Added

- **Evidence by price and a signed settlement count (Mesh-LLM/capsules-plugin#565).** Two opt-in thresholds (`admission_settled_above_input_msat_per_million` and `..._output_...`, unset as shipped, declared in the console and read from one snapshot) refuse a peer priced above either one unless this node has a settled exchange with it or holds its half of one; a price still unknown asks nothing more. A node whose signed request proves who it is is answered a signed Lightning settlement count (never an amount, payment hash or peer), **on** by default and switched off with `share_settlement_count = "off"`; the count is declared only while it is answered. The node refuses to give a count if any record the checkpoint covers no longer hashes to its id. The new settings are declared in the package manifest.
- **The payer's billed token count is sealed and shown on its exchange row (Mesh-LLM/capsules-plugin#569).** A request this node paid for shows the bill or `-`, never an inference count. `capsules show` shows it too, labelled as the provider's statement of what it billed; it needs a `billed_usage` event from the payer's payment plugin.

### Changed

- **The signed disclosure pack lists the settlement count while `share_settlement_count` is on (Mesh-LLM/capsules-plugin#586, action-state-group/evidencebook#1870).** `settlement-disclosure/mesh-v1`, named by its definition digest, is in the `identified` tier of the signed policy, so the policy advertises the answer the node already gives to any proven node (the count itself is returned separately, never in the policy). A default node lists it; a node with the switch off does not. The policy digest covers that listing, so turning the switch changes the node's policy digest, and a peer sees the new policy when it fetches the node's commitment afresh; if that fetch is skipped or fails, an ask can use the commitment the peer already holds.
- **The signed disclosure policy is a `disclosure-pack/0` document (action-state-group/evidencebook#1138).** The `policy` member of the signed policy file, which the commitment pins by `lcap.policy_digest`, now says for each kind of requester what this node answers, in place of one key per sharing switch, so the digest moves once at the upgrade (breaking for a reader that checks refusals against the earlier shape). A peer on a plugin that does not read the new shape still verifies the commitment, but can no longer tell that a refusal withheld an answer the policy gives anyone.
- **An unsigned asker now gets only the checkpoint list and the History card (breaking, Mesh-LLM/capsules-plugin#532, #576).** `exchange_corroboration/1`, the Service History (`service_history/3`, `/4`), `verdict_held/1` and every other derivation are refused to a request that does not prove who it is, also with `share_exchange_corroboration` or `share_standard_history` on; those switches now open only their own answers to any proven node (the Service History still needs a key that serves it). A node is proven when its signing key is bound to it (announced by the mesh host, or listed in `peer_keys`); a signature under any other key counts as unsigned. The History page a node saves carries the History card only.
- **`share_history_segments = "peers"` is read as `counterparties` (breaking, #532).** Records go only to a counterparty, on the evidence request, the direct record fetch, the bundle and Terms Pack answers. A node set to `peers` logs it, and `doctor` says the setting was narrowed.
- **An opted-in Terms Pack counts as a definition the node holds when a peer's signed refusal is checked (Mesh-LLM/capsules-plugin#526).**

### Fixed

- **A sharing setting written as a list, a table or a date is read as off (Mesh-LLM/capsules-plugin#580).** It was dropped, so a switch that is on by default stayed on. The settings page reports it.
- **`doctor` counts the settlement count as sharing (Mesh-LLM/capsules-plugin#584).** With every other switch off it read `off` while a proven node was still given the count.
- **The admission reader and the checkpoint reader agree on bytes that are not UTF-8, and an `adjudicate` send stops at its deadline (Mesh-LLM/capsules-plugin#581).**
- **Valid records that contain the JSON library's reserved number marker are read whole by the admission scan and the received-record views (Mesh-LLM/capsules-plugin#518).** The chain readers decode with the producer's decoder.
- **A no-deal receipt row reads apart from a no-payment-linked row, and a model's architecture is looked up by its own key only (Mesh-LLM/capsules-plugin#564).**
- **An ask's ledger, cache and absence writes leave the sending task, and nothing is sent past a request's deadline (Mesh-LLM/capsules-plugin#535).** A request past its deadline is not sent and its record is closed by an absence.
- **A node with no witness reads as off in Your records, and the History page says no witness is named (Mesh-LLM/capsules-plugin#590, #591).** Your records treat the witness switch's string `off` (any letter case) and an empty value as off, so they no longer say checkpoints "go to off"; the History sharing block says no witnesses are named when the active list is empty.
- **History and Evidence agree on the node key and say how their counts relate (Mesh-LLM/capsules-plugin#591, #594).** The History page titles a node by its signing key (its first 12 characters); the records status now returns `signing_key_id`, and the Your records dialog shows the full key labelled "Signing key", saying the mesh node id shown elsewhere is a different value. The Evidence page gains a note under its record count that explains why the count can differ from History's: when the Evidence card has both the latest checkpoint's covered entry count and covered record count, the record count is at most the entry count and no ledger line is unreadable, the note says how many of History's entries are records and how many are padding entries (records the checkpoint covers can include ones the Evidence list does not show); in any other case it gives only the general explanation. The History page's Service History line no longer carries the confusing "off for anyone else on this node" aside. The saved pages follow `@action-state-group/capsule-viewer` 0.40.0 (from 0.36.0); its receipt page's first check line now reads "Every record another record links to is included", and the receipt page template is regenerated.
- **The release's Windows x86_64 build no longer embeds the build machine's paths (Mesh-LLM/capsules-plugin#583).** Build only; the executable's behavior is unchanged.

### Pull requests merged since the 0.1.27 tag's commit

- Mesh-LLM/capsules-plugin#573: feat(evidence-plugin): show the payer the token count it was billed for (#569)
- Mesh-LLM/capsules-plugin#579: feat(evidence-plugin): evidence by price and a signed settlement count (#565)
- Mesh-LLM/capsules-plugin#582: fix(evidence-plugin): chain readers decode with the producer's decoder (#518); the ask path's writes leave the sending task (#535)
- Mesh-LLM/capsules-plugin#585: feat(evidence-plugin)!: disclosure pack policy; an unsigned asker gets checkpoints and the History card only
- Mesh-LLM/capsules-plugin#587: ci(release): trim C source paths from the Windows x86_64 executable (#583)
- Mesh-LLM/capsules-plugin#588: chore(release): prepare 0.1.28
- Mesh-LLM/capsules-plugin#589: feat(evidence-plugin): list settlement-disclosure/mesh-v1 in the pack's identified tier while share_settlement_count is on (#586)
- Mesh-LLM/capsules-plugin#592: fix(web-ui): a node with no witness reads off everywhere; History and Evidence counts line up (#590, #591)
- Mesh-LLM/capsules-plugin#595: fix(web-ui): History and Evidence agree on counts and the node key (#591, #594)

## 0.1.27

### Fixed

- **A held controller binding with a duplicate JSON member is refused, and an organization binding's signatures are checked (Mesh-LLM/capsules-plugin#567).** The node's own binding file is parsed with the plugin's strict JSON parser, which, like agent-action-capsule's, refuses a repeated member at any depth, so it reads as invalid content instead of being merged before the signature check. `dual_signature_credential/0` bindings with supported key types report their signatures as PASS or FAIL (they were NOT_CHECKED; an unknown key type still is); which bindings the node applies is unchanged, and the credential is still not evaluated.

- **The receipt page, the Evidence row and the terminal no longer say a request was not paid when this node only holds no record of a payment (Mesh-LLM/capsules-plugin#556, #558).** The saved receipt (web view and `capsules receipt`) now says "this node's record of this request shows no payment". A wallet payment with no invoice record gets the "paid, but cannot yet name the record" reason instead, and the terminal no longer blames a missing checkpoint for a record it cannot name. A served row with no recorded requester reads "Served — requester not recorded"; `capsules show` reads "no payment amount to display for this request", and an empty `capsules list` reads "No payments to list."

- **One id per request on both nodes, and receipts for paid requests of a pinned model (Mesh-LLM/capsules-plugin#549, #550, #552).** `capsules list`, `show`, `receipt` and the Evidence page name a request by the same id on the payer and the provider (the SHA-256 of its client nonce). A request without one has a local alias, labelled so. A paid request for a model pinned as `repo@revision` now gets its deal and receipt; until action-state-group/evidencebook#1674 is fixed, its deal names the model by the SHA-256 of that ref, not by name. In the terminal a bare `digest:<sha>` no longer resolves: use the shared id or the full local alias. A received record that could belong to another identical request no longer opens this one's receipt. A payment's log line is printed once its exchange's record is sealed (after at most ten minutes without one), so it names the other node and the shared id. Until then the log says the payment settled and is waiting. `show` lists each id once, and `receipt` names the deal of the payer receipt it wrote.

- **The Evidence tab shows placeholder rows while its data loads (Mesh-LLM/capsules-plugin#391).** A record opened from chat no longer shows a bare "Loading…" line inside the page. The console's own loading line, before the page itself has loaded, is the host's (Mesh-LLM/mesh-llm#3360).

- **`capsules receipt` writes the same receipt page the web view saves (Mesh-LLM/capsules-plugin#393).** The command writes the self-contained `.html` page (it checks itself offline, and its "Save bundle" button returns the bundle's exact bytes), including the pages that say there is no record or no receipt yet, worded as the web view words them. `--out` names the page; `--bundle` writes the receipt bundle's JSON as the command did before. The page's shell and checker are built once from web-ui and embedded, with tests on both sides that fail when they drift. Unlike the web view, the terminal cuts no checkpoint: a payment no signed checkpoint covers yet gets the "no receipt yet" page, and the receipt once the node has signed one.

- **Two Integrity tab fixes at phone width (Mesh-LLM/capsules-plugin#543).** A stat tile label such as "Confirmed by the other side" wraps inside its tile instead of being cut off, and the Close card reads "1 request" for one request.

- **`capsules show` and `receipt` never answer the wrong request, and the terminal says what it did not check (Mesh-LLM/capsules-plugin#393).** An id that names two requests is refused as ambiguous (exit 3) instead of returning the first; a settlement record's capsule id resolves its request. `list` and `show` read "not checked" instead of "no" for agreement where the command cannot judge it (no record from the other side yet, or a request this node served). A record with no exchange id ("unknown") names no request. `summary` shows an agreement's spend against a cap it has not passed (or "not judged yet" where a payment's amount is missing), as the agreement's running total. A payment log line says the node is "not yet recorded here" when the exchange record is not sealed. `receipt` for a served request needs exactly one named exchange, as the web view does. The exchange id shared by both sides is unchanged.

- **Amounts in the payment steps use tabular figures, not monospace (Mesh-LLM/capsules-plugin#391).** Monospace stays for ids and hashes.

- **Received totals include money no request lists (Mesh-LLM/capsules-plugin#540).** A provider that took a deposit and then failed the request past its failure-record cap seals no record for it, so no row carried the money and every received total left it out. "Received today", "Received this week" and `capsules summary` now include it and say how much of it no request lists; the Integrity Close card keeps its per-request count and figure and names it on a line of its own. A payment is now dated by its own record on the page and in `capsules summary --since`, so it keeps its day when its request appears.

- **The chat evidence chip no longer links another request when the rows cannot be re-read (Mesh-LLM/capsules-plugin#541).** When the lookup named a record and the rows could not be read again to match it, the chip linked the first request with the same digests. It now shows nothing.

- **The admission hook no longer cuts off another plugin on `backend_selected` (Mesh-LLM/capsules-plugin#536).** mesh-llm gives every hook of a phase one shared deadline, the smallest effective `deadline_ms` of the plugins on it, and this plugin declared 2000 and INSTALL.md recommended a grant of 250, so pay-lightning's wait of up to 28 s failed paid requests with 503. The plugin now declares 30000, the host maximum; the agreement hold stays capped at 1750 ms. A node that also runs another exchange plugin must upgrade, grant `deadline_ms = 30000` in every grant of this plugin, make sure every plugin's effective `deadline_ms` (the smaller of its grant and its declaration) is at least what the slowest needs, and restart mesh-llm (INSTALL.md, Another plugin on the same endpoints).

- **A peer's honest `policy_declined` is no longer recorded as breaking its signed policy (breaking, action-state-group/evidencebook#1560).** A node also sends that reason for a checkpoint it does not hold, for freshness it cannot meet and for what a derivation requires. It now reads `MISMATCH` only when the request pins a checkpoint the peer signed, that this node held when it asked, of the log in the commitment it fetched for that ask, and asks for `checkpoints` or a history card; every other `policy_declined` of an answer the policy lists reads `NOT_CHECKED`, under earlier policy files too. One case can still read `MISMATCH`: the peer rolls or hands over its log between that fetch and the ask. The node's record of the ask keeps both times, so a reader can see the gap. Other honest refusals no longer read `MISMATCH` either (action-state-group/capsule-evidence#820, #822). Where one would have: a refusal of a derivation over a subject it does not apply to, such as a history card over a `record`, reads `MATCH` when the peer's policy member is a `disclosure-pack/0` document and `NOT_CHECKED` under the member signed before 0.1.28; an `exchange` or `correlation` refusal that only this node's own list of records contradicts reads `NOT_CHECKED`; and so does a `policy_declined` of a signed ask where only a counterparty is answered or either signed budget is finite. A `policy_declined` read as `MISMATCH` before the upgrade and not yet recorded is recorded `NOT_CHECKED`. A refusal for another reason read before the upgrade is recorded as it was read.

- **An Evidence row says "Payment" only when your wallet paid or received one, and "Request" otherwise (Mesh-LLM/capsules-plugin#504).** The Exchanges tab is now "Requests", no row, tab or tooltip calls a row an exchange or a deal, a paid row's amount reads "your wallet made this payment", and the advertisement check says whether the record matches the advertisement. CSV column headers are unchanged.

- **The History page no longer says anyone is given the Service History under a key that cannot serve it (Mesh-LLM/capsules-plugin#529).**

- **A record that uses a field name the JSON library reserves for itself is now read by the panes, bundles, checkpoints and the ledger move the same way the node sealed it (Mesh-LLM/capsules-plugin#518).**

- **A signed push refusal and a referee verdict write `issued_at` in whole seconds (Mesh-LLM/capsules-plugin#447).**

- **The three records operations that change or remove records need a confirmation, and the plugin binary run by hand prints help (Mesh-LLM/capsules-plugin#394).** `evidence_delete_stored_text`, `evidence_rebuild_index` and `evidence_start_new_history` refuse unless the input carries `{"confirm": true}` and say what they would do; the Evidence page sends it from its confirmed dialog. `capsules --help`, or `capsules` alone outside mesh-llm, prints help and exits 0 without touching any file.

- **A paid row leads with its amount, the Requests tab shows what was paid and received, and a spend over its cap is flagged (Mesh-LLM/capsules-plugin#389, #386, #387).** A paid row shows the amount in sats with msat beside it, the provider's row the amount its wallet credited; the tab opens with paid and received totals for today and the week (each request once) and a notice for each agreement whose spend passed its cap, saying this plugin does not stop spending at the cap; the chat reply line carries the amount, the counterparty and that warning. "Check receipt" no longer answers "no record" for a row whose wallet reported the payment, and the Close card no longer says payments are not known for a node holding provider payment records.

- **A counterparty has one label everywhere, and two small page fixes (Mesh-LLM/capsules-plugin#390, #519).** Peers, the Requests rows, the receipt panel and the chat and Logs lines name a node by its short id; its host name and full id are in the tooltip, each labelled. "Rewrote the record" says how many records a checkpoint covers so far instead of "unchanged", and the page leaves room under its last row for the console footer. "Clean up records" moved from the page header into a More actions menu (Refs #391).

- **The neutrality check no longer prints matched terms into CI logs (security).** Push and manual runs printed each matched term and its file and line into this public repository's logs. Every event now prints one constant verdict; CONTRIBUTING.md says how a maintainer sees the details.

### Added

- **A controller binding to a `p256` key verifies as agent-action-capsule's verifier does (Mesh-LLM/capsules-plugin#566).** The binding check mirrors AAC PR 949 (192a4268): a P-256 key in the SEC 1 compressed form signs with ECDSA/SHA-256, low-S only, and a record that binds one needs a nonce of at least 32 lowercase hex characters. A binding record must now carry `revocation_statement/0` as its revocation method and `{key_id, sig}` entries, for every key type, as the spec requires; a record that does not is no longer a valid binding. A `p256` key is never sealed as an anchor key, only the binding's digest is, as for a Nostr key. The refreshed AAC vectors in `vectors/controller-binding-v0/` pass.

- **A receipt audit records three more members, and the audited peer can read a strike or block recorded against it (Mesh-LLM/capsules-plugin#523).** `x-mesh-poc-v1.receipt_audit` keeps `receipt_no_audit_reason`, `receipt_peer_action` and `receipt_block_until_ms`, each omitted when the host sends none.

- **`capsules` reads the Evidence in a terminal, and each payment adds one readable log line (Mesh-LLM/capsules-plugin#393).** `capsules ops`, `list`, `summary`, `show <id>`, `receipt <id>` and `doctor`, each with `--json`, read the node's files without opening its writer; `show` takes a request id, client nonce, exchange key, capsule id or payment hash. A paid request logs "paid 3.1 sats · 3,100 msat to c5e7af08d8 for request ...". The package carries `skills/capsules-evidence/SKILL.md` for agents.

- **The commitment's `answers_within` can be set (Mesh-LLM/capsules-plugin#384).** `CAPSULES_ANSWERS_WITHIN`: an ISO 8601 duration in whole minutes and seconds from `PT1M` to `PT5M` (the longest the Nostr mailbox reads), such as `PT2M` for a peer whose client will not ask through a one-minute window. Unset promises `PT1M` as before; a value it cannot read promises `PT1M` and shows as a setting problem. No member or format changes.

- **`mesh_evidence_request` can return the exact request octets it sent (Mesh-LLM/capsules-plugin#71).** With `"include_sent": true` the verified reply carries `sent`, standard padded base64 of what went to the peer; SHA-256 of the decoded bytes is `request_digest`, so a saved (`sent`, `answer`) pair can be checked offline for request binding. Off by default, because the bytes carry the node's signature and nonce. Refused with `"verify": false`.

- **An `adjudicate` request with non-integer numbers is now signed (Mesh-LLM/capsules-plugin#498, #160).** A request carrying `logprobs` or `timings` went unsigned. It is now signed in `requester_auth_floats` under `referee-adjudicate/1/requester-auth-floats`, so an upgraded referee verifies who asks; an older referee ignores the member and answers as it answers an unsigned request. Where the signature would take the request past the 1 MiB request cap it is sent unsigned. A request that goes unsigned logs an error naming why. Integer-only requests, evidence requests and ledger fetches are signed as before.

- **A witness list entry can name a SCRAPI Transparency Service (Mesh-LLM/capsules-plugin#458; action-state-group/checkpointed-local-log#164).** `scrapi+https://host` in the `witness` setting (or `CAPSULES_CHECKPOINT_WITNESS_URLS`) selects registration through SCRAPI `POST /entries` instead of a CLL `POST /checkpoints`, the prefix the agent-action-capsule witness clients already use. The plugin makes no key or holdings request to such an entry, takes its key only from the key the operator gave, and counts its Receipt (on the Evidence page and in a verified answer) only when it verifies under that key for the checkpoint statement the line or answer carries, whose SHA-256 is the entry. Existing `/checkpoints` witnesses are unchanged, and unset still means no witness. `INSTALL.md` says which transports work.

### Changed

- **Before such an ask the node fetches the peer's commitment (action-state-group/evidencebook#1560).** An ask under `evidence-interop/1` that pins a checkpoint and asks for `checkpoints` or a history card now sends the peer a commitment request first, so the peer sees one more request. The fetch takes at most the mesh request timeout, and is skipped when a `deadline` you set is less than twice that away. If it is skipped, fails or runs out of time, the ask still goes if its deadline permits, and a `policy_declined` of it reads `NOT_CHECKED`. The node's own record of the ask, which never leaves it, keeps when the commitment was fetched, the checkpoint's log id and the checkpoints held at that moment.

- **Citations use the `agent-action-capsule` reference type, so some verdicts change (breaking, Mesh-LLM/capsules-plugin#524).** New records write `references[]` entries with it, which a generic Agent Action Capsule verifier follows. Under it a citation of the record's own chain parent is an error, and a verifier that follows a bundle's citations fails one that is neither carried in the bundle nor declared missing; a declared one reads withheld. The bundles this plugin answers with follow none. Records already written with `capsule` verify as before.

- **The evidencebook and capsule-emit revisions move (action-state-group/evidencebook#1560).** What else they bring: sealing refuses a record that fails Agent Action Capsule Class 1 verification; their store also answers a correlation by a record's `subject_ref`, which does not change what this plugin discloses, since it answers from its own index. Their other breaking changes are in the Go and Python libraries, `capsulectl` and its display spec, none of which is part of this plugin's build.

- **The rate ceiling is set in pay-lightning (Refs Mesh-LLM/capsules-plugin#396).** `INSTALL.md` no longer tells an operator to set rate caps in a `CAPSULES_ADMISSION_PROFILE` file, which on a host that sends no prices refuses every mesh peer, and `doctor`'s price-rule warning calls such a cap a second ceiling that checks nothing. The price rule is unchanged.

- **The History page is capsule-viewer's one template, and the Evidence rows follow its layer order (Mesh-LLM/capsules-plugin#448, #443, #423).** The saved History page draws the checkpoint log as one chain entry, not a row per checkpoint, and says a witness is your directory's own only when its receipt verifies under that witness's key. An Evidence row reads verdict (with the payment's amount), facts, one trust line, "What this does not show", then one "Technical details" disclosure holding content, payment steps and checks, in place of the two toggles; the steps line stays. The rows have no two-column header, and a deal with no payment or agreement has no "Payment steps" heading. A record of theirs that doesn't match its own id no longer reads "Their record disagrees with yours": the verdict says their copy isn't the record they sealed.
- **A record is judged under the key its peer announced (#414), and the SERVED not-held line says so (#412).**

- **The plugin's own TLS uses aws-lc-rs instead of ring, so a TLS 1.3 relay or witness that supports it negotiates the hybrid X25519MLKEM768 key exchange (#465).** The Nostr WebSocket, the host and referee HTTP clients and the witness status reads built rustls on `ring`, which has no ML-KEM group. The relay connection now names the aws-lc-rs provider, `main` installs it for the HTTP clients, and the witness reads use ureq 3's own. A relay without the hybrid group still negotiates a classical group, but the hybrid key share makes the first TLS message larger: a network path that drops it fails the connection, and the plugin does not retry without the hybrid group. Certificates are checked as before, against the bundled webpki roots and the host name (webpki-roots moves from 1.0.9 to 1.0.12 with this change, so a relay whose chain ends only at an anchor removed in between is refused). `ureq` moves from 2 to 3 for the plugin's own reads; ureq 3 reads proxy variables by default, so those reads set no proxy and still reach the relay or witness directly. A build now compiles aws-lc-sys, which needs a C compiler; rustls's `aws_lc_rs` feature enables aws-lc-rs's `prebuilt-nasm`, so building on Windows needs no NASM. ML-DSA record signing is a separate change (#465 step 2).

- **The default seller rate caps are 100,000,000 input and 250,000,000 output msat per million tokens (Steven's ruling u334, ops evidence-network, 2026-12-02; #461).** `DEFAULT_RATE_CAPS` was 500,000 / 1,500,000. It applies when the operator sets no profile or a profile with no `rate_cap`; the default profile's digest, and so the profile commitment cited in each sealed admission, changes with it. An operator `rate_cap` still stands over it. It is the same ceiling as ln-payments-plugin's automatic-mode default (https://github.com/Mesh-LLM/ln-payments-plugin/pull/28), ln-payments-plugin has no release with its PR 28 yet, so a seller who wants this default needs that plugin released first; this release does not wait for it.

- **mesh-llm-plugin is taken from the mesh-llm v0.80.0 release commit, so a build uses the `PROTOC` it is given (Mesh-LLM/mesh-llm#2448).** The commit pinned before predates that change, and its build script always ran its bundled protoc. Still plugin protocol 3. crates.io has no mesh-llm-plugin past 0.78.1 yet, so the git pin stays (#52).

- **The agreement terms name the inference-deals 0.1.3 pack (action-state-group/evidencebook-skills#708).** `INFERENCE_DEALS_DIGEST` is now `f110746cc5be8c28509c3a6659e5876ce66be58b19bc457d7354f77261c0d958`, the `pack_source_digest` of inference-deals 0.1.3 (`inference-deals@0.1.3`) at evidencebook-skills `fcda1819`, the commit that adds `scope.kind` to every pack. Terms sealed by an earlier plugin name the old digest, so a node on an earlier release and a node on this one refuse each other's inference-deals proposals until both upgrade.

### Pull requests merged since 0.1.26

- Mesh-LLM/capsules-plugin#310: chore(evidence-plugin): take mesh-llm-plugin from the mesh-llm v0.80.0 release
- Mesh-LLM/capsules-plugin#425: Add Nextra docs site mirroring the Skippy docs framework
- Mesh-LLM/capsules-plugin#459: fix(evidence-plugin): name the inference-deals 0.1.3 pack digest in agreement terms
- Mesh-LLM/capsules-plugin#460: feat(evidence-plugin): check SCRAPI Transparency Service receipts for a scrapi+ witness entry (#458)
- Mesh-LLM/capsules-plugin#462: feat(evidence-plugin): raise the default seller rate caps to 100,000,000 / 250,000,000 msat per million (#461)
- Mesh-LLM/capsules-plugin#466: feat(evidence-plugin): aws-lc-rs TLS provider for hybrid key exchange (#465 step 1)
- Mesh-LLM/capsules-plugin#468: fix(evidence-plugin): seal the model and rates on terms_accepted (#467)
- Mesh-LLM/capsules-plugin#470: ci: build Capsules for Windows ARM64
- Mesh-LLM/capsules-plugin#473: docs, tests and CI: close #104 #149 #338 #402 #407 #463 #469
- Mesh-LLM/capsules-plugin#480: test(web-ui): pick the untimed checkpoint by its receipt, not by call order
- Mesh-LLM/capsules-plugin#482: fix(settlement-report): accept a second run when the chain ends in padding records (#471)
- Mesh-LLM/capsules-plugin#483: fix(evidence-plugin): seal and push paid-exchange evidence (#148, #265, #472, #74, #83, #86)
- Mesh-LLM/capsules-plugin#488: ci(deps): Dependabot version updates for the web UI's ASG packages
- Mesh-LLM/capsules-plugin#490: fix(evidence-plugin): order leg catch-up pushes with live pushes (#476)
- Mesh-LLM/capsules-plugin#491: ci(deps): no cooldown for the web UI's own ASG packages
- Mesh-LLM/capsules-plugin#492: feat(evidence-plugin): let a node set the commitment's answers_within (#384)
- Mesh-LLM/capsules-plugin#493: feat(web-ui): capsule-viewer 0.35.0, one History template and the deal layer order on Evidence rows
- Mesh-LLM/capsules-plugin#497: feat(evidence-plugin): return the sent request octets, report unsignable requests (#71, #160)
- Mesh-LLM/capsules-plugin#499: ci(deps): no cooldown for the ASG crates
- Mesh-LLM/capsules-plugin#500: feat(evidence-plugin): serve a Terms Pack derivation by digest over node records
- Mesh-LLM/capsules-plugin#501: fix(scripts): judge mutants by the failure summary; build them incrementally
- Mesh-LLM/capsules-plugin#502: chore(deps): bump agent-action-capsule
- Mesh-LLM/capsules-plugin#506: test(evidence-plugin): bound the policy-seal test by progress, fix empty log captures
- Mesh-LLM/capsules-plugin#509: feat(evidence-plugin): sign adjudicate requests that carry floats (#498)
- Mesh-LLM/capsules-plugin#511: fix(web-ui): CSV export and Evidence row texts claim only what the page knows
- Mesh-LLM/capsules-plugin#512: feat(evidence-plugin): record each receipt audit verdict beside its exchange
- Mesh-LLM/capsules-plugin#517: fix(web-ui): Evidence rows and cards say only what the page knows (#513)
- Mesh-LLM/capsules-plugin#520: fix(evidence-plugin): index ledger lines with the producer's decoder
- Mesh-LLM/capsules-plugin#523: feat(evidence-plugin): record the host's no-audit reason and peer action
- Mesh-LLM/capsules-plugin#525: fix(evidence-plugin): write only registered citation purposes
- Mesh-LLM/capsules-plugin#527: fix(ci): never print neutrality hits into CI logs
- Mesh-LLM/capsules-plugin#528: feat(evidence-plugin): check a signed refusal with the stores' policy checker
- Mesh-LLM/capsules-plugin#530: build: make the pre-push check run only what a change touches
- Mesh-LLM/capsules-plugin#531: feat(evidence-plugin): sign a disclosure-pack/0 member in the commitment (reverted by #577 before the 0.1.27 tag; re-landed by #585 in 0.1.28)
- Mesh-LLM/capsules-plugin#534: fix(evidence-plugin): History page under a key with no Service History, strict chain readers, whole-second times, test upkeep
- Mesh-LLM/capsules-plugin#537: fix(evidence-plugin)!: read a policy_declined as policy only with the checkpoint held at the ask
- Mesh-LLM/capsules-plugin#538: fix(evidence-plugin): declare the host's maximum hook deadline so another plugin on backend_selected is not cut off (#536)
- Mesh-LLM/capsules-plugin#539: fix(web-ui): say Payment only for a payment, show the money, confirm destructive operations, read Evidence in a terminal
- Mesh-LLM/capsules-plugin#542: fix: count money no request lists as received, and link no other request from chat
- Mesh-LLM/capsules-plugin#544: fix: Integrity tile and Close card at phone width, terminal id and cap gaps, tabular amounts (#543, #391, #393)
- Mesh-LLM/capsules-plugin#545: feat(terminal): capsules receipt writes the receipt page the web view saves (#393)
- Mesh-LLM/capsules-plugin#548: fix(web-ui): show placeholder rows while the Evidence page loads (#391)
- Mesh-LLM/capsules-plugin#554: fix(evidence-plugin): one id per request on both nodes, and deals for pinned models (#549, #550, #552)
- Mesh-LLM/capsules-plugin#555: feat(evidence-plugin): start the ledger after the host handshake (#547)
- Mesh-LLM/capsules-plugin#561: fix(evidence-plugin): say only what a request's record shows about payment (#556, #558, #559)
- Mesh-LLM/capsules-plugin#563: fix(evidence-plugin): seal the invoiced amount, name local models, and reword the unfound-payment refusal
- Mesh-LLM/capsules-plugin#568: feat(evidence-plugin): verify a p256 controller binding as AAC does (#566)
- Mesh-LLM/capsules-plugin#570: fix(evidence-plugin): parse a held controller binding strictly and check dual_signature_credential/0 signatures (#567)
- Mesh-LLM/capsules-plugin#577: revert: sign a disclosure-pack/0 member in the commitment (#531) until the #532 ruling

## 0.1.26

### Changed

- **The plugin contacts no witness until the operator names one (Mesh-LLM/capsules-plugin#456).** An unset or empty `witness` setting, like `off`, now offers checkpoints to no witness, as in 0.1.18; 0.1.25's hosted default is gone, because a plain install would otherwise contact Action State's witness without being asked (Ethan, 2026-12-01; this replaces the 2026-11-24 hosted-default ruling for the plugin only, and the witness service is unchanged). The Witnesses field still greys `https://witness.agentactioncapsule.org` as a suggestion, and its key still ships with the plugin, so naming it gives receipts that check offline from the first checkpoint. The help text, `INSTALL.md`, `docs/SHARING-POLICY.md`, `docs/VERIFICATION-CHAIN.md` and `docs/PRD-SERVICE-EVIDENCE.md` say so. A node that relied on the old default and names no witness must set `witness` (or `CAPSULES_CHECKPOINT_WITNESS_URLS`) to keep witnessing. A node that stays on the flat ledger no longer needs its own exception, and the Evidence page no longer reports the shipped key as unmatched when that witness is not named.

- **The README gives the install steps and says who the plugin is for; `INSTALL.md` no longer names a company product or an evidencebook issue, and checks attestations against the right repository name (Mesh-LLM/capsules-plugin#436).** `gh attestation verify --repo Mesh-LLM/capsules`, as `INSTALL.md` told readers, fails for the release assets; `--repo Mesh-LLM/capsules-plugin` passes. The README's install block and the node start were run in a fresh `debian:stable-slim` container against the mesh-llm 0.80.0 release.

- **The retention rule and mapping of the held store are written down (action-state-group/evidencebook#116, item 8).** `INSTALL.md` and `docs/LEDGER-CHECKPOINTS.md` now say that every held item (`received-*.jsonl`, `checkpoint-equivocations.jsonl`, `ask-replies/`) is kept for the life of the node history that received it, that the plugin deletes and rewrites none of them, that a new history moves `ledger/` whole to `archive/<n>/` where they are kept but not served, and which digest each held file is keyed by, as the node's citing record commits it. This is what the plugin already did; no code and no file changes.

- **The exchange id goes back to the client from the plugin, and a host that drops fields from the channel envelope still seals (Mesh-LLM/capsules-plugin#431; Mesh-LLM/mesh-llm#3066).** The hook now also takes `request_received` and `exchange_finished`, and asks for the `metadata` permission and the headers it reads or returns. With `CAPSULES_EXCHANGE_ID_HEADER=on` and a matching grant, a response carries `x-plugin-63617073756c6573-exchange-id`: the exchange id of the dispatch that served. It is off by default, because a header the operator's grant does not allow makes the host refuse the whole decision, and under `failure_policy = "required"` every request. Where the host no longer puts the client nonce and the twin bracket id on the envelope, the plugin takes them from the request's `x-capsule-client-nonce` and `x-mesh-twin-bracket` headers (granted by the operator, checked against the host's own rules), remembered by the session and followed through a model re-pick; a request without them seals the nonce as the host-served placeholder and no twin bracket, as before. The peer's capsule id and its provenance came only from the envelope, so a host that no longer sends them gets a record without them. Only the node the client talked to returns the id, never one that received the request through a peer's tunnel. On a served exchange routed to a peer, the settlement legs go to the peer the envelope names, or else the one peer every `backend_selected` of the exchange named; after a failover across peers none is picked, because the payer's events do not say which invoice is whose (Mesh-LLM/ln-payments-plugin#24). `exchange_finished`'s `served_target_peer_id` is checked against the last attempt and a disagreement is logged. No sealed record format changes. See INSTALL.md for the grant.

- **Two contradicting checkpoints from one sender are cited by a record the node signs (action-state-group/evidencebook#116).** When the receiver keeps such a pair in `checkpoint-equivocations.jsonl`, the node now seals one local `checkpoint_equivocation` record on its chain citing both checkpoints by signing digest, once per pair across replays and restarts; a pair left uncited by a crash is cited at the next start. The refusal the sender sees is unchanged. The citation purpose is registered in the AAC registry (action-state-group/agent-action-capsule, `spec/REGISTRY.md` §11).

- **Each version of the sharing policy is sealed in the log, and a push follows the policy that governed the record (action-state-group/evidencebook#116).** When the node's policy digest changes, it seals a `disclosure_policy` record before the next exchange record and before the next push; the record never leaves the node. A push now needs both the current policy and the version sealed latest before the record to allow it, so turning sharing off holds back records sealed while it was on, even on a retry or a deferred push. No record is written per push. A node with no exchange records has no policy record. An answer that depends on who asked, anything past what the commitment makes public (the stranger-safe answers, and Standard History and exchange corroboration under their switches), is sealed as a `disclosure` record before it is returned, and is refused if the record cannot be sealed; an answer to a stranger and a refusal seal nothing. See [docs/SHARING-POLICY.md](docs/SHARING-POLICY.md).

- **An exchange's records join one subject (action-state-group/evidencebook#116).** The first record the node seals for a client nonce is preceded by a `subject_root` record for that exchange, identified by the SHA-256 of the nonce. Each record sealed from an exchange that binds a nonce now carries a top-level `subject_id` (the same digest) and a `links` entry of type `cites` naming the root, so evidencebook's subject membership rule reads it unchanged. A record that binds no nonce, the host-served placeholder or an oversized one carries neither and gets no root. The root holds only the digest of a nonce the node already serves, and is served like a record. No sealed record is rewritten, an older node and the AAC verifier accept the new members, and an exchange subject has no close record. The plugin now pins evidencebook `45a87a92`, which carries the subject convention.

- **The Service History is `inference-service-history/1`, served only under a new key (Mesh-LLM/capsules-plugin#335; action-state-group/agent-action-capsule#616, #671).** The node serves two new definitions, `service_history/3` and `service_history/4`: `service_history/1` and `/2` under the profile's revision `/1`, with the same weeks, floor and members. Under `/1`, a weekly total that would give away two or more models each withheld under the floor is withheld too, as `complementary`. For example, models served 4 and 4 times no longer publish their total of 8, and models served once each no longer publish their total of 2. The profile forbids serving `/1` under a key that served `/0` (ISH §6.1 item 9). So a node serves `/3` and `/4` only under a key it mints from this release on, and it records that in `keys/ish-revision`. A node upgraded with its existing key serves no Service History at all: it refuses all four definitions with `derivation_unsupported`, lists none in its commitment, and its History page shows only the history card. To get a Service History again, the operator starts the node with `CAPSULES_DATA_DIR` set to a new, empty directory: the node mints a new key there, which serves `/3` and `/4`, and the History under the old key does not carry over ([docs/SERVICE-HISTORY.md](docs/SERVICE-HISTORY.md)). Starting a new history from the Evidence tab keeps the key, so it does not bring the Service History back. `/3` and `/4` are answered only to a request under `evidence-interop/1`; a request under `/0`, or naming no profile, is refused `policy_declined`. The node still checks `service_history/1` and `/2` answers from peers on earlier releases. The new conformance vectors are in `vectors/inference-service-history-v1/`. Needs `agent-action-capsule` 0.15.0, which the plugin now pins (it was 0.14.0).

- **A provider paid for an exchange that failed can save that exchange's receipt (Mesh-LLM/capsules-plugin#399; capsule-viewer#465).** The `provider-receipt-bundle` route now also roots at this node's own record that the exchange failed, with the payee legs noted for it, as it roots at a served record. A FAILED row with a provider book naming one exchange has "Check receipt" and "Save receipt page", and the viewer's provider module draws the receipt as failed ("It was not served."). Before, the row had no receipt and its saved page read "this exchange was paid, but this node cannot yet name the one deal it belongs to". A failed exchange with no payment noted, the summary of failures not sealed one by one, and the requester's own failed record are still refused, as is an exchange id with both a served and a failed record. The route's description now reads "for one paid exchange, served or failed".

## 0.1.25

### Changed

- **A provider's receipt is drawn by capsule-viewer's provider module; the plugin's own provider-receipt check is gone (Mesh-LLM/capsules-plugin#398; capsule-viewer#390, #465).** A SERVED row's receipt and its saved page are now checked and drawn by the viewer's `./receipt` export, as a payer's deal receipt already was: the row reads "Receipt: your receipt only" with the viewer's lines, and the saved page draws the viewer's provider receipt under them, as a page for anyone ("this node's receipt only", no owner's words). An exchange the host recorded no response for is drawn by the viewer with that status (capsule-viewer#465). The provider route still does not return a failed exchange's bundle; saving it is #399. The plugin's own check for a bundle no viewer module draws (`checkUnmoduledBundle`, `composedFailed`, `receiptCase`) is removed. A bundle that verifies but that no viewer module draws now reads, on the row and on the page: "No receipt is drawn for this exchange here. This page checked the bundle: it is unchanged. Save bundle keeps it, with any payment record it holds.", with "Save bundle" on the row; a saved receipt page's save button now reads "Save bundle" too, as those lines name it, and its lines read in a neutral tone. It is never a case, an error or a verdict, so two agreeing copies that are no deal or provider receipt no longer read "stamped by both". Needs `@action-state-group/capsule-viewer` 0.28.0, which the web UI now pins (it was 0.27.0).

- **A saved receipt page draws a payer's deal receipt with capsule-viewer's receipt (Mesh-LLM/capsules-plugin#376; capsule-viewer#383, #387).** The page now shows the viewer's receipt under its lines, starting with the viewer's top line: who checked it and which checks ran. The Exchanges row checks a deal receipt with the same export (`@action-state-group/capsule-viewer/receipt`). Every receipt word on the row and on the page now comes from the viewer; the row's words are unchanged. The page is the node's own record saved for anyone to check, so it draws the viewer's shared copy (carrier "page", capsule-viewer#395): its banner says so, the owner's words (PRIVATE, do not forward) are gone, and one side's own receipt reads "Receipt: this node's receipt only" where the row says "your receipt only". No test-money line is shown: the plugin seals every deal on rail `lightning`, and the viewer says test money only when every rail is simulated. The provider's served half keeps the plugin's own check until capsule-viewer#390 (removed by #398, above). Needs `@action-state-group/capsule-viewer` 0.27.0 and `@action-state-group/agent-action-capsule` 0.16.0, which the web UI now pins (they were 0.25.0 and 0.14.0). The web UI and every saved page check with one runtime, the browser build: the bare `@action-state-group/agent-action-capsule` import maps to it as `@aac-browser` does.

- **A ledger fetch decides who gets a record by the same rule as an evidence request (Mesh-LLM/capsules-plugin#372, #371, #368).** The fetch had its own copy of the sharing rule, which had drifted: under `counterparties` it refused the holder of the key a cited half verified under (#172) and the other side of a deal's records, which the evidence-request path serves. It now asks the evidence-request rule over the same ledger index, so the two never disagree. It serves nothing the evidence-request path refuses: `off`, records that never leave the node, and an unproven asker are refused as before. A record past a ledger line the index stopped at is now refused on both paths.

- **A received deal half is checked against the x-deal-v0 chain rules (Mesh-LLM/capsules-plugin#373, #370).** `receive_deal_half` now runs the profile's §6 chain stage with evidencebook's `deal::check_chain_values`, as the Goose node does. A half whose steps break a chain rule (for example a pay after a final close) is refused `record_unverified`, and nothing is stored; it was accepted before. The reply's `chain_stage` reads `"checked"` where it read `"not_checked"`.

- **A Goose deal half's stapled cards are accepted and checked, and its book card is required (Mesh-LLM/capsules-plugin#375, #374).** Every half a Goose node has written since evidencebook#329 carries its deal book's `history_card/1`, and may carry `standard_history/1` as `history_staple`. The plugin refused all of them as `request_malformed`. Both cards are now checked with evidencebook's `staple::check_staple`. The book card is checked in full. For the standard card, its envelope, the derivation, its members and its anchor are checked, but not the values of those members, which the Goose node's own check also reads. A card that fails is refused `record_unverified`. A half without `history_card` is refused `request_malformed`, as the Goose node refuses it. Any other extra member is still refused. The reply does not report the cards.

- **A consistency proof is read as deterministic CBOR, and a deal proposal's form is evidence-request's (Mesh-LLM/capsules-plugin#381, #368).** The proof is now checked by evidence-request's `check_consistency_proof`, so a proof with a trailing octet or an integer in a longer than shortest form is refused, where the old reader accepted both. A proposal is now refused with "the record is not a valid proposed record" when evidence-request's `form_problems` refuses its form. That covers four cases:
  - a `transaction` that is not exactly `{scheme, id}`;
  - a `sig` that is not an Ed25519 signature's form;
  - a session whose `policy` or `terms` is not a digest (any string passed before);
  - a session whose `not_after` precedes `not_before`.

  Some proposals refused before now get that error instead of their old one:
  - a window that ends before it starts (was "the session window does not hold the present time, or is too long");
  - an `acceptor` that is not a digest (was "the record names another party");
  - a `policy` or `terms` that is not a digest (was "a document is missing or does not match its digest: policy" or "...: terms");
  - a `contract_digest` that is not a digest, or a `contract_ref` that is not text (was "a document is missing or does not match its digest: contract").

  The plugin's own proposals pass.

- **Evidence-layer functions the plugin had copied now come from the crates that own them (Mesh-LLM/capsules-plugin#368: #379, #380, #382, #383).** These are digest checks, canonical JSON, the composed digest, the checkpoint cut, settlement legs, and the verdict and owner-maintenance records, with a byte-identity test for each where bytes are written. Nothing a peer sees changes.

- **This node's request records take evidencebook's shape, with the commitment it held (Mesh-LLM/capsules-plugin#368, B3; evidencebook#934).** The record of having asked a peer is now sealed by evidencebook's `ask::request_sent_with_commitment`, not by this plugin's copy of the book's recording. The statement gains `composed_elsewhere: true`, and the `commitment` held for the peer stays beside the request. That commitment is this node's own copy, which the peer does not sign in this record. A request is refused, with nothing sealed, as the crate refuses it: one it would not read as well formed, or one reusing a nonce. A request whose `nonce` is the empty string is now refused too, every time: the crate reads it as no nonce, so its reuse could not be seen (before, only a second one was refused). Request records sealed before this change, without `composed_elsewhere`, are read as before. Two frozen records of that shape, one with a commitment, are pinned in `vectors/ask-book/`; they were sealed by this plugin at commit 21923241. Brattain's newest live request record was also checked against this build. evidencebook is pinned to its main at `27dd1172` (0.0.26 and the commitment slot) until the next release carries it.

## 0.1.24

### Added

- **A saved History page's check list names the checkpoint the witness has not registered yet (Mesh-LLM/capsules-plugin#358; capsule-viewer#368).** When the reader's witness list time-stamped every checkpoint but the last, and the answer holds no registered receipt for that last one (none, or only stubs), the list's witness line reads "Not checked here: A witness time-stamped these records. Checkpoint N (cut <time>) is not registered with the witness yet.", so it agrees with the chip's "Time-stamped: N-1 of N" (Sherlock2's wording). Any other reason a last checkpoint is "not checked" (no list, a receipt without a registration time, an algorithm this browser cannot check) keeps the bare line, and so does a page with two or more unregistered checkpoints. Needs `@action-state-group/capsule-viewer` 0.24.0 or later (this release pins 0.25.0; 0.1.23 pinned 0.14.0): the History view also reads "As of {at}" where it read "Built {at}", says what a node's settings leave unstated ("This node's settings don't say ..."), and explains that checkpoint times are rounded to the minute.

- **A saved History page checks the witness receipts of the answer's last checkpoint, under witnesses the reader names (Mesh-LLM/capsules-plugin#349).** It uses agent-action-capsule's `checkAnchorWitnessed`, the check commerce's History card runs, over each receipt's entry (the checkpoint's record digest, as the node binds it). The reader pastes the witnesses they accept (hex DER keys) into the page; the list lives in the page's memory only, and nothing in the saved answer can add a witness. With no list, no receipt for the last checkpoint, or only stubs, the check reads "not checked", never passed; a receipt no supplied key verifies fails the page. The live Evidence page already shows the node's own check, which counts only the anchor's receipts under the keys the operator configured.

- **Admission records whether the peer's card carries a verified witness receipt, and decides nothing by it (Mesh-LLM/capsules-plugin#349).** A sixth row, `witnessed_card`, is sealed with the five of #64 and carries the card's label: `witnessed` (a receipt this node verified on the card's latest checkpoint, under a key the operator configured), `unknown_witness` (receipts carried, none verified) or `unwitnessed`. Only the latest checkpoint's receipts count, as the History page counts them. Verdicts stay GO and NO from the operator's lists; no ASK or LIMIT. The base pack is recompiled (`definition_digest` 4469ec02...), so a sealed decision cites a new pack digest.

- **The Integrity tab shows two-sided exchanges by week (Mesh-LLM/capsules-plugin#339).** Per UTC week, newest first: "N of M with both sides' records held (X matching, Y differing)", from this node's own records. Matching is what "Confirmed by the other side" counts and differing what "Disagreements" counts, so the weeks add up to those tiles; older weeks and exchanges with no time get their own lines. It is the Mesh-LLM checkpoint metric as one node sees it, never added up across nodes.

- **A console setting for the report: Settlement report folder (`settlement_report_dir`), under Configuration › Plugins › Capsules › Reports (Mesh-LLM/capsules-plugin#339).** It is `CAPSULES_SETTLEMENT_REPORT_DIR`, read on each press. `scripts/settlement-report.sh` now records the capsulectl it ran in `book.json`, and the node checks the page with that one; `CAPSULES_CAPSULECTL` still overrides it. The console never names a program the plugin runs, and since the folder decides what runs, nothing in a folder, book or recorded capsulectl that another user can write is used.

- **`capsules deal-receipts` prints `{"exchange_capsule_id", "not_closed": true}` for a deal with no report (Mesh-LLM/capsules-plugin#342, #96; capsule-viewer#358; evidencebook#786).** Whatever `share_settlement_receipts` says, a deal that had not closed has no receipt to carry and none to hold back, so it is no longer `held` (which says the owner chose to hold it back) and no longer left out: the page says "No receipt: this deal had not closed when this page was built." Read from the ledger index, so no payload is read. Needs a capsulectl whose `book report build --receipts` takes `not_closed` (evidencebook#786); an older one refuses the file.

- **`scripts/settlement-report.sh --with-receipts` hands each deal's receipt to the sealed settlement report only when the node's share policy allows (Mesh-LLM/capsules-plugin#336, #96).** A new `capsules deal-receipts --chain FILE [--data-dir DIR]` prints one line per deal on the chain snapshot: the receipt bundle (the bytes the receipt route serves) or `held`. It reads without the node's lock, builds no bundle and reads no deal payload while receipts are not allowed, and never cuts a checkpoint. A deal on or before the report's day that has a report but no covering checkpoint yet fails the command and is named, so the page never says "Receipt not carried with this page" (the viewer's line for a page built wrong) for a deal that is only not checkpointed; a deal with no report is a `not_closed` entry (Mesh-LLM/capsules-plugin#342). Receipts are allowed only when the new setting `share_settlement_receipts` ("Receipts in the settlement report", under "What you show others"; `off` by default, `on` means every deal on the page for every counterparty goes to whoever gets the page) is `on` and `share_record_at_completion` is not `off`. Otherwise every deal with a report is `held` and the command says why on stderr; no flag overrides it, and the owner's own copy stays on the local `deal-receipt-bundle` route. Sherlock2's rulings: ops `09640739` (the switch and its values) and `a2eadf09` (the verb). The setting is not a member of the signed disclosure policy, so no digest moves. The file shape is the report builder's (evidencebook#764); the page shows the receipts once evidencebook-skills' `report.sh` takes `--receipts`.

### Changed

- **The web UI pins `@action-state-group/capsule-viewer` 0.25.0 (Mesh-LLM/capsules-plugin#365).** It was 0.24.0. Nothing on the plugin's pages changes: the parts of the package the plugin uses (the History view) are the same in both versions. The viewer's 0.25.0 receipt redesign is drawn by the viewer's receipt pages and capsulectl's report, not by this plugin.

- **Checkpoints are offered to Action State's hosted witness by default (evidencebook#862).** Steven's ruling of 2026-11-24: witnessed by default. With the console's `witness` unset, the plugin offers each checkpoint to `https://witness.agentactioncapsule.org` and checks its receipts offline under the key that ships with the plugin (the same endpoint and key as `capsulectl deal init`). The witness is run by Action State, so it is not independent of us, and it sees checkpoint hashes, sizes and times, never content. To contact no witness, set `witness = "off"` (or `CAPSULES_CHECKPOINT_WITNESS_URLS=off`); naming other witnesses replaces the default. A mesh config that does not parse and never did keeps the witness off, like every sharing switch. Witness delivery now runs outside the checkpoint-state lock (capsule-emit 0.0.14, capsule-emit#472), on its own thread, so a witness that does not answer never delays a push checkpoint or the plugin's exit; the last pass at shutdown waits at most 3 s and leaves its rows due for the next start, and a shutdown that arrives mid-send is not queued behind it. A node that stays on the flat ledger (upgraded from 0.1.8 or earlier with an owner maintenance record, or a start whose import from the flat layout ran out of time and finishes on a later start) delivers to witnesses inside the lock, so it gets no default witness and uses one only when its operator names it.

- **The saved History page's header chip and each checkpoint's TIME-STAMPED badge follow the witness check the list shows (Mesh-LLM/capsules-plugin#356, #349).** After a reader names witnesses, the list said "Checked: A witness time-stamped these records" while the chip said "Time stamps not checked here" and every badge "Not checked here". Each checkpoint is now checked on its own receipts, and its badge, the chip and the list read that one result: passed (with the witness's name and registration time), didn't verify, or not checked. The list's check fails if any checkpoint's receipt fails, and a receipt that verifies but states no registration time reads "not checked" everywhere, since a time-stamp with no time cannot be shown. A page whose only failure is a witness receipt now still draws its checkpoints (it used to show "No checkpoints yet"). The golden `history_card_2_witnessed.json` receipts now state a registration time, as a real witness's do. This applies Steven's u136 ("renders only from a verified bundle"): the witness check is not part of bundle verification, so a bundle whose signatures and chain verified is drawn with its failed time stamps shown as failed, instead of hidden. The witness form's note now says a checkpoint taken shortly before the page was saved may show as not checked yet (Sherlock2's wording).

- **`capsule-engine` is pinned to b84d7d0f (was c7701385) (Mesh-LLM/capsules-plugin#349).** It brings capsule-engine's witnessed-card admission checks (#280, #305) and the rest of its admission changes; the price rule and the five base rows decide as before (the admission tests pass unchanged apart from the sixth row).

- **The Evidence page's report button says what it will do before it is pressed, and sits in a Reports group under the page header (Mesh-LLM/capsules-plugin#339, #96).** A new route, `settlement-report/status`, reads the reporting book's folder without running the check, and the button shows whether a report is ready and when it was sealed, or why there is none. Pressing it still checks the page against its seal; with no report it now says why, in words, and saves nothing (it used to save a page saying there was none). Its reasons name the console setting and `scripts/settlement-report.sh`, never an environment variable. "Narrated by your agent" is now a line saying to ask your own agent, since the dashboard has no agent. The three entries moved from the Exchanges tab's toolbar to the Reports group.

- **`scripts/settlement-report.sh` pins the 9b wording pack as evidencebook-skills#210 left it (Mesh-LLM/capsules-plugin#336, #96).** The pack `wording/inference-deals-settlement-en.json` changed in evidencebook-skills#210 (`994a33e`): sha256 `393d9985558e10aa2a031c7fb97eff95a4ef532ec2b0cd943d6a40a5322dba86`, in place of `db7065547fd7…` (#206, `329ba53d`). A checkout with the old pack is refused before the book is touched; `--wording` and `--wording-digest` still name another pack. Nothing else in the node changes.

- **`scripts/settlement-report.sh` renders the sealed settlement report in the 9b wording pack, pinned by digest (Mesh-LLM/capsules-plugin#333, #96).** It passes evidencebook-skills' `wording/inference-deals-settlement-en.json` (evidencebook-skills#206, `329ba53d`, sha256 `db7065547fd7332dfb6c4d642f71bdad7b5e4d4afcb517f4aaeda755c623414c`) to `report.sh` by default, and refuses a checkout whose pack differs before it touches the book. `--wording` and `--wording-digest` together name another pack. Nothing else in the node changes.

### Fixed

- **A saved History page no longer says "Checked" for the witness when an earlier checkpoint is not time-stamped, and its list names that checkpoint (Mesh-LLM/capsules-plugin#359, follow-up to #358).** The witness check took the last checkpoint's result, so a middle checkpoint without a registered receipt beside a registered last one read "Checked: A witness time-stamped these records" while the chip said "Time-stamped: N-1 of N". The check now passes only when every checkpoint passed, otherwise it reads "Not checked here" (a failing earlier receipt still fails it): a status change, not only wording. When exactly one checkpoint, wherever it sits, has no registered receipt (none, or only stubs) and every other is stamped, the line names it with #358's sentence ("... Checkpoint N (cut <time>) is not registered with the witness yet."). Two or more open checkpoints keep the bare line.

- **`scripts/settlement-report.test.sh` counts the book through capsulectl, so it passes on capsulectl-book v0.1.0-rc52 again, and the resume check in `scripts/settlement-report.sh` ends when the pending record is not in the book (Mesh-LLM/capsules-plugin#352).** rc52 keeps the book in `shelf.db` and writes no `records.jsonl`, which the test read. The resume check paged `capsulectl cll list` until `next_after` was empty, but that is a cursor that never is, so a run killed before its publish landed would have hung; it now stops on an empty page and refuses a cursor that does not advance. The test runs on rc49 and rc52 (not in CI: it needs a real capsulectl and an evidencebook-skills checkout).

- **"Ask a peer for their history" asks `history_card/2`, and `/1` only when the peer refuses `/2` as an older build would (Mesh-LLM/capsules-plugin#349).** It asked `/1`, which a node past 0.1.x refuses to a non-counterparty. It re-asks once, only for `derivation_unsupported` or `policy_declined`, as admission does.

- **Console settings reach a node started with `mesh-llm serve --config <path>` (Mesh-LLM/capsules-plugin#147).** The plugin now finds mesh-llm's config file the way mesh-llm does: the file the host's `--config` names, taken from the host's command line on Linux (a relative path against the host's starting directory, logged once), else a non-empty `MESH_LLM_CONFIG`, else `~/.mesh-llm/config.toml`. Before, `MESH_LLM_CONFIG` came first, an empty one counted as a path, and `--config` was only warned about. A node that kept different plugin settings in `~/.mesh-llm/config.toml` than in its `--config` file now uses the `--config` file's: compare the two before upgrading. A `--config` with no usable value, and other systems, keep the old behavior.

- **Admission asks a peer for its `history_card/2`, and for `/1` only when the peer refuses `/2` as an older build would (Mesh-LLM/capsules-plugin#339).** It asked `history_card/1`, which a node past the answer cap no longer offers and refuses (#70), so the identity and key-age rows of a long-lived peer read "unverifiable". A peer that refuses `/2` with `derivation_unsupported` or `policy_declined` (builds before `/2` was answered, #302) is asked `/1` once. The sealed admission record now names the form the peer answered; it always said `history_card/1`. `web-ui/DATA-ROUTES.md` now names the `history_card/2` the History page route serves.

- **Agreement terms cite inference-deals 0.1.2 (Mesh-LLM/capsules-plugin#329).** `INFERENCE_DEALS_DIGEST` is now `cfcc3ce4…36ae`, the `pack_source_digest` of the inference-deals pack 0.1.2 (contract `inference-deals@0.1.2`, evidencebook-skills `a49a84f`), in place of 0.1.0's `d8aa9967…6a18` (the plugin never cited 0.1.1, whose digest is `f8e5c9d6…0940`). **A node on this build and a node on an older one refuse each other's proposals, and the judge refuses records that cite the old digest, until both run it.**

- **The Evidence page's History-page check says why it refuses a checkpoint whose claims are out of deterministic CBOR order (Mesh-LLM/capsules-plugin#327).** A node whose log still holds a checkpoint written by checkpointed-local-log 0.2.0 or earlier (claims in insertion order, fixed in cll 0.2.1) failed with only "Checkpoint 1 does not verify.", although its signature holds. The check now names the non-canonical encoding, and only when the key that answered signed the checkpoint with a valid signature and a claims key is out of order; the checkpoint is still not accepted. Nothing in this plugin writes that form (it pins cll 0.6.0).

## 0.1.23

### Changed

- **A range of checkpoints is its own subject, `checkpoint_range`, and a node past the answer-size cap stops naming the unranged `checkpoints` (Mesh-LLM/capsules-plugin#317, #70; Evidence Request -03 §3.1, §8.1.3; agent-action-capsule#644, #645).** Ask `{"checkpoint_range": [a, b]}` for the entries at positions a through b; `{"checkpoints": [a, b]}` is now `request_malformed`, and `checkpoints` is the content-free, whole-list form again, as -02 posted it. The policy's `stranger_safe`, the commitment's `answers.subjects` and `answers.derivations` name `checkpoint_range` beside `checkpoints`. The trigger is deterministic, like the one that drops `history_card/1`: once a stranger's full `checkpoints` answer over the node's own log would exceed `MAX_ANSWER_BYTES` (1 MiB) or hold more than 1024 checkpoints, all three lists drop `checkpoints` and keep `checkpoint_range`, `history_card/2` and the stapled card. The full `checkpoints` answer is a little smaller than the `/1` card, so it crosses later (between 360 and 370 checkpoints in the plugin's test corpus). A log only grows, so each name is dropped once: **the policy digest moves once when the node upgrades (the default list gains `checkpoint_range`), once when it crosses the `history_card/1` size, and once when it crosses the `checkpoints` size; between those it does not change (a request declined for being busy right after a restart may name the earlier digest until the node measures again).** **What changes for readers that know only the older forms:** a reader that asks `{"checkpoints": [a, b]}` (this plugin sends none; a released reader of another implementation may) gets `request_malformed` from this node and must ask `checkpoint_range`; a reader that asks or accepts only `history_card/1` or only the unranged `checkpoints`, such as loop's `check_commitment.py` and the Evidence page's ask of older nodes, gets no answer of that form from a node past its crossing and needs `history_card/2` or `checkpoint_range`; a reader that requires `checkpoints` in `stranger_safe` or `answers.subjects` finds it missing past the crossing. `doctor --probe` asks `checkpoint_range` in place of `checkpoints` once the node no longer names it, so step 12's probe matches on a long-lived node instead of reporting the node's own size refusal as a mismatch. Needs `evidence-request` 0.8.0 (the release that reads `checkpoint_range`, breaking against 0.7.0) and evidencebook 0.0.24 (which requires it); the vendored `vectors/aac-evidence-request/` are the -03 set from agent-action-capsule commit b5ccf0e7.

## 0.1.22

### Fixed

- **A peer's commitment may staple a card in any of loop's three communities, not only `mesh-llm` (Mesh-LLM/capsules-plugin#320, loop#443).** `nostr_evidence_request` and the commitment check refused a Goose node's card (`community: goose`, stream `goose/node`) with `history_cards[0].community is not a known community`, which blocked loop step 13's mesh-asks-Goose cell. The check now takes the closed list in loop's `scripts/history_cards.py` (`mesh-llm`, `muse`, `goose`) and still refuses any other value, including a non-string. The community this node writes on its own card is still `mesh-llm`.

## 0.1.21

### Added

- **`nostr_evidence_request` checks a responder whose checkpoints are signed by a different key than its answers (loop#443).** A Goose node signs its answers under its evidence key and its checkpoints under a checkpoint key, so the one-key verifier refused its answers (`artifact_verification_failed`, loop step 13 mesh to goose). The tool takes an optional `commitment` (the `commitment/1` wire, `{"commitment", "policy"}`); it must verify and be `responder_key`'s, and the `checkpoint_key` its stapled cards name (evidence-commitment-carriers-v0 `history_cards[].checkpoint_key`) is the key the checkpoints are checked under. A checkpoint key is never taken from the input alone. A pass under a separate key says so: the verification carries `checkpoint_key_id` and `checkpoints_signed_by`, so it is not read as the responder's own log until the admission pack judges that key. With no `commitment` nothing changes. `exchange_corroboration/1` is still checked under the evidence key alone.

### Fixed

- **A node past the answer-size cap stops naming `history_card/1` in its policy and commitment, so it no longer advertises an answer it refuses (Mesh-LLM/capsules-plugin#70).** The trigger is deterministic: once a stranger's full `history_card/1` over the node's own log would exceed `MAX_ANSWER_BYTES` (1 MiB; about 350 checkpoints, 375 on loop lab-3), the policy's `stranger_safe` list and the commitment's `answers.derivations` drop `history_card/1` and keep `history_card/2`. A log only grows, so this happens once and the policy digest moves once, at the crossing; below it nothing changes. A `/1` ask is still refused as before. **Readers that only ask or accept `history_card/1`, such as loop's `check_commitment.py` and the Evidence page's ask of older nodes, get no card from such a node past the crossing; they need `history_card/2`.** Unranged `checkpoints` is still named (ranged and unranged share one name, so splitting them is a spec change) and is refused for size past about 380 checkpoints; `{"checkpoints": [a, b]}` and `history_card/2` serve a long log.

### Changed

- **With `CAPSULES_ADMISSION_PROFILE` set, a sealed decision's profile digest covers the console admission lists and default (#314).** The plugin folds them into the file's `asg/inference` `counterparty_list` before the engine digests it, so the digest a decision cites covers every rule it applied. The digest is still capsule-engine's `Profile` digest, and a decision still cites it, as before, by a salted commitment to that digest, so nothing a verifier reads changes (a node with both a profile file and console lists cites a different digest value than before, which is the fix). A file that sets its own `counterparty_list` while the console default is no (or the deprecated `CAPSULES_ADMISSION_DENY` names peers) is treated as unreadable: every peer is NO and the log says why, because the pack takes one list; fix the file or the console settings and restart mesh-llm. **Upgrade note:** a 0.1.20 node whose file already sets its own `counterparty_list` and whose console default is no (or whose deprecated deny list is set) was admitting peers under both; after this release it refuses every peer until one of the two is removed. A file whose console default is go with no deny list cites the same digest as before. This answers the caveat in the 0.1.20 notes.

## 0.1.20

### Fixed

- **The History page reads a `history_card/2` (#303).** Since #302 a node's history page serves its card as `history_card/2`, which the page's own offline verifier (`web-ui/src/features/capsules/lib/history-verify.ts`) refused as "not a history_card/1 card", so a node's History page could not read its own card; found by the by-hand run of `scripts/e2e-two-node.sh`. The verifier now checks a `/2` card: its window (1 to 64), that its positions are exactly those the last position and window determine (ER -03 §8.1.2), and that each listed checkpoint extends the one before it, by its predecessor link where the positions are consecutive and by its consistency proof across a gap. `/1` is read as before. The golden reply `crates/evidence-plugin/tests/fixtures/history_card_2_reply.json` is a node with 40 checkpoints.

### Changed

- **The plugin moves to the checkpointed-local-log 0.6 stack (#300).** It now builds on agent-action-capsule 0.11.0, evidence-request 0.6.0, evidencebook 0.0.19, capsule-emit 0.0.13 and capsule-emit-artifact 0.0.4. A checkpoint this node signs carries the bare log id as the CWT `sub` (CLL -02), so every checkpoint, its anchor digest and the signatures over it differ from before; the golden answer fixtures and `vectors/no-complete-answer` are regenerated and nothing else in them changes. A witness must accept both `sub` forms before this node is deployed.

  **There is no downgrade from this build.** A node that has run it cannot go back to 0.1.19 or earlier: the older plugin reads the new checkpoint `sub` as a failed COSE check (`failed to load checkpoint state ... the checkpoint's COSE does not verify: CWT subject ...`), and because `capsules` is a required plugin the whole node stops. Before upgrading, stop the node and copy the whole data directory (by default `~/.local/share/capsules`); that copy is the only way back. `keys/` holds the node's private keys: keep that copy as private as the keys themselves, and never attach it to an issue or share it. `capsules export-flat` does not change this: it copies the checkpoints as they are, and an earlier plugin refuses the new ones (#308).

### Added

- **The admission lists and default are console settings, and a sealed decision cites the `policy-profile/v0` they make (Mesh-LLM/capsules-plugin#107; capsule-engine#263).** Configuration > Plugins now shows "Which peers you route to": the peers to admit (mesh node ids, comma-separated, used only when the default is no) and what to do with a peer on neither list. Refusing a peer is mesh-llm's peer blocks, not a plugin list (one place). The plugin builds a `policy-profile/v0` from them (`counterparty_list`) and the capsule-engine `asg/inference` evaluator decides it, held here to capsule-engine's shared #263 vectors (`vectors/capsule-engine-guard-inference-v0/`, `admission/vectors.rs`). The profile holds each peer as a fingerprint, `sha256-install-salt-v1` (SHA-256 over a salt derived from this install's signing key, then the node id), never as a node id, so neither it, its digest nor the sealed record names a peer; the `operator_policy` read in an `admission_decision` now cites the profile digest (a profile file, which may list clear ids, is cited by a salted commitment to its digest as before). `doctor` shows the profile, its digest and its values (fingerprints), and the deprecated variables that are set. The lists decide first, on every host: a peer they refuse is NO whether or not the host sends a price. The price rule then runs on a peer the lists admit, and on a host that sends no price it is recorded `not_checked` rather than refusing (so a peer the lists admit is still GO there). The price maximums stay in `CAPSULES_ADMISSION_PROFILE` for now; when that file is set, it is the whole profile the price rule reads: the lists are still enforced, but they are not added to it, so the profile digest a decision then cites does not cover the lists' rules (#314). No host guard is re-implemented.
  **Deprecated:** the environment variables `CAPSULES_ADMISSION_ALLOW`, `CAPSULES_ADMISSION_DENY` and `CAPSULES_ADMISSION_DEFAULT` are still read, and still win over the console, but `ALLOW` and `DEFAULT` each log a startup warning naming their console setting (`admission_allow`, `admission_default`), and `DENY`, which has no console setting, logs one pointing to mesh-llm's peer blocks. While one is set, the console shows a value that is not in effect; `doctor` lists the variables that are set. A later release refuses to start while one is set.
- **The ledger carries a format marker, and a build refuses a ledger written in a newer format (#308).** The plugin writes `ledger/format` (this release writes `1`, the checkpointed-local-log 0.6 stack) when it opens the ledger. A build that meets a higher number stops at start (the node does not start, since `capsules` is a required plugin) with `this ledger was written by a newer plugin (ledger format N, this build reads up to M); downgrade is not supported`, and leaves the ledger as it was, instead of failing in the checkpoint check. Builds before this one do not read the marker, so it does not make a rollback to them safe: back the data directory up before upgrading (the checkpointed-local-log 0.6 entry under Changed says how). Nothing a peer reads changes.
- **`history_card/2` and a range of checkpoints are answered, and this node's commitment staples the `/2` card, so a long-running node serves its card and commitment again (Mesh-LLM/capsules-plugin#76, #70; Evidence Request -03 §8.1.2, §8.1.3).** A `/2` card lists the first checkpoint, the checkpoints 1, 2, 4, 8 and so on positions back from the anchor, and the latest 16, each with its consistency proof from the entry before, so its size grows with the log of the checkpoint count, and is not refused for the count of checkpoints (past 1024 for `/1`); the 1 MiB cap on an answer still applies, which a `/2` card of a long log stays far under (lab-3's `/1` card was 715,749 bytes at 318 checkpoints). `{"checkpoints": [a, b]}` answers the entries at positions a through b, with the proof to the anchor, so a requester can fetch the checkpoints between two listed entries. Both go to any requester, like `checkpoints` and `/1`, which is unchanged and still answered within its caps. The commitment's staple, its `answers.derivations` and the policy's `stranger_safe` list now name `history_card/2` (the default policy digest changes with the list); a reader of a commitment accepts either card. `doctor --probe` now asks the stranger's card as `history_card/2` and the History page serves it (the Evidence page's ask of other nodes still sends `/1`, since older nodes answer only `/1`); loop#459 accepts a `/2` staple. Needs evidence-request 0.7.0, evidencebook 0.0.21 and agent-action-capsule 0.12.0. A reader that accepts only a `/1` staple, such as loop's `check_commitment.py`, refuses this commitment until it accepts `/2`.

- **`service_history/2` counts the referee verdicts this node holds about itself (Mesh-LLM/capsules-plugin#289; action-state-group/agent-action-capsule#614, #615, #617).** A new definition document and digest (`derivations/service-history-2.json`); `service_history/1` is unchanged and still answered. The new `verdict_counts` member counts, per closed week and model hash, the four results the spec keeps apart (`corroborated`, `contradicted`, `inconclusive`, `not_comparable`) from the verdicts delivered to this node and sealed on its own chain, with the same floor of 5 and complementary suppression as the served counts. Whoever asked the referee, the node counts the verdicts its own log holds (ISH §5.3); this plugin counts a verdict once per referee and pair of halves. Shared under `share_standard_history`, like `/1`. See `docs/SERVICE-HISTORY.md`.
- **`verdict_held/1` answers whether this node holds a given referee verdict, by the verdict's capsule id, a digest (#289).** The answer lists the holding record's digest and an inclusion proof, or is the signed `no_such_subject`, so a node holding the referee's delivery can check the node's log for an omitted verdict. A "not held" answer says only that the node holds no record counting that verdict about itself. The digest of `derivations/verdict-held-1.json` is listed in the commitment beside `service_history/2` and answered under `share_standard_history`: a counterparty always, any other node only where it is on (off by default).

### Pull requests in this release

- #301 moves the plugin to the checkpointed-local-log 0.6 stack (no downgrade).
- #299 adds `service_history/2` with referee verdict counts, and `verdict_held/1`.
- #302 answers `history_card/2` and ranged checkpoints, and staples `/2` in the commitment.
- #304 teaches the History page to verify a `history_card/2`.
- #307 CI only: the two-node job now runs on pull requests that change what a node serves or the page reads. No change to the plugin.
- #309 marks the ledger's format and refuses a newer one.
- #312 makes the admission lists and default console settings; `CAPSULES_ADMISSION_*` are deprecated.

## 0.1.19

### Added

- **A `nostr_evidence_request` tool asks a node over the Nostr mailbox its commitment advertises (evidence-network/loop#443, #295).**
  Given the node's `ask.nostr` (mailbox key and relays) and its evidence key, it seals the request in the book of
  asks first, publishes it as a kind 4700 event under a carriage key made for that request, reads the kind 4701
  replies, and records the reply as the response (checked under the evidence key) or, when the window closes with
  none, the absence (nostr-mailbox-v0). The request is not signed as this node: a mailbox asker is a stranger.
- **`CAPSULES_NOSTR_RELAY_MAP` points an advertised relay at another address (#295).** A JSON object from the `wss://` relay
  URL a commitment names to the `ws://` or `wss://` address this node connects to for it, as Goose's
  `GOOSE_RELAY_MAP` does, so a lab can run one relay on its own host for both ecosystems. The commitment keeps the
  advertised URL.

- **A node with `advertise_evidence_requests` on answers evidence requests sent to its Nostr mailbox
  (evidence-network/loop#442, #293).** Every five seconds it reads the kind 4700 requests addressed to its mailbox key on
  the relays its commitment lists, checks each event's id and signature, answers each once through the same path as
  the mesh stream (same sharing switches, same limits, same "asked of you" log) and publishes the signed envelope or
  refusal as a kind 4701 reply on the relay it read the request from (nostr-mailbox-v0). A request it cannot sign an
  answer for gets no reply. Every mailbox asker is answered as a stranger, whatever the request's signature says,
  because the answer is public. `doctor` reports the last read per relay. Replaces the announce-only note.

- **Releases publish a Windows x86_64 `.zip` (#290).** From 0.1.19 the release workflow builds
  `x86_64-pc-windows-msvc` and attaches `capsules-<version>-x86_64-pc-windows-msvc.zip`; INSTALL.md has the
  PowerShell steps.

### Fixed

- **A saved History page names the field when a checkpoint is refused for the format of its `issued_at` (#296).** The page said
  "Checkpoint N does not verify.", which reads as tampering. When the checkpoint is signed by the key that answered and only its
  `issued_at` is not RFC 3339 text, it now says "Checkpoint N: `issued_at` is not in the expected format (a format
  rejection, not a failed signature)." A checkpoint whose signature fails still shows the signature failure, and one signed by another key still shows
  "is not signed by the key that answered", whatever its `issued_at`. Uses `@action-state-group/cll` 0.4.0 (`checkpointRejectionField`).
- **Settlement records seal for payment events relayed from the local pay-lightning plugin.** The settlement
  consumer accepted `payment.lifecycle.v1` only from an empty `source_peer_id`, but mesh-llm relays a local
  plugin's channel messages with source `plugin:<id>` (Mesh-LLM/mesh-llm#2731), so pay-lightning's events were
  refused and step 06 settlement stayed unchecked. It now also accepts exactly `plugin:pay-lightning` with a
  non-peer-id target; mesh frames and every other plugin origin are still refused (#292).
- **A node with a long ledger can serve its commitment again (#76).** The staple is a whole
  `history_card/1` answer, base64-encoded again inside the commitment, so a node's frame passed
  the 1 MiB a peer read at about 300 checkpoints (a lab node's was 1,135,361 bytes) and
  `commitment/1` answered with an error, which left loop step 12 (Join) unchecked. A peer now
  reads up to 2 MiB of a `commitment/1` reply, which holds the largest commitment this node can
  build; every other side-stream keeps its 1 MiB cap. The commitment's wire shape is unchanged.
  A peer on an older release still reads 1 MiB, so it cannot fetch a commitment past that size
  until it updates. The card itself is still refused past 1024 checkpoints (#76, #294).

### Changed

- **Built with agent-action-capsule 0.10.0, checkpointed-local-log 0.5.0 and evidencebook 0.0.15.** One
  agent-action-capsule line and one checkpointed-local-log line are in the build (it carried two of each),
  with capsule-emit 0.0.12, capsule-emit-artifact 0.0.3 and evidence-request 0.5.0. The node still answers
  `evidence-interop/0` and `/1` only: a request naming `/2`, which evidence-request 0.5.0 also lists, is
  still `request_malformed`, and an answer to one is not believed. `evidence-request` appears twice in the build (0.5.0, and 0.4.1
  through agent-action-capsule 0.10.0, which uses only its time, status and controller-binding modules). capsule-emit 0.0.12
  sends witness registration through its own HTTP client, which refuses a witness response whose `entry_hash_scheme` is not
  `legacy` (#278, #279).
- **The two-node e2e adds a third node that checks an exchange against both sides' records (#101).** Test only; nothing shipped changes.

## 0.1.18

### Changed

- **The package declares the oldest host it works with (#283, #284).** `plugin.toml` now carries
  `min_host_version = "0.78.0"`, the oldest host this release works with, for mesh-llm's planned
  upgrade check (Mesh-LLM/mesh-llm#2978, not yet in a release). `package.sh` refuses to build a
  package without it.
- **The referee's `split_margin_threshold` defaults to 4.41 again (#282, Steven's ruling
  2026-11-10).** 0.1.17 shipped it at 0 (#257, for the Devcon S08 demo's 0.5B models), which turned
  off the guard against accusing an honest node whose backend split on a near-tie. Unset now reads as
  the rule, 4.41: twice the largest margin measured between honest backends (2.20 nats). A demo that
  wants verdicts at any split sets `CAPSULES_SPLIT_MARGIN_THRESHOLD=0` (or the setting) itself; the
  Devcon S08 scripts do (action-state-group/devcon-workshop#92). Nodes that set the value explicitly are
  unaffected; every verdict still seals
  the margin and the threshold it was judged by.
- **The margin setting now has a plain-words (?) explanation** (Configuration, and
  `docs/TWIN-REFEREE-SELECTION.md`), and **the Evidence page says when the margin is below 4.41**: a
  notice under the page title, a new `referee-margin` plugin route behind it, and a line in each
  verdict's record dialog giving the margin it was judged by, with a warning below 4.41. Display only: the threshold stays sealed in
  each verdict.

## 0.1.17

### Changed

- **A peer's `history_card/1` is asked for when the peer joins, not at the first request (#270).**
  On a peer-up event the plugin waits (up to two minutes, off the request path) for the peer's
  announced record key and then asks for its card through the existing background ask, so the
  first request to a peer that joined earlier reads the card rows instead of `not_read`. The
  24 h cache, the hourly retry and the `not_read` fallback for a peer that never answers are
  unchanged, and the rows still decide nothing.

### Added

- **Agreement terms cite the inference-deals digest (#271).** The terms document and the
  `x-mesh-poc-v1` block of a record under a session carry `inference_deals_digest`, the
  `pack_source_digest` of the inference-deals pack the judge applies. A provider refuses a
  proposal whose terms cite another digest or none, so both sides seal the same one, and the
  judge (evidencebook-skills) refuses a deal whose records cite a different pack. Both nodes need
  this release: an older provider refuses the new terms member.
- **`advertise_evidence_requests` on publishes the signed commitment to Nostr relays (#212).**
  With the switch on (it is off by default), the plugin makes a mailbox key (a secp256k1 key in
  `nostr-mailbox.key` in the data directory, owner-only, separate from the node key and the
  operator's Nostr key), names it and the relays in the commitment's `ask.nostr` member, and
  publishes the commitment as one addressable event (kind 34700, tags `d` node id, `t`
  `evidence-commitment`, `x` digest; content the commitment in base64url) to each relay, again
  when the commitment changes. A relay that caps events below the commitment's size gets the
  digest alone, never an edited commitment. The relays are mesh-llm's discovery relays unless
  `CAPSULES_NOSTR_RELAYS` lists others. `doctor` shows the last result per relay (`accepted`,
  `rejected`, `unreachable`). With the switch off nothing is published and no key is made. The
  kind is the placeholder of the carriers spec (agent-action-capsule#546).

## 0.1.16

### Added

- **A failed exchange leaves a record on each side that saw it (action-state-group/evidencebook#205).**
  A 402, a 5xx, a timeout or a dropped stream seals the same exchange record with
  `x-mesh-poc-v1.outcome: "failed"` and a `failure_class` (`payment_required`, `refused`,
  `upstream_error`, `timeout`, `dropped`), from the host's new `failure_class` member
  (Mesh-LLM/mesh-llm#2852). It carries no digest, usage or body. An absent `outcome` means
  served, so served records seal as before. The requester seals every failure of its own. A
  provider seals a failure only for an identified mesh peer, at most 20 per peer per hour, and
  one summary record per peer for the rest. The Evidence tab labels such a record `FAILED`, and
  Service History and exchange corroboration do not count it. See
  [docs/FAILED-EXCHANGES.md](docs/FAILED-EXCHANGES.md). No price is sealed yet.

### Changed

- **The commitment is `evidence-commitment/1` (#266).** The staple moves from the single
  `history_card` to one `history_cards` entry carrying its `stream` (the card's own log id),
  `community` (`mesh-llm`) and `checkpoint_key` (this node's key), so capsule-cli
  `verify --history --counterparty-key --checkpoint-key` verifies the stapled card's signatures
  offline. The staple, policy and every other member are unchanged. A peer's `/0` commitment is
  still read. Nodes publish `/1` from the next commitment they build; `/0` files already
  published stay valid.
- **Each exchange's "Save evidence file" becomes "Save receipt page" (#96, Steven's 10-29
  ruling, item 1).** The row saves one .html page for an outside party in place of the row's
  JSON. The page carries the receipt bundle the node served, checks it on open with no network,
  and its "Save the JSON" hands back those bytes unchanged. It shows one of the three cases:
  stamped by both, your receipt only, or no record. "Stamped by both" can't occur yet because no
  node seals the typed seller side. When the node holds no receipt, or the row names no paid
  deal, the page says so and holds no evidence. The integrity, peers and CSV exports are
  unchanged.
- **The Exchanges tab's "What happened" row (#96, buttons 1 to 3).** "Narrated by your agent"
  says narration needs your agent. "EvidenceBook report (sealed and checked)" saves the node's
  latest sealed settlement report, checked against its seal at hand-over, or a page saying why
  there is none. "Stamped: History page" replaces "Save History page". The new
  `scripts/settlement-report.sh` builds and seals the report into a capsulectl book under the
  node's key while the node runs. The new `settlement-report` route serves it, with
  `CAPSULES_SETTLEMENT_REPORT_DIR` and `CAPSULES_CAPSULECTL` (INSTALL, "Your settlement
  report").
- **The receipt routes serve the bundle as its JSON text (breaking for any other caller).**
  `deal-receipt-bundle`, `provider-receipt-bundle` and `deal-composition` answer
  `{"state": "bundle", "bundle": "<JSON text>"}`, so a page can embed the exact bytes the node
  served.

## 0.1.15

### Fixed

- **A logprob float digests the way the host seals it, on every shortest-round-trip tie.** The
  plugin took a float's digits from Rust's `Display`, which can end on another last digit than the
  host's `ryu` and Python's `repr` (`-2.7862319946289062` came out `...063`). One such float in a
  response changed its digest, so the referee never found its own sealed record and step 4 ended
  `referee_cannot_sign`. The digits now come from `ryu` (Mesh-LLM/capsules-plugin#260).

## 0.1.14

### Changed

- **The saved History page draws through the shared History view.** The page that "Save History
  page" writes now uses `@action-state-group/capsule-viewer` 0.14.0 (`history-view/v0`), the view
  Muse and Goose use too, so all three look alike. It still checks the node's answer itself when
  it opens and still carries the served bytes unchanged. It now ends with a "What this node
  shares" block built from the node's settings: the `history-page` route reports
  `standard_history`, `history_segments`, `record_at_completion`, `adjudications` and
  `exchange_corroboration` (Mesh-LLM/capsules-plugin#255).

- **The referee's split-margin threshold is a setting, `split_margin_threshold`, and its default is
  0** (Configuration > When answers differ; env `CAPSULES_SPLIT_MARGIN_THRESHOLD`; nats). It was a
  constant 4.41 (#155, #159). **At the default 0 the false-accusation guard is off:** a referee
  names a twin on any split it has a margin for, including a near-tie or an exact tie (the Devcon S08 demo's
  measured 0.000208 nats) that an honest node on another backend could have split on. 4.41 is
  still Sherlock2's rule, twice the largest honest CUDA-CPU margin measured (2.20 nats); **set
  `split_margin_threshold` to 4.41 to restore it.** A negative or non-numeric value reads as 4.41; one past 1,000,000 is capped at 1,000,000.
  A referee with no margin to read stays `inconclusive` at any threshold. Every verdict still seals
  the referee's margin and the threshold in effect (`split_margin.referee.margin`,
  `split_margin.threshold`). The parity vectors state the rule and are run with the threshold at
  4.41; no vector or wire shape changes (#257).

## 0.1.13

### Documented

- **The commitment's staple is L0 only, on every setting.** It was already so; no preset or
  setting is added. `docs/SHARING-POLICY.md` now says the staple is the `history_card/1` answer
  and never the Service History (`service_history/1`), and a test holds the staple byte for byte
  across the default settings and standard history and advertising on (#241).

### Removed

- **The old `CAPSULE_EMIT_MESH_*` setting names are no longer read.** They were read "for one
  release" after the rename in 0.1.3 and are now ignored, with no fallback. Rename each to
  `CAPSULES_*` (same suffix, e.g. `CAPSULE_EMIT_MESH_LOG_ID` to `CAPSULES_LOG_ID`). Console
  settings saved under the old plugin name `capsule-emit-mesh` are ignored too; save them again
  under `capsules`. The plugin warns, naming each old variable still set and each console key saved
  under the old plugin name. It refuses to start when only `CAPSULE_EMIT_MESH_DATA_DIR` is set (it
  would otherwise mint a new key in the default directory); that refusal stays. No other setting,
  record format or wire shape changes.

### Deprecated

- **Removed in 0.2.0, act before upgrading:** the refusal to start when a node's key sits in the
  old `./admission-policy-data` directory. From 0.2.0 such a node starts in the default directory
  with a new key, so set `CAPSULES_DATA_DIR` to the old directory now. Also removed: reading
  `share_history_segments = prospective` as `counterparties` (it logs a warning until then). From
  0.2.0 `prospective` is an unknown value, which means `off`, and the node shares no history
  segments, not even with counterparties. Set `counterparties`.

### Changed

- **The Service History's derivation and checks are agent-action-capsule's** (`inference_history`, crate 0.9.0; evidencebook#322). The plugin no longer carries its own copy of the period counts, the artifact or the checker; it holds this node's definition document and the responder's gates, and calls the library, which passes the Standard cases of both ISH vector sets. No wire change: the plugin's reply fixture is still served byte for byte. Two checker rules are now the profile's (ISH §6.1 item 3, §6.3): the first period is the one that holds the stream's first record (a stream with no record lists none), and the artifact must name the `full_history` subject. Two of the Service History's three CI mutants (`counts-open-period`, `skips-complementary`) are dropped with the code they broke; the library's tests hold those rules. `card-rebuilt` stays.

- **A referee names a twin only when its own top-2 margin at the split reaches a pinned
  threshold.** Honest nodes on different backends (Metal, CUDA, CPU, other thread or batch
  settings) can split greedy decoding on a near-tie, and a referee that computes like one of them
  would contradict the other. The referee's re-answer now asks its server for `logprobs` with
  `top_logprobs: 2`, and the verdict seals a `split_margin` block: the threshold, the referee's
  top-2 candidates and least margin over its tokens from the space before the word where it
  departs from the other twin through the token where they part, and each twin's
  own margin when its answer carries logprobs (evidence only; it never changes the ruling).
  Values are exact decimal strings in nats. Below `SPLIT_MARGIN_THRESHOLD_NATS`
  (4.41 nats: twice the largest margin a referee read at an honest top-1 disagreement between
  CUDA and CPU, in scored runs by Virgile-pct, and far above the widest honest split between
  Metal and CPU; both measured in `vectors/parity/referee/margin-measurement/`), the ruling is
  `inconclusive` with `inconclusive_because: split_within_margin`; with no margin to read (no
  logprobs, tokens that don't spell the answer, a split token that was not the top one), it is
  `inconclusive` with `split_margin_unavailable`. A server that refuses logprobs is asked once
  more without them. mesh-llm returns logprobs from Mesh-LLM/mesh-llm#2565 on, which is not in
  0.78.1, and not for split serving, so until a referee runs a release with it, a
  referee-decided split is `inconclusive`. Mesh-LLM/capsules-plugin#155.
- **A test checks the Service History's artifact against the AAC generator's bytes.** For the
  `standard-served-only` case of the `inference-service-history-v0` vectors, the cells built from
  the generator's per-model counts and the artifact assembled from them are the vector's, byte
  for byte; another test pins that a cell counts served exchanges only. Test-only: no served
  byte changes (Mesh-LLM/capsules-plugin#242).
- Comments that described the Python sidecar now describe the Rust plugin.

### Fixed

- **A float below 1e-4 or from 1e16 digests as the host seals it.** The plugin spelled such a
  float positionally (`0.000009071672138816211`) where the host's digest uses Python's `repr`
  (`9.071672138816211e-06`), so a body carrying token logprobs never matched its sealed
  `response_digest`. A referee asked for logprobs (#155) found no served record of its own
  answer (`own_referee_record`), so the service treated it as unreachable. The two-node e2e
  now expects what stock mesh-llm, which serves no logprobs, gives: an `inconclusive` ruling
  sealed with `split_margin_unavailable`, counted against neither twin (#155).

Pull requests since 0.1.12:

- #230 feat(evidence-plugin): seal admission's history-card ask before it is sent (loop step 7)
- #231 feat(evidence-plugin): settlement legs survive a restart
- #234 chore: drop the CAPSULE_EMIT_MESH_* names; state end releases for the other legacy paths
- #159 feat(referee): name a twin only when the referee's top-2 margin at the split reaches a measured threshold
- #243 test(service-history): artifact and cells match the AAC generator's bytes
- #244 docs(commitment): the staple is L0 on every setting, pinned by a test
- #246 refactor(service-history): derive and check through agent-action-capsule's inference_history
- #247 fix(peer_keys): an unlisted peer's key expires after a TTL
- #248 test(vectors): no producer-selected answer reads COMPLETE, one vector per answer kind
- #250 fix(doctor): report NOT_CHECKED, not missing, when a node serves no commitment
- #252 test(e2e): expect the inconclusive referee ruling stock mesh-llm gives; digest floats as Python repr

## 0.1.12

### Added

- **`receive_deal_half`: a Goose node's deal half, received and verified (action-state-group/evidencebook#291).**
  A Goose node is not a mesh peer, so its operator hands its `goose-deal-half/1` file to this node.
  The half is checked only under the keys the operator admitted in `CAPSULES_PEER_KEYS`, never a
  host-announced key: the signing key under the counterparty's name, and the checkpoint key under the
  same name plus `/checkpoint`. Each step's Capsule, signature, deal step and book, chain and x-deal-v0
  record are checked, and so is the checkpoint, which must commit exactly those steps. A step making a
  serving claim the record-push receiver would refuse is refused too.
  Both forms of a Goose half are accepted for an overlap window: the current one, whose close step
  cites only its chain parent, and the new one, whose close step also cites the counterparty's
  checkpoint (evidencebook#303). A baseline may also cite its admission (evidencebook#307). The
  reply and the held line say which form arrived (`form`) and list the checkpoints it cites. They
  are cited, not verified: this node does not hold the counterparty's checkpoint. The window
  closes with the first capsules-plugin release tagged at least 30 days after the first
  evidencebook release whose Goose reference sends halves in the new form. From that release on,
  a half in the current form is refused (`record_unverified`). The profile's chain stage is not run (the
  reply says `chain_stage: not_checked`). A verified half is held as received evidence
  (`received-capsules.jsonl`, `received-deal-halves.jsonl`), and each step gets a citing record.
  A refusal names the failed check and keeps nothing.

Pull requests since 0.1.11:

- #216 fix(evidence-plugin): the ask book syncs its directory on unix only
- #219 feat(evidence-plugin): capsules export-flat, the shelf back to the flat layout for a rollback
- #220 feat(evidence): receive_deal_half, a Goose node's deal half received and verified
- #229 fix(evidence-plugin): Pane B no longer counts settlement legs as exchange halves
- #236 perf(evidence-plugin): admission's refresh reads only the chain lines appended since
- #237 fix(requester_auth): a nonce held before a restart stays refused after it (evidencebook#206 row 1)
- #239 fix(mesh_evidence_bridge): one key holds at most half the proven pool (evidencebook#206 row 3)

## 0.1.11

Pull requests since 0.1.10:

- #213 feat(evidence-plugin)!: keep the chain on the node's EvidenceBook shelf (#206)
- #224 docs(release): 0.1.10's notes in CHANGELOG and INSTALL
- #227 ci: the bounded-starts import test moves a small chain; the plugin job gets 40 minutes (#226)

## 0.1.10

### Fixed

- **A twin pair's referee call adjudicates again (#221, #222).** On 0.1.9 it ended
  `referee_cannot_sign`. The referee seals its record of its re-answer only after its host has
  replied, and the referee rules only on a re-answer it holds a record of, so the first ask was
  refused `referee_record_not_found`. The asker now asks again after 0.1, 0.2, 0.4, 0.8 and 1.6
  seconds while that refusal comes back; any other refusal still ends the call. The referee logs
  why it refuses an adjudicate request, and the asker logs why the referee's reply, or the stream
  to it, ended a call `referee_cannot_sign` or `referee_unreachable`.

### Tested

- The agreement sessions' change counter is kept per store, so tests that ran in parallel no
  longer broke each other (#214, #217).

Pull requests since 0.1.9:

- #217 test(evidence-plugin): fix tests that race when run in parallel
- #222 fix(referee): ask again while the referee's record of its re-answer is not sealed yet (#221)

## 0.1.9

### Changed

- **Two sharing settings now default to on (breaking, #163, #210).** "Deliver verdicts to the nodes judged"
  (`share_adjudications`) now defaults to `deliver_to_subjects`, and "Exchange corroboration"
  (`share_exchange_corroboration`) to `on`. A node that never set either now delivers a verdict to
  the node it judges (who can ack or dispute it; a delivered verdict cannot be recalled) and
  answers a stranger who asks, by nonce, whether it holds its half of one exchange (ids and
  digests only, never the counterparty). Set either to `off` to keep the old behavior.
  "Advertise evidence requests" stays off and is shown as coming: nothing reads it yet.
- **`served_summary/1` is no longer answered or checked (breaking, #106, #174).** Every requester is
  refused it: `derivation_unsupported`, or `policy_declined` from a non-counterparty while
  `share_standard_history` is off. The commitment lists `service_history/1` in its place, and
  `share_standard_history` covers `service_history/1` and no longer `served_summary/1`.
- **The sharing gate runs before the record limit on every answer path (#203, #205),** so a refused
  asker gets `not_authorized` at any match count, not a volume signal. A record that never leaves
  the node is in no keyed answer's matched set (#161, #157, #168).
- **Each served exchange half is sealed and its checkpoint cut under one hold of the ledger
  (#202, #204),** so no record can land in the served interval between them.
- **agent-action-capsule 0.7.0, with `non_record_leaves` emission off (#196, #209).** The
  composition's padded-interval refusal stays until that emission is enabled.

### Added

- **An asked exchange half is answered as an Evidence Bundle (#197, #201):** subject `record`,
  derivation `evidence_bundle/1`, served under `expected_pin` or the earliest checkpoint meeting
  `min_freshness`.
- **The payer's deal composition for the two-sided receipt (#196, #199, #207):** owner-only
  `deal-composition`, with `asked_step` in the keep report and refusal and artifact members.
- **Each ask reply's bytes are kept, their digest sealed in `evidence_response` (#198, #200).**
- **A deal closed `open` can seal a later outcome, close and report when a payment settles after
  it (#141, #169).**

### Fixed and tested

- `vectors/controller-binding-v0` is pinned to agent-action-capsule#458's merge commit (#115,
  #167).
- The History page is tested against a live node's `history-page` route (#122, #170).

Pull requests since 0.1.8: #167, #168, #169, #170, #174, #199, #200, #201, #204, #205, #207, #209, #210.

## 0.1.8

### Added

- **Signed checkpoints over the ledger files (#175, #177).** Each file a copy is checked against
  now has a node-signed CLL checkpoint and a CLL #13 range proof: received-capsules,
  received-provenance, received-inclusion, and the issued, received and requested adjudication
  files, plus the chain itself. They are served on the owner console at
  `GET …/http/ledger-checkpoint?file=<name>[&from=i&to=j]`.
  `capsules ledger-check --file <copy> --checkpoint <reply.json> --key <node key id> [--from <i>
  --to <j>]` then checks offline that a copy is the whole file, or exactly leaves i..j (0-based,
  with the reply asked for the same range), at that checkpoint. A chain ask first cuts a chain
  checkpoint over the chain's tip. If the cadence is off or the cut fails, the ask is refused
  rather than answered with an older checkpoint.
  File checkpoints go to `ledger/file-checkpoints.jsonl` and are not witnessed. See
  docs/LEDGER-CHECKPOINTS.md.

### Changed

- **The Evidence tab is redesigned around the three ways a stranger could cheat** (#163): the
  header and attack cards (#180), the Peers table and drawer (#184), the Integrity tab (#185),
  "How we checked", the twin group card and the "Ask for their record" rule (#186), and the
  owner's receipt on a paid Exchanges row, checked in the browser (#182, for #96 and #134). Web UI
  only: no route, setting or record changes.
- **The Witnesses field suggests a witness.** The field declares the `set-value` renderer and shows
  `https://witness.agentactioncapsule.org` greyed as a placeholder (it answers
  `GET /anchor/authority-pubkey` with `pubkey_hex` and `key_id`, which the plugin reads). A console
  that has the renderer shows a Set button; one that does not shows the plain field. Nothing is
  stored until the user sets a value, so there is still no default witness and the plugin contacts
  none until one is named.

- **Configuration page regrouped.** The plugin's settings are declared in three groups, "What
  you show others", "When answers differ" and "Keeping records", with the labels and one-line
  descriptions of the Configuration design, and a single rising row order, so a console that
  shows one flat list still follows the design's order. Labels, order and descriptions only: every key,
  choice and default is unchanged, so no saved config changes meaning. The old "Sharing policy",
  "Referee" and "Routing rule" groups are gone; "Evidence network" stays as its own group.

### Fixed

- **A payer's settlement terms leg is pushed under a checkpoint, with its inclusion proof.** It
  went bare, unlike every other pushed half, so the provider held it with no checkpoint or proof
  and its book could not show it was pushed under one (loop step 05 `pushed_under_checkpoint`).
  With the checkpoint cadence off it is pushed bare, as before. A leg an earlier version pushed
  bare is pushed once more, under a checkpoint, once per start with the cadence on and sending
  records at completion on: at the host's first mesh event, which names this node's peer id, or
  its first channel message, whichever comes first. It goes to the peer the leg's sealed exchange
  record names; the provider, already holding the leg, adds its checkpoint and inclusion proof.
  Each push's outcome is kept in `ledger/covered-terms-legs.jsonl` (`covered`, or `no_inclusion`
  from a receiver that predates bundles), and a leg with an outcome is not pushed again; one that
  did not arrive, or that the receiver refused, is retried at the next start. At most 64 pushes
  per start, and a peer that cannot be reached is skipped for the rest of that start. It re-sends
  sealed records only and moves no money. Mesh-LLM/capsules-plugin#187.
- **A settlement leg is pushed with this node's own controller binding,** as the chat halves to
  the same peer are, so the provider's citing record names the operator binding it was accepted
  under. It goes only to that exchange's counterparty, which already receives the binding with the
  chat halves; nothing new is disclosed. Mesh-LLM/capsules-plugin#189, #193.

## 0.1.7

### Added

- **Admission's price rule (#105).** A peer the admission lists admit is then decided by
  capsule-engine's guard with its `asg/inference` terms pack (`capsule-engine` crate, pinned at
  3663fbf), not by a second evaluator here. Its input and output rates, in msat per million tokens,
  are checked against the caps in the operator's `policy-profile/v0` file
  (`CAPSULES_ADMISSION_PROFILE`), which may also set the pack's counterparty list. A rate over a
  cap, an unreadable rate, or a peer that list refuses or asks about gets NO, and the reason names
  the rule. A free route is GO.
  - The rates come from the host's `backend_selected` event (`pricing`), which a host sends once it
    lists `openai_exchange.backend_pricing.v1`. When an attempt carries no price it can trust (an
    older host, or a request naming no model), the operator's profile fails closed and the
    shipped caps alone record the price as not checked; `doctor` flags an older host.
  - The sealed `admission_decision` gains a `price` member (the rates and each check's result,
    never the peer's id) and a `terms_pack` read citing the pack, its definition digest and a salted
    commitment to the profile's digest (the profile holds the counterparty list in clear). `doctor` shows them with the profile's values.
  - With no profile, shipped caps apply as an outlier guard: 500,000 input and 1,500,000 output
    msat per million (`DEFAULT_RATE_CAPS`), 1000x mesh-llm's CLI default price.
- **Admission's lists and base rows through capsule-engine's admission evaluator (#178).** The
  allow and deny lists (#55) and the five base rows (#64) are decided by
  `capsule_engine::admission` (`capsule-engine` crate, now pinned at c770138) under a base pack
  the plugin ships, `asg/mesh_admission_base/1.0.0` (`policies/admission/mesh-base/`, embedded and
  pinned by its definition digest), not by a second evaluator here. The pack yields GO and NO only:
  the lists are its two NO rows and the five rows are recorded and decide nothing, with today's ids
  and thresholds. Every verdict and `source` is the one the lists gave before, and the price rule
  still runs after them.
  - Each sealed row gains the evaluator's `effect` and, for the three rows from this node's own
    book, `count` and `denominator`. The denominator is the peer's exchanges, every one this
    node's records name it in or holds its half of, so no count exceeds it; for disputes it is the
    verdicts in the 30-day period.
    `reads` gains a `terms_pack` entry with `role: "base"` citing the pack and its definition
    digest; the price rule's entry now says `role: "price"`.
  - A verified card whose first checkpoint does not parse now records `key_age` as `fail` (the
    evaluator reads it as showing no age), where it read `not_read`.

### Fixed

- **An `exchange` request is answered to the node whose half it asks about.** The receiver's
  citing record carries no `x-mesh-poc-v1` block, so the evidence index named no counterparty for
  it, and under `share_history_segments = counterparties` it was refused `not_authorized` to every
  asker, the half's own sender included (loop step 07). A citing record now goes to a request
  signed under the key its cited half verified under (`received_half.sender_key_id`, sealed for a
  push accepted on that key). The id a push names (`received_from`) is the pusher's own word and
  grants nothing. Under
  `evidence-interop/1`, `policy_check` reads a policy refusal of record bodies the pinned policy
  gives no one (`range`, `full_history`, or any record subject while `share_history_segments` is
  `off`) as `MATCH` instead of `NOT_CHECKED`. Mesh-LLM/capsules-plugin#172.

## 0.1.6

### Changed

- **Evidence requests speak `evidence-interop/1` (Evidence Request -02), and a refusal says
  whether it was policy.** The node answers a request under `evidence-interop/0` or `/1`,
  whichever it names (a request with none asks for /0), and asks under /1. Under /1 it declines for
  a limit or fault of its own with `capacity_exceeded`: a full stranger pool, a request, answer, or
  record or checkpoint count over its limit, a Service History older than its period limit, an
  answer it cannot build. A request whose signature, key binding, audience, deadline window or
  replay check fails gets `request_unauthenticated` (`capacity_exceeded` while the node does not
  know its own id). `not_authorized` and `policy_declined` are then policy only. A /0 request
  gets the tokens it got before.
  - On the asking side, `policy_check` judges a /1 refusal's `policy_declined` and
    `not_authorized` against the policy the peer's commitment pins: withholding what the policy
    gives any asker is a `MISMATCH`. `capacity_exceeded` reads `NOT_CHECKED` and
    `request_unauthenticated` `MATCH`; a /0 refusal reads as before.
  - A peer that implements only /0 (every release before this one) refuses a /1 ask
    `request_malformed`, so the ask is sent once more under /0, with its nonce suffixed
    `/evidence-interop-0`. The book of asks holds both.
  - A Service History is served under either identifier with the same artifact
    (agent-action-capsule#484).
  - The commitment and its `history_card` staple do not change.
  - `evidence-request` 0.3.0 and `evidencebook` 0.0.11 (its move to 0.3, and the envelope signed
    under the profile the request names).
  - A refusal is read by its request's profile: an -02 reason answering a /0 ask is not a
    conforming refusal. A full replay cache is `capacity_exceeded` under /1, not
    `request_unauthenticated`. A request the caller signed is sent as given.
  - Mesh-LLM/capsules-plugin#114.
- **The Evidence tab says when a peer's answer is not witnessed.** A history or record that checks
  only against the peer's own signatures is no longer shown as verified (no ✓, no "checks out"):
  it says no witness this node trusts has vouched for that log, or that this node has no witness
  configured, so it could be a private copy. Only an answer with a verified witness receipt keeps
  "verified". A remembered history keeps its witness standing; one remembered before this says its
  standing was not recorded. A record row still closes as Confirmed. Mesh-LLM/capsules-plugin#154.
- **The payer's deal report is sealed for the owner (`keep`) and never leaves the node.** It was
  sealed for the counterparty audience, so capsule-viewer rendered the owner's own receipt as the
  other party's copy and refused it as `keep`. A copy for the counterparty is made only by a share
  path, which is not built; until then the counterparty is served the deal's steps, not the report.
  A counterparty's range or full-history request that covers the report is refused whole (a range
  is answered in full or refused in full, as for an ask record); it can still ask for the steps one
  record at a time. Mesh-LLM/capsules-plugin#146.
- **`evidencebook` 0.0.10 (with `agent-action-capsule` 0.5.0).** The `deal` git-rev patch is gone. `capsule-emit` 0.0.9 still takes `agent-action-capsule` 0.4.1, so the
  tree holds both until a `capsule-emit` release moves to 0.5.0.
  0.5.0 reads a witness receipt with an empty `receipt_b64` as malformed, so the served summary's
  `witness_check` for the pinned baseline's synthetic stub receipt (empty `receipt_b64`,
  `is_stub: true`) is now `FAIL` with no per-receipt rows, not `NOT_CHECKED`. The three
  `served_summary` forms in `tests/fixtures/evidence_answers_5d2d102.json` are rewritten for it
  (nothing else changes); the node's own witness client sets `is_stub: false`, so no served
  checkpoint carries such a stub.

- **`capsule-emit` 0.0.9.** It adds `produce`, the Go-identical Capsule build the deal records are
  sealed with, and drops `structure`: the Class 1 check of a received half (record push, the
  referee, an agreement half) now runs through `agent_action_capsule::verify::verify`.

- **Evidence answers, the served summary and the received log come from the `evidencebook` crate
  (0.0.9).** The plugin's own copies are deleted. evidencebook builds and signs every artifact
  answer over the plugin's ledger index, and never opens the MMR node store the checkpointer
  writes. The plugin keeps how a ledger line is read, which requests it answers to whom, and the
  witness keys.
  Every answer is byte for byte what it was, except one change for readers of
  `served_summary/1`. A witness receipt now counts toward `coverage.witnessed` and
  `coverage.witnesses` only if it verifies under the key this node configures for that witness.
  Each receipt is also listed in `coverage.witness_receipts` with `PASS`, `NOT_CHECKED` or
  `FAIL`, and the overall result is in `coverage.witness_check`. A receipt the node cannot check,
  such as one with no configured key, now reads `NOT_CHECKED` instead of counting as witnessed.
  Refusals are still signed by `evidence-request`. The build now carries a second
  `agent-action-capsule` (0.4.1, evidencebook's witness verifier) beside the 0.1.0 the plugin
  already had. action-state-group/evidencebook#35, Mesh-LLM/capsules-plugin#84, #87, #89, #90,
  #91, #92, #93.
- **`share_record_at_completion` is on by default (`counterparty`), reversing the 0.1.3 default.**
  Every node now pushes its sealed record of a completed exchange to the counterparty and accepts
  the counterparty's push, with no setting; `off` still does neither. The record goes only to the
  other side of that exchange; the public checkpoint list shows when exchanges ended.
  `share_adjudications`, `adjudicate_differing_twins`, `share_standard_history` and
  `share_history_segments` keep their defaults. Mesh-LLM/capsules-plugin#68.
- **Pushes and evidence requests are accepted on the sender's evidence key, not the peer id they
  arrive under (D-34).** A half signed by a key this node knows is held whatever peer id the push
  declares, and a push under a known peer id signed by an unknown key is refused
  `signature_unverified`; that refusal now names the refused key (`refused_key_id`) under the
  node's signature. A signed request's asker is every node its key is bound to, so a counterparty
  whose transport id rotated still gets its records. A key is known when a host announced it for
  some peer, when `CAPSULES_PEER_KEYS` lists it under any name (a stopgap for a node with no stable
  peer id, such as a client-only node; it now authenticates requests too), or when the sender
  carries a controller declaration: a `controller-binding/0` record (Controller Binding v0,
  `same_controller_asserted` under `dual_signature/0`, inside its window) binding its key to a key
  known one of the other two ways, in a push bundle's or a signed request's `controller_binding`
  member. A key that a carried declaration binds to the receiving node's own key is refused,
  however else it is known. A served half's named server must be a peer its key is bound to.
  The `counterparty_half` citing record names the sender's key and how it was accepted
  (`sender_key_id`, `accepted_via`: `host_announced`, `operator_stopgap` or
  `controller_declaration`, with the binding's digest); nothing decides on it. A receiver on an
  earlier release refuses a bundle that carries a declaration `bundle_malformed`. Fixtures for each
  case are in `vectors/evidence-key-acceptance/`. Mesh-LLM/capsules-plugin#69.

### Added

- **`provider-receipt-bundle`: the provider's own receipt for a paid exchange it served.** A local
  route, given the host's exchange id, returns an `evidence-bundle/v2` of the exchange record the
  node served and the `payee_observed` legs it sealed for it (what it received, in the amount's own
  unit), proven against the earliest checkpoint that covers them. It is not a deal: the typed
  seller deal the profile asks of a seller needs an offer, an acceptance and an authority the node
  does not make, so none is sealed. Owner-only and producer-selected (`capsulectl verify` reads it
  INCOMPLETE, `selection_not_checkable`, as for the payer's), with no payload disclosed: the
  digests stay, the inference content is not in it. A leg names no exchange, so the node now notes
  the payment's hash for its exchange in `provider-links.jsonl` before it seals the leg, and the
  receipt finds the legs by that hash; a payment sealed before this change has no note and is not
  found. capsule-viewer renders the bundle as the provider's own
  half. Steven's ruling on Mesh-LLM/capsules-plugin#146; Mesh-LLM/capsules-plugin#134.
- **`deal-receipt-bundle`: the payer's deal as an Evidence Bundle.** A local route, given an exchange
  record's capsule id, returns an `evidence-bundle/v2` of this node's `x-deal-v0` records for it
  (baseline, outcome, close, report) with their payloads disclosed and
  `extensions["x-deal-v0"].sealed_report` naming the report, each proven against one signed
  checkpoint of the node's log. Nothing else of the ledger is carried, and the baseline's intent
  stays closed (no nonce, no opening, no raw peer id), since the file can be forwarded past the
  share gate. A deal with no report yet, an unknown or free exchange, or no covering checkpoint gets
  a refusal. The selection is the node's, so `capsulectl verify` reads the bundle INCOMPLETE
  (`selection_not_checkable`); capsule-viewer shows nothing for it until it renders such a bundle.
  Takes `agent-action-capsule` feature `strict`. Mesh-LLM/capsules-plugin#96.
- **A paid exchange is sealed as an `x-deal-v0` deal (payer side).** For an exchange with at
  least one invoice issued, the node seals a `baseline` (what was asked: the request digest and
  model, committed under a nonce the node keeps; the serving peer by fingerprint only; paid over
  Lightning, not refundable; no price, since an invoice's msat has no unit in the profile), then an
  `outcome` and a `close`, then an in-log `deal_report` for the owner (audience `keep`). `completed` once
  every invoice is paid and the response received; `open` when no settlement came within 15
  minutes of the first invoice or the node restarted first (the record is not final, never
  "pending"). A free exchange gets no deal. The Capsules are built by `capsule_emit::produce`
  (bytes identical to Go's) from `evidencebook::deal`, each linked to its exchange in
  `deal-links.jsonl` before it is sealed; the payload each commits is journaled in
  `deal-payloads.jsonl`, and a step counts as sealed only if its Capsule is in the ledger, so a
  restart neither repeats a step nor loses one. The provider seals no deal (its receipt is
  "your receipt only", Mesh-LLM/capsules-plugin#134). `check_profile.py` accepts the built chains
  (`EVIDENCEBOOK_DEAL_PROFILE_DIR` runs it in the tests). Takes `evidencebook` (feature `deal`)
  from crates.io. Mesh-LLM/capsules-plugin#96.
- **Counterparties receive and check the operator binding (loop step 12).** A node holding a
  controller binding of its key to its operator's Nostr key carries it whole in the bundles it
  pushes to an exchange's counterparty, in the existing `controller_binding` member, and never in
  a request or an answer. A receiver that does not take the member refuses `bundle_malformed`, and
  the bundle goes again without it. The receiver checks the binding applies and binds the half's
  key, and its citing record's `received_half` carries `controller_binding_digest` however the key
  was accepted, plus `same_controller_as_receiver` when the receiver holds its own binding (true
  when both name the same operator key). The operator's Nostr key is never sealed: a declaration
  anchored on a `bip340` key no longer records `controller_anchor_key_id`. Nothing new is gated.
  `vectors/evidence-key-acceptance/cases.json` gains four operator-binding cases, covering
  `same_controller_as_receiver` true, false and absent.
  Mesh-LLM/capsules-plugin#113.
- **A deal capsule goes to the counterparty of the exchange it is of.** A step of an
  `x-deal-v0` deal (not its report, which stays on the node: Mesh-LLM/capsules-plugin#146) names no counterparty itself, so under `share_history_segments=counterparties`
  it would have gone to nobody. The node now writes `deal-links.jsonl` in the ledger directory,
  one `{"capsule_id", "exchange_capsule_id"}` line per deal capsule, before it seals the capsule,
  and the share gate takes the counterparty of the exchange record the capsule is linked to: the
  counterparty can read the steps, an unrelated node cannot, and a deal capsule
  with no link goes to nobody. Nothing seals a deal yet; this is the gate the Mesh receipt
  (Mesh-LLM/capsules-plugin#96) needs first. No release.
- **The saved History page carries the Service History when the node shares it.** With
  `share_standard_history` on and a checkpoint at a period boundary, the `history-page` route
  answers what a stranger would get: the Service History pinned to the latest such checkpoint, and
  the saved page checks the history card inside (its digest, the checkpoint signatures, the chain
  and the anchor) and shows the node's own per-week counts as it states them, saying the counts
  were not checked. Otherwise the page holds the card, as before. Mesh-LLM/capsules-plugin#96.
- **Service evidence agreements on hosts that name no model, and before the request (M4).** When
  the host's exchange events carry no model id, the plugin takes the provider's from the host's
  `/api/status` (only when that node serves exactly one model). Without this, a requester on
  mesh-llm 0.78 never proposed a session. With the admission hook granted, the requester starts the
  set-up at `backend_selected`. With `CAPSULES_AGREEMENT_HOOK_WAIT_MS` set below the grant's
  `deadline_ms` (off by default), it holds the request that long at most, so that exchange can be
  under the agreement too, when the provider serves one model and the set-up finishes within the
  hold. See `docs/AGREEMENTS.md`.
  action-state-group/evidencebook#48.
- **A provider serving several single-file local GGUFs cites the session for the one it served.**
  With no model id in the exchange event, the provider matches the session by the event's
  `weights_digest`: a single-file GGUF's id is `local-gguf/sha256-` and that digest. Then, as
  before, it falls back to the one model its `/api/status` lists, which is what a split or Hugging
  Face-loaded GGUF gets. On the Exchanges pane, `R-model-stated` counts such a half as stating that
  GGUF, met when the session names it, and says so (`stated_as: "weights_digest"`).
  action-state-group/evidencebook#48.
- **Service evidence agreements on the Evidence page (M4, fourth part).** An Exchanges row shows
  the agreement's coverage label for this node's side, the ordering finding ("accepted before the
  exchange", or "agreement present; ordering not established" for an exchange in the receipt's
  minute), the exchange count and the observed spend against the cap, marked "spend cap:
  agent-origin assertion". "Covered" is shown in the good tone only when the agreement is shown
  to come before the exchange. A paid exchange under no agreement says "no agreement"; one citing
  an agreement this node does not keep says it is not evaluated here.
  action-state-group/evidencebook#48.
- **Service evidence agreements: coverage on the Exchanges rows (M4, third part).** Each row whose
  own half this node sealed carries `agreement`: its side's coverage label (covered, outside the
  window, over the count, over the cap, cap not evaluable, agreement present but not cited,
  agreement set up after the exchange, no agreement, or not evaluated when the half cites a
  session this node does not keep), the count and the observed spend against
  the cap, the interop profile's §11.1.8 finding over the provider's served half, and the
  contract's requirement results. A requester states no finding until it holds the provider's
  served half. Agreement records and receipts now commit their times to the
  minute, like every other committed time. See `docs/AGREEMENTS.md`.
  action-state-group/evidencebook#48.
- **Service evidence agreements: records cite the session (M4, second part).** A requested half,
  a served half, the payer's `delivered` leg and the provider's `payee_observed` leg under a
  session carry `"acceptance": {"type": "cites", "target": <digest>}` in their `x-mesh-poc-v1`
  block, committed into the record's `capsule_id`. A leg carries the block beside its settlement
  member, so the settlement checks are unchanged. A record under no session is as before. See
  `docs/AGREEMENTS.md`. action-state-group/evidencebook#48.
- **Each ask is recorded (loop step 7).** Every evidence request this node sends is sealed as an
  `evidence_request` record, holding the request exactly as sent, before it is sent; a request
  that is not well formed, or reuses a nonce, is refused and never sent. A reply inside the
  waiting window (the later of the request's deadline and 60 s) is sealed as `evidence_response`
  citing the request; none by the close is sealed as `recorded_absence`. A late reply never
  replaces an absence. A node that restarts seals the absences it owes and closes the windows
  still open. The records are evidencebook's (`evidencebook::ask`) and never leave the node in an
  answer. `mesh_commitment_fetch` now holds a peer's commitment that passed every check; an ask
  records the commitment held for the peer, and a signed refusal is checked against the policy
  it pins (`policy_check`: `MISMATCH` when the policy answers it to any asker and the refusal
  withholds it, `MATCH` when the refusal blames the request or the policy does not answer that
  subject, `NOT_CHECKED` with no commitment held, for `policy_declined` or `not_authorized`,
  which honest responders also send for load, size and signature limits, or where the answer
  depends on who asks). Mesh-LLM/capsules-plugin#56.
- **The Exchanges tab saves a History page and a Settlement page, each one .html file that checks
  itself when it opens (Mesh-LLM/capsules-plugin#96, Steven's 10-29 ruling).** They replace the
  tab's "Save evidence file" JSON download for an outside party. The History page is what the node
  answers a stranger who asks for its history (`history_card/1`, new route `history-page`), so it
  carries no more than the node's disclosure policy sends to that party. It embeds the reply byte for
  byte, checks it on open with `@action-state-group/cll`'s browser build (the artifact is the bytes
  its digest names, every checkpoint is signed by the key that answered, each consistency proof
  holds, the log starts at its beginning, the last checkpoint is the anchor), shows nothing from a
  reply that does not check, shows the key id the checkpoints were checked under, and lists what it
  could not check: witness receipts, the signature on the reply, that the key is the node's, and
  which request it answers. "Save the JSON" returns the embedded bytes unchanged. The
  Settlement page says it holds no evidence from the node, with the dashboard's own note, until the settlement terms pack exists
  (action-state-group/evidencebook-skills#71). The per-exchange receipt page, the Service History
  form when `share_standard_history` is on, and the 9b wording are not in this change. The CSV and
  the integrity, peers, twin-bracket and "Your records" JSON exports are unchanged. No release.
- **The node key bound to its operator (loop step 12).** `join` takes an optional
  `controller_binding`: a Controller Binding record (AAC `spec/controller-binding-v0.md`) that binds
  this node's key to its operator's, which may be the operator's Nostr key (`bip340`, signed with a
  Nostr event). `join` stores it only when it binds this node's key and applies, and refuses it
  otherwise. `join` also runs the ceremony itself: given the operator's Nostr key (`controller`),
  it signs the node's half and returns the Nostr event the operator signs with their own signer;
  given that event back (`controller_event`), it stores the binding, in effect for a year. The
  join quickstart in `INSTALL.md` gains this step. `doctor` reports `controller_binding: bound` with the binding digest, or `unbound` with
  the reason. The commitment names the binding by its digest alone (`controller_binding.digest`),
  never the operator's key, and the binding stays optional (Steven's ruling). Verification of the
  `bip340` key type uses `k256`. Mesh-LLM/capsules-plugin#54, #97.
- **The Service History checks against the period policy of the definition it is handed, and the
  #315 vectors run.** `period_alignment`, `period_anchor` and `period_floor` read the epoch, length
  and floor from the definition's `period_policy` (checked as `definition_form`) instead of fixed
  weekly values; this node's own definition, its digests and its answers are unchanged. A test runs
  the 19 Standard-level cases of the `inference-service-history-v0` vectors
  (action-state-group/agent-action-capsule#315 at f8c946ed), whose policy is daily from
  2026-10-01; the 8 Detailed-level cases are listed by id, not run. The new test-only cargo feature
  `test-period-policy` overrides the epoch and length from the environment, for the two-node e2e,
  which now runs a Service History across a period boundary on two nodes and compares the embedded
  card with the direct one (action-state-group/evidencebook#46).
- **The Service History (`service_history/1`), a Standard History under the inference-service
  history profile.** A requester asks for it by the digest of
  `derivations/service-history-1.json` (`cbc96d80…`), for `full_history`, pinned to a checkpoint
  whose time is a period boundary: Mondays 00:00 UTC from 2026-01-05. The answer embeds this node's
  `history_card/1` artifact byte for byte, with its SHA-256, and counts the exchanges it served in
  each closed week, per model it states and in total. A count under 5 is withheld, and so is the
  smallest other model when the total would give a withheld one away. Latency is never counted.
  Any other subject, coverage or anchor is refused `policy_declined`, the same for every
  requester. The checkpoint cadence now appends one padding record and cuts a checkpoint
  at each boundary. It is Standard History
  (`share_standard_history`), and this node checks a Service History it is sent, the card as a
  direct one and every period rule one History shows. The definition follows
  action-state-group/agent-action-capsule#315 at f8c946ed and the period policy Steven ruled under
  action-state-group/evidencebook#46; `served_summary/1` is unchanged. Ported from
  Mesh-LLM/mesh-llm#2506 (Steven's M2). Mesh-LLM/capsules-plugin#39.
- **Service evidence agreements (M4, first part).** With `CAPSULES_AGREEMENT_SPEND_CAP_MSAT` set,
  a requester proposes a session-scoped agreement to a provider on its first exchange with it for
  a model, beside the exchange and never holding it up, on the new private mesh channel
  `x-capsules-agreement/1`. The agreement is the interop
  profile's acceptance record (§11.1). The provider checks the session's Evidence Contract
  (`x-capsules/paid-session@1`), model policy and terms against their digests and accepts. The
  requester signs the §11.1.4 receipt and sends it back. Both sides keep the records, the
  receipt and the documents byte-exact under `agreements/` in the ledger directory. The spend
  cap is an agent-origin assertion, never a spend authorization. With no cap set, nothing
  changes. Citing the agreement in halves and legs, and the coverage labels, follow.
  `evidence-request` is taken at agent-action-capsule's merge of #454 (feature `acceptance`)
  until a release carries it. See `docs/AGREEMENTS.md`. action-state-group/evidencebook#48.
- **`settlement_check` and the Lightning adapter declaration (loop step 6).** The new read-only tool
  checks the Lightning settlement records this node holds for a paid exchange, under
  `adapters/lightning-v0.md`. Each check (object held, invoice join, amount, finality, preimage,
  payee credit) reports `PASS`, `FAIL`, `NOT_PRESENT`, `NOT_CHECKED` or `INCONCLUSIVE` with its
  method. A `finality` `PASS` is the wallet's own report (`wallet_reported`), not a proof, and
  `preimage` is `NOT_PRESENT` because the host never passes one. Each side of an exchange also gets
  the declared predicate `settled` and one value band, `BTC` with a signed decade. The tool reports
  the disclosed count (distinct settlements by payment hash), and the public-ledger count reads
  `NOT_CHECKED`, since Lightning has none. `adapters/x402-v0.md` re-declares x402 under the same
  five items. The tool seals nothing and contacts nobody. Mesh-LLM/capsules-plugin#57.
- **`doctor` and `join` (loop step 12).** `doctor` lists what this node's evidence is: what is
  self-attested, unwitnessed, unchecked, unbound or not shared, one finding each with
  evidencebook's check names and states (`Book.Doctor`), never a score. With `probe`, it asks the
  node's own responder `checkpoints`, then `history_card/1`, as a stranger, in process, and checks
  that each answer verifies under the key the node's commitment advertises (its own key when it
  serves no commitment yet) and that the node answers under the policy that commitment signs. `join` checks that the node is ready to join:
  the key, the book, the first checkpoint, the commitment served on `commitment/1` and both
  probes, listing what is in place and what is not; it is idempotent. Listing the node is still a
  pull request to the evidence network's commitment list. Neither seals, writes or contacts anything; a fresh node's
  first checkpoint follows its first exchange. The quickstart in INSTALL.md is printed by
  `capsules --print-join-quickstart`, and a test holds the two together.
  Mesh-LLM/capsules-plugin#53.
- **The join switch (`join_network`, off by default).** Turned on in the capsules configuration
  pane, under the statement the evidence network publishes (shown word for word), the node signs
  one `join/1` with its plugin key, exactly as evidence-network/loop's `joins/README.md` defines
  it, with no handle or operator name, and sends it to the network's reporter node over the new
  `join/1` plugin channel. Turned off, it sends a signed `leave/1`. It joins once, and again only
  when the statement, the key or the reporter changes. A join that fails is tried again after
  each of the reporter's waits, then not until the switch changes or the plugin restarts; a leave
  is tried again at the last wait until the reporter takes it. The
  reporter is the node loop's `reporter/reporter.json` names (`CAPSULES_JOIN_REPORTER`
  overrides it); while that is all zeros, as now, nothing is sent. A node that is the reporter
  checks each record as loop's `check_join.py` does and keeps each node's latest join and the
  leave that ends it. `join` now shows under `network` the switch, what the reporter
  acknowledged and what it has not yet. Mesh-LLM/capsules-plugin#53.

## 0.1.5

**Milestone M1: who asks for evidence is proven, and a node gets back the record of the exchange it
asked for** (PRD-SERVICE-EVIDENCE §6, R-7 to R-14). **Upgrade both nodes.** Evidence answers are now
the interop profile's signed envelope, which a node on 0.1.4 cannot read, and anchor pins taken from
0.1.4 no longer reproduce. A node on 0.1.4 also sends unsigned requests, which this version refuses
for records (under every setting) and for `served_summary/1` under the default settings. Checkpoints
and `history_card/1` are still answered to anyone.

**Signing needs a host that announces plugin keys (`plugin_keys.v1`, Mesh-LLM/mesh-llm#2299).** No mesh-llm
release has it yet: it is on mesh-llm main and is expected in 0.79.0. On 0.78.1 or older, this
version's requests go out unsigned, so two upgraded nodes answer each other no record, and with the
default settings no `served_summary/1`. Only `share_standard_history = on` keeps answering unsigned
requests for `served_summary/1`; records need a signed request. The records status
(`requests_signed`) shows which case a node is in.

**Updating from mesh-llm 0.78.x:** upgrade mesh-llm to the release that pins capsules 0.1.5, then
run `mesh-llm plugins install-defaults`. It installs from that release's bundled copy and never
downloads; a node whose `capsules` the operator installed themselves (with `mesh-llm plugins
install`, as INSTALL.md describes, or a `[[plugin]]` `command` or `url`) is left as it is and
installs the 0.1.5 package from INSTALL.md.

### Verified on live hosts, and not

- **T3 and T7 passed at PR commit 3902731, whose code is this release's (later commits changed only
  docs), on a lab host built from mesh-llm main
  (b5ed6bd8) plus Mesh-LLM/mesh-llm#2620, not on a stock release.** The signed counterparty record
  came back verified; a node that signed for itself while stating another node's id got a signed
  refusal, with 0 ledger reads; and T7 answers were the same for the counterparty and a stranger.
- **An earlier run, on 2026-10-22, passed on three nodes built from mesh-llm main (95f9b48),** with
  an earlier plugin build (265ede5) and default settings. It predates Mesh-LLM/capsules#50, so its T7 result (a
  signed `policy_declined` for checkpoints and `history_card/1`) no longer describes this version.
- **Not run on a stock mesh-llm release.** No release has `plugin_keys.v1` yet (see above), so a
  stock 0.78.1 host cannot run T3.
- **A referee verdict on live hosts,** which 0.1.4 said would wait on 0.1.5, has still not run. It is
  covered by tests only.
- **Exchange corroboration and the payer's delivered leg for a deposit-covered bill** are covered by
  tests only. Matching both halves of a host-served exchange by client nonce also needs the host to
  pass the nonce on its served terminal event (Mesh-LLM/mesh-llm#2536, on mesh-llm main and in no
  release yet).

### Changed

- **Strangers get no record under `share_history_segments = peers`, and nobody gets an underived
  range or full history.** Under `peers`, a record now goes only to a node whose signature proves
  it, on both `evidence-request/1` and `ledger-fetch/1`. An unsigned request, or one signed by a key
  no host binds, is refused `not_authorized` before the ledger is read, for every subject that
  carries records (`record`, `correlation`, `exchange`, and a fetch by id). Under `peers`, an
  unsigned "Ask them for their record" was answered before and is refused now: the asking node's
  host must announce its key. A `range` or `full_history`
  subject with no derivation is refused `not_authorized` under every setting, to every asker,
  including a counterparty that every record in it names. Checkpoints, `history_card/1`, Standard
  History and `exchange_corroboration/1` are unchanged. This applies evidencebook#114's ruling to
  the plugin.

- **Strangers no longer crowd counterparties out of the evidence answer cap.** A node answers at
  most 8 evidence requests at once from requesters whose signature proves a node, and at most 2
  at once from anyone else (unsigned, or signed by a key no host binds). Each group has its own
  pool, so a full stranger pool declines only strangers, with the same signed `policy_declined`
  as before.

- **A record of an exchange this node served for a peer now names the peer that asked, so that peer
  gets its record back. Operators on `share_history_segments = peers`: your records now show which
  node asked.** mesh-llm reports the node that asked for a host-served exchange
  (`requested_by_node_id`, from the mesh connection, never from the request), but the plugin
  sealed `requesting_party: "unknown"`, so under the default `counterparties` no node could get the
  record of an exchange it asked for.
  - **Now, under the default settings,** the node that asked is that record's counterparty: it gets
    the record (by evidence request or ledger fetch), and it counts as a counterparty for Standard
    History (`served_summary/1`).
  - **Behaviour change under `peers`,** which already serves records to any peer: those records now
    also say which node asked. Nothing named the asker before, so this changes what a node on
    `peers` shares without any setting changing.
  - A node that signs for itself while stating another node's id is still refused `not_authorized`
    before anything is looked up. A record of an exchange this node asked for, one that reached its
    local API, or one from a host that does not report the field still names `"unknown"`.

- **An evidence answer is now the interop profile's signed envelope. Upgrade both nodes.** The
  protocol crate is `evidence-request` `=0.2.0` (what `capsule-emit-evidence-request` became when it
  moved to agent-action-capsule), which signs and checks the envelope of agent-action-capsule's
  `spec/interop-profile-v0.md` §6.2 (`evidence-interop/0`), as the Go, Python and evidencebook
  implementations do. Before, the answer was a pre-profile `{artifact, material, envelope}` that
  no other implementation signed. A node on an older version cannot read the new answer, and this
  node cannot read the old one.
  - **What an anchor is.** A checkpoint is pinned by the SHA-256 of its COSE wire statement (the
    `checkpoint_cose` the checkpointer already writes beside each checkpoint), not by the digest of
    its JSON form. A checkpoint line without its own statement ends the evidence chain there, as
    any checkpoint the index cannot take does: nothing after it is served.
  - **Earlier digests and pins no longer reproduce.** The artifact octets and the anchor both
    changed, so every `artifact_digest` and every anchor pin taken from an earlier version stops
    reproducing. An old anchor names none of this node's checkpoints, so a request pinned to one,
    which would otherwise have been answered, is refused `coverage_unsatisfiable`.
  - **A record answer** is now the record's ledger line itself, with the profile's Checkpointed
    Local Log material for its `capsule_id` (the anchor's statement, the inclusion proof, and the
    consistency proof when the checkpoint extends another). The line is not the `capsule_id`
    preimage, so a profile verifier reports that check `NOT_CHECKED`, never `FAIL`; this node's
    requester recomputes the `capsule_id` and checks the proofs, and also accepts a record served as
    its own octets, which the profile's check passes. The line keeps the producer's signature, which
    the page's "Ask them for their record" checks. The page reads the artifact as the profile
    carries it, unpadded base64url. Before, a record answer was the canonical JSON (RFC 8785) of
    `{anchor, evidence_stream, records, subject}`.
  - **The other answers** take evidencebook's artifact forms (record sets, the checkpoint list,
    `history_card/1`) and `served_summary/1` the same shape. The profile has no material for them
    and no carrier for witness receipts, so this node also sends, where a profile verifier reads
    nothing: the anchor's statement and one inclusion proof per record for a record set, and the
    witness receipts of the checkpoints it carries in a `witness_receipts` member beside the
    envelope. The requester checks all of it as before.
  - The builder stays in the plugin (`evidence_artifact`): evidencebook's builder works over its
    own `CllSubstrate`, which would open the node store the checkpointer owns.
  - A `served_summary/1` answer's verification now reports `records: []`, like every other
    answer, not `0`.
- **`capsule-emit` 0.0.8 and `checkpointed-local-log` 0.3.1**, one CLL line in the build, and no
  `evidencebook`. capsule-emit 0.0.8 turns on `serde_json`'s `arbitrary_precision` for the whole
  binary; the strict parser for pushed bodies (`strict_json`) now reads numbers in that form, still
  refuses a float that overflows, and refuses a key that spells `serde_json`'s private number
  token.
- **The evidence-request parity run is judged by agent-action-capsule's vectors.** The
  self-generated corpus and golden answers are gone from `vectors/parity/evidence_request/`; the
  draft's conformance vectors are copied into `vectors/aac-evidence-request/` (tag
  `crates/evidence-request-v0.2.0`), and the responder and requester are run against them. The
  sharing-policy cases, which no vector states, keep their reviewed expected answers in the
  runner.
- **Who asks for evidence is now proven, not stated. Upgrade both nodes.** Each evidence request
  this node sends is signed with the key its host announces for it. The request carries
  `requester_auth` (`key_id`, `sig`), an `audience` (the node it is sent to), a `nonce` and a
  `deadline`.
  - **Before it looks anything up, a node answering checks:**
    - the signature;
    - that the request is addressed to it;
    - that the nonce is new;
    - that a host announced the key for the node the request comes from.
  - Records and `served_summary/1` are then answered only to that node. The id a request states is
    no longer trusted; if several nodes announced the same key, it picks between them.
  - **Refused:**
    - a request stating one node's id while signed by another;
    - a request addressed to another node, so a node cannot forward a request it received and
      read the answer;
    - a replayed nonce;
    - a deadline more than 5 minutes ahead.
  - **An unsigned request now gets a signed refusal wherever the answer depends on who asks:**
    `not_authorized` for a record, `policy_declined` for `served_summary/1`. It never gets
    silence.
  - **One setting still answers unsigned requests:** `share_standard_history = on`, for
    `served_summary/1`. Under it, a valid signature under a key no host announced is answered as an
    unsigned request, and nothing more. Any other failed check is still refused. No setting answers
    an unsigned request for a record.
  - **A node on 0.1.4 or older sends unsigned requests,** so after you upgrade, its requests for
    your records or `served_summary/1` are refused until it upgrades too.
  - **A node signs only once its host has taken its key.** On a host without `plugin_keys.v1` its
    requests go out unsigned, so an upgraded node no longer answers it any record, and with the
    default settings no `served_summary/1`.
  - **A node that no record names is refused a record before the subject is looked up,** with the
    same refusal for any subject, so the refusal no longer shows how large the log is.
  - **The replay check is held in memory,** so a restart forgets it: a request can be repeated to
    the same node, before its deadline, across a restart.
  - **Keys no host announced share one replay pool** of 16,384 nonces, each held until its
    deadline, and their replay check is best-effort. While the pool is full of live nonces, their
    signed requests are answered as unsigned requests would be, not refused, and logged as
    `replay` `unchecked`; a replay that is detected is still refused. Keys a host announced each
    have their own room, and their replays are always refused.
  - **The "asked of you" log records each request's digest,** the key and node it was proven to
    come from (or `unbound`), the audience it named, and whether its nonce was checked for
    replay.
- **Fetching a record by id (`ledger-fetch/1`) is proven the same way.** The asker signs the
  fetch, and the node answering checks it before it looks the record up. Unless records go to
  any peer (`peers`), a record goes only to the node the signature proves, never to the id the
  fetch states. Under the default
  `share_history_segments` an unsigned fetch, from a node on 0.1.4 or older, is now refused
  `not_authorized`, and so is one under `peers` (see the entry on strangers under `peers`). With
  sharing `off`, a fetch is refused
  before the lookup, so the refusal no longer shows whether the record exists.
- **A referee checks the signature on an `adjudicate` request** before it reads anything. A
  request addressed to another node, changed after signing, past its deadline or replayed is
  refused `not_authorized`. A verdict does not depend on who asks, so an unsigned request is
  answered as before.
- **Each kind of signed request has its own domain tag:** `ledger-fetch/1/requester-auth` for a
  fetch and `referee-adjudicate/1/requester-auth` for an `adjudicate` request, so a signature
  made for one is refused on any other, even where its body would be read there. An evidence
  request's tag is unchanged (`evidence-request/1/requester-auth`).
- **The records status (`evidence_records_status`) says whether this node's requests are
  signed** (`requests_signed`). They are not when its host refused its key or lacks
  `plugin_keys.v1`; its requests then go out unsigned.
- **Standard History is no longer answered to every node that asks; checkpoints and
  `history_card/1` are.** Checkpoints and `history_card/1` are answered to any requester, signed or
  not (Mesh-LLM/capsules#50); `share_standard_history` now governs only `served_summary/1` and other derivations.
  With record push and the checkpoint cadence on, checkpoint times can show when exchanges ended.
  `served_summary/1` goes only to a counterparty (a node one of its records names as the other side
  of an exchange); every other node gets a signed `policy_declined` that carries nothing about the
  asker: it is signed over the request's digest, the reason and the time, so the same request gets
  the same refusal whoever sends it. Before 0.1.5 any node could read it. **After upgrading, a node
  you have never exchanged with can no longer read your served summary** until you set the new
  `share_standard_history` switch to `on` (console: Sharing policy › Standard history; or
  `CAPSULES_SHARE_STANDARD_HISTORY=on`). Your records are unaffected: they stay under
  `share_history_segments`. A counterparty is the node a signed request proves it came from
  (see above).
- **`share_history_segments` defaults to `counterparties`.** `prospective`, the old default, is
  deprecated and read as `counterparties`: it always served exactly the same nodes, so nothing
  changes for a node using it. A log line says when it is read. Set `counterparties` instead.
- **Evidence requests use `capsule-emit-evidence-request` 0.0.4 (was 0.0.3), and witness receipts
  are checked by `scitt-cose-receipt` 0.1.1 from crates.io instead of a git pin.** 0.0.4 changes
  only how a request sent as CBOR is read. This plugin reads requests as JSON, so its answers do not
  change. The receipt check now tries every well-formed inclusion proof in a receipt, not only the
  first, so a receipt that was refused only because of the order of its proofs can now count as
  witnessed on the Evidence page. A proof with an impossible tree size, index or path is refused
  as malformed before any is tried.

### Added

- **Exchange corroboration (`exchange_corroboration/1`), behind a new switch that is off by
  default.** A node can ask whether this node holds a half of one earlier exchange, named by the
  SHA-256 of its client nonce. The answer carries each matching half's id, role and two digests,
  never the record or who was on the other side, and is the same for every node it is given to.
  The new `historical_reference` operation uses it to compare two nodes' halves of one exchange.
  `share_exchange_corroboration` (`CAPSULES_SHARE_EXCHANGE_CORROBORATION`) releases it to a node
  no record names as a counterparty; turning on Standard History does not. See
  `docs/SHARING-POLICY.md`.
- **Witness receipts on an answer are checked under the witness keys you configured:** when this
  node asks another for evidence, each witness receipt carried on the answer's checkpoints is
  checked under the key set for that witness's URL in `CAPSULES_CHECKPOINT_WITNESS_KEYS` (URLs
  matched as for your own checkpoints; only keys you set, not keys pinned on first contact). A
  receipt that does not verify under its witness's key makes the answer not evidence, with reason
  `witness_receipt_unverified`. Receipts on a `served_summary/1` answer are not checked yet. With
  keys set, the result also says how many receipts were verified and each receipt's status. A
  key set for one witness is never used for another. With no keys set, nothing changes: receipts
  are checked for form and for the checkpoint they are on, and none counts as witnessed.
- **`advertise_evidence_requests`, off by default.** Whether this node tells other nodes that it
  answers evidence requests. This version advertises nothing, so nothing reads it yet. A node
  with it off still answers a node that asks.
- The plugin's records status (`sharing`) reports both new switches. The Evidence page does not
  show them yet.
- **A TDX quote in the record, on a TDX host:** when the plugin can take a quote (the kernel's
  configfs-tsm report interface, writable by the plugin's user), each record's `tee_attestation`
  slot carries the quote, its SHA-256 and the 64-byte REPORT_DATA. REPORT_DATA is
  `SHA-512("x-mesh-poc-v1/tee-binding/v1" || 0x00 || request digest || answer digest ||
  SHA-256(client nonce) || the record's signing key)`, each input 32 bytes, the nonce hashed
  exactly as recorded. A quote is taken only for a real client nonce (a host-forwarded one or one
  the client sent to capsules' own `/v1`), never for a placeholder; otherwise the slot says "no
  client nonce". The context says the quote is bound to the exchange's nonce, and fresh against
  the client's challenge only when the record shows the client chose that nonce. A host whose report interface is not TDX, or not usable by the
  plugin's user, records the slot empty exactly as before (the latter is said once in the log).
- **What the node checks before it calls a quote bound, all offline:** the quote's SHA-256; that
  it parses as a TDX DCAP v4 quote; that its REPORT_DATA is the one recomputed from the record; that
  the bound key signs the record; the quote's signature by its attestation key; the QE report's
  signature by the PCK key; that the QE report binds the attestation key; and the PCK certificate
  chain to the Intel SGX Root CA, pinned in the code by its SHA-256, at the record's own time. Any
  failure shows as failed. The Evidence page then says "Quote signed by a TDX quoting enclave and
  bound to this exchange (checked here)", and on its own line that platform status, revocation and
  measurements are not checked here. The checks use `p256` 0.13 (ECDSA P-256) and `x509-cert` 0.2.
- **Each node's key is announced by capsules itself:** on a host that lists `plugin_keys.v1`,
  capsules asks the host at start to announce the public key its records are signed with, so a
  peer verifies this node's pushed records without `CAPSULES_PEER_KEYS` naming it. On an older
  host nothing is sent, and the log says the key was not announced. `CAPSULES_PEER_KEYS` stays the fallback; a peer
  the two sources give different keys still verifies nothing until the stale entry is removed.
- **Built against mesh-llm-plugin from mesh-llm main (a39211e),** which has the announce call;
  no published release has it yet.

### Fixed

- **A paid exchange's CLOSED row no longer reads "served by: not recorded" on the payer's
  Evidence page when the payer's own record names the provider.** The row read the node id the
  page is sent only while the other side's record is still to be fetched, so once that record was
  held the row lost it. It now reads the payer's own record (`served_by_node_id`, the same rule the
  plugin uses), and says "not recorded" only when the record names no server.
- **A half from a model served by a Hugging Face reference is no longer refused `model_mismatch`.**
  The digest inside a `local-gguf/sha256-…` model id is the file's own SHA-256 only for a single
  local file. For a Hugging Face GGUF it hashes the repository, revision and file list, so it was
  read as a second, different weights claim. Weights fields are now held to weights fields and
  model ids to model ids. A half whose two weights fields disagree, or that names another model id
  than the one asked for, is still refused, and the Evidence page applies the same rule.
- **Two providers that gave the same answer to one request are no longer crossed.** Their halves
  were paired by answer alone, so when one provider's half arrived first it could close the record
  of the other, and both exchanges showed as open. A half now first closes the record of its own
  serving node, and the result is the same whatever order the halves arrive in.
- **A ledger fetch reads at most 1 MiB each way.** The node answering read a whole request into
  memory before checking it, and the node asking read a whole answer. An oversized request is now
  dropped unanswered, and an oversized answer is an error.
- **A start that stopped while moving the ledger to a new history finishes the same move next
  time.** It used to pick the next archive slot and seal `history_started` with the wrong archive
  path and a prior record count of zero.
- **A `served_summary/1` answer no longer changes as the log grows past its checkpoint.**
  `adjudications_received` counted every verdict in the log, and took a record as this node's own
  wherever it sat, so a verdict appended after the newest checkpoint changed the summary answered
  for that checkpoint. It now counts only verdicts the checkpoint covers that name a record it
  covers, as the Python reference does. Its note also now reads as the reference's does, so the
  two answer the same bytes.
- **A paid exchange whose deposit covers the bill now gets the payer's delivered settlement leg,**
  citing the deposit invoice (action-state-group/evidencebook#83). The deposit is cited only when
  the bill the host accounted is within it, so a final invoice whose event was lost is never
  replaced by the deposit; that exchange gets no delivered leg.

## 0.1.4

### Verified on live hosts, and not

- **Paid exchanges across two nodes: verified.** Four paid exchanges between two nodes built from
  this release, the requesting node serving no model. In each, the response's `x-mesh-served-by`
  and the record's `served_by` named the serving node, and each node sealed its own half.
- **Peers' keys announced by the host:** exercised only against a test build of the host, not on a
  stock mesh-llm release. `CAPSULES_PEER_KEYS` remains the fallback.
- **The referee with texts the client supplies:** stock hosts now name the node that asked
  (`requested_by_node_id`, from mesh-llm a39211e), so nothing is missing on the host side. A
  referee verdict on live hosts waits on 0.1.5; until then it is covered by tests only.

### Added

- **Each paid exchange on the Evidence page shows what it charged and who paid, from the records
  this node sealed:** the wallet's amount and fee on each settlement (and what it credited, on the
  provider side), the payer's own recorded total, and the provider's delivered-token watermark.
  Each value says who stated it; nothing is summed, and no balance is shown.
- **An exchange this node served for pay shows its own book as the provider,** joined by the
  exchange id the host names a provider's payment events with: who paid, what its wallet reported
  receiving, and what it delivered.
- **"Outcome not reported":** an invoice with no settlement the wallet reported and no final amount
  says so. The host emits no event when a payment's outcome is uncertain or it failed, so the page
  doesn't say which, and never says "unpaid". A paid request refused before any payment (for
  example a payment protocol version the other node doesn't speak) leaves no payment records,
  and the page says that this can happen.
- **Settlement records carry the wallet's `credited_msat` and `fee_msat`** when the host's event
  does; a record from an event without them is unchanged.
- **The referee can take a twin pair's texts from the client** (`referee_supply_twin_texts`: the
  request and both answers), since stock mesh-llm passes no exchange text to plugins. They are
  kept only when the referee is on, the request and each answer are the bodies this node's own
  records sealed, and the answers differ.
- **Peers' keys from the host:** when mesh-llm lists `plugin_keys.v1`, the keys it announces for
  this plugin (`GET /api/plugin-keys`) are merged with `CAPSULES_PEER_KEYS`, which stays the
  fallback. A peer the two give different keys verifies nothing until the stale entry is removed.
- **Twin pairs on Peers:** each peer row states its twin pairs as facts ("Twin pairs: N · answers
  differed: M · not adjudicated"), so a peer whose twin answers differed no longer reads clean
  there.

### Changed

- **The plugin reads and hashes its own executable once per process**, at the first record it
  seals, instead of for every record. Each record still carries that measurement, signed with the
  node key and stamped with the record's own time, so records are unchanged. On macOS the kernel's
  code-signing status is still asked for every record, because it can change while the process
  runs. Replacing the plugin's executable on disk while it runs is measured only after a restart,
  which is also when the new binary starts running.
- **A served exchange with no other side reads LOCAL** ("this node only"), not OPEN, and the state
  filter counts it under "This node only".
- **Each choice setting lists its default first,** so mesh-llm 0.78's console, which does not
  receive declared defaults, shows what the plugin actually does for an unset setting.
- **`capsule-emit-evidence-request` is pinned to `=0.0.3`** from crates.io. An answer to an
  evidence request this node sent is now refused when a witness receipt it carries is malformed or
  not bound to its checkpoint, or when an exchange answer's anchor is not the earliest checkpoint
  covering it. This node holds no witness keys for this check, so no receipt in an answer is
  counted as witnessed. 0.0.3 also signs a refusal over a deterministic encoding, so a refusal
  from a 0.1.3 node may not verify on 0.1.4: upgrade both nodes.

### Fixed

- **The console's top navigation stays on the Evidence page.** The page's stylesheet applies only
  to the page's own elements; a global `.hidden` rule had hidden the console's nav.
- **An exchange this node served for pay is not shown as local.** With no payer recorded, its row
  read "Local — no other side"; it now reads "Served for pay — payer not recorded" and counts as
  open. With no payer recorded there is no node to ask for its record, so such a row may stay open
  until the payer sends its own, and its (i) says so.

## 0.1.3

### Changed

- **Nothing reaches a peer on its own by default.** `share_record_at_completion` (push this node's
  record to the counterparty), `share_adjudications` (deliver verdicts) and
  `adjudicate_differing_twins` (ask a referee, which sends the twins' request to a third node) are
  **off by default**; each turns on only on its explicit value. Answering a peer that asks for a
  record (`share_history_segments`) is unchanged.
- **The stop-routing rule asks the host through the plugin protocol** (`PeerBlockRequest`), so the
  host records the block as this plugin's and refuses it unless the operator set
  `allow_peer_blocks = true` for this plugin. The plugin no longer calls the console's
  `/api/peer-blocks` route (as the operator) for this or for choosing a referee; it learns blocks
  from the host's `routing.choice.v1` publications, and seals its own record of a rule block.
- **The twin pair says what happened:** "A client marked these two requests as one pair", not that
  a comparison ran automatically.
- **Renamed to `capsules`** (plugin id, repository `Mesh-LLM/capsules`, release assets
  `capsules-<version>-<target>.tar.gz`, page `/plugins/capsules/evidence`). Settings are
  `CAPSULES_*`; the old `CAPSULE_EMIT_MESH_*` names are read for this release, with a warning. The
  `ADMISSION_POLICY_*` names are no longer read.
- **An upgraded node keeps its data directory in place** under the old name
  (`capsule-emit-mesh`); nothing is moved, so an upgrade never races a writer that is still
  running. A node with both directories refuses to start and says why. Existing logs keep their
  log id. On Linux the plugin refuses a log another process has open.

### Added

- **A list of witnesses.** The console's `witness` setting is a list of `{ endpoint, public_key }`
  rows, the key optional (the environment's `CAPSULES_CHECKPOINT_WITNESS_URLS` stays a comma list,
  with keys in `CAPSULES_CHECKPOINT_WITNESS_KEYS`, a JSON object from URL to key). There is still no default witness, and no
  witness is contacted until one is named. The Evidence page lists each witness by name with what
  it holds.
- **Receipts are checked before they count.** A witness's receipt counts only when it verifies
  offline: the entry recomputed from the checkpoint's signed fields, and the receipt's inclusion
  proof and signature under the witness's key: the one configured, else one fetched once from that
  witness and kept, which the page labels "pinned on first contact, not configured". An
  unchecked or failing receipt is shown, with the reason, and never counted. A witness that does
  not hold the latest checkpoint (or whose receipt for it does not check) says why: timed out,
  refused, an HTTP error, or a different key.
- **The Evidence page can be a primary tab** (mesh-llm 0.78 and later). The page asks for primary
  placement; the operator turns it on in the console's plugin settings ("Primary tab"), and with it
  off the page stays a navigation item. The page draws its own header, so the host's header is
  turned off for it.
- **Under a chat answer and in the Logs request inspector** (mesh-llm 0.78 and later): whether
  this node sealed that exchange, with a link to its record on the Evidence page. The lookup is
  local (`GET /lookup?exchange_id=` or `?client_nonce=`); nothing is shown when it fails or finds
  no record. It works on the node that asked a peer for the answer. For an exchange this node
  served itself, mesh-llm 0.78 does not give the plugin the ids those views hold, so nothing is
  shown there. On mesh-llm 0.77 the plugin installs and runs as before, without these.

### Fixed

- **The log of requests made of this node never stops the plugin starting.** It is written only to
  a directory that exists when the plugin starts (`CAPSULES_RECEIVED_LOG_DIR`, else
  `<data dir>/received-log`) and that this process holds a lock on; never the ledger directory. A
  directory another node holds, or one that cannot be locked, turns that log off for the run, with
  a warning.
- **A witness is dialled at the URL given.** With capsule-emit 0.0.4, one public witness URL
  (`https://witness.agentactioncapsule.org`) was sent to a different host
  (`anchor.agentactioncapsule.org`). capsule-emit 0.0.6, now required, dials every witness exactly as configured and
  follows no redirect, and the plugin's own witness reads do the same.
- **Settings saved in the console reach the plugin.** The plugin reads its `[plugin.settings]`
  from mesh-llm's config file (`MESH_LLM_CONFIG`, or `~/.mesh-llm/config.toml`); the environment
  still wins. The console's `witness` is the checkpoint witness, and the witness client uses it.
- **One plugin process per data directory.** A second process on the same directory refuses to
  start instead of interleaving appends and breaking the chain.

## 0.1.2

### Fixed

- **The plugin serves no models unless asked.** 0.1.1 registered an OpenAI-compatible inference
  provider on every node and, with `CAPSULE_EMIT_MESH_BLOCKED_MODELS` unset or empty, advertised
  `blocked-test-model` through it. That model always answers 403, so a client that takes the first
  model `/v1/models` lists, or "Mesh automatic" routing, could pick it. From 0.1.2 the admission
  endpoint is opt-in: only when `CAPSULE_EMIT_MESH_BLOCKED_MODELS` names models does the plugin
  register the provider and declare `admission_policy.v1`. Unset, empty, `none` or `off`: no
  provider, no admission capability, no models. The plugin seals records and serves the Evidence
  page.

## 0.1.1

### Added

- **Settlement-record legs for paid exchanges** (draft-mih-agent-settlement-records-00). For each
  invoice of a paid exchange, both sides now seal the draft's legs beside the existing payment
  lifecycle trail. The payer seals the terms leg (invoice amount, `ln.payment_hash`) and pushes it
  to the serving peer, then seals `payer_observed` (the amount, plus `routing_fee` when the host
  passes the wallet's fee) and a delivered leg with the response digest. The provider seals
  `payee_observed` (`received`, `receive_fee`), citing the payer's terms leg.
  - **Host requirement:** the provider's leg needs a mesh-llm host whose settlement events carry
    the wallet's credited amount and fee (Mesh-LLM/mesh-llm#2169). On a host without it, the
    provider seals no payee leg; the payer's legs and pushed terms work either way.
  - `routing_fee` and `receive_fee` are new on ledger records. Peers may read them back under the
    default share policy, like the amounts the trail already carried.

### Fixed

- **A node-unique default log id.** Every node's checkpoints used the same log id, so a witness
  accepted the first node and refused the rest as a fork. The default is now
  `capsule-emit-mesh/<key id>`, chosen at first start and kept in `<data dir>/log_id`;
  `CAPSULE_EMIT_MESH_LOG_ID` overrides it. A log that already holds checkpoints keeps its id, and
  starting a new log moves the node to its own id (see INSTALL.md, "The log's id").
- **Finding a served half by its digests.** When the host forwarded no nonce, the serving node's
  half couldn't be found by the requester's nonce, so the exchange showed as open. The responder
  now also indexes each record by its exchange's two effect digests, and the page asks by those
  after a signed "no such record". Both nodes need 0.1.1 for this.
- **The witness indicator.** The Evidence page could say "witness off" on a node whose checkpoints
  carried witness receipts. It now reads how many checkpoints a witness holds and whether a
  witness is configured, and says "off" only when no witness is set.

## 0.1.0

- First release.
