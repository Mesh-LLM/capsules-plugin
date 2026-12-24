<!-- SPDX-License-Identifier: Apache-2.0 -->
# Evidence guarantees: what a record shows and what it does not

This states what each guarantee of the plugin's evidence shows and does not
show, on `main`. No check here shows that an answer is correct, and none
detects every way a node can cheat. A released plugin or host can lack parts of
it; see [Host and plugin versions](#host-and-plugin-versions).

What the MeshLLM host itself can show, the events these records are built from
and how receipts are audited, is in
[inference evidence](https://github.com/Mesh-LLM/mesh-llm/blob/main/mesh/docs/plugins/inference-evidence.md).
Which exchanges get a record at all is in [EVIDENCE-COVERAGE.md](EVIDENCE-COVERAGE.md).

## Signature

**Shows:** the holder of a key signed this exact record. A pushed record is kept
only if its key is one this node accepts and its signature verifies.

**Does not show:** who holds the key, or that what the record says is true. A
node's key is a file on its disk. Keys are accepted from the host's peer
announcements or the operator's own list.

## Append-only history and checkpoints

**Shows:** that a copy is the whole file, or an exact range of it, at one signed
checkpoint ([LEDGER-CHECKPOINTS.md](LEDGER-CHECKPOINTS.md)). A receiver refuses a
checkpoint that contradicts one it already holds.

**Does not show:** that the history is the only one or the latest, since an
older reply still checks a shorter copy. It says nothing about an exchange that
was never appended. An owner can archive a history and start a new one.

## Sequence numbers

A record carries a per-pair sequence number. A number is taken only when the
record is written, so two cases differ:

- **A sealed record is deleted.** A counterparty holding records 3 and 5 of a
  pair, with 4 gone, sees a gap, if it holds the records around it.
- **An exchange is never sealed.** The provider takes no number for it: its
  records run 1, 2, 3 with no gap. Only the other side's own record of that
  exchange shows that it happened.

The plugin does not check for gaps itself. A lost last record leaves no gap.
Records without an authenticated counterparty share one `unknown` sequence, and
failed exchanges use numbers but are not pushed, so a counterparty can see holes
for harmless reasons.

Some exchanges are not sealed, among them: a host-served success with no model
identity in the host's event; failures past
20 per peer per hour, which are summarised in one record; and a record whose
sealing failed. [EVIDENCE-COVERAGE.md](EVIDENCE-COVERAGE.md) lists the paths.

## Agreement between the two sides

**Confirmed** shows that two accepted keys signed matching request and response
digests for one exchange, from the node that served it or asked for it, with no
conflict between the model weights or ids the records name. A missing digest
never confirms and is never read as disagreement. Weights are compared only when
both records name them, and the page says when they were not.

**It does not show** that the answer is right, that the named model ran, or that
the two keys belong to independent parties.

A *service evidence agreement* is something else: a signed record that opens a
bounded paid session. Its spend terms are the requester's own assertion and
authorize nothing.

## Signed refusal, recorded absence, missing evidence

| State | What happened | Who signed it |
|---|---|---|
| `signed_refusal` | the peer declined and gave a reason | the peer |
| `one_sided` | the peer answered that it has no such record (`no_such_subject`); that is its claim, not proof that it never had the exchange | the peer |
| `recorded_absence` | nothing arrived before the asker's window closed | the asker only |
| `unverifiable` | something arrived and failed its checks | nobody whose signature can be used |
| `not_joinable`, `not_asked` | no question was put | |

If nobody asks, silence leaves no record at all.

## Model and runtime claims

The model, quantization, hardware and token counts in a record are what the host
reported, signed by this node. The plugin does not check them.
`weights_digest` is the host's hash of a file; revision and quantization are
self-reported; a plugin backend's model is the provider's statement. The runtime
measurement covers the **capsules plugin binary**, not the program that served
the model, and `os_measured` (macOS) is not rooted in hardware.

## Hardware attestation

Intel TDX only; on other hosts the slot is recorded empty. A bound quote ties the
request and response digests, the client nonce and the signing key to TDX
hardware, checked when the record is shown. It does **not** bind the model or its
weights. Revocation, TCB status, collateral recency and the MRTD and RTMR
reference values are not checked, so it does not show which code ran.

## Execution correctness

Nothing here verifies that a model computed an answer correctly, or which model
did. The nearest checks compare: the host's receipt audit, and the twin referee.

## Payment states

The three states are separate, and each value names its source
(`payer_asserted`, `provider_asserted` or `wallet_reported`).

| State | What the records hold | What they do not show |
|---|---|---|
| authorized | no such state; `terms_accepted` records that terms were accepted | that funds were authorized or held |
| delivered | the payer's `delivered` leg with the response digest, sealed once the bill is accounted; the provider's leg is not sealed. The host's provider-side `delivered` phase is a token watermark | that the payer received a correct or complete answer |
| settled | what that side's own wallet reported | what the other side's wallet saw |

No record means nothing was observed, never that nothing was paid. A check of
both books fails when they contradict each other and is `INCONCLUSIVE` when a
payment is in one book only or lacks its hash.

## Receipt audit

The host draws and runs the audit; the plugin records its verdict (`passed`,
`failed`, `not_drawn`, `not_audited` or `unverified`) and does not repeat it
([RECEIPT-AUDIT.md](RECEIPT-AUDIT.md)). `not_audited` and `unverified` are
inconclusive: neither says anything good or bad about the peer. A status the
plugin does not know, or no verdict within 12 minutes, is recorded as
`unverified`. Sharing an audit result about yourself is implemented on the
receiving side; **sending it is proposed**.

## Twin referee

Off by default, and only for two requests a client marked as a pair.

- `corroborated`: both twins gave the same words. No referee is asked, so two
  identical wrong answers corroborate.
- `contradicted`: at the first word where they differ, the referee's token
  matched one twin and not the other, by at least the margin (4.41 nats by
  default). It is one comparison, not proof of cheating or of a swapped model.
- `inconclusive`: among others, the referee matched both or neither, the margin
  was too small or unavailable, or the referee's text departed earlier. It names
  no one.
- Not adjudicated, with a reason: among others, no eligible referee or an
  unreachable one, or twins that cannot be compared. It counts against neither.

That the twins and the referee ran the same weights rests on each record's own
claim, and the referee does not check that its prompt is the twins' prompt.

**Statistical audits** with calibrated thresholds and published false alarms are
a draft in MeshLLM
([inference audit conformance](https://github.com/Mesh-LLM/mesh-llm/blob/main/mesh/docs/specs/inference-audit-conformance.md)),
not implemented here.

## Witness

None is contacted unless the operator names one. A checked receipt shows that a
witness held that checkpoint, so a later rewrite can be detected by someone who
compares. It does not show that the records are true or complete.

## Adjudication

A verdict is one referee's signed ruling on one pair. A node counts a received
verdict only if it asked that referee about that pair. A node can leave a
delivered verdict out of its history, which the count does not show; a referee
can ask for it and receive a signed `no_such_subject`. There is no dispute or
appeal process. A verdict's local effects are the referee bar and, where the
operator turns it on, stopping routing to a peer.

## What the console shows

| On the page | What it means | What it does not mean |
|---|---|---|
| Confirmed | the two records agree as described above | a correct answer |
| "N/M unchanged" | how many of this node's records are inside its own latest checkpoint | that each was checked again just now |
| "caught · checked" | twin rulings; an `inconclusive` one counts as checked | that the checked answers were right |
| Held by an outside witness | a checkpoint receipt from a named witness | that the witness compared histories |

## Host and plugin versions

| Pair | What supports it |
|---|---|
| `min_host_version = "0.78.0"` in [plugin.toml](../plugin.toml) | a declared minimum, not a test. No maximum is declared |
| plugin `main` with mesh-llm 0.81.0 | the CI two-node run's pinned release ([scripts/e2e-inputs.env](../scripts/e2e-inputs.env)); what passed is listed in [EVIDENCE-COVERAGE.md](EVIDENCE-COVERAGE.md) |
| plugin `main` with mesh-llm `main` | a CI job that builds the host from `main`; not a release |

**No released plugin and host pair has its own published qualification run.**
Feature limits:

- signed evidence requests need mesh-llm 0.79.0 or later;
- request headers that match records across nodes need 0.81.0;
- records for plugin-served backends, records of virtual-model exchanges, the
  reason a receipt audit did not run and the fetch of failed-audit evidence are
  on mesh-llm `main`, not in 0.81.0.

## Open work

This document does not complete the evidence roadmap:
[mesh-llm#1233](https://github.com/Mesh-LLM/mesh-llm/issues/1233) (proof of
inference), [mesh-llm#1332](https://github.com/Mesh-LLM/mesh-llm/issues/1332)
(qualifying this plugin),
[#620](https://github.com/Mesh-LLM/capsules-plugin/issues/620) (split-stage
records, proposed) and
[#621](https://github.com/Mesh-LLM/capsules-plugin/issues/621) (paid exchanges,
not yet proven).
