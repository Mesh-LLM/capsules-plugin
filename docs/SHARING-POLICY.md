<!-- SPDX-License-Identifier: Apache-2.0 -->
# Sharing policy

Every sharing decision the plugin makes is one of nine switches, and every
default keys on **relationship** (whether this node has exchanged with the
other node), never on proximity, latency, or any computed standing. Nothing
here is a score, and nothing here ranks anyone.

```
share_record_at_completion:  counterparty | off                    # default: counterparty
share_history_segments:      counterparties | off                  # default: counterparties
share_standard_history:      on | off                              # default: off
share_exchange_corroboration: on | off                             # default: on
share_settlement_count:      on | off                              # default: on
advertise_evidence_requests: on | off                              # default: off
share_adjudications:         deliver_to_subjects | off             # default: deliver_to_subjects
share_settlement_receipts:   on | off                              # default: off
witness:                     off | [{endpoint, public_key?}, ...]  # default: off (no witness)
```

With these defaults a node sends a peer two things on its own: its sealed
record of a completed exchange, only to the other side of that exchange
(`share_record_at_completion`); and, once a referee has judged a pair, the
verdict to the nodes it judges (`share_adjudications`). It advertises nothing unless `advertise_evidence_requests` is turned on.
Set each to `off` to send nothing. It answers anyone who asks for its
checkpoint list (or a range of it), `history_card/1` or `history_card/2`
(below), and nothing else to an unsigned request. A node that proves who it is
by signing its request is also answered whether this node holds a half of one
exchange (`share_exchange_corroboration`), is given the signed count of this
node's Lightning settlements when it asks (`share_settlement_count`), and
otherwise only as a
counterparty: for one of its records (`share_history_segments`) or for the
rest of its Standard History (`share_standard_history`, which `on` opens to any
proven node). The referee (`adjudicate_differing_twins`) is off by default
too.

`share_history_segments` also accepts `peers`, which until this version gave
records to any node a signature proves. No disclosure pack may state that, so
it is now narrowed: `peers` is read as `counterparties`, a log line says so,
and `doctor` says the setting was narrowed
([#532](https://github.com/Mesh-LLM/capsules-plugin/issues/532)). A proven
node that is not a counterparty gets summaries and digests (Service History,
exchange corroboration) when those switches allow it, never record bodies.

`share_history_segments` also accepts `prospective`, its default before 0.1.5.
It is deprecated: it always served exactly whom `counterparties` serves, so it
is now read as `counterparties`, and a log line says so. Set `counterparties`
instead. `prospective` stops being read in 0.2.0, where an unknown value means
`off`, so a node still set to `prospective` then shares no history segments,
even with counterparties.

`share_settlement_receipts` is not a message to a peer: it decides whether the
settlement report the owner builds carries each deal's receipt (the deal
records' contents, the seller's billed token counts for that exchange and the
amount the payer was billed, in msat, with the exchange's host id and the peer
the payer's node routed to and its routing attempt number, which is the payer's
own routing statement, not a verified seller) to whoever gets that page. `on` means every deal's receipt
on the page, for every counterparty on it; it is never on while
`share_record_at_completion` is `off`. It is not a member of the signed
disclosure policy, and the owner's own copy of a receipt on the local
`deal-receipt-bundle` route is not gated by it.

The plugin declares the nine switches in its `config_schema`
(`crates/evidence-plugin/src/share_policy.rs`), so the console shows them under
Configuration › Plugins › Capsules. mesh-llm keeps what you save there in
its config file and does not pass it to the plugin, so the plugin reads it
there, found the way mesh-llm finds it (the file mesh-llm was started with by `--config`, read from its command line on Linux, else the file a non-empty `MESH_LLM_CONFIG` names, else `~/.mesh-llm/config.toml`). The
same settings can be set in the plugin's environment, which wins over the
console: `CAPSULES_SHARE_RECORD_AT_COMPLETION`,
`CAPSULES_SHARE_HISTORY_SEGMENTS`, `CAPSULES_SHARE_STANDARD_HISTORY`,
`CAPSULES_SHARE_EXCHANGE_CORROBORATION`,
`CAPSULES_ADVERTISE_EVIDENCE_REQUESTS`, `CAPSULES_SHARE_ADJUDICATIONS`,
`CAPSULES_SHARE_SETTLEMENT_RECEIPTS` and
`CAPSULES_CHECKPOINT_WITNESS_URLS` (a comma list of witness URLs, or `off`) with
`CAPSULES_CHECKPOINT_WITNESS_KEYS` (a JSON object from witness URL to its key
in hex). An unset value means the default; an unknown value means `off` for the
switches that reach a peer.

## The record at completion (`share_record_at_completion`)

On by default (`counterparty`; this reverses the 0.1.3 default, which was off).
Every node sends its record to the counterparty and accepts the counterparty's
push; set `off` to do neither. When it is on and an exchange ends, each side
sends its own **sealed record** to the other side over the plugin's
`record-push/1` mesh stream: the provider's record to
the requester, and the requester's to the provider. With the checkpoint
cadence on (the default), the record goes out as a **bundle**: the record, a
signed checkpoint of the sender's log, and the record's inclusion proof under
it.

The record contains nothing the other side can't already compute (they hold
the bytes, so both digests are theirs to derive). What it adds is the time it
was sealed, the signature, and, in a bundle, the size and root of the sender's
log and the record's position in it. No other record's content leaves: the
proof is hashes only. With both records exchanged, each side holds the other's
signed statement about the same exchange.

**What it reveals:** the record goes only to the other side of that exchange,
never to any other peer. The public checkpoint list (see Standard History)
shows when exchanges ended, as the next paragraph says.

**Symmetric:** a node with this switch `off` neither sends its
record nor accepts the other side's push.

**It shows when exchanges end:** with the checkpoint cadence on (the
default), each push cuts a checkpoint (at most one per 100 ms), and any node
can read the checkpoint list (see Standard History), so the checkpoint times
show when this node's exchanges ended.

**Pushes only:** a record this node asks the other side for ("Ask them for
their record" on the Evidence page) is checked the same way and held either
way, because its operator asked for it. Its provenance says `via: "ask"`.

**In this build:** the plugin sends its record when an exchange ends and
mesh-llm has told it who the other side is. A pushed record is received and
checked in-process (the sender's announced key, the signature, the claims, and
a bundle's proof and checkpoint) and held only if every check passes; anything
else gets a signed refusal. The key that signed the record must be known:
announced by some peer's host, listed in `CAPSULES_PEER_KEYS` (a stopgap, see
INSTALL.md), or bound to such a key by a controller declaration the sender
carries (a `controller-binding/0` record both keys signed). The key is the
sender's identity, not the peer id the push arrives under: a known key is
accepted under any id, and a known id with an unknown key is refused. A
refusal for an unknown key names that key under this node's signature. A
key that a carried declaration binds to this node's own key is refused,
however else it is known.
The citing record this node seals for a held record names the sender's key
and how it was accepted (`accepted_via`: `host_announced`,
`operator_stopgap` or `controller_declaration`). That is provenance only:
nothing decides on it.

A sender that holds a binding of its key to its operator's Nostr key (loop
step 12) carries it whole in the bundles it pushes to the exchange's
counterparty, and nowhere else. The receiver checks that it applies and
binds the half's key, and its citing record then names the binding by its
digest (`controller_binding_digest`) however the key was accepted. When the
receiver holds its own binding, the record also says whether both bindings
name the same operator key (`same_controller_as_receiver`); a bound
`p256` key (66 hex characters) is never the same key as a 64-character one, so
such a pair reads "not the same", never "could not be compared". The
record never names the operator's Nostr key or a P-256 key: a declaration
anchored on either records no `controller_anchor_key_id`.

## Reading records back (`share_history_segments`)

A peer can ask this node for one of its records by id, over the plugin's
`ledger-fetch/1` mesh stream. The switch decides who gets an answer:

| value | counterparty (a node this record names as the other side) | any other proven node |
| --- | :---: | :---: |
| `off` | | |
| `counterparties` (default; `peers` is read as this) | ✓ | |

A local block and an owner-maintenance record are never served. A receipt
audit record that says what this node did to a peer after a failed audit is
sent only to that peer. A declined
request is answered `not_authorized`. The counterparty is the node the
request's signature proves it came from, checked as for an evidence request
(below) before anything is looked up: the id a request states is never
trusted. Under every setting an unsigned request, one whose signature fails,
or one signed under a key no host announced, is refused before the record is
looked up.

A record of an exchange this node served for a peer names that peer as the
other side (mesh-llm reports it from the mesh connection, never from the
request). That is what makes the peer its counterparty.

**Evidence requests** (`evidence-request/1`, draft-mih-agent-evidence-request-00)
are answered in-process by `evidence_answer.rs`, with the protocol from the
`evidence-request` crate. A request in deterministic CBOR is answered in CBOR
and one in JSON in JSON; a CBOR reply does not carry the `witness_receipts`
that ride beside a JSON one. The same rule applies to every record
an answer would carry, for every subject that carries record bodies (`record`,
`correlation`, `exchange`). A `correlation` subject is an exact key (a
client nonce, an exchange id, or `exchange-digests:<request>:<response>`),
never a prefix or a pattern. An answer is served whole or refused
`not_authorized` whole, never filtered per asker, because an artifact is the
same for every requester.

A `record` subject with the `evidence_bundle/1` derivation names one of this
node's exchange halves and asks for it as an Evidence Bundle: every record from
the half to the checkpoint it is served under, each as sealed with its payload
withheld, under a range proof. That is the earliest checkpoint covering the
half that the request's coverage allows. Withholding the payload does not
withhold the content: a record of this node carries its content in its
header, so the answer shows each record of the interval as fully as fetching
that record would, and the gate below lets out only records the asker could
already fetch whole. The rule above applies to every
record in that interval: one record the asker may not have refuses the whole
answer `not_authorized`, and so does a record that never leaves this node
(an ask, a routing choice, owner maintenance, a deal's report), whatever the
switch says. Padding names no one and is not held against the asker, but
this plugin does not yet put padding in an Evidence Bundle
(`non_record_leaves`, Bundle -02,
[agent-action-capsule#339](https://github.com/action-state-group/agent-action-capsule/issues/339))
until the verifiers can check it, so an interval with padding in it is
declined as a limit of this node's own.
This derivation is not in the commitment's `answers.derivations`, which lists
only what every counterparty gets under every setting.

`range` and `full_history` with no derivation reach records no single
requester is party to. They are refused `not_authorized` under every setting
and to every asker, a counterparty that every record in the range names
included. The refusal comes before anything is looked up, so it is the same
whether or not the range exists. Only a derivation prepared for one recipient
could grant them, and this node has none.

**Who asks is proven, not stated.** The asking node signs its request with
the key its host announces for it (mesh-llm `plugin_keys.v1`), in a
`requester_auth` member: `{"key_id", "sig"}`, where `sig` is Ed25519 over
`evidence-request/1/requester-auth`, a zero byte, and the canonical JSON (RFC
8785, as the `evidence-request` crate encodes it) of the rest of
the request. A signed request also carries an `audience` (the mesh id of the
node it is sent to), a `nonce` and a `deadline`.

Each kind of request signs under its own tag, so a request signed as one never
verifies as another: `ledger-fetch/1/requester-auth` for a record fetched by
id, `referee-adjudicate/1/requester-auth` for a referee's `adjudicate` request
(it travels on the evidence stream, and has no channel name of its own), and
`evidence-request/1/requester-auth` for every other evidence request. The
answering node picks the tag from where the request came in, never from a tag
the request names.

An `adjudicate` request that carries non-integer numbers (`logprobs`,
`timings`) has no such canonical form, so it is signed in
`requester_auth_floats` instead, under a second tag of the same channel,
`referee-adjudicate/1/requester-auth-floats`: one tag per channel and signing
form. The signature is over that tag, a zero byte, and the canonical JSON of
the rest of the request with every non-integer number written as the string
`f` followed by its text, and every string value as `s` followed by the
string. A number is non-integer when it has a decimal point or an exponent
(`1.0` is one); its text keeps the digits sent, with an exponent written `e+N`
or `e-N` (`2E0` is `2e+0`). A request carrying both members is refused, as is
`requester_auth_floats` on a request that has no non-integer number. A referee
that predates this member does not read it and answers the request as unsigned.
A float request that this signature would take past the 1 MiB request cap is
sent unsigned.

Before it looks anything up, the answering node checks, in order:

- the deadline is no more than 5 minutes ahead;
- the signature verifies;
- the `audience` is this node, so a request one node received cannot be
  forwarded to another;
- the nonce has not been used before its deadline. For a key bound to a node
  (below) this is strict: a replay is refused, and so is a request once that
  key holds 4,096 live nonces. Keys bound to no node share one pool of 16,384
  nonces, held until their deadlines, and the check there is best-effort: a
  replay found in the pool is refused, but while the pool is full of live
  nonces a new one is not held, and the request goes on unchecked (it can then
  only be answered as an unsigned request would be, below);
- the key is bound to a node: a host announced it for that node, or, when no
  host announced it, an entry in `CAPSULES_PEER_KEYS` gives it under that
  name (the stopgap), or the request carries a controller declaration
  (`controller_binding`, covered by the signature) binding it to a key bound
  one of those ways. An entry that disagrees with the host's vetoes both. A
  key that a carried declaration binds to this node's own key is bound to
  no node. If the key is bound to several nodes, the request's
  `requester_id` must be one of them. If to only one, the request's
  `requester_id`, when given, must be that node. The nonces of keys a
  declaration binds count against the 4,096 of the key it binds them to.

The asker is every node the key is bound to: the key, not the peer id it
asks under, is its identity. Under `counterparties`:

- a record goes only to the node it names, when that is one of the asker's
  nodes;
- an unsigned request is refused `not_authorized`;
- a proven node that no record names is refused `not_authorized` before the
  subject is resolved, the same refusal for any subject, so which refusal it
  gets tells it nothing about the log's size.

An unsigned request gets no record under any setting, and
neither does a valid signature under a key bound to no node: it proves no
node. That signature is the one failure answered as an unsigned request would
be, and only where an unsigned request is answered (the checkpoint list or a range of it,
`history_card/1`, `history_card/2`, and Standard History when it is shared). Every other failed
check is refused.

Each request's digest is recorded in the "asked of you" log, with the key and
node it was proven to come from (or `unbound`), the audience it named, and
`replay`: `checked`, or `unchecked` when a key no host announced found the
pool full.

The checkpoint list (or a range of it), the `history_card/1` and `history_card/2`
derivations and the `service_history/3` derivation carry no record bodies: `share_history_segments` does not govern
them. The checkpoint list (or a range of it), `history_card/1` and `history_card/2` go to anyone, and
`share_standard_history` governs the rest (below). The cases and their
expected answers are in the plugin's evidence-request parity run
(`crates/evidence-plugin/src/evidence_request_parity.rs`).

## Standard History (`share_standard_history`)

Off by default. Standard History is what an evidence request can get that
carries no record bodies: the checkpoint list (or a range of it), `history_card/1`,
`history_card/2` and `service_history/3` (and any other derivation but `exchange_corroboration/1`,
below).

**The checkpoint list (or a range of it), `history_card/1` and `history_card/2` go to anyone who asks**, whatever
this switch and `share_history_segments` say: an unsigned request, any node's,
or one signed under a key no host announced (a signature that fails is still
refused). They carry only this node's signed checkpoints and the consistency
proofs between them, the same for every node, so a community reporter or
`doctor --probe` can read and check them without having exchanged with this
node. They show how much this node has recorded and when it cut each
checkpoint, and no record or counterparty. With `share_record_at_completion`
on and the checkpoint cadence on (the default), each push cuts a checkpoint
(at most one per 100 ms), so a checkpoint's time can be the time one exchange
ended.

The rest (the Service History `service_history/3`
([SERVICE-HISTORY.md](SERVICE-HISTORY.md)), `/4`, `verdict_held/1` and any
other derivation) shows what this node serves, so it needs a signed request
from a node that proves who it is. An unsigned request is refused
`policy_declined`. With this switch off it goes only to a counterparty: a node
that some record of this node names as the other side of an exchange; any
other node is refused `policy_declined`. This node no longer answers
`served_summary/1` (Mesh-LLM/capsules-plugin#106): a counterparty, and with
this switch on any proven node, is refused it `derivation_unsupported`, as any
derivation this node does not serve.

The refusal carries nothing about who asked. It is decided before the subject
is resolved, so it is the same whether or not what was asked for exists, and
it is signed over the request's digest, the reason and the time alone. Two
nodes sending the same request in the same second get the same bytes back;
two refusals differ only in the digest of the request each refuses (which
covers every member each carries), the time, and the signature over them.

With it on (`on`), every node that proves who it is is answered; an unsigned
request is still refused. It never releases a record: record bodies stay under
`share_history_segments`.

**A counterparty is the node a signed request proves it is**, as above.
These all get the same `policy_declined`, so trying ids teaches a node
nothing about who this one has exchanged with:

- an unsigned request, whatever id it states;
- a request stating another node's id;
- a proven node no record names.

## Exchange corroboration (`share_exchange_corroboration`)

On by default (since #163). Another node can ask whether this node holds a half of one
exchange, naming the exchange by the SHA-256 of its client nonce
(`exchange_corroboration/1`). The answer carries each matching half's id,
role and two digests, never the record or who was on the other side, and it
is the same for every node it is given to.

- **Off:** only a node that every matching half names as the other side of
  its exchange is answered. A node that no record names gets a signed
  `policy_declined`; a node that other records name, but not these halves,
  gets `not_authorized`. Sharing Standard History does not change this.
- **On:** any node that signs its request and proves who it is is answered.

Either way, an unsigned request is refused, with no exception for knowing the
client nonce, and a half that never leaves this node is never answered.

A node that checks an earlier exchange between two others (the
`historical_reference` operation) asks each side for its half. If the node
has exchanged with neither of them, both sides must have this switch on;
otherwise both refuse it.

## Advertising evidence requests (`advertise_evidence_requests`)

Off by default: this node does not tell other nodes that it answers evidence
requests. It still answers a node that asks, under the switches above. This
switch is the only thing that publishes. On, the plugin publishes its signed
commitment to public Nostr relays as one addressable event (kind 34700, the
placeholder of agent-action-capsule's evidence-commitment-carriers spec), to
the relays the commitment's `ask.nostr` member lists: mesh-llm's discovery
relays unless `CAPSULES_NOSTR_RELAYS` names others (a lab that runs its own
relay names the `wss://` URL the commitment carries, and points this node at
the relay with `CAPSULES_NOSTR_RELAY_MAP`, a JSON object from that URL to a
`ws://` or `wss://` address; the commitment keeps the URL). The commitment is the
same one a peer gets over `commitment/1`: how to ask, what is answered, the
policy digest, the latest checkpoint and the stapled history card. It
holds no counts of its own, but the checkpoint and the card are signed
artifacts that show the size of your log, so publishing it makes your log's
size, and how it grows, public. The event is signed by a mailbox key the plugin makes for this
(`nostr-mailbox.key` in the data directory), which signs nothing else. Off,
nothing is published and no key is made. Giving the commitment to a peer that
asks for it, and the operator publishing it themselves, are not this switch;
the signed policy states its value (below). `doctor` shows the last result
per relay.

**The mailbox is read.** With the switch on, the plugin also reads the
mailbox the commitment names: every few seconds it asks each listed relay for
the requests addressed to the mailbox key (kind 4700) and answers each one
once, with the same signed artifact or signed refusal that it gives a
stranger asking over the mesh (never as a counterparty, however the request is
signed, since the answer is public); the answer goes
back as a reply event (kind 4701) on the relay the request came from. A
request that does not verify, or that this node cannot sign an answer for,
gets no reply. The events are not encrypted: whoever reads the relay sees the
request and the answer, so list only relays that authenticate their readers.
Over the mailbox every asker is a stranger, and a requester signature inside
the request proves nothing: only the checkpoint list and the History card are
answered, whatever the switches above say. With the switch off nothing is
read. `doctor` shows, per relay, whether the
mailbox could be read.

A request this node sends over a mailbox is published on the relay for
everyone to read, so the `nostr_evidence_request` tool sends only what a
stranger may ask (`checkpoints`, `checkpoint_range`, `history_card/1`, `history_card/2`) unless its caller says, with
`publish_subject: true`, that the subject is public, and never a request that
carries a requester's identity.

**A lost or rotated mailbox key.** The key lives only in `nostr-mailbox.key`.
If that file is lost or replaced, the plugin makes a new key at the next
publish (a damaged file is an error, never silently replaced). `doctor` then
reports the finding `nostr_announce` as `mismatch`, naming the old and the new
public key, until a publish under the new key is accepted by some relay (the
old key is remembered in `nostr-mailbox.published`). The commitment names the
new key in `ask.nostr.mailbox_key`, so its digest changes and it is published
to every relay again under the new key. Events the old key signed are not
replaced (an addressable event is per key); they stay until the relay drops
them and are older commitments, which a verifier discards for the newest
`issued_at` per node (carriers spec V4). To rotate on purpose, delete
`nostr-mailbox.key`.

## Verdicts (`share_adjudications`)

On by default (`deliver_to_subjects`, since #163; a delivered verdict cannot be recalled). When it is on and a referee's verdict
about an exchange exists, it is delivered to every node it concerns, and each
seals its own record citing it. A node holds a
delivered verdict only when the referee it names signed it with its announced
key and the verdict concerns that node (it asked for it, or it judges one of
that node's own records). With `share_adjudications: off` the node that asked
still holds the verdict, and delivers it to no one. How a referee is chosen:
[TWIN-REFEREE-SELECTION.md](TWIN-REFEREE-SELECTION.md).

**Asking a referee sends a prompt to a third node.** With
`adjudicate_differing_twins` on (off by default), when two twins of a pair a
client marked (`x-mesh-twin-bracket`) answered differently, this node sends the
twins' own request, including the prompt's `messages`, to one eligible peer
(`x-mesh-target`), which answers it with its own inference; that answer and
both twins' halves then go to it to adjudicate. It needs the exchange text
kept on this node, a separate setting (`CAPSULES_KEEP_EXCHANGE_TEXT`, off)
that keeping text locally does not imply the other way round: keeping text
never sends it to a peer. The operator's "Ask again" is the same switch.

## Witness

`witness` is a list of witnesses. Unset (or an empty list) is the default, and the default
is off: the plugin contacts no witness until you name one. The Witnesses field greys Action
State's witness, `https://witness.agentactioncapsule.org`, as a suggestion; its key ships with the
plugin, so once you name it its receipts check offline from the first checkpoint. It is run by
Action State, so it is not independent of us, and it sees checkpoint hashes, sizes and times
(never content). `witness = "off"` (or `CAPSULES_CHECKPOINT_WITNESS_URLS=off`) says so
explicitly. A node that stays on the flat ledger (upgraded from 0.1.8 or earlier with an owner
maintenance record, or a start whose import from the flat layout ran out of time and finishes on
a later start) delivers to the witnesses you name inside the checkpoint lock, so an unreachable
witness can delay it. Each is an
`endpoint` (the witness's URL) and, if you have it, its `public_key` (its
Ed25519 key in hex, as its operator publishes it): the same endpoint-and-key
pair capsule-cli takes.

Each checkpoint is offered to every witness on the list. A witness that
accepts it returns a receipt, and the Evidence page lists every witness by
name with what it holds: the latest checkpoint, an earlier one, or none yet.

A receipt counts only once the plugin has **checked** it, offline. It
recomputes the checkpoint's digest from the checkpoint's own signed fields,
confirms the receipt is for exactly that entry, and verifies the receipt's
inclusion proof and signature under the witness's key: the key you gave, or,
when you gave none, a key fetched from that witness the first time it is
needed and kept (`<ledger>/witness-keys.json`). A different key later from the
same URL is not taken. The page says which: "key configured", or "key pinned
on first contact, not configured". A key you configure is the stronger choice:
you got it from the witness's operator, not from the witness's own answer.
"Witnessed" on the page means at least one checked receipt, from a witness it
names.

A named witness that does not hold the latest checkpoint is asked for its key
again, at most once a minute and only that witness, so its row can say why:
it did not answer in time, refused the connection, answered with an HTTP
error, or presents a different key than the one configured or pinned. A
witness that holds the latest checkpoint is not contacted for this.

Every request to a witness goes to the URL the operator gave, host, port and
path as written; no URL is mapped to another service. No request follows a
redirect. The plugin's own reads of a witness (its key, and what it holds of
this log) read at most 64 KiB; registering a checkpoint, through the
capsule-evidence library's client, reads at most 1 MiB.

A witness holding a checkpoint means one thing: a later rewrite of this log is
detectable by someone other than this node. It does not make the records true.

## The signed policy and the commitment

Seven of the switches above are this node's disclosure policy: all but
`witness` and `share_settlement_receipts`. `share_settlement_count` decides
whether the commitment's derivations list the count and whether the pack below
lists its definition digest in the identified tier (the profile lets a member
list `settlement-disclosure/mesh-v1` there, for `full_history`). The node signs it as a `disclosure-policy/0` document and
publishes it with its **commitment**, an `evidence-commitment/1` document
signed by the same key. The commitment says how the node can be asked and
what it can answer, never what it has done, and it carries no counts. Both
shapes are the ones evidence-network/loop's step 3 checks
(`steps/03-advertise.md` there).

The policy's `policy` member is a `disclosure-pack/0` document
([the profile](https://github.com/action-state-group/evidencebook/blob/main/docs/disclosure-pack-profile-v0.md)):
for each kind of requester, what this node answers. With the defaults, under a
key that does not serve the Service History, and while the full history card and
checkpoint list each fit one answer (below), it is exactly
[`policies/disclosure-default.json`](../policies/disclosure-default.json):

```json
{
  "baseline": "disclosure-baseline@1",
  "judged": [],
  "max_request_bytes": 16384,
  "private": [
    "amounts",
    "counterparty_identities",
    "exact_timestamps",
    "free_text",
    "other_customers",
    "payload_content",
    "reasoning"
  ],
  "profile": "disclosure-pack/0",
  "settings": {
    "advertise_evidence_requests": "off",
    "share_record_at_completion": "counterparty"
  },
  "tiers": {
    "counterparty": {
      "answers": [
        "record",
        "exchange",
        "correlation",
        "deal_half",
        "adjudication",
        "c545ac977a0bb17f297a5fb4857909d3d81aa63ea7127ab149caa00e470feeb8"
      ],
      "budget": {
        "asks": null,
        "per": "P7D",
        "placeholder": true
      }
    },
    "identified": {
      "answers": [
        "c545ac977a0bb17f297a5fb4857909d3d81aa63ea7127ab149caa00e470feeb8",
        "4bb371d34b195831017aff7da15cec952f0dbdb053da323b762fe44a839103db"
      ],
      "budget": {
        "asks": null,
        "per": "P7D",
        "placeholder": true
      }
    },
    "stranger": {
      "answers": [
        "checkpoints",
        "history_card/1",
        "history_card/2",
        "checkpoint_range"
      ],
      "budget": {
        "asks": null,
        "per": "P7D",
        "placeholder": true
      }
    },
    "under_contract": {
      "answers": []
    }
  }
}
```

- `tiers.stranger.answers` is what anyone is answered.
- `tiers.identified.answers` is what a proven node is answered beyond that:
  `exchange_corroboration/1` (by its definition digest) while
  `share_exchange_corroboration` is on, the Service History digests while
  `share_standard_history` is on, and the settlement count
  (`settlement-disclosure/mesh-v1`, `4bb371d3...`) while `share_settlement_count`
  is on, which it is by default. The profile's own default column gives a node
  only `exchange_corroboration/1`; the plugin lists the count from its switch.
- `tiers.counterparty.answers` is what a counterparty is answered beyond that:
  `record`, `exchange` and `correlation` unless `share_history_segments` is
  `off`; `deal_half` (the push of its record at completion) unless
  `share_record_at_completion` is `off`; `adjudication` unless
  `share_adjudications` is `off`; `exchange_corroboration/1`; and the Service
  History digests.
- The Service History digests appear only under a key that serves the Service
  History. Under any other key `share_standard_history` changes nothing in the
  member.
- `budget.asks: null` states no limit. `under_contract` and `judged` are empty:
  this node has neither.
- Terms Pack digests are not listed: the profile has a signer refuse any
  digest but those of `exchange_corroboration/1`, the Service History and the
  settlement count (`settlement-disclosure/mesh-v1`).

`tiers.stranger.answers` and the commitment's `answers.derivations` name
`history_card/1` only while a stranger's full `/1` answer over the node's own
log fits `MAX_ANSWER_BYTES` (1 MiB; between 300 and 340 checkpoints in the plugin's test corpus). Past that size the
node drops `history_card/1` from both and keeps `history_card/2`; a log only
grows, so this happens once and the digest moves once (Mesh-LLM/capsules-plugin#70).
The same holds for the unranged `checkpoints` (ER -03 §8.1.3): its full answer is
a little smaller than the card's, so it crosses later (between 360 and 370
checkpoints in the plugin's test corpus). Past that size the
node drops `checkpoints` from `tiers.stranger.answers`, `answers.derivations` and
`answers.subjects`, and keeps `checkpoint_range` and `history_card/2`; a range of
checkpoints, named as its own subject form, is answered whatever the size of the
whole list. The digest moves once at each of the two crossings, and once at the
upgrade that adds `checkpoint_range` to the default list. It also moves at the
upgrade that writes the member as a disclosure pack. The measurement is
kept in memory, so a request declined for being busy right after a restart may
name the earlier digest until the node measures again.

Each switch is read as the plugin reads it, so an unknown value is `off`. A
test requires the default settings to give this file, so the file and the code
cannot differ. The digest changes when the member says something different.

A version of the policy sealed before this one keeps the earlier shape, one key
per switch, and still governs the pushes of the records sealed under it. A
version sealed from now on repeats `share_record_at_completion` beside the
member's own keys, where an older plugin looks for it, so a downgrade decides
those pushes the same way.

- **The digest.** The commitment's `lcap.policy_digest` is the SHA-256 of the
  signed policy file's bytes (its RFC 8785 form), not of the pinned file. The
  signed file wraps the `policy` member with `profile`, `key_id` and `sig`, so
  two nodes with the same settings have different digests, and one node's
  digest changes only when what its member says, or its key, changes. The plugin computes it
  from the switches it is answering under.
- **Each version is sealed in the node's log.** When the digest differs from
  the one sealed last, the node seals a `disclosure_policy` record holding the
  digest and the `policy` member, before it seals the next exchange record and
  before it decides the next push. The same settings after a restart seal
  nothing, and a node that seals no exchange record has none. The record never
  leaves the node. A push is decided against two policies: the one in force
  now, and the one sealed latest before the record being pushed. Both must
  allow it. So a record sealed while sharing was on is not pushed after sharing
  is turned off, whether the push is deferred or retried, and a record sealed
  while it was off is not pushed after it is turned on. A record sealed before
  the node first sealed a policy has no earlier version to name it, and is decided
  on the current policy alone. No record is written for a push itself.
- **An answer that depends on who asked is sealed as a disclosure.** The sealed
  policy and the signed commitment are the decision for what an answer gives
  to anyone its switch allows: the stranger-safe answers, Standard History
  under `share_standard_history`, and `exchange_corroboration/1` under
  `share_exchange_corroboration`. An answer past that goes only to a principal, a key
  proven on the request (a claimed id counts as a stranger). Before it is
  returned, the node seals a `disclosure` record naming the request digest, the
  derivation, the answer's digest, the key and node asking and the policy
  digest in force. If the record cannot be sealed, the node refuses the
  request (`capacity_exceeded`) and sends no answer. An answer to a stranger
  and a refusal seal nothing, and record bodies are never given to anyone who
  is not a proven principal. The record never leaves the node.
- **What else the commitment says.** The ask goes to `mesh:<node_id>` over
  this plugin's evidence-request channel. The node answers `checkpoints`,
  `checkpoint_range`, `history_card/1`, `history_card/2`, `exchange_corroboration/1` and
  `service_history/3` and `/4`, or `/5` and `/6` under a key minted for `inference-service-history/3` (the last three by their definition digest; the Service History only under a key minted for it, [SERVICE-HISTORY.md](SERVICE-HISTORY.md)), each to a counterparty under
  every setting while their full answers fit; the policy says who else gets them.
  `checkpoints` and `history_card/1` leave `answers.derivations` (and, for `checkpoints`,
  `answers.subjects`) at their own crossings, as above, and past it the size refusal applies to
  everyone. It answers the subjects `checkpoints` (until
  its full answer outgrows one answer, above), `checkpoint_range` and
  `full_history` (`full_history` only through a derivation), plus `record`,
  `exchange` and `correlation` unless `share_history_segments` is `off`.
  It answers without a person in the loop (`human_gated: false`), within a
  minute by default (`answers_within: PT1M`; `CAPSULES_ANSWERS_WITHIN` sets
  up to `PT5M`, the Nostr mailbox's lookback). Its predicate class is
  `performed:counterparty_half`.
- **What it carries.** The node's latest signed checkpoint, whole, and the
  `history_card/2` answer this node gives any stranger at that checkpoint
  (the staple), filed as one `history_cards` entry with its stream and the
  checkpoint key so a third party can verify it offline. A node has no
  commitment while it has no checkpoint, while its policy declines
  `history_card/2` for everyone, or while the commitment would be larger than a
  peer reads (2 MiB).
- **The staple is L0, always.** It is the `history_card/2` answer (ER -03
  §8.1.2: the first checkpoint, samples back from the anchor at 1, 2, 4, 8
  checkpoints, and the latest 16 in full, so its size grows with the log of
  the checkpoint count, not with the count; `history_card/1`, which lists
  every checkpoint, is still answered up to 1024 checkpoints and 1 MiB): signed
  checkpoints that each extend the one listed before it, from the node's
  first, with how old its key is. A witness's receipts, when one is
  configured, are what show the node's history to everyone alike.
  It carries no record, counterparty, deal count or service count.
  No setting turns it off or widens it. `share_standard_history` decides who
  is answered the node's L1, the Service History (`service_history/3`): a
  proven counterparty, or any node whose signed request proves who it is when it is on. `advertise_evidence_requests`
  changes nothing an answer carries. Both appear only in the signed policy
  (and so in its digest), never in the staple. The Service History is never
  stapled, and anything beyond it (L2) is the operator's call, request by
  request. (Steven's 2026-11-01 staple ruling.)
- **A refusal names the policy.** Every signed refusal the evidence
  responder gives carries a `policy_digest` member (an `adjudicate` request,
  answered by the referee on the same channel, is not under this policy and
  its refusal carries none): the digest of the policy it was
  refused under, so it can be checked against the commitment. The member is
  **not signed**: the refusal's signature covers `issued_at`, `reason` and
  `request_digest` only, as the evidence-request profile defines it.
- **Where it is served.** A peer fetches the pair over the `commitment/1`
  mesh channel (`mesh_commitment_fetch` checks it). The `commitment`
  operation gives it to the operator, who publishes it to loop's
  `nodes/commitments/<node_id>.json`, with the policy bytes as
  `nodes/commitments/policies/<node_id>.json`, by pull request.

## The two mesh streams are plugin-internal

`record-push/1` (a record sent at completion) and `ledger-fetch/1` (a record
read back by id) are this plugin's own behaviour between two copies of
itself. No public specification defines them. They are not a standardized
wire, other implementations should not target them, and they may change
between releases. Neither stores and forwards a record, and neither promises
delivery.

## Three rules every switch follows

1. **Filter, never rank.** Every switch answers or refuses; none orders or
   weights a peer.
2. **Counts, not sums.** Where counts are reported, they are counts; nothing
   is totalled or averaged into a standing.
3. **Relationship, never proximity.** Every default keys on whether this node
   has actually exchanged with the other node.
