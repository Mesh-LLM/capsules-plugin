# Terms Packs

A requester can name a Terms Pack by the digest of its compiled definition in
the `derivation` of an Evidence Request. A node that opted the pack in answers
with the pack's declared fields of its own records, signed and proven. The
requester runs the pack over those rows and signs its own Evidence Result; the
node signs no verdict. This is the same request and answer as
`capsulectl`'s Terms Packs.

## Opting a pack in

A node serves no pack until you add one. Put one file per pack, at most 64, in
`<data dir>/ledger/terms-packs/`, named like `my-terms.json`: only `.json`
files are read or counted. Starting a new history moves `ledger/` aside,
packs included, so add them again after one.

```json
{
  "document": { "pack": "my-terms", "version": 1 },
  "recipients": ["<requester's mesh node id>"],
  "forms": ["exchange", "correlation", "record"],
  "fields": ["epistemic_type", "event_time_claim"]
}
```

The format is `capsulectl`'s pack file. `document` is the compiled definition:
the digest a requester names is the SHA-256 of its canonical JSON. `forms` are
the subjects the pack is served over (`record`, `exchange`, `correlation`,
`range`, `full_history`). `fields` are what each answer shows of a record,
header members or dotted paths into one.

Read `fields` before you add the file: it is everything a requester the pack
names is shown of each record. `statement` is your node's signed record
(without its `signature` and `key_id`, which no proof covers), so
`statement.timestamp` shows that one member of it and `statement` alone shows
the whole record. Each name in a path starts with a letter or `_` and goes on
with letters, digits, `_` or `-`, so
`statement.model_attestation.compute_attestation.x-mesh-poc-v1.exchange_id`
shows that one member. A node on an earlier version does not serve a pack that
has a `-` in a path.

This node is stricter than the format allows in two ways: `recipients` must
name at least one node, and `proofs` may not be `false`. A file that does not
read exactly, or two files that declare one `document` differently, leave that
digest unserved, and more than 64 files leave every digest unserved. Both are
logged when a request reads them.

## What an answer holds

`{anchor, derivation, evidence_stream, records, subject}`. Each row holds
`digest`, `leaf_index` and the declared fields the record has. The answer
carries the anchor's signed checkpoint, one inclusion proof per row and, when
the checkpoint extends an earlier one, a consistency proof. The proofs show the
rows are in this node's log at that checkpoint. They do not show that no row was
left out, and the field values are the node's own word.

A record's header members are a deal step's own record header or, for any other
record, `epistemic_type` and `event_time_claim`. `statement` is the signed
record itself, unless a deal step's header has a `statement` of its own.

## Who gets it

- The request is signed by a node the pack names in `recipients`.
- Every row the subject selects must be one the node's sharing setting lets
  that requester have (`share_history_segments`), or the whole answer is
  refused. Under the default, `counterparties`, that means records of the
  requester's own exchanges with this node; `off` serves no pack.
- Records that never leave the node are not selected.
- Each answer is sealed as a disclosure before it is sent.

A digest no file opts in is refused `derivation_unsupported`, as before. An
unsigned request for any digest is refused `policy_declined`, as any unsigned
request for a derivation is (#532). A signed request from a node the pack does not name is refused
`not_authorized`, as is one from a node none of whose records it could be
given;
a subject form the pack does not declare is `no_such_subject`; more than 256
rows is `capacity_exceeded`.
