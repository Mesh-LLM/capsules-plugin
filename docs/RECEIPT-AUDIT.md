# Receipt audit records and the failure evidence

The mesh-llm host audits some remote exchanges and tells the plugin the
verdict on `exchange_finished`. The plugin seals one `mesh-poc/receipt-audit`
record per verdict, beside the exchange record it audits, with the verdict in
`x-mesh-poc-v1.receipt_audit`.

## What a failed audit adds

When an audit fails, a host that keeps the evidence of the audited turn names
it on `exchange_finished` as `receipt_evidence_digest`, the SHA-256 of the
file. An ordinary node does not keep it yet: mesh-llm 8b7f1186 has the fetch
but the host stores no evidence there
([mesh-llm#3345](https://github.com/Mesh-LLM/mesh-llm/issues/3345), being
fixed), so until that lands its failed audits carry no digest and the record
has no fetch members. The plugin copies the digest into the record and, when
the operator has granted it, fetches the file so the owner can hand it to
someone else to check.

| Member of `receipt_audit` | Meaning |
| --- | --- |
| `receipt_evidence_digest` | The host's name for the evidence: the SHA-256 of its bytes. Present only when the host sent it. |
| `receipt_evidence_fetch` | What the fetch ended with, on a `failed` verdict that has a digest, when a fetch was tried: `kept`, `not_granted`, `unsupported`, `not_found` or `failed`. |
| `receipt_evidence_bytes` | The size of the kept file. Only with `kept`. |

The outcomes:

- `kept`: the file matched the digest and was stored under the plugin's data
  directory when the record was sealed. The SDK checked that the bytes hash to
  the digest and match the size the host reported before the file was given
  its name. It does not promise the file is still there later, or that it can
  be rechecked: the host's `skippy recheck-receipt --evidence` cannot read a
  `{"refused_receipt": ...}` file, which the host returns as it stored it.
- `not_granted`: the operator has not allowed it (below).
- `unsupported`: the host does not offer `receipt_evidence.v1` (a host older
  than mesh-llm PR 3380).
- `not_found`: the host no longer has that digest. The host prunes evidence
  oldest first (64 files, 1 GiB), which is why the plugin fetches as soon as
  the verdict arrives.
- `failed`: anything else, such as a refusal the plugin does not know, a hash
  or size mismatch, a disk error, or a host that took over 60 seconds. On
  Windows the host refuses named pipes for now, so a granted fetch there ends
  here. The log line says which.

Every outcome other than `kept` is also a `warn` line in the plugin's log with
the reason. A failed audit with no `receipt_evidence_digest` (a node with no
state directory, a failed write, or a `receipt_peer_action` of `strike`)
records no fetch members. A record with a digest but
no `receipt_evidence_fetch` means the plugin did not try the fetch: it was
exiting, or could not write its journal entry.

The evidence bytes never go into a capsule. They hold the audited prompt's
token ids and activations, so they stay on the node. The record carries the
digest, which names the file: whoever the owner hands the file to can show it
is the one the host named.

## Where the files are and how long they stay

`<data dir>/receipt-evidence/<digest>`, where `<data dir>` is
`CAPSULES_DATA_DIR` if set, else `$XDG_DATA_HOME/capsules`, else
`~/.local/share/capsules` (see
[INSTALL.md](../INSTALL.md#where-the-records-are-kept)). On Unix the directory
is open only to the plugin's account (0700; the files are 0600). They are
outside the host's own cap, so the plugin keeps its own: about the newest 64
files and 1 GiB, the oldest removed first when a new one is stored (the file
just stored is always kept). There is no time limit: on a node with few failed
audits, a file stays until you delete it.

To delete one, remove the file. The record doesn't change: it still says
`kept`, with the digest and size. The host has its own copy under
`receipt-evidence/` in its identity state directory, named by time rather than
digest, so delete that too if you want the evidence gone. The plugin never
sends these files anywhere: handing one to someone is the owner's act.

## Granting the plugin the evidence

`allow_receipt_evidence` is the host operator's setting, not the plugin's. It
is off by default, and installing or updating the plugin never turns it on:

```toml
[[plugin]]
name = "capsules"
allow_receipt_evidence = true
```

The host reads it live, so applying the config through owner control turns it
on or off without a restart; editing the file alone does not change a running
node. Without it, a failed audit's record says `not_granted`. See the host's
`docs/plugins/README.md` (mesh-llm PR 3380) for the host side: limits, the
side stream and the 10 minute cap.

The plugin needs a mesh-llm host that includes PR 3380 (merge commit
`8b7f1186`), and is built against that commit's `mesh-llm-plugin` until a
published release carries it.

## Order, waiting and restarts

The fetch can take a while, so nothing waits for it: the host's hook is
answered at once, and the verdict record is sealed after the fetch ends, one
verdict at a time. The fetch never costs the verdict: a timeout, a disk error
or a refusal ends in a sealed record that says so, and a verdict whose fetch a
restart interrupted is kept in `receipt-evidence/pending/` until its record is
sealed, fetched again at the next start and then sealed. On a normal exit the
plugin waits up to 15 seconds for the verdicts still being fetched. A verdict
that arrives after the 12 minute bound still follows the `unverified` record,
as before.
