# Post-quantum Producer Envelope and re-anchoring vectors

These vectors exercise draft-mih-scitt-agent-action-capsule-07: the Producer
Envelope algorithm set of "Signature algorithms" (EdDSA -8, ML-DSA-65 -49,
ML-DSA-87 -50, RFC 9964), the CNSA 2.0 profile, the AKP thumbprint `kid`
(RFC 9679), and the receipt key identification of "Cross-algorithm
re-anchoring".

## Derivation

`go/cmd/pq_vectors` writes this directory with Go 1.27's `crypto/mldsa`. It imports
no implementation from this repository: CBOR, JCS, thumbprints, RFC 9162 trees and
the COSE structures are written there from their specifications, and every
expected result by hand from the draft. Keys come from public labels
(SHA-256 of `aac-pq-vectors/<label>` as the 32-byte ML-DSA or Ed25519 seed)
and are test material only. ML-DSA signatures use the deterministic variant,
so the directory regenerates byte for byte:

    cd go && GOWORK=off go run ./cmd/pq_vectors

The Go test `go/cmd/pq_vectors` fails if the committed files differ from a
fresh run, and `go/envelope` and `go/reanchor` verify every case.

## envelope/vectors.json

Each case gives `capsule_id`, the `envelope` (hex), `keys` (the candidate
COSE_Key public keys the caller supplies, hex) and `expected`: `ok`,
`finding_codes`, the verified `alg` and the authenticated `public_key_hex`
(the raw Ed25519 key, or the AKP `pub`). Each negative fails at exactly one
stage:

| Case | Stage | Code |
|---|---|---|
| mldsa44-algorithm | alg | envelope_algorithm_mismatch |
| mldsa65-sha384-kid | kid length | envelope_kid_invalid |
| mldsa65-truncated-signature | signature length | envelope_signature_invalid |
| mldsa65-key-unresolved | key selection | envelope_key_unresolved |
| mldsa65-okp-key | key type | envelope_key_mismatch |
| alg-key-mismatch | key alg | envelope_key_mismatch |
| mldsa65-bad-signature | signature | envelope_signature_invalid |

## record/vectors.json

Record-level verdicts: each case gives a `record` (a Capsule carrying the
hex Producer Envelope in `signature` and a hex `key_id`), the candidate
`keys` and `expected.verdict`. For -49 and -50 it holds every `kid` hash
and `key_id` hash (SHA-256, SHA-384), with `key_id` the thumbprint of the
signer or of the other candidate. A record is `authored` only when `key_id`
names the signer and, for -49, both hashes are SHA-256; every other case
with a matching candidate is `invalid`. The two hashes of a -50 record need
not match. The `*-key-unresolved*`, `*-signature-altered` and
`*-key-mismatch` cases cover key resolution: a `kid` no candidate
matches is `unchecked` (a check that could not run, AAC -07 Key discovery)
when `key_id` could name that key, and `invalid` when it cannot (a
length the algorithm does not allow, or a value other than `kid` under
`kid`'s hash). The verdicts are the values the libraries' record
verification returns; only the verdict is compared, not error messages.

A runtime with no ML-DSA verifier (the Python and TypeScript libraries on some
platforms) reports `unchecked` for a record that passes every other check
and stops only at the signature itself; a `key_id` that does not name the
matching candidate stays `invalid`. Such a runtime compares
`expected.without_mldsa` when a case gives it, and otherwise reads an
expected `authored` as `unchecked`; `expected.verdict` is for a runtime
that verifies ML-DSA.

## reanchor/vectors.json

`trusted_keys` are the Transparency Service keys the verifier trusts. Each case
gives the Capsule (JSON text), its original receipt, the Re-anchor Statements
newest first (JSON text and receipt) and `expected`: `ok`, the `hops`
verified from the newest backward up to the first break, and the finding that
broke the chain with the hop it broke at (0 is the newest statement, the last
hop is the Capsule).

Receipts are RFC 9942 COSE Receipts with vds RFC9162_SHA256 over a two-leaf
tree. The leaf entry is the 32 octets of the registered digest: the raw
Capsule ID, or the SHA-256 of the statement's JCS bytes. That convention is
these vectors'; how a Transparency Service forms its leaf is the receipt
profile's concern. A Re-anchor Statement's receipt must carry a protected
thumbprint `kid`, 32 bytes (SHA-256), or 48 (SHA-384) with -50 only; the
original receipt may lack one, or carry one that is not a thumbprint length
for its alg (a witness's text key id), and is then tried under each trusted
key of the type its alg fixes. `receipt_invalid` is the code for any receipt that does not
verify, so the truncated-signature case shows only that such a receipt is
refused. At the Capsule the chain recomputes the Capsule ID and verifies its
receipt; the Class 1 checks of the Capsule itself are not part of these
vectors.

The positive chains here have one statement; the one two-statement case is a
negative, a subject that names a statement under the Capsule's type. A
statement is named by type `agent-action-capsule-reanchor`, and the
positive two-statement chain is in `vectors/cnsa-sha384/reanchor`.

## same-key/vectors.json

draft-mih-zhang-agent-disclosure-bundle-04, `composed/v1` Joins: a `same_key` join
links two members when their keys are one public key. A root record names an
ML-DSA-87 key by its SHA-256 or its SHA-384 COSE Key Thumbprint, and the join
compares the key under which the producer signature verified, as its SHA-256
thumbprint, never the `key_id` string. Each case gives `keys` (the candidate
COSE_Key public keys, hex), the `composed` block (two artifact members, each a
one-record Bundle whose root record carries `signature` and `key_id`, joined on
`same_key` with the declared state `agree`) and `expect`: the composed digest,
each member's body and digest, composition closure, and the join's derived
state (absent when not derivable), result and key sources, with each
member's reported key (its root record's `key_id`) on a join that derives
`unjoined`. A `key_id` names the key that verified in the hash its own length
selects, which need not be the envelope `kid`'s:

| Case | Keys | Derived |
|---|---|---|
| same-key-sha256-sha384-agree | one key, named by both thumbprints | agree |
| same-key-different-keys-unjoined | two keys, both signatures verify | unjoined |
| same-key-key-id-hash-differs-from-kid | one key; b's kid SHA-384, its key_id SHA-256 | agree |
| same-key-key-id-names-another-key | b's key_id names a key other than the one that verified | not derivable (b: none) |

The last two cases join the members on a `pre_agreed_identifier` under distinct
observers and custody domains, and add `expect.corroboration` (Observers: two
members whose producer signatures verify under one public key are redundant):

| Case | Keys | Corroboration |
|---|---|---|
| one-signer-two-thumbprints-redundant | one key, named by both thumbprints | redundant (same_key) |
| two-signers-corroborating | two keys, both signatures verify | corroborating, custody declared |

## Who runs these

`envelope/` and `record/` are run by Go, Python, TypeScript and Rust;
`reanchor/` by Go (`go/reanchor`); `same-key/` by Go (`go/bundle`), Python,
TypeScript and Rust.
