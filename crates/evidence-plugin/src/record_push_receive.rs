//! Receive a peer's pushed record, in-process: the checks of the Python
//! reference receiver (`record_push.py`), in the same order, with the same
//! answers.
//!
//! **What arrives.** A peer pushes its own sealed half of an exchange, either
//! bare or as a bundle (`{"record_push_bundle": 1, "capsule", "inclusion",
//! "checkpoint"}`) that also proves the half is in the peer's log under a
//! checkpoint it signed. A split's coordinator may add `split_stage_records`.
//! This is plugin-internal behaviour, not a standardized wire, and may change.
//!
//! **The order of the checks** (each refusal is signed by this node):
//! 1. The bytes parse strictly ([`crate::strict_json`]), else
//!    `request_malformed`.
//! 2. A bundle carries exactly its members with exactly their types, else
//!    `bundle_malformed`. From here on, a bundle's structural refusals are
//!    `bundle_malformed` and a bare push's are `request_malformed`: that
//!    reason in reply to a bundle is how a sender recognises a receiver that
//!    predates bundles.
//! 3. `record_at_completion: off` refuses `policy_decline`.
//! 4. A push with no sender id, or whose half's `key_id` this node does not
//!    accept ([`crate::peer_keys::accepted_via`]), is refused
//!    `signature_unverified`. The key is the identity and the sender id a
//!    hint (D-34): a key accepted for one peer is accepted whatever id the
//!    push arrived under, and a known id with an unknown key is refused. A
//!    bundle may carry a controller declaration ([`crate::controller_binding`])
//!    binding the half's key to an accepted one. These cheap refusals come
//!    before any work on the record's bytes: an unknown key is refused
//!    before its record is checked.
//! 5. The half passes the Class 1 checks on its own bytes, as the reference
//!    verifier runs them (capsule-evidence's `structure`, including that its
//!    `capsule_id` recomputes), else malformed.
//! 6. The half's signature verifies under its accepted `key_id`, else
//!    `signature_unverified`. Every `signature_unverified` refusal of a half
//!    names the half's `key_id`, under the node's signature.
//! 7. What a served half claims about the exchange agrees with this node's
//!    own record of it, else `served_by_mismatch` / `model_mismatch`. The
//!    server it names must be a peer its key is bound to.
//! 8. A split's carried stage records are each valid and named by the main
//!    record's receipt, else `bundle_malformed`.
//! 9. A bundle's checkpoint is signed by the same accepted key and its proof
//!    puts the half under that checkpoint's root, else `inclusion_unverified`;
//!    and it does not contradict a checkpoint already held for the same key
//!    and log (`checkpoint_equivocation`) or come from before the newest one
//!    at a size never vouched for (`checkpoint_stale`).
//!
//! Every refusal from step 4 on is recorded in `rejected-record-pushes.jsonl`,
//! up to [`MAX_REJECTED_LOG_BYTES`]; past that, the refusals still go out,
//! signed, and the ones not recorded are counted and logged. A refusal
//! issued before the record's signature verified is recorded only while the
//! log is under a sixteenth of that ([`UNAUTHENTICATED_LOG_SHARE`]), so
//! anyone's flood leaves room for the refusals of authenticated pushes.
//!
//! **What is kept.** A received half is evidence this node holds, not a
//! record it made: it goes to the held-artifact store
//! `received-capsules.jsonl`, as transmitted, with a provenance line; a
//! bundle's proof and checkpoint go to `received-inclusion.jsonl`. None of it
//! enters this node's own chain. The chained record of the receipt is the
//! citing record the bridge seals after this returns. A record already held
//! from the same sender is not stored again: a resent push is acknowledged
//! and adds nothing to disk. A line of a held store that does not parse (a
//! write torn by a crash) is skipped, counted and logged; the next line
//! written after such a fragment starts on its own line.
//!
//! **Bounded work.** The body is at most `MAX_SIDE_STREAM_BYTES` before it
//! gets here. Every size a peer states is checked before anything is sized by
//! it: a proof is verified by `cll`, which refuses a tree of 2^50 nodes or
//! more before it builds a path, and a split carries at most
//! [`MAX_SPLIT_STAGE_RECORDS`] records, counted before any is read.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, Write};
use std::path::Path;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::strict_json;

/// The top-level member that marks a push body as a bundle, and the one
/// bundle version this receiver reads.
pub const BUNDLE_MARKER: &str = "record_push_bundle";
pub const BUNDLE_VERSION: u64 = 1;

/// The bundle member a split's coordinator carries its stage records in.
pub const SPLIT_STAGE_RECORDS: &str = "split_stage_records";
/// The bundle member a controller declaration travels in.
pub const CONTROLLER_BINDING: &str = crate::controller_binding::MEMBER;
/// More stage records than this in one bundle is refused.
pub const MAX_SPLIT_STAGE_RECORDS: usize = 64;

pub const REASON_REQUEST_MALFORMED: &str = "request_malformed";
pub const REASON_BUNDLE_MALFORMED: &str = "bundle_malformed";
pub const REASON_POLICY_DECLINE: &str = "policy_decline";
pub const REASON_SIGNATURE_UNVERIFIED: &str = "signature_unverified";
pub const REASON_SERVED_BY_MISMATCH: &str = "served_by_mismatch";
/// The node-side log's `detail` for a `signature_unverified` refusal: which
/// check refused. Never on the wire.
pub const DETAIL_NO_SENDER: &str = "no_sender_id";
pub const DETAIL_KEY_ID_INVALID: &str = "key_id_missing_or_malformed";
pub const DETAIL_KEY_NOT_ACCEPTED: &str = "key_not_accepted_by_registry";
pub const DETAIL_SIGNATURE_INVALID: &str = "signature_does_not_verify";
/// An ML-DSA record whose public key the operator's map does not give: its
/// signature could not be checked (AAC `unchecked`), so it is not accepted.
pub const DETAIL_KEY_UNRESOLVED: &str = "ml_dsa_key_not_configured";
pub const REASON_MODEL_MISMATCH: &str = "model_mismatch";
pub const REASON_INCLUSION_UNVERIFIED: &str = "inclusion_unverified";
pub const REASON_CHECKPOINT_STALE: &str = "checkpoint_stale";
pub const REASON_CHECKPOINT_EQUIVOCATION: &str = "checkpoint_equivocation";

/// The held-artifact stores, beside `capsules.jsonl`. Nothing chains or
/// checkpoints them.
pub const RECEIVED_CAPSULES_FILENAME: &str = "received-capsules.jsonl";
pub const RECEIVED_PROVENANCE_FILENAME: &str = "received-provenance.jsonl";
pub const RECEIVED_INCLUSION_FILENAME: &str = "received-inclusion.jsonl";
pub const RECEIVED_SPLIT_STAGE_FILENAME: &str = "received-split-stage-records.jsonl";
pub const REJECTED_PUSHES_FILENAME: &str = "rejected-record-pushes.jsonl";
pub const CHECKPOINT_EQUIVOCATIONS_FILENAME: &str = "checkpoint-equivocations.jsonl";

const PROOF_FIELDS: [&str; 7] = [
    "v",
    "kind",
    "size",
    "leaf_index",
    "witness",
    "peaks_left",
    "peaks_right",
];
const CHECKPOINT_FIELDS: [&str; 10] = [
    "v",
    "kind",
    "log_id",
    "mmr_size",
    "root",
    "prev_size",
    "prev_root",
    "key_id",
    "timestamp",
    "signature",
];

static RECEIVING: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// This node, as the receiver sees it.
pub struct Receiver<'a> {
    /// Where `capsules.jsonl` and the held-artifact stores live.
    pub ledger_dir: &'a Path,
    /// This node's key: it signs every refusal.
    pub signing_key: &'a SigningKey,
    /// The raw `CAPSULES_PEER_KEYS` value (`None` when unset), or the
    /// registry already merged with [`Self::announced`]
    /// (`crate::peer_keys::registry`): merging again changes nothing.
    pub peer_keys: Option<&'a str>,
    /// The keys the host announced (`crate::peer_keys::announced::snapshot`),
    /// so what was accepted records whether a host announced it.
    pub announced: &'a BTreeMap<String, String>,
    /// `record_at_completion: off`: receive nothing.
    pub record_at_completion_off: bool,
    /// The most `rejected-record-pushes.jsonl` may grow to, in bytes
    /// ([`MAX_REJECTED_LOG_BYTES`] in the plugin). Past it, rejections are
    /// counted, and the count logged, not written.
    pub rejected_log_limit: u64,
}

/// How large the rejected-push log may grow: 4 MiB, some tens of thousands
/// of rejections. A peer that keeps pushing what this node refuses cannot
/// fill the disk through it; past the cap the refusals still go out, signed,
/// and only the local record of them stops.
pub const MAX_REJECTED_LOG_BYTES: u64 = 4 * 1024 * 1024;

/// Refusals issued before a record's signature has verified are logged only
/// while the log is under this fraction of its cap (a sixteenth: 256 KiB of
/// the 4 MiB), so an unauthenticated flood leaves the rest for refusals of
/// authenticated pushes.
pub const UNAUTHENTICATED_LOG_SHARE: u64 = 16;

static REJECTED_LOG_DROPS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static TORN_LINES_SKIPPED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Rejections not written because the rejected-push log is at its cap,
/// since this process started.
#[cfg(test)]
pub fn rejected_log_drops() -> u64 {
    REJECTED_LOG_DROPS.load(std::sync::atomic::Ordering::Relaxed)
}

/// Lines of a held store that did not parse (a torn write) and were skipped,
/// since this process started.
#[cfg(test)]
pub fn torn_lines_skipped() -> u64 {
    TORN_LINES_SKIPPED.load(std::sync::atomic::Ordering::Relaxed)
}

/// Receive one push body from `sender` (its self-declared peer id, `None`
/// when it declared none), at `now` (RFC 3339 UTC). The reply is
/// `{"status": "received"}`, the same with the verified `inclusion` facts for
/// a bundle, or a signed refusal. Never panics on any body; an `Err` is a
/// local write that failed, and the caller must not acknowledge the push.
#[cfg(test)]
pub fn receive(
    node: &Receiver<'_>,
    body: &[u8],
    sender: Option<&str>,
    now: &str,
) -> std::io::Result<Value> {
    receive_via(node, body, sender, now, "push").map(|(reply, _)| reply)
}

/// `receive` for a record by how it reached this node: `via` is `"push"`
/// for a pushed record, `"ask"` for a record this node asked the sender
/// for, written to its provenance. The checks are the same either way.
/// Beside the reply: how the half's key was accepted, when the reply is
/// `received`, for the citing record the caller seals.
pub fn receive_via(
    node: &Receiver<'_>,
    body: &[u8],
    sender: Option<&str>,
    now: &str,
    via: &str,
) -> std::io::Result<(Value, Option<crate::peer_keys::Accepted>)> {
    let mut accepted = None;
    let reply = receive_checked(node, body, sender, now, via, &mut accepted)?;
    let received = reply.get("status").and_then(Value::as_str) == Some("received");
    Ok((reply, accepted.filter(|_| received)))
}

fn receive_checked(
    node: &Receiver<'_>,
    body: &[u8],
    sender: Option<&str>,
    now: &str,
    via: &str,
    accepted_as: &mut Option<crate::peer_keys::Accepted>,
) -> std::io::Result<Value> {
    // One push at a time: the held-checkpoint judgement (step 8) reads what
    // is stored and then stores more, and two pushes interleaving there could
    // each miss the other's checkpoint.
    let _one_at_a_time = RECEIVING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let request_digest = hex::encode(Sha256::digest(body));
    let refuse = |reason: &str| refusal(node.signing_key, &request_digest, reason, now, None);

    let Ok(parsed) = strict_json::parse(body) else {
        return Ok(refuse(REASON_REQUEST_MALFORMED));
    };

    // A referee's verdict, delivered by a courier (`crate::referee::hold`):
    // the same policy gate and sender requirement as a pushed half.
    if parsed.get(crate::referee::hold::DELIVERY_MARKER).is_some() && parsed.is_object() {
        if node.record_at_completion_off {
            return Ok(refuse(REASON_POLICY_DECLINE));
        }
        let Some(sender) = sender.filter(|s| !s.is_empty()) else {
            return Ok(refuse(REASON_SIGNATURE_UNVERIFIED));
        };
        let own_key_id = hex::encode(node.signing_key.verifying_key().to_bytes());
        let registry = crate::peer_keys::merged(node.peer_keys, node.announced);
        let door = crate::referee::hold::Node {
            ledger_dir: node.ledger_dir,
            peer_keys: registry.as_deref(),
            own_key_id: &own_key_id,
        };
        return match crate::referee::hold::hold_delivered_verdict(&door, &parsed, sender, now)? {
            Ok(reply) => Ok(reply),
            Err(reason) => {
                let entry = json!({
                    "capsule_id": null,
                    "claimed_sender_peer_id": sender,
                    "reason": reason,
                    "rejected_at": now,
                });
                // Refused before, or because, the verdict's signature is
                // checked: the small share of the log, like any other
                // unauthenticated refusal.
                let limit = node.rejected_log_limit / UNAUTHENTICATED_LOG_SHARE;
                append_capped(node.ledger_dir, REJECTED_PUSHES_FILENAME, &entry, limit)?;
                Ok(refuse(reason))
            }
        };
    }

    // A receipt audit delivered by the node that ran it
    // (`crate::adjudication_records::hold_delivered_audit`): the same policy
    // gate and sender requirement as a delivered verdict.
    if parsed
        .get(crate::adjudication_records::AUDIT_DELIVERY_MARKER)
        .is_some()
        && parsed.is_object()
    {
        if node.record_at_completion_off {
            return Ok(refuse(REASON_POLICY_DECLINE));
        }
        let Some(sender) = sender.filter(|s| !s.is_empty()) else {
            return Ok(refuse(REASON_SIGNATURE_UNVERIFIED));
        };
        let own_key_id = hex::encode(node.signing_key.verifying_key().to_bytes());
        let registry = crate::peer_keys::merged(node.peer_keys, node.announced);
        let door = crate::referee::hold::Node {
            ledger_dir: node.ledger_dir,
            peer_keys: registry.as_deref(),
            own_key_id: &own_key_id,
        };
        return match crate::adjudication_records::hold_delivered_audit(&door, &parsed, sender, now)?
        {
            Ok(reply) => Ok(reply),
            Err(reason) => {
                let entry = json!({
                    "capsule_id": null,
                    "claimed_sender_peer_id": sender,
                    "reason": reason,
                    "rejected_at": now,
                });
                let limit = node.rejected_log_limit / UNAUTHENTICATED_LOG_SHARE;
                append_capped(node.ledger_dir, REJECTED_PUSHES_FILENAME, &entry, limit)?;
                Ok(refuse(reason))
            }
        };
    }

    let (half, bundle, malformed) = match parsed.get(BUNDLE_MARKER) {
        Some(_) if parsed.is_object() => {
            if !bundle_exact(&parsed) {
                return Ok(refuse(REASON_BUNDLE_MALFORMED));
            }
            (&parsed["capsule"], Some(&parsed), REASON_BUNDLE_MALFORMED)
        }
        _ => (&parsed, None, REASON_REQUEST_MALFORMED),
    };

    // The cheap refusals come before any work on the record's bytes: this
    // node's policy, then a sender id, then a key this node accepts.
    if node.record_at_completion_off {
        return Ok(refuse(REASON_POLICY_DECLINE));
    }

    // The id the half claims (not yet checked) until it is verified below.
    let mut logged_id = half.get("capsule_id").and_then(Value::as_str);
    // The key the half claims, named in a `signature_unverified` refusal
    // when it is a key's form at all.
    let claimed_key = half
        .get("key_id")
        .and_then(Value::as_str)
        .filter(|key| is_key_id(key));
    // A refusal issued before the record's signature has verified (no sender,
    // a key this node does not accept, or a signature that does not verify)
    // may use only a small share of the log: anyone can fill that share, but
    // never crowd out the refusals of authenticated pushes.
    let reject = |logged_id: Option<&str>,
                  reason: &str,
                  exchange: Option<&str>,
                  authenticated: bool,
                  detail: Option<&str>|
     -> std::io::Result<Value> {
        let mut entry = json!({
            "capsule_id": logged_id,
            "claimed_sender_peer_id": sender,
            "reason": reason,
            "rejected_at": now,
        });
        if let Some(digest) = exchange {
            entry["request_digest"] = json!(digest);
        }
        let limit = if authenticated {
            node.rejected_log_limit
        } else {
            node.rejected_log_limit / UNAUTHENTICATED_LOG_SHARE
        };
        let recorded = append_capped(node.ledger_dir, REJECTED_PUSHES_FILENAME, &entry, limit)?;
        // Which of the `signature_unverified` branches refused (#650): the wire
        // reason and the jsonl line (which the Python reference's corpus pins)
        // are the same for all of them, the node's log is not. Logged only
        // while the jsonl takes the line, so a flood of refusals is bounded by
        // the same cap and cannot drown the node log.
        if let (Some(detail), true) = (detail, recorded) {
            tracing::warn!(
                reason,
                detail,
                sender = ?sender.map(|s| s.chars().take(80).collect::<String>()),
                claimed_key = ?claimed_key,
                "a pushed record was refused"
            );
        }
        let named = (reason == REASON_SIGNATURE_UNVERIFIED)
            .then_some(claimed_key)
            .flatten();
        Ok(refusal(
            node.signing_key,
            &request_digest,
            reason,
            now,
            named,
        ))
    };

    let Some(sender) = sender.filter(|s| !s.is_empty()) else {
        return reject(
            logged_id,
            REASON_SIGNATURE_UNVERIFIED,
            None,
            false,
            Some(DETAIL_NO_SENDER),
        );
    };
    // A body that is no record at all (not an object, or one with no id)
    // and names no key is malformed, as it was when the sender id alone
    // picked the key: there is no key to ask about.
    if claimed_key.is_none() && record_id(half).is_none() {
        return Ok(refuse(malformed));
    }
    let own_key = hex::encode(node.signing_key.verifying_key().to_bytes());
    let declaration = bundle.and_then(|b| b.get(CONTROLLER_BINDING));
    // This node's own ML-DSA record key is never a peer's, however the
    // operator's map names it.
    let own_ml_dsa = own_ml_dsa_key_ids(node.ledger_dir);
    let Some(accepted) = claimed_key
        .filter(|key| !own_ml_dsa.iter().any(|own| own == key))
        .and_then(|key| {
            crate::peer_keys::accepted_via(
                node.peer_keys,
                node.announced,
                key,
                &own_key,
                declaration,
                evidence_request::time::parse_utc(now),
            )
        })
    else {
        let detail = if claimed_key.is_none() {
            DETAIL_KEY_ID_INVALID
        } else {
            DETAIL_KEY_NOT_ACCEPTED
        };
        return reject(
            logged_id,
            REASON_SIGNATURE_UNVERIFIED,
            None,
            false,
            Some(detail),
        );
    };
    let key = claimed_key.unwrap_or_default().to_string();

    let Some(capsule_id) = record_id(half) else {
        return Ok(refuse(malformed));
    };
    logged_id = Some(capsule_id);
    let registry = crate::peer_keys::merged(node.peer_keys, node.announced);
    let ml_dsa = crate::peer_keys::ml_dsa_keys_in(registry.as_deref());
    match signed_by(half, &key, &ml_dsa) {
        Signed::Yes => {}
        Signed::KeyUnresolved => {
            return reject(
                logged_id,
                REASON_SIGNATURE_UNVERIFIED,
                None,
                false,
                Some(DETAIL_KEY_UNRESOLVED),
            )
        }
        Signed::No => {
            return reject(
                logged_id,
                REASON_SIGNATURE_UNVERIFIED,
                None,
                false,
                Some(DETAIL_SIGNATURE_INVALID),
            )
        }
    }
    // From here on the record is signed by a key this node accepts.
    let reject =
        |reason: &str, exchange: Option<&str>| reject(logged_id, reason, exchange, true, None);

    // The server a half names must be a peer its key is bound to: the
    // sender id is the pusher's own word, so it vouches for nothing.
    let servers: Vec<&str> = accepted.peers.iter().map(String::as_str).collect();
    if let Some(reason) = claims_verdict(node.ledger_dir, half, &servers)? {
        let exchange = half
            .pointer("/effect/request_digest")
            .and_then(Value::as_str)
            .filter(|d| !d.is_empty());
        return reject(reason, exchange);
    }

    let mut split_records: &[Value] = &[];
    if let Some(records) = bundle.and_then(|b| b.get(SPLIT_STAGE_RECORDS)) {
        if !split_stage_records_ok(half, records, &ml_dsa) {
            return reject(REASON_BUNDLE_MALFORMED, None);
        }
        split_records = records.as_array().map(Vec::as_slice).unwrap_or_default();
    }

    let mut inclusion = None;
    if let Some(bundle) = bundle {
        let checkpoint_keys = checkpoint_keys_for(&key, &accepted, registry.as_deref());
        let Some(verified) = verify_bundle_inclusion(capsule_id, &checkpoint_keys, bundle) else {
            return reject(REASON_INCLUSION_UNVERIFIED, None);
        };
        match history_verdict(&held_inclusions(node.ledger_dir)?, capsule_id, &verified) {
            History::Duplicate(row) => {
                *accepted_as = Some(accepted);
                return Ok(received_reply(&row));
            }
            History::Equivocation(evidence) => {
                let mut evidence = evidence;
                evidence["received_from"] = json!(sender);
                evidence["detected_at"] = json!(now);
                append(
                    node.ledger_dir,
                    CHECKPOINT_EQUIVOCATIONS_FILENAME,
                    &evidence,
                )?;
                return reject(REASON_CHECKPOINT_EQUIVOCATION, None);
            }
            History::Stale => return reject(REASON_CHECKPOINT_STALE, None),
            History::Ok => {}
        }
        inclusion = Some(verified);
    }

    // A record already held is not stored again, whichever sender id it
    // comes under: a resent push (a retry, or a replay, also under another
    // id now that the key and not the id is checked) adds nothing to disk.
    // A bundle's proof is still judged and held on its own terms below.
    if !already_held(node.ledger_dir, capsule_id)? {
        // The provenance line is the "held" marker, so it goes last: a crash
        // before it leaves the push un-held, and the replay writes whatever
        // of the half and its stage records is still missing, once each.
        if !json_lines(node.ledger_dir, RECEIVED_CAPSULES_FILENAME)?
            .iter()
            .any(|row| row["capsule_id"] == capsule_id)
        {
            append(node.ledger_dir, RECEIVED_CAPSULES_FILENAME, half)?;
        }
        let stages = json_lines(node.ledger_dir, RECEIVED_SPLIT_STAGE_FILENAME)?;
        for record in split_records {
            let held = stages
                .iter()
                .any(|row| row["main_capsule_id"] == capsule_id && row["capsule"] == *record);
            if !held {
                append(
                    node.ledger_dir,
                    RECEIVED_SPLIT_STAGE_FILENAME,
                    &json!({"main_capsule_id": capsule_id, "received_at": now, "capsule": record}),
                )?;
            }
        }
        append(
            node.ledger_dir,
            RECEIVED_PROVENANCE_FILENAME,
            &json!({
                "capsule_id": capsule_id,
                "received_from": sender,
                "via": via,
                "received_at": now,
                "signature_ok": true,
            }),
        )?;
    }
    *accepted_as = Some(accepted);
    let Some(inclusion) = inclusion else {
        return Ok(json!({"status": "received"}));
    };
    let mut held = json!({
        "half_capsule_id": capsule_id,
        "received_from": sender,
        "via": via,
        "received_at": now,
    });
    for (key, value) in inclusion {
        held[key] = value;
    }
    append(node.ledger_dir, RECEIVED_INCLUSION_FILENAME, &held)?;
    Ok(received_reply(&held))
}

/// A refusal of `body` for `reason`, signed by this node's key: for a push
/// this module does not take at all (a delivered verdict).
pub fn refuse(signing_key: &SigningKey, body: &[u8], reason: &str, now: &str) -> Value {
    refusal(
        signing_key,
        &hex::encode(Sha256::digest(body)),
        reason,
        now,
        None,
    )
}

/// The success reply for a held bundle: the facts the bridge cites, never the
/// artifacts themselves.
fn received_reply(held: &Value) -> Value {
    let mut facts = Map::new();
    for key in [
        "half_capsule_id",
        "leaf_index",
        "mmr_size",
        "checkpoint_digest",
        "inclusion_proof_digest",
        "received_at",
    ] {
        facts.insert(key.into(), held.get(key).cloned().unwrap_or(Value::Null));
    }
    json!({"status": "received", "inclusion": facts})
}

/// A refusal signed by this node: Ed25519 over the RFC 8785 form of
/// `{issued_at, reason, request_digest}` (evidence-request's writer), plus
/// `refused_key_id` when the refusal names the refused half's
/// key (`signature_unverified`), `key_id` the raw public key.
/// `policy_decline` also carries the fabric's `status`. `issued_at` is
/// written in whole seconds, whatever fraction the caller's clock carries.
fn refusal(
    key: &SigningKey,
    request_digest: &str,
    reason: &str,
    issued_at: &str,
    refused_key: Option<&str>,
) -> Value {
    let issued_at = &crate::commitment::whole_second(issued_at).unwrap_or_else(|| issued_at.into());
    let mut body =
        json!({"issued_at": issued_at, "reason": reason, "request_digest": request_digest});
    if let Some(refused) = refused_key {
        body["refused_key_id"] = json!(refused);
    }
    // Only strings here, which RFC 8785 always serializes.
    let signed = evidence_request::jcs::to_string(&body).expect("a body of strings serializes");
    let mut reply = json!({
        "request_digest": request_digest,
        "reason": reason,
        "issued_at": issued_at,
        "key_id": hex::encode(key.verifying_key().to_bytes()),
        "sig": hex::encode(key.sign(signed.as_bytes()).to_bytes()),
    });
    if let Some(refused) = refused_key {
        reply["refused_key_id"] = json!(refused);
    }
    if reason == REASON_POLICY_DECLINE {
        reply["status"] = json!("WITHHELD");
    }
    reply
}

/// [`append`], unless the file would pass `limit` bytes: then the line is
/// counted as dropped instead, and the count logged (on the first drop and
/// every thousandth). `true` when the line was written.
fn append_capped(
    ledger_dir: &Path,
    filename: &str,
    entry: &Value,
    limit: u64,
) -> std::io::Result<bool> {
    let size = match std::fs::metadata(ledger_dir.join(filename)) {
        Ok(meta) => meta.len(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
        Err(e) => return Err(e),
    };
    let line_len = u64::try_from(entry.to_string().len() + 1).unwrap_or(u64::MAX);
    if size.saturating_add(line_len) > limit {
        let dropped = REJECTED_LOG_DROPS.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
        if dropped == 1 || dropped.is_multiple_of(1000) {
            tracing::warn!(
                dropped,
                limit,
                "{filename} is at its cap; rejected pushes are counted, not logged"
            );
        }
        return Ok(false);
    }
    append(ledger_dir, filename, entry)?;
    Ok(true)
}

/// Each line of a held store that parses as JSON. A line that does not (a
/// write torn by a crash) is skipped, counted and logged, never allowed to
/// fail every later push.
pub(crate) fn json_lines(ledger_dir: &Path, filename: &str) -> std::io::Result<Vec<Value>> {
    let file = match std::fs::File::open(ledger_dir.join(filename)) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut rows = Vec::new();
    for line in std::io::BufReader::new(file).split(b'\n') {
        let line = line?;
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        // The producer's decoder, as every reader of a stored record uses: a
        // body holding `serde_json`'s private number marker is a record (#518).
        match crate::producer::jcs::decode_record(&line) {
            Ok(row) => rows.push(row),
            Err(error) => {
                TORN_LINES_SKIPPED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                tracing::warn!(%error, "{filename}: skipped a line that does not parse");
            }
        }
    }
    Ok(rows)
}

/// Whether the record `capsule_id` is held already.
fn already_held(ledger_dir: &Path, capsule_id: &str) -> std::io::Result<bool> {
    Ok(json_lines(ledger_dir, RECEIVED_PROVENANCE_FILENAME)?
        .iter()
        .any(|row| row["capsule_id"] == capsule_id))
}

pub(crate) fn append(ledger_dir: &Path, filename: &str, entry: &Value) -> std::io::Result<()> {
    use std::io::{Read, Seek, SeekFrom};
    std::fs::create_dir_all(ledger_dir)?;
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .append(true)
        .open(ledger_dir.join(filename))?;
    // A write torn by a crash leaves a fragment with no newline after it.
    // End it first, so this line starts on its own and the fragment stays
    // one line that `json_lines` skips, instead of swallowing this one.
    let mut line = String::new();
    if file.metadata()?.len() > 0 {
        let mut last = [0u8; 1];
        file.seek(SeekFrom::End(-1))?;
        file.read_exact(&mut last)?;
        if last[0] != b'\n' {
            line.push('\n');
        }
    }
    line.push_str(&entry.to_string());
    line.push('\n');
    file.write_all(line.as_bytes())?;
    file.sync_data()
}

// ---------------------------------------------------------------------------
// The record itself
// ---------------------------------------------------------------------------

pub(crate) fn is_lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The record's `capsule_id`, when `half` passes the Class 1 checks on its
/// own bytes (capsule-evidence's `structure`: the reference verifier's gating
/// checks, including that the `capsule_id` recomputes).
pub(crate) fn record_id(half: &Value) -> Option<&str> {
    let carried = half.as_object()?.get("capsule_id")?.as_str()?;
    // The checks refuse a malformed id and any profile but format 4 with
    // JCS, and under that profile they recompute the id: passing them means
    // `carried` is the record's own id.
    (is_lower_hex(carried, 64) && agent_action_capsule::verify::verify(half, None).ok)
        .then_some(carried)
}

/// Whether `value` has the form of a record's `key_id`: 64 lowercase hex
/// (an Ed25519 key, or an ML-DSA key's SHA-256 COSE Key Thumbprint) or 96
/// (an ML-DSA-87 key's SHA-384 thumbprint, the CNSA 2.0 form).
pub(crate) fn is_key_id(value: &str) -> bool {
    is_lower_hex(value, 64) || is_lower_hex(value, 96)
}

/// The `key_id` values of this node's own ML-DSA record key beside
/// `ledger_dir`, which no peer may push under.
pub(crate) fn own_ml_dsa_key_ids(ledger_dir: &Path) -> Vec<String> {
    crate::chain_store::ml_dsa_keys_beside(ledger_dir)
        .iter()
        .flat_map(|k| crate::peer_keys::entry_key_ids(&hex::encode(k.public_key())))
        .collect()
}

/// What checking a record's producer envelope found ([`signed_by`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Signed {
    /// It verifies, and its signer is the `key_id` asked about.
    Yes,
    /// An ML-DSA envelope whose key none of the candidates is: its signature
    /// could not be checked (AAC `unchecked`). Never accepted.
    KeyUnresolved,
    /// It does not verify, or another key signed it.
    No,
}

/// Whether `half`'s producer envelope verifies and was made by `key_id`:
/// an Ed25519 envelope under the key it carries, an ML-DSA one under the
/// candidate of `ml_dsa` (raw public keys, [`crate::peer_keys::ml_dsa_keys_in`])
/// its `kid` names (capsule-evidence `verify_producer_envelope_with_keys`).
/// The caller has already required `half["key_id"] == key_id`.
pub(crate) fn signed_by(half: &Value, key_id: &str, ml_dsa: &[Vec<u8>]) -> Signed {
    let candidates: Vec<_> = ml_dsa
        .iter()
        .filter_map(|k| capsule_evidence_lib::cose::ml_dsa_key(k))
        .collect();
    match capsule_evidence_lib::cose::verify_producer_envelope_with_keys(half, &candidates) {
        Ok(verified) if verified.key_id == key_id => Signed::Yes,
        Ok(_) => Signed::No,
        Err(capsule_evidence_lib::cose::EnvelopeCheckError::Unresolved(_)) => Signed::KeyUnresolved,
        Err(capsule_evidence_lib::cose::EnvelopeCheckError::Invalid(_)) => Signed::No,
    }
}

/// The keys a bundle's checkpoint may be signed by for a half signed by
/// `key`: `key` itself, and only when it is the thumbprint of an ML-DSA key
/// the registry names (checkpoints are Ed25519;
/// [`crate::peer_keys::is_ml_dsa_key_id`]), the Ed25519 key the registry
/// gives each peer `accepted` binds
/// `key` to. A peer's two keys are one node's only through that binding,
/// which the operator's map makes by listing both under one peer.
fn checkpoint_keys_for(
    key: &str,
    accepted: &crate::peer_keys::Accepted,
    registry: Option<&str>,
) -> Vec<String> {
    let mut keys = vec![key.to_string()];
    if !crate::peer_keys::is_ml_dsa_key_id(registry, key) {
        return keys;
    }
    for peer in &accepted.peers {
        if let Some(ed25519) = crate::peer_keys::announced_key_in(registry, peer) {
            if crate::peer_keys::peers_for_key_in(registry, key).contains(peer)
                && !keys.contains(&ed25519)
            {
                keys.push(ed25519);
            }
        }
    }
    keys
}

// ---------------------------------------------------------------------------
// Bundle shape
// ---------------------------------------------------------------------------

fn exact_members(value: &Value, members: &[&str]) -> bool {
    value
        .as_object()
        .is_some_and(|m| m.len() == members.len() && members.iter().all(|k| m.contains_key(*k)))
}

/// An exact non-negative integer: never a bool, a float or a string.
fn count(value: &Value) -> Option<u64> {
    value.as_u64()
}

fn hex_str(value: &Value, len: usize) -> bool {
    value.as_str().is_some_and(|s| is_lower_hex(s, len))
}

/// A bundle carries exactly its members, each with exactly its type and
/// canonical spelling: nothing unsigned rides along, and nothing is coerced.
fn bundle_exact(bundle: &Value) -> bool {
    let Some(map) = bundle.as_object() else {
        return false;
    };
    let top = ["record_push_bundle", "capsule", "inclusion", "checkpoint"];
    let expected = top.len()
        + usize::from(map.contains_key(SPLIT_STAGE_RECORDS))
        + usize::from(map.contains_key(CONTROLLER_BINDING));
    if map.len() != expected || !top.iter().all(|k| map.contains_key(*k)) {
        return false;
    }
    if count(&map[BUNDLE_MARKER]) != Some(BUNDLE_VERSION) {
        return false;
    }
    // A declaration is judged when the key is (`peer_keys::accepted_via`);
    // here it need only be an object.
    if map.get(CONTROLLER_BINDING).is_some_and(|b| !b.is_object()) {
        return false;
    }
    let inclusion = &map["inclusion"];
    if !exact_members(inclusion, &["leaf_index", "proof"]) {
        return false;
    }
    let proof = &inclusion["proof"];
    let cp = &map["checkpoint"];
    if !exact_members(proof, &PROOF_FIELDS) || !exact_members(cp, &CHECKPOINT_FIELDS) {
        return false;
    }
    let hashes_ok = ["witness", "peaks_left", "peaks_right"].iter().all(|k| {
        proof[*k]
            .as_array()
            .is_some_and(|hs| hs.iter().all(|h| hex_str(h, 64)))
    });
    let prev_ok = match count(&cp["prev_size"]) {
        Some(0) => cp["prev_root"].as_str() == Some(""),
        Some(_) => hex_str(&cp["prev_root"], 64),
        None => false,
    };
    count(&inclusion["leaf_index"]).is_some()
        && count(&proof["v"]) == Some(1)
        && proof["kind"].as_str() == Some("inclusion")
        && count(&proof["size"]).is_some()
        && count(&proof["leaf_index"]).is_some()
        && hashes_ok
        && count(&cp["v"]) == Some(1)
        && cp["kind"].as_str() == Some("mmr_checkpoint")
        && cp["log_id"].is_string()
        && count(&cp["mmr_size"]).is_some()
        && hex_str(&cp["root"], 64)
        && prev_ok
        && hex_str(&cp["key_id"], 64)
        && cp["timestamp"].is_string()
        && hex_str(&cp["signature"], 128)
}

// ---------------------------------------------------------------------------
// Inclusion and held checkpoints
// ---------------------------------------------------------------------------

fn strings(value: &Value) -> Vec<String> {
    value
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// A checkpoint object as held (the wire fields, no witnesses), rebuilt so its
/// signing digest can be recomputed; `None` when a field is missing or the
/// wrong type.
pub(crate) fn checkpoint_from_value(cp: &Value) -> Option<cll::checkpoint::CheckpointRecord> {
    Some(cll::checkpoint::CheckpointRecord {
        v: u32::try_from(count(&cp["v"])?).ok()?,
        kind: cp["kind"].as_str()?.to_string(),
        log_id: cp["log_id"].as_str()?.to_string(),
        mmr_size: count(&cp["mmr_size"])?,
        root: cp["root"].as_str()?.to_string(),
        prev_size: count(&cp["prev_size"])?,
        prev_root: cp["prev_root"].as_str()?.to_string(),
        key_id: cp["key_id"].as_str()?.to_string(),
        timestamp: cp["timestamp"].as_str()?.to_string(),
        signature: cp["signature"].as_str()?.to_string(),
        witnesses: Vec::new(),
    })
}

/// A bundle's checkpoint and proof, once [`bundle_exact`] held: the checkpoint
/// is signed by one of `checkpoint_keys` (the half's own key, or for an
/// ML-DSA half its peer's Ed25519 key, [`checkpoint_keys_for`]), and the proof
/// puts the half's `capsule_id` at `leaf_index` under the checkpoint's root.
/// Returns the facts to hold and cite, rebuilt from the parsed values.
fn verify_bundle_inclusion(
    capsule_id: &str,
    checkpoint_keys: &[String],
    bundle: &Value,
) -> Option<Map<String, Value>> {
    let checkpoint = checkpoint_from_value(&bundle["checkpoint"])?;
    if !checkpoint_keys.contains(&checkpoint.key_id) {
        return None;
    }
    let key_bytes: [u8; 32] = hex::decode(&checkpoint.key_id).ok()?.try_into().ok()?;
    let key = VerifyingKey::from_bytes(&key_bytes).ok()?;
    let signature_bytes: [u8; 64] = hex::decode(&checkpoint.signature).ok()?.try_into().ok()?;
    let signature = Signature::from_bytes(&signature_bytes);
    key.verify_strict(checkpoint.digest().as_bytes(), &signature)
        .ok()?;

    let p = &bundle["inclusion"]["proof"];
    let proof = cll_named::mmr::InclusionProof {
        v: u32::try_from(count(&p["v"])?).ok()?,
        kind: p["kind"].as_str()?.to_string(),
        size: count(&p["size"])?,
        leaf_index: count(&p["leaf_index"])?,
        witness: strings(&p["witness"]),
        peaks_left: strings(&p["peaks_left"]),
        peaks_right: strings(&p["peaks_right"]),
    };
    let leaf_index = count(&bundle["inclusion"]["leaf_index"])?;
    let root: [u8; 32] = hex::decode(&checkpoint.root).ok()?.try_into().ok()?;
    let body_digest: [u8; 32] = hex::decode(capsule_id).ok()?.try_into().ok()?;
    if !cll_named::mmr::verify_inclusion_with_format(
        cll_named::mmr::LeafFormat::Cll02,
        &root,
        checkpoint.mmr_size,
        leaf_index,
        &body_digest,
        &proof,
    ) {
        return None;
    }

    let held_checkpoint = json!({
        "v": checkpoint.v, "kind": checkpoint.kind, "log_id": checkpoint.log_id,
        "mmr_size": checkpoint.mmr_size, "root": checkpoint.root, "prev_size": checkpoint.prev_size,
        "prev_root": checkpoint.prev_root, "key_id": checkpoint.key_id,
        "timestamp": checkpoint.timestamp, "signature": checkpoint.signature,
    });
    let held_proof = json!({
        "v": proof.v, "kind": proof.kind, "size": proof.size, "leaf_index": proof.leaf_index,
        "witness": proof.witness, "peaks_left": proof.peaks_left, "peaks_right": proof.peaks_right,
    });
    let mut facts = Map::new();
    facts.insert("leaf_index".into(), json!(leaf_index));
    facts.insert("mmr_size".into(), json!(checkpoint.mmr_size));
    facts.insert("checkpoint_digest".into(), json!(checkpoint.digest()));
    facts.insert(
        "inclusion_proof_digest".into(),
        json!(hex::encode(Sha256::digest(
            // Typed integers below the MMR size cap and hex strings: RFC 8785
            // always serializes them, as it does the refusal body.
            evidence_request::jcs::to_string(&held_proof)
                .expect("a held proof serializes")
                .as_bytes()
        ))),
    );
    facts.insert("checkpoint".into(), held_checkpoint);
    facts.insert("inclusion_proof".into(), held_proof);
    Some(facts)
}

/// The inclusion facts already held, one per line of `received-inclusion.jsonl`.
fn held_inclusions(ledger_dir: &Path) -> std::io::Result<Vec<Value>> {
    json_lines(ledger_dir, RECEIVED_INCLUSION_FILENAME)
}

enum History {
    /// This half under this checkpoint is held already: the held row.
    Duplicate(Value),
    /// The checkpoint, or its prev link, gives another root for a size a held
    /// checkpoint already signed: the evidence to keep.
    Equivocation(Value),
    /// Older than the newest held checkpoint, at a size none vouches for.
    Stale,
    Ok,
}

/// The (size, root) pairs a checkpoint signs: its own, and its prev link.
fn signed_roots(cp: &Value) -> Vec<(u64, String)> {
    let mut pairs = Vec::new();
    if let (Some(size), Some(root)) = (count(&cp["mmr_size"]), cp["root"].as_str()) {
        pairs.push((size, root.to_string()));
    }
    if let (Some(size), Some(root)) = (count(&cp["prev_size"]), cp["prev_root"].as_str()) {
        if size > 0 {
            pairs.push((size, root.to_string()));
        }
    }
    pairs
}

/// Judge a verified bundle's checkpoint against those held for the same
/// sender key and log. A burst sharing one checkpoint, and an older
/// checkpoint arriving after a newer one that links back to it, are fine.
fn history_verdict(
    held: &[Value],
    half_capsule_id: &str,
    verified: &Map<String, Value>,
) -> History {
    let new = &verified["checkpoint"];
    let same_log: Vec<&Value> = held
        .iter()
        .filter(|row| {
            row["checkpoint"]["key_id"] == new["key_id"]
                && row["checkpoint"]["log_id"] == new["log_id"]
        })
        .collect();
    if let Some(row) = same_log.iter().find(|row| {
        row["half_capsule_id"].as_str() == Some(half_capsule_id)
            && row["checkpoint_digest"] == verified["checkpoint_digest"]
    }) {
        return History::Duplicate((*row).clone());
    }

    // The first held checkpoint to sign a size is the one a contradiction is
    // reported against.
    let mut known: BTreeMap<u64, (String, &Value)> = BTreeMap::new();
    for row in &same_log {
        for (size, root) in signed_roots(&row["checkpoint"]) {
            known.entry(size).or_insert((root, &row["checkpoint"]));
        }
    }
    for (size, root) in signed_roots(new) {
        if let Some((held_root, held_checkpoint)) = known.get(&size) {
            if *held_root != root {
                return History::Equivocation(json!({
                    "key_id": new["key_id"],
                    "log_id": new["log_id"],
                    "mmr_size": size,
                    "held_root": held_root,
                    "claimed_root": root,
                    "held_checkpoint": held_checkpoint,
                    "claimed_checkpoint": new,
                }));
            }
        }
    }

    let newest = same_log
        .iter()
        .filter_map(|row| count(&row["checkpoint"]["mmr_size"]))
        .max()
        .unwrap_or(0);
    match count(&new["mmr_size"]) {
        Some(size) if size < newest && !known.contains_key(&size) => History::Stale,
        _ => History::Ok,
    }
}

// ---------------------------------------------------------------------------
// Claims on a served half
// ---------------------------------------------------------------------------

fn poc(record: &Value) -> Option<&Map<String, Value>> {
    record
        .pointer("/model_attestation/compute_attestation/x-mesh-poc-v1")
        .and_then(Value::as_object)
}

/// The node a record names as having served it, if any.
fn named_server(record: &Value) -> Option<String> {
    let served_by = poc(record)?
        .get("serving_provenance")?
        .get("served_by_node_id")?
        .as_str()?
        .trim();
    (!served_by.is_empty() && served_by != "unknown").then(|| served_by.to_string())
}

/// Every weights file digest a record names: the producer's
/// `weights_digest.digest` and the host's
/// `serving_provenance.model.weights_digest`. Both are the SHA-256 of the
/// loaded file.
pub(crate) fn weights_claims(record: &Value) -> BTreeSet<String> {
    let ca = record.pointer("/model_attestation/compute_attestation");
    let mut candidates: Vec<String> = Vec::new();
    if let Some(d) = ca
        .and_then(|ca| ca.get("weights_digest"))
        .and_then(|w| w.get("digest"))
        .and_then(Value::as_str)
    {
        candidates.push(d.to_string());
    }
    if let Some(d) = poc(record)
        .and_then(|p| p.get("serving_provenance"))
        .and_then(|sp| sp.get("model"))
        .and_then(|m| m.get("weights_digest"))
        .and_then(Value::as_str)
    {
        candidates.push(d.to_string());
    }
    candidates
        .into_iter()
        .map(|c| c.trim().to_lowercase())
        .filter(|c| is_lower_hex(c, 64))
        .collect()
}

/// The `sha256-<hex>` / `sha256:<hex>` inside `model_attestation.model_id`.
/// mesh-llm names a GGUF model `local-gguf/sha256-<source identity>`. That
/// digest is the file's own SHA-256 only for a single local file; for a
/// Hugging Face GGUF it hashes the repository, revision and file list, and
/// for a split GGUF it hashes the parts. So it names the model, not the
/// weights file.
pub(crate) fn model_id_digest(record: &Value) -> Option<String> {
    let low = record
        .pointer("/model_attestation/model_id")
        .and_then(Value::as_str)?
        .to_lowercase();
    ["sha256-", "sha256:"].iter().find_map(|marker| {
        let at = low.find(marker)?;
        let hex: String = low[at + marker.len()..].chars().take(64).collect();
        is_lower_hex(&hex, 64).then_some(hex)
    })
}

/// Whether a served half names a different model than the requester's own
/// records of the exchange. Weights are held to weights and model ids to
/// model ids. Only a half that names no model id is held, by its weights, to
/// the id the requester asked for: the one thing left to compare.
pub(crate) fn names_other_model(half: &Value, own: &[&Value]) -> bool {
    let theirs = weights_claims(half);
    if theirs.len() > 1 {
        return true;
    }
    let mut asked_weights = BTreeSet::new();
    let mut asked_ids = BTreeSet::new();
    for record in own {
        asked_weights.extend(weights_claims(record));
        asked_ids.extend(model_id_digest(record));
    }
    let disagree = |asked: &BTreeSet<String>, claimed: &BTreeSet<String>| {
        !asked.is_empty() && !claimed.is_empty() && asked.is_disjoint(claimed)
    };
    if disagree(&asked_weights, &theirs) {
        return true;
    }
    match model_id_digest(half) {
        Some(id) => disagree(&asked_ids, &BTreeSet::from([id])),
        None => asked_weights.is_empty() && disagree(&asked_ids, &theirs),
    }
}

/// This node's own requester records of the exchange `request_digest`.
fn own_requested_records(ledger_dir: &Path, request_digest: &str) -> std::io::Result<Vec<Value>> {
    let mut own = Vec::new();
    for line in crate::chain_store::chain_lines(ledger_dir)? {
        let Ok(record) = crate::producer::jcs::decode_record(&line) else {
            continue;
        };
        let requested = poc(&record)
            .and_then(|p| p.get("role"))
            .and_then(Value::as_str)
            == Some("requested");
        if requested
            && record
                .pointer("/effect/request_digest")
                .and_then(Value::as_str)
                == Some(request_digest)
        {
            own.push(record);
        }
    }
    Ok(own)
}

/// The claim checks on a signature-verified served half. The signature only
/// proves who signed; this checks what the signer claims about the exchange
/// (who served it, which model) against this node's own record of it.
pub(crate) fn claims_verdict(
    ledger_dir: &Path,
    half: &Value,
    servers: &[&str],
) -> std::io::Result<Option<&'static str>> {
    if cfg!(feature = "mutant-record-push-skips-claims") {
        return Ok(None);
    }
    if poc(half)
        .and_then(|p| p.get("role"))
        .and_then(Value::as_str)
        != Some("served")
    {
        return Ok(None);
    }
    if named_server(half).is_some_and(|named| !servers.contains(&named.as_str())) {
        return Ok(Some(REASON_SERVED_BY_MISMATCH));
    }
    // No "our own record routed this elsewhere" refusal: the provider's push
    // can arrive before this node seals its own record, and one prompt sent
    // to several peers shares a digest.
    let own = match half
        .pointer("/effect/request_digest")
        .and_then(Value::as_str)
    {
        Some(digest) => own_requested_records(ledger_dir, digest)?,
        None => Vec::new(),
    };
    let own: Vec<&Value> = own
        .iter()
        .filter(|record| named_server(record).is_none_or(|named| servers.contains(&named.as_str())))
        .collect();
    Ok(names_other_model(half, &own).then_some(REASON_MODEL_MISMATCH))
}

// ---------------------------------------------------------------------------
// A split's carried stage records
// ---------------------------------------------------------------------------

/// Every carried stage record verifies on its own, is a valid stage-side
/// block of the main record's split, and is one its receipt names, with no
/// record carried twice. The stage's key is not linked to a node here: the
/// requester never learned the stages' announced keys.
fn split_stage_records_ok(main: &Value, records: &Value, ml_dsa: &[Vec<u8>]) -> bool {
    let candidates: Vec<_> = ml_dsa
        .iter()
        .filter_map(|k| capsule_evidence_lib::cose::ml_dsa_key(k))
        .collect();
    use crate::producer::stage::{
        stage_block_of, CoordinatorReceipt, Side, COORDINATOR_RECEIPT_BLOCK,
    };

    let Some(records) = records.as_array() else {
        return false;
    };
    // Counted before any record is read.
    if records.is_empty() || records.len() > MAX_SPLIT_STAGE_RECORDS {
        return false;
    }
    let Some(receipt) = main
        .pointer("/model_attestation/compute_attestation")
        .and_then(|ca| ca.get(COORDINATOR_RECEIPT_BLOCK))
    else {
        return false;
    };
    let Ok(receipt) = CoordinatorReceipt::from_value(receipt) else {
        return false;
    };
    let named: BTreeSet<&str> = receipt
        .stages
        .iter()
        .flat_map(|stage| {
            stage
                .bundle_ref
                .iter()
                .chain(stage.bundle_refs.iter().flatten())
        })
        .map(|r| r.digest.as_str())
        .collect();
    let key = receipt.split_key();
    let mut seen = BTreeSet::new();
    for record in records {
        let Some(id) = record_id(record) else {
            return false;
        };
        if !named.contains(id) || !seen.insert(id) {
            return false;
        }
        if capsule_evidence_lib::cose::verify_producer_envelope_with_keys(record, &candidates)
            .is_err()
        {
            return false;
        }
        match stage_block_of(record) {
            Ok(Some(block)) if block.side == Side::Stage && block.split_key() == key => {}
            _ => return false,
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record_push_parity::{body_bytes, parity_dir, read_json};

    const NOW: &str = "2026-09-29T00:00:00Z";

    fn corpus() -> Value {
        read_json(&parity_dir().join("corpus/record_push.json"))
    }

    fn case<'a>(corpus: &'a Value, name: &str) -> &'a Value {
        corpus["cases"]
            .as_array()
            .and_then(|cases| cases.iter().find(|c| c["name"] == name))
            .unwrap_or_else(|| panic!("no corpus case {name}"))
    }

    /// Every body in the corpus, cut short at many points, with single bits
    /// flipped, and wrapped as a bundle's half: the receiver answers every
    /// one (received or a signed refusal) and never panics.
    #[test]
    fn no_body_derived_from_the_corpus_makes_the_receiver_panic() {
        let corpus = corpus();
        let dir = tempfile::tempdir().unwrap();
        let key = SigningKey::from_bytes(&[9; 32]);
        let mut answered = 0usize;
        for case in corpus["cases"].as_array().unwrap() {
            let receiver = Receiver {
                ledger_dir: dir.path(),
                signing_key: &key,
                peer_keys: case["node"]["peer_keys_env"].as_str(),
                record_at_completion_off: false,
                rejected_log_limit: MAX_REJECTED_LOG_BYTES,
                announced: crate::peer_keys::NONE_ANNOUNCED,
            };
            for push in case["pushes"].as_array().unwrap() {
                let body = body_bytes(push);
                let mut variants: Vec<Vec<u8>> = (0..body.len())
                    .step_by(97)
                    .map(|cut| body[..cut].to_vec())
                    .collect();
                for at in (0..body.len()).step_by(89) {
                    let mut flipped = body.clone();
                    flipped[at] ^= 0x20;
                    variants.push(flipped);
                }
                if let Ok(half) = serde_json::from_slice::<Value>(&body) {
                    variants.push(json!({"record_push_bundle": 1, "capsule": half, "inclusion": {}, "checkpoint": {}}).to_string().into_bytes());
                }
                for variant in variants {
                    let reply = receive(&receiver, &variant, push["sender"].as_str(), NOW)
                        .expect("local writes succeed");
                    assert!(
                        reply["status"] == "received"
                            || reply["sig"].as_str().is_some_and(|s| s.len() == 128),
                        "every answer is a receipt or a signed refusal: {reply}"
                    );
                    answered += 1;
                }
            }
        }
        assert!(answered > 5_000, "the sweep covered {answered} bodies");
    }

    /// A push that verifies but cannot be stored is an error, never a
    /// success reply: the bridge then acks nothing and the peer retries.
    #[test]
    fn a_verified_push_that_cannot_be_stored_is_not_received() {
        let corpus = corpus();
        let valid = case(&corpus, "bundle_valid");
        let dir = tempfile::tempdir().unwrap();
        let not_a_directory = dir.path().join("ledger");
        std::fs::write(
            &not_a_directory,
            b"a file where the ledger directory should be",
        )
        .unwrap();
        let key = SigningKey::from_bytes(&[9; 32]);
        let receiver = Receiver {
            ledger_dir: &not_a_directory,
            signing_key: &key,
            peer_keys: valid["node"]["peer_keys_env"].as_str(),
            record_at_completion_off: false,
            rejected_log_limit: MAX_REJECTED_LOG_BYTES,
            announced: crate::peer_keys::NONE_ANNOUNCED,
        };
        let push = &valid["pushes"][0];
        assert!(receive(&receiver, &body_bytes(push), push["sender"].as_str(), NOW).is_err());
    }

    /// The receiver holds nothing it refused: after every refused push in the
    /// corpus, no held-artifact store has grown.
    #[test]
    fn a_refused_push_holds_nothing() {
        let corpus = corpus();
        let key = SigningKey::from_bytes(&[9; 32]);
        for case in corpus["cases"].as_array().unwrap() {
            let dir = tempfile::tempdir().unwrap();
            let receiver = Receiver {
                ledger_dir: dir.path(),
                signing_key: &key,
                peer_keys: case["node"]["peer_keys_env"].as_str(),
                record_at_completion_off: case["node"]["record_at_completion"] == "off",
                rejected_log_limit: MAX_REJECTED_LOG_BYTES,
                announced: crate::peer_keys::NONE_ANNOUNCED,
            };
            for push in case["pushes"].as_array().unwrap() {
                let held = |name: &str| {
                    std::fs::read_to_string(dir.path().join(name))
                        .map(|t| t.lines().count())
                        .unwrap_or(0)
                };
                let before: Vec<usize> = [
                    RECEIVED_CAPSULES_FILENAME,
                    RECEIVED_PROVENANCE_FILENAME,
                    RECEIVED_INCLUSION_FILENAME,
                    RECEIVED_SPLIT_STAGE_FILENAME,
                ]
                .iter()
                .map(|n| held(n))
                .collect();
                let reply =
                    receive(&receiver, &body_bytes(push), push["sender"].as_str(), NOW).unwrap();
                if reply.get("reason").is_some() {
                    let after: Vec<usize> = [
                        RECEIVED_CAPSULES_FILENAME,
                        RECEIVED_PROVENANCE_FILENAME,
                        RECEIVED_INCLUSION_FILENAME,
                        RECEIVED_SPLIT_STAGE_FILENAME,
                    ]
                    .iter()
                    .map(|n| held(n))
                    .collect();
                    assert_eq!(before, after, "{} held something it refused", case["name"]);
                }
            }
        }
    }

    fn receiver<'a>(
        dir: &'a Path,
        key: &'a SigningKey,
        case: &'a Value,
        limit: u64,
    ) -> Receiver<'a> {
        Receiver {
            ledger_dir: dir,
            signing_key: key,
            peer_keys: case["node"]["peer_keys_env"].as_str(),
            record_at_completion_off: false,
            rejected_log_limit: limit,
            announced: crate::peer_keys::NONE_ANNOUNCED,
        }
    }

    fn lines(dir: &Path, name: &str) -> usize {
        std::fs::read_to_string(dir.join(name))
            .map(|t| t.lines().count())
            .unwrap_or(0)
    }

    /// A resent genuine record (a retry, or a replay) is acknowledged every
    /// time and stored once.
    #[test]
    fn a_hundred_resends_of_one_record_hold_it_once() {
        let corpus = corpus();
        let key = SigningKey::from_bytes(&[9; 32]);
        for name in ["bare_valid", "bundle_valid"] {
            let valid = case(&corpus, name);
            let dir = tempfile::tempdir().unwrap();
            let node = receiver(dir.path(), &key, valid, MAX_REJECTED_LOG_BYTES);
            let push = &valid["pushes"][0];
            for _ in 0..100 {
                let reply =
                    receive(&node, &body_bytes(push), push["sender"].as_str(), NOW).unwrap();
                assert_eq!(reply["status"], "received", "{name}");
            }
            for store in [RECEIVED_CAPSULES_FILENAME, RECEIVED_PROVENANCE_FILENAME] {
                assert_eq!(lines(dir.path(), store), 1, "{name}: {store}");
            }
            let inclusions = if name == "bundle_valid" { 1 } else { 0 };
            assert_eq!(
                lines(dir.path(), RECEIVED_INCLUSION_FILENAME),
                inclusions,
                "{name}"
            );
        }
    }

    /// The rejected-push log stops growing at its cap; the refusals still go
    /// out, signed, and the drops are counted.
    #[test]
    fn the_rejected_log_stops_at_its_cap_and_counts_what_it_drops() {
        let corpus = corpus();
        let unknown = case(&corpus, "bare_key_mismatch");
        let dir = tempfile::tempdir().unwrap();
        let key = SigningKey::from_bytes(&[9; 32]);
        // An unknown key's refusals get a sixteenth of the cap: 2,000 bytes.
        let limit = 32_000;
        let node = receiver(dir.path(), &key, unknown, limit);
        let push = &unknown["pushes"][0];
        let before = rejected_log_drops();
        for _ in 0..200 {
            let reply = receive(&node, &body_bytes(push), push["sender"].as_str(), NOW).unwrap();
            assert_eq!(reply["reason"], REASON_SIGNATURE_UNVERIFIED);
            assert!(reply["sig"].as_str().is_some_and(|s| s.len() == 128));
        }
        let size = std::fs::metadata(dir.path().join(REJECTED_PUSHES_FILENAME))
            .unwrap()
            .len();
        assert!(size <= limit / UNAUTHENTICATED_LOG_SHARE, "{size} bytes");
        let written = lines(dir.path(), REJECTED_PUSHES_FILENAME);
        assert!(written > 0 && written < 200);
        assert!(rejected_log_drops() - before >= u64::try_from(200 - written).unwrap());
    }

    /// A crash between the writes of one push leaves it un-held (the
    /// provenance line is written last), so a replay completes it: every
    /// stage record present once, the half once, then the provenance.
    #[test]
    fn a_replay_after_a_crash_between_stage_writes_completes_the_split() {
        let corpus = corpus();
        let valid = case(&corpus, "split_valid");
        let key = SigningKey::from_bytes(&[9; 32]);
        let reference = tempfile::tempdir().unwrap();
        let push = &valid["pushes"][0];
        let node = receiver(reference.path(), &key, valid, MAX_REJECTED_LOG_BYTES);
        let reply = receive(&node, &body_bytes(push), push["sender"].as_str(), NOW).unwrap();
        assert_eq!(reply["status"], "received");
        let stages = lines(reference.path(), RECEIVED_SPLIT_STAGE_FILENAME);
        assert!(stages >= 2, "the case carries a split's stage records");

        // The crash: the half and the first stage record reached disk, the
        // rest and the provenance line did not.
        let dir = tempfile::tempdir().unwrap();
        for name in [RECEIVED_CAPSULES_FILENAME, RECEIVED_SPLIT_STAGE_FILENAME] {
            let text = std::fs::read_to_string(reference.path().join(name)).unwrap();
            let first = text.lines().next().unwrap();
            std::fs::write(dir.path().join(name), format!("{first}\n")).unwrap();
        }
        let node = receiver(dir.path(), &key, valid, MAX_REJECTED_LOG_BYTES);
        let again = receive(&node, &body_bytes(push), push["sender"].as_str(), NOW).unwrap();
        assert_eq!(again["status"], "received");
        assert_eq!(lines(dir.path(), RECEIVED_SPLIT_STAGE_FILENAME), stages);
        assert_eq!(lines(dir.path(), RECEIVED_CAPSULES_FILENAME), 1);
        assert_eq!(lines(dir.path(), RECEIVED_PROVENANCE_FILENAME), 1);
        // Held now: a further replay adds nothing.
        receive(&node, &body_bytes(push), push["sender"].as_str(), NOW).unwrap();
        assert_eq!(lines(dir.path(), RECEIVED_SPLIT_STAGE_FILENAME), stages);
    }

    /// One torn line in a held store (a crash mid-write) is skipped and
    /// counted; it does not fail later pushes.
    #[test]
    fn a_torn_line_in_the_held_stores_is_skipped_not_fatal() {
        let corpus = corpus();
        let valid = case(&corpus, "bundle_valid");
        let dir = tempfile::tempdir().unwrap();
        // A torn write: a fragment with NO newline after it.
        for store in [RECEIVED_INCLUSION_FILENAME, RECEIVED_PROVENANCE_FILENAME] {
            std::fs::write(dir.path().join(store), b"{\"half_capsule_id\": \"ab").unwrap();
        }
        let key = SigningKey::from_bytes(&[9; 32]);
        let node = receiver(dir.path(), &key, valid, MAX_REJECTED_LOG_BYTES);
        let push = &valid["pushes"][0];
        let before = torn_lines_skipped();
        let reply = receive(&node, &body_bytes(push), push["sender"].as_str(), NOW).unwrap();
        assert_eq!(reply["status"], "received");
        assert!(reply["inclusion"].is_object());
        assert!(torn_lines_skipped() - before >= 2);
        // The genuine lines written after the fragment survive it: each store
        // now holds the fragment and one whole line that parses.
        for store in [RECEIVED_INCLUSION_FILENAME, RECEIVED_PROVENANCE_FILENAME] {
            let rows = json_lines(dir.path(), store).unwrap();
            assert_eq!(rows.len(), 1, "{store}");
        }
        assert_eq!(
            held_inclusions(dir.path()).unwrap()[0]["half_capsule_id"],
            reply["inclusion"]["half_capsule_id"]
        );
        // And they are read back as held: a resend is a replay, stored once.
        let again = receive(&node, &body_bytes(push), push["sender"].as_str(), NOW).unwrap();
        assert_eq!(again, reply);
        assert_eq!(
            json_lines(dir.path(), RECEIVED_PROVENANCE_FILENAME)
                .unwrap()
                .len(),
            1
        );
    }

    /// Anyone can send unauthenticated pushes; their refusals use only a
    /// small share of the log, and never crowd out an authenticated one.
    #[test]
    fn an_unauthenticated_flood_cannot_crowd_out_an_authenticated_refusal() {
        let corpus = corpus();
        let unknown = case(&corpus, "bare_key_mismatch");
        let lie = case(&corpus, "claims_served_by_other");
        let dir = tempfile::tempdir().unwrap();
        let own: String = lie["node"]["own_records"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r.to_string() + "\n")
            .collect();
        std::fs::write(dir.path().join("capsules.jsonl"), own).unwrap();
        let key = SigningKey::from_bytes(&[9; 32]);
        let limit = 32_000;
        let flood = receiver(dir.path(), &key, unknown, limit);
        let push = &unknown["pushes"][0];
        for _ in 0..2_000 {
            receive(&flood, &body_bytes(push), push["sender"].as_str(), NOW).unwrap();
        }
        let size = std::fs::metadata(dir.path().join(REJECTED_PUSHES_FILENAME))
            .unwrap()
            .len();
        assert!(
            size <= limit / UNAUTHENTICATED_LOG_SHARE,
            "the flood kept to its share: {size} bytes"
        );
        let known = receiver(dir.path(), &key, lie, limit);
        let push = &lie["pushes"][0];
        let reply = receive(&known, &body_bytes(push), push["sender"].as_str(), NOW).unwrap();
        assert_eq!(reply["reason"], REASON_SERVED_BY_MISMATCH);
        let logged = json_lines(dir.path(), REJECTED_PUSHES_FILENAME).unwrap();
        assert_eq!(logged.last().unwrap()["reason"], REASON_SERVED_BY_MISMATCH);
    }

    /// The server a served half names must be a peer its key is bound to:
    /// pushing it under the named server's id does not make that true.
    #[test]
    fn a_served_half_naming_another_server_is_refused_under_that_servers_id() {
        let corpus = corpus();
        let lie = case(&corpus, "claims_served_by_other");
        let dir = tempfile::tempdir().unwrap();
        let own: String = lie["node"]["own_records"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r.to_string() + "\n")
            .collect();
        std::fs::write(dir.path().join("capsules.jsonl"), own).unwrap();
        let key = SigningKey::from_bytes(&[9; 32]);
        let node = receiver(dir.path(), &key, lie, MAX_REJECTED_LOG_BYTES);
        let push = &lie["pushes"][0];
        let body = body_bytes(push);
        let half: Value = serde_json::from_slice(&body).unwrap();
        let named = named_server(&half).expect("the half names a server");
        assert_ne!(Some(named.as_str()), push["sender"].as_str());
        let reply = receive(&node, &body, Some(&named), NOW).unwrap();
        assert_eq!(reply["reason"], REASON_SERVED_BY_MISMATCH, "{reply}");
    }

    /// An unknown key is refused before its record's bytes are checked:
    /// even a record that would fail every check gets the identity refusal.
    /// A known key reaches the checks whatever sender id it arrives under.
    #[test]
    fn an_unknown_key_is_refused_before_its_bytes_are_checked() {
        let corpus = corpus();
        let malformed = case(&corpus, "structure_approver");
        let dir = tempfile::tempdir().unwrap();
        let key = SigningKey::from_bytes(&[9; 32]);
        let node = receiver(dir.path(), &key, malformed, MAX_REJECTED_LOG_BYTES);
        let push = &malformed["pushes"][0];
        for sender in [push["sender"].as_str(), Some("nobody")] {
            let known = receive(&node, &body_bytes(push), sender, NOW).unwrap();
            assert_eq!(
                known["reason"], REASON_REQUEST_MALFORMED,
                "a known key reaches the checks under {sender:?}"
            );
        }
        let mut stranger = malformed.clone();
        stranger["node"]["peer_keys_env"] =
            case(&corpus, "bare_key_mismatch")["node"]["peer_keys_env"].clone();
        let node = receiver(dir.path(), &key, &stranger, MAX_REJECTED_LOG_BYTES);
        let mut unknown = Value::Null;
        let log = crate::commitment::tests::logged(|| {
            unknown = receive(&node, &body_bytes(push), push["sender"].as_str(), NOW).unwrap();
        });
        assert_eq!(unknown["reason"], REASON_SIGNATURE_UNVERIFIED);
        // The node's log says which check refused (#650): the key is not one
        // its registry gives, not a signature that failed to verify.
        assert!(log.contains(DETAIL_KEY_NOT_ACCEPTED), "{log}");
        // A refusal the capped jsonl no longer takes is not logged either: a
        // flood cannot grow the node log past the cap's worth of lines.
        let full = receiver(dir.path(), &key, &stranger, 1);
        let log = crate::commitment::tests::logged(|| {
            receive(&full, &body_bytes(push), push["sender"].as_str(), NOW).unwrap();
        });
        assert!(!log.contains(DETAIL_KEY_NOT_ACCEPTED), "{log}");
    }

    /// A refusal's time is whole seconds, and its signature is over the
    /// value it carries, with or without a refused key (#447).
    #[test]
    fn a_refusal_signs_its_time_in_whole_seconds() {
        let key = SigningKey::from_bytes(&[9; 32]);
        for refused in [None, Some("cd".repeat(32))] {
            let reply = refusal(
                &key,
                &"ab".repeat(32),
                REASON_REQUEST_MALFORMED,
                "2026-11-28T12:00:00.719Z",
                refused.as_deref(),
            );
            assert_eq!(reply["issued_at"], "2026-11-28T12:00:00Z");
            let mut body = json!({
                "issued_at": reply["issued_at"],
                "reason": reply["reason"],
                "request_digest": reply["request_digest"],
            });
            if let Some(refused) = &refused {
                body["refused_key_id"] = json!(refused);
            }
            let sig: [u8; 64] = hex::decode(reply["sig"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
            key.verifying_key()
                .verify_strict(
                    evidence_request::jcs::to_string(&body).unwrap().as_bytes(),
                    &Signature::from_bytes(&sig),
                )
                .expect("signed over the time it carries");
        }
    }

    /// A delivered verdict goes to the referee's door, not the record
    /// checks: a malformed one is refused, signed, and logged without an id.
    #[test]
    fn a_malformed_delivered_verdict_is_refused_signed() {
        let dir = tempfile::tempdir().unwrap();
        let key = SigningKey::from_bytes(&[9; 32]);
        let node = Receiver {
            ledger_dir: dir.path(),
            signing_key: &key,
            peer_keys: None,
            record_at_completion_off: false,
            rejected_log_limit: MAX_REJECTED_LOG_BYTES,
            announced: crate::peer_keys::NONE_ANNOUNCED,
        };
        let body = br#"{"adjudication_delivery": 1, "verdict_capsule": {}, "extra": 1}"#;
        let reply = receive(&node, body, Some("node-c"), NOW).unwrap();
        assert_eq!(reply["reason"], REASON_REQUEST_MALFORMED);
        assert!(reply.get("status").is_none(), "never a receipt");
        assert_eq!(reply["request_digest"], hex::encode(Sha256::digest(body)));
        let signed = evidence_request::jcs::to_string(&json!({
            "issued_at": NOW, "reason": REASON_REQUEST_MALFORMED, "request_digest": reply["request_digest"],
        }))
        .unwrap();
        let sig: [u8; 64] = hex::decode(reply["sig"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        key.verifying_key()
            .verify_strict(signed.as_bytes(), &Signature::from_bytes(&sig))
            .expect("signed by this node");
        let logged = std::fs::read_to_string(dir.path().join(REJECTED_PUSHES_FILENAME)).unwrap();
        assert!(logged.contains("\"capsule_id\":null"));
    }

    // A half and the requester's record of one exchange, with the model id
    // and weights fields each names. The u844 live run's shape: a Hugging
    // Face GGUF named `local-gguf/sha256-<identity>`, whose host and
    // producer both name the file's own SHA-256.
    const HF_ID: &str =
        "local-gguf/sha256-cd3f391dbff00e71a7ee53da8deb2510119fc16ab703f310c301c3a60357a7a9";
    const Q8_FILE: &str = "ca59ca7f13d0e15a8cfa77bd17e65d24f6844b554a7b6c12e07a5f89ff76844e";
    const OTHER_FILE: &str = "2222222222222222222222222222222222222222222222222222222222222222";

    fn requested(model_id: &str) -> Value {
        json!({
            "effect": {"request_digest": "b".repeat(64)},
            "model_attestation": {
                "model_id": model_id,
                "compute_attestation": {"x-mesh-poc-v1": {"role": "requested"}}
            }
        })
    }

    fn served(model_id: Option<&str>, producer: &str, host: &str) -> Value {
        let mut half = json!({
            "effect": {"request_digest": "b".repeat(64)},
            "model_attestation": {"compute_attestation": {
                "weights_digest": {"digest_alg": "SHA-256", "digest": producer, "scope": "file"},
                "x-mesh-poc-v1": {
                    "role": "served",
                    "serving_provenance": {"served_by_node_id": "node-a", "model": {"weights_digest": host}}
                }
            }}
        });
        if let Some(id) = model_id {
            half["model_attestation"]["model_id"] = json!(id);
        }
        half
    }

    /// MUTANT: count the model id's digest as a weights claim again and this
    /// fails: the half then names two weights and is refused.
    #[test]
    fn a_hugging_face_half_naming_the_asked_model_id_is_received() {
        let half = served(Some(HF_ID), Q8_FILE, Q8_FILE);
        assert!(!names_other_model(&half, &[&requested(HF_ID)]));
        assert!(
            !names_other_model(&half, &[]),
            "before our record is sealed"
        );

        let dir = tempfile::tempdir().unwrap();
        let line = serde_json::to_string(&requested(HF_ID)).unwrap();
        std::fs::write(dir.path().join("capsules.jsonl"), line + "\n").unwrap();
        assert_eq!(
            claims_verdict(dir.path(), &half, &["node-a"]).unwrap(),
            None
        );
    }

    #[test]
    fn a_half_naming_another_model_id_than_asked_is_refused() {
        let other_id = format!("local-gguf/sha256-{OTHER_FILE}");
        let half = served(Some(&other_id), Q8_FILE, Q8_FILE);
        assert!(names_other_model(&half, &[&requested(HF_ID)]));
    }

    /// Attack D, case 1: one weights field changed.
    #[test]
    fn a_half_whose_weights_fields_disagree_is_refused() {
        let half = served(Some(HF_ID), Q8_FILE, OTHER_FILE);
        assert!(names_other_model(&half, &[&requested(HF_ID)]));
        assert!(names_other_model(&half, &[]));
    }

    /// A half that names no model id is held by its weights to the digest in
    /// the id we asked for (a single local GGUF names its file).
    #[test]
    fn a_half_naming_no_model_id_is_held_to_the_asked_id_digest() {
        let local_id = format!("local-gguf/sha256-{Q8_FILE}");
        assert!(!names_other_model(
            &served(None, Q8_FILE, Q8_FILE),
            &[&requested(&local_id)]
        ));
        assert!(names_other_model(
            &served(None, OTHER_FILE, OTHER_FILE),
            &[&requested(&local_id)]
        ));
    }

    #[test]
    fn a_model_id_without_a_full_digest_names_none() {
        assert_eq!(
            model_id_digest(&requested("local-gguf/sha256-4ff195f73917d9c2")),
            None
        );
        assert_eq!(model_id_digest(&requested("qwen2.5-0.5b-instruct")), None);
        assert_eq!(
            model_id_digest(&requested(&HF_ID.to_uppercase())).as_deref(),
            Some(&HF_ID["local-gguf/sha256-".len()..])
        );
    }

    /// The refusal's signed body and a held proof's digest are now RFC 8785
    /// from the evidence-request crate, where this module had its own
    /// sorted-keys compact writer. On every value those two carry (ASCII and
    /// non-ASCII text, control characters, integers up to the MMR size cap,
    /// arrays of hex) the bytes are the same as the old writer's, which this
    /// test keeps as the reference (#368, plan step 3).
    #[test]
    fn the_signed_bytes_are_the_same_as_the_old_sorted_compact_writer() {
        fn old(value: &Value) -> String {
            fn sorted(value: &Value) -> Value {
                match value {
                    Value::Object(map) => {
                        let ordered: BTreeMap<&String, Value> =
                            map.iter().map(|(k, v)| (k, sorted(v))).collect();
                        Value::Object(ordered.into_iter().map(|(k, v)| (k.clone(), v)).collect())
                    }
                    Value::Array(items) => Value::Array(items.iter().map(sorted).collect()),
                    other => other.clone(),
                }
            }
            sorted(value).to_string()
        }
        let cases = [
            json!({"request_digest": "ab".repeat(32), "reason": "bundle_malformed",
                   "issued_at": "2026-11-24T00:00:00Z", "refused_key_id": "cd".repeat(32)}),
            json!({"reason": "r\u{e9}sum\u{e9} \u{1F600}", "issued_at": "tab\there\nline\u{1}"}),
            json!({"v": 1, "kind": "mmr_inclusion", "size": (1u64 << 50) - 1, "leaf_index": 0,
                   "witness": ["00".repeat(32), "ff".repeat(32)], "peaks_left": [], "peaks_right": ["aa".repeat(32)]}),
        ];
        for case in cases {
            assert_eq!(
                evidence_request::jcs::to_string(&case).unwrap(),
                old(&case),
                "{case}"
            );
        }
    }
}

/// The AAC post-quantum vectors (`vectors/pq-mldsa/`, agent-action-capsule
/// 15ef4e5f) through this node's record check: each record's verdict, as the
/// door reads it from the candidates a peer's registry entry gives.
#[cfg(test)]
mod pq_mldsa_vectors {
    use super::{signed_by, Signed};
    use serde_json::Value;

    fn vectors(name: &str) -> Vec<Value> {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../vectors/pq-mldsa/");
        let text = std::fs::read_to_string(format!("{path}{name}/vectors.json")).unwrap();
        serde_json::from_str::<Value>(&text).unwrap()["cases"]
            .as_array()
            .unwrap()
            .clone()
    }

    /// A case's candidate COSE_Keys as the registry holds keys: the raw
    /// public key (an ML-DSA one is a candidate, any other is not).
    fn raw_keys(case: &Value) -> Vec<Vec<u8>> {
        case["keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| {
                let cbor = hex::decode(k.as_str().unwrap()).unwrap();
                agent_action_capsule::cosekey::parse(&cbor).unwrap().public
            })
            .collect()
    }

    #[test]
    fn every_record_case_gets_its_verdict() {
        let cases = vectors("record");
        assert_eq!(cases.len(), 23);
        for case in &cases {
            let record = &case["record"];
            let key_id = record["key_id"].as_str().unwrap();
            let got = signed_by(record, key_id, &raw_keys(case));
            let want = match case["expected"]["verdict"].as_str().unwrap() {
                "authored" => Signed::Yes,
                "unchecked" => Signed::KeyUnresolved,
                "invalid" => Signed::No,
                other => panic!("verdict {other}"),
            };
            assert_eq!(got, want, "{}", case["name"]);
        }
    }

    #[test]
    fn a_record_with_no_candidate_is_never_accepted() {
        for case in &vectors("record") {
            let record = &case["record"];
            let key_id = record["key_id"].as_str().unwrap();
            assert_ne!(
                signed_by(record, key_id, &[]),
                Signed::Yes,
                "{}",
                case["name"]
            );
        }
    }

    /// The envelope cases the door's conversion of registry keys can meet:
    /// each verifies exactly when the vector says, -8 included. An OKP or
    /// mislabelled candidate never becomes an ML-DSA one.
    #[test]
    fn every_envelope_case_verifies_as_the_vector_says() {
        let cases = vectors("envelope");
        assert_eq!(cases.len(), 11);
        for case in &cases {
            let candidates: Vec<_> = raw_keys(case)
                .iter()
                .filter_map(|k| capsule_evidence_lib::cose::ml_dsa_key(k))
                .collect();
            let envelope = hex::decode(case["envelope"].as_str().unwrap()).unwrap();
            let result = capsule_evidence_lib::cose::verify_envelope_with_keys(
                case["capsule_id"].as_str().unwrap(),
                &envelope,
                &candidates,
            );
            assert_eq!(
                result.ok,
                case["expected"]["ok"].as_bool().unwrap(),
                "{}",
                case["name"]
            );
        }
    }

    /// A 96-hex `key_id` (an ML-DSA-87 SHA-384 thumbprint) is a key's form
    /// at the door; 64 stays one, anything else is not.
    #[test]
    fn key_id_forms() {
        assert!(super::is_key_id(&"a".repeat(64)));
        assert!(super::is_key_id(&"a".repeat(96)));
        assert!(!super::is_key_id(&"a".repeat(80)));
        assert!(!super::is_key_id(&"A".repeat(64)));
    }
}

/// A pushed half its peer signed with ML-DSA, under that peer's Ed25519
/// checkpoint (Mesh-LLM/capsules-plugin#465).
#[cfg(test)]
mod named_leaf {
    use super::*;
    use cll_named::mmr::{add_leaf, inclusion_proof, LeafFormat, MemoryNodeStore, NodeReader};

    /// A signed one-record bundle whose log uses `leaf`, and whether it
    /// verifies.
    fn verifies(leaf: LeafFormat) -> bool {
        let signer = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let key_id = hex::encode(signer.verifying_key().to_bytes());
        let capsule_id = [5u8; 32];
        let mut nodes = MemoryNodeStore::new();
        let value = leaf.leaf(0, &capsule_id).unwrap();
        add_leaf(&mut nodes, value).unwrap();
        let mut checkpoint = cll::checkpoint::CheckpointRecord {
            v: 1,
            kind: "mmr_checkpoint".to_string(),
            log_id: "node".to_string(),
            mmr_size: nodes.size(),
            root: hex::encode(nodes.node(0)),
            prev_size: 0,
            prev_root: String::new(),
            key_id: key_id.clone(),
            timestamp: "2026-12-26T12:00:00Z".to_string(),
            signature: String::new(),
            witnesses: Vec::new(),
        };
        checkpoint.signature =
            cll::checkpoint::try_sign_checkpoint_digest(&checkpoint, &signer).unwrap();
        let proof = inclusion_proof(&nodes, 0, nodes.size()).unwrap();
        let bundle = json!({
            "checkpoint": checkpoint,
            "inclusion": {
                "leaf_index": 0,
                "proof": {
                    "v": proof.v, "kind": proof.kind, "size": proof.size,
                    "leaf_index": proof.leaf_index, "witness": proof.witness,
                    "peaks_left": proof.peaks_left, "peaks_right": proof.peaks_right,
                },
            },
        });
        verify_bundle_inclusion(&hex::encode(capsule_id), &[key_id], &bundle).is_some()
    }

    #[test]
    fn a_pushed_bundle_needs_the_cll_02_leaf() {
        assert!(verifies(LeafFormat::Cll02));
        assert!(!verifies(LeafFormat::Mmr01));
    }
}

#[cfg(test)]
mod ml_dsa_push {
    use super::*;
    use crate::capsule_evidence::CapsuleState;
    use capsule_evidence_lib::mldsa::MlDsaSigningKey;

    const NOW: &str = "2026-10-28T12:00:00Z";

    /// A real bundle whose half is enveloped again under `key`: its
    /// `capsule_id`, and so its inclusion under the Ed25519 checkpoint, is
    /// unchanged. Also the sender's Ed25519 key (hex).
    fn ml_dsa_bundle(dir: &Path, key: &MlDsaSigningKey) -> (Value, String) {
        let mut body = crate::record_push_bridge::tests::real_bundle(dir);
        let ed = hex::encode(
            CapsuleState::open(dir, "rust-node")
                .unwrap()
                .signing_key()
                .verifying_key()
                .to_bytes(),
        );
        let half = body["capsule"].as_object_mut().unwrap();
        half.remove("signature");
        half.remove("key_id");
        capsule_evidence_lib::capsule::attach_producer_envelope(&mut body["capsule"], key).unwrap();
        assert_eq!(
            body["capsule"]["key_id"].as_str().unwrap(),
            capsule_evidence_lib::cose::key_id(key)
        );
        (body, ed)
    }

    fn key() -> MlDsaSigningKey {
        MlDsaSigningKey::from_seed(agent_action_capsule::cosekey::ALG_MLDSA65, &[5u8; 32]).unwrap()
    }

    fn push(
        receiver: &CapsuleState,
        configured: Option<&str>,
        announced: &BTreeMap<String, String>,
        body: &Value,
    ) -> Value {
        let node = Receiver {
            ledger_dir: receiver.ledger_dir(),
            signing_key: receiver.signing_key(),
            peer_keys: configured,
            announced,
            record_at_completion_off: false,
            rejected_log_limit: MAX_REJECTED_LOG_BYTES,
        };
        receive_via(
            &node,
            &body.to_string().into_bytes(),
            Some("node-n"),
            NOW,
            "push",
        )
        .unwrap()
        .0
    }

    fn fixture(key: &MlDsaSigningKey) -> (tempfile::TempDir, CapsuleState, Value, String, String) {
        let sender = tempfile::tempdir().unwrap();
        let (body, ed) = ml_dsa_bundle(sender.path(), key);
        let receiving = tempfile::tempdir().unwrap();
        let receiver = CapsuleState::open(receiving.path(), "receiver").unwrap();
        (receiving, receiver, body, ed, hex::encode(key.public_key()))
    }

    #[test]
    fn both_keys_under_one_name_receive_the_half_with_its_checkpoint() {
        let (_dir, receiver, body, ed, ml) = fixture(&key());
        let configured = json!({"node-n": [ed, ml]}).to_string();
        let reply = push(&receiver, Some(&configured), &BTreeMap::new(), &body);
        assert_eq!(reply["status"], "received", "{reply}");
        assert!(reply.get("inclusion").is_some(), "{reply}");
    }

    #[test]
    fn an_ml_dsa_key_listed_under_the_announced_peer_id_is_that_peers() {
        let (_dir, receiver, body, ed, ml) = fixture(&key());
        let announced = BTreeMap::from([("node-n".to_string(), ed)]);
        let configured = json!({"node-n": ml}).to_string();
        let reply = push(&receiver, Some(&configured), &announced, &body);
        assert_eq!(reply["status"], "received", "{reply}");
    }

    #[test]
    fn keys_under_two_names_do_not_bind_the_checkpoint() {
        let (_dir, receiver, body, ed, ml) = fixture(&key());
        let announced = BTreeMap::from([("node-n".to_string(), ed)]);
        let configured = json!({"another-label": ml}).to_string();
        let reply = push(&receiver, Some(&configured), &announced, &body);
        assert_eq!(reply["reason"], REASON_INCLUSION_UNVERIFIED, "{reply}");
    }

    #[test]
    fn an_unlisted_ml_dsa_key_is_not_accepted() {
        let (_dir, receiver, body, ed, _) = fixture(&key());
        let announced = BTreeMap::from([("node-n".to_string(), ed)]);
        let reply = push(&receiver, None, &announced, &body);
        assert_eq!(reply["reason"], REASON_SIGNATURE_UNVERIFIED, "{reply}");
    }

    /// An operator that names the key by its thumbprint alone gives no key to
    /// check the signature under: unchecked, so refused.
    #[test]
    fn a_thumbprint_without_its_key_leaves_the_signature_unchecked() {
        let (_dir, receiver, body, ed, _) = fixture(&key());
        let thumb = capsule_evidence_lib::cose::key_id(&key());
        let configured = json!({"node-n": [ed, thumb]}).to_string();
        let reply = push(&receiver, Some(&configured), &BTreeMap::new(), &body);
        assert_eq!(reply["reason"], REASON_SIGNATURE_UNVERIFIED, "{reply}");
        assert!(
            !lines_with(receiver.ledger_dir(), RECEIVED_CAPSULES_FILENAME),
            "nothing held"
        );
    }

    #[test]
    fn a_half_under_the_receivers_own_ml_dsa_key_is_refused() {
        let own = crate::chain_store::test_ml_dsa_key();
        let (_dir, receiver, body, ed, ml) = fixture(&own);
        let configured = json!({"node-n": [ed, ml]}).to_string();
        let reply = push(&receiver, Some(&configured), &BTreeMap::new(), &body);
        assert_eq!(reply["reason"], REASON_SIGNATURE_UNVERIFIED, "{reply}");
    }

    #[test]
    fn an_altered_ml_dsa_half_is_refused() {
        let (_dir, receiver, mut body, ed, ml) = fixture(&key());
        let sig = body["capsule"]["signature"].as_str().unwrap().to_string();
        let flipped = format!(
            "{}{}",
            &sig[..sig.len() - 2],
            if sig.ends_with("00") { "01" } else { "00" }
        );
        body["capsule"]["signature"] = json!(flipped);
        let configured = json!({"node-n": [ed, ml]}).to_string();
        let reply = push(&receiver, Some(&configured), &BTreeMap::new(), &body);
        assert_eq!(reply["reason"], REASON_SIGNATURE_UNVERIFIED, "{reply}");
    }

    /// ML-DSA-87 under its SHA-384 thumbprint (a 96-hex `key_id`), listed by
    /// its public key: one key, either thumbprint.
    #[test]
    fn an_ml_dsa_87_half_under_its_sha_384_thumbprint_is_received() {
        let key = MlDsaSigningKey::from_seed(agent_action_capsule::cosekey::ALG_MLDSA87, &[6; 32])
            .unwrap()
            .with_cnsa2()
            .unwrap();
        let (_dir, receiver, body, ed, ml) = fixture(&key);
        assert_eq!(body["capsule"]["key_id"].as_str().unwrap().len(), 96);
        let configured = json!({"node-n": [ed, ml]}).to_string();
        let reply = push(&receiver, Some(&configured), &BTreeMap::new(), &body);
        assert_eq!(reply["status"], "received", "{reply}");
    }

    /// ML-DSA-87 with its `kid` under one thumbprint hash and the record's
    /// `key_id` under the other: both are that key's, so either way round
    /// the half is received (agent-action-capsule vectors/pq-mldsa).
    #[test]
    fn an_ml_dsa_87_half_whose_kid_and_key_id_hash_differently_is_received() {
        let plain =
            MlDsaSigningKey::from_seed(agent_action_capsule::cosekey::ALG_MLDSA87, &[6; 32])
                .unwrap();
        let cnsa = MlDsaSigningKey::from_seed(agent_action_capsule::cosekey::ALG_MLDSA87, &[6; 32])
            .unwrap()
            .with_cnsa2()
            .unwrap();
        let sha256 = capsule_evidence_lib::cose::key_id(&plain);
        let sha384 = capsule_evidence_lib::cose::key_id(&cnsa);
        for (signer, key_id) in [(&plain, &sha384), (&cnsa, &sha256)] {
            let (_dir, receiver, mut body, ed, ml) = fixture(signer);
            body["capsule"]["key_id"] = json!(key_id);
            let configured = json!({"node-n": [ed, ml]}).to_string();
            let reply = push(&receiver, Some(&configured), &BTreeMap::new(), &body);
            assert_eq!(reply["status"], "received", "{key_id}: {reply}");
        }
    }

    /// Another checkpoint key of the same peer binds an ML-DSA record key
    /// only: an Ed25519 half keeps its own key's checkpoint.
    #[test]
    fn only_an_ml_dsa_record_key_takes_its_peers_ed25519_checkpoint() {
        let ml = key();
        let ml_hex = hex::encode(ml.public_key());
        let thumb = capsule_evidence_lib::cose::key_id(&ml);
        let (ed_a, ed_b) = ("aa".repeat(32), "bb".repeat(32));
        let registry = json!({"p": [ed_a.clone(), ml_hex]}).to_string();
        let accepted = |key: &str| crate::peer_keys::Accepted {
            peers: vec!["p".into()],
            ..crate::peer_keys::accepted_via(
                Some(&registry),
                &BTreeMap::new(),
                key,
                "00",
                None,
                None,
            )
            .unwrap()
        };
        assert!(crate::peer_keys::is_ml_dsa_key_id(Some(&registry), &thumb));
        assert!(!crate::peer_keys::is_ml_dsa_key_id(Some(&registry), &ed_a));
        assert_eq!(
            checkpoint_keys_for(&thumb, &accepted(&thumb), Some(&registry)),
            [thumb.clone(), ed_a.clone()]
        );
        // Two Ed25519 keys under one name: each half keeps its own key's.
        let two = json!({"p": [ed_a.clone(), ed_b.clone()]}).to_string();
        let accepted_b =
            crate::peer_keys::accepted_via(Some(&two), &BTreeMap::new(), &ed_b, "00", None, None)
                .unwrap();
        assert_eq!(checkpoint_keys_for(&ed_b, &accepted_b, Some(&two)), [ed_b]);
    }

    fn lines_with(dir: &Path, name: &str) -> bool {
        json_lines(dir, name)
            .map(|l| !l.is_empty())
            .unwrap_or(false)
    }
}
