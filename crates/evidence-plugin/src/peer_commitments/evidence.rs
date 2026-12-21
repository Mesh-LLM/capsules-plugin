//! What this node can show about who asked, for the check of a refusal
//! (disclosure pack profile v0 §6: a tier is never taken from a label).
//!
//! - It asked as an authenticated requester when the request it sealed
//!   carries its own signature, addressed to the responder.
//! - It is the counterparty of a record when it holds that record, the key
//!   that signed the refusal signed it too, and the record itself names this
//!   node on the other side. This node's id is the one it sent the ask as
//!   (`self_peer::SelfPeer::current`, the operator's override included), and
//!   a request naming another `requester_id` gets no such proof. Who pushed
//!   the record and what the citing record calls the sender are not read.
//!
//! The checkpoints it shows are the ones the ask's record kept
//! (`super::pinned_fetched`), so each was held when it asked. One counts as
//! the responder's only when the key that signed the refusal signed it.
//!
//! The records an exchange or correlation subject names are never listed:
//! the asker cannot know every record the responder holds under that key, so
//! it cannot show it is the counterparty of all of them.

use std::path::Path;

use ed25519_dalek::{Signature, VerifyingKey};
use evidence_request::request::Derivation;
use evidencebook::policy_check::{PolicyCheckpointProof, PolicyEvidence, PolicyRecordProof};
use serde_json::Value;

use crate::capsule_evidence::CapsuleState;
use crate::requester_auth::{self, Channel, Form};

/// The evidence for the ask sealed as `statement` (`{request,
/// responder_ref, ...}`), sent as the node `this_node` and refused by
/// `reply`. With no id, no record proves anything.
pub fn gather(
    capsules: &CapsuleState,
    statement: &Value,
    reply: &[u8],
    this_node: Option<&str>,
) -> PolicyEvidence {
    let request = &statement["request"];
    let authenticated = statement["responder_ref"]
        .as_str()
        .is_some_and(|responder| signed_by_this_node(capsules, request, responder));
    // Read as a responder reads it: trimmed, and blank states nothing.
    let claimed = request["requester_id"]
        .as_str()
        .map(str::trim)
        .filter(|id| !id.is_empty());
    let this_node = this_node.filter(|id| claimed.is_none_or(|c| c == *id));
    let signer = refusal_signer(request, reply);
    let records = match (&signer, this_node) {
        (Some(key), Some(this_node)) if authenticated => proofs(capsules, key, this_node),
        _ => Vec::new(),
    };
    PolicyEvidence {
        authenticated,
        subject_records: Vec::new(),
        records,
        checkpoints: signer.map_or_else(Vec::new, |key| checkpoints(statement, &key)),
    }
}

/// Each checkpoint the ask's record kept that `responder_key` signed.
fn checkpoints(statement: &Value, responder_key: &str) -> Vec<PolicyCheckpointProof> {
    statement["commitment"]["checkpoints"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|kept| kept["key_id"] == responder_key)
        .filter_map(|kept| {
            Some(PolicyCheckpointProof {
                checkpoint: kept["checkpoint"].as_str()?.to_string(),
                signed_by: "responder".to_string(),
                log_id: kept["log_id"].as_str()?.to_string(),
            })
        })
        .collect()
}

/// The record types a responder never serves (disclosure pack profile v0 §6):
/// its bookkeeping of a request answered, a disclosure, and a policy version.
const NEVER_SERVED_TYPES: [&str; 3] = [
    "evidence_request_answered",
    "disclosure",
    crate::policy_seal::RECORD_TYPE,
];

/// Whether the asker's own copy of `record` cannot rule out that the
/// responder never serves it (the profile's §6): it is a request-answered,
/// disclosure or policy record, or it cites a target this node does not hold
/// as a record, which may be a pack its owner keeps as a conduct pack. A
/// record that shows neither keeps the verdict it had before the field
/// existed.
fn may_be_unservable(record: &Value, held_ids: &[String]) -> bool {
    let typed = |v: &Value| {
        v.get("record_type")
            .and_then(Value::as_str)
            .is_some_and(|t| NEVER_SERVED_TYPES.contains(&t))
    };
    let blocks = record
        .pointer("/model_attestation/compute_attestation")
        .and_then(Value::as_object)
        .into_iter()
        .flat_map(|ca| ca.values());
    if typed(record) || blocks.into_iter().any(typed) {
        return true;
    }
    record
        .get("links")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|l| l.get("type").and_then(Value::as_str) == Some("cites"))
        .filter_map(|l| l.get("target").and_then(Value::as_str))
        .any(|target| !held_ids.iter().any(|id| id == target))
}

/// The key that signed `reply` as a refusal of `request`: the one it names.
/// The caller reached here with a reply already verified under the
/// responder's announced key, which is not looked up again: it may have
/// changed since.
fn refusal_signer(request: &Value, reply: &[u8]) -> Option<String> {
    let answer: Value = serde_json::from_slice(reply).ok()?;
    let key_id = answer["key_id"].as_str()?;
    let key = crate::mesh_evidence_bridge::verifying_key(key_id)?;
    let sent = evidence_request::jcs::to_string(request).ok()?;
    let digest = evidence_request::digest::request_digest(sent.as_bytes());
    evidence_request::refusal::verify_for(&answer, &key, &digest).ok()?;
    Some(key_id.to_string())
}

/// The definition `request` asks under, when this node holds it: one built
/// into the plugin, or a Terms Pack the operator opted in under
/// `ledger_dir`.
pub fn known_definitions(ledger_dir: &Path, request: &Value) -> Vec<String> {
    let Some(digest) = request["derivation"].as_str() else {
        return Vec::new();
    };
    if !evidence_request::registry::is_digest(digest) {
        return Vec::new();
    }
    let derivation = Derivation::Digest(digest.to_string());
    let held = digest == crate::exchange_corroboration::DEFINITION_DIGEST
        || digest == crate::verdict_held::DEFINITION_DIGEST
        || digest == crate::verdict_held::AUDIT_DEFINITION_DIGEST
        || digest == crate::evidence_artifact::settlement_count::DEFINITION_DIGEST
        || crate::service_history::is_derivation(Some(&derivation))
        || crate::evidence_answer::serves_terms_pack(ledger_dir, &derivation);
    held.then(|| digest.to_string()).into_iter().collect()
}

/// Whether `request` is signed under this node's key for `responder`. The
/// deadline is not read: this is about a request already sent.
fn signed_by_this_node(capsules: &CapsuleState, request: &Value, responder: &str) -> bool {
    let Some(map) = request.as_object() else {
        return false;
    };
    let Form::Signed { key_id, sig } = requester_auth::form(map) else {
        return false;
    };
    let own = capsules.public_key();
    if key_id != hex::encode(own)
        || map.get(requester_auth::AUDIENCE).and_then(Value::as_str) != Some(responder)
    {
        return false;
    }
    let signature = hex::decode(sig)
        .ok()
        .and_then(|b| <[u8; 64]>::try_from(b).ok())
        .map(|b| Signature::from_bytes(&b));
    match (
        VerifyingKey::from_bytes(&own),
        signature,
        requester_auth::signing_input(Channel::EvidenceRequest, map),
    ) {
        (Ok(key), Some(signature), Some(input)) => key.verify_strict(&input, &signature).is_ok(),
        _ => false,
    }
}

/// Each held record `responder_key` signed that names `this_node` as its
/// counterparty.
fn proofs(capsules: &CapsuleState, responder_key: &str, this_node: &str) -> Vec<PolicyRecordProof> {
    let held = crate::record_push_receive::json_lines(
        capsules.ledger_dir(),
        crate::record_push_receive::RECEIVED_CAPSULES_FILENAME,
    );
    let held = held.unwrap_or_else(|error| {
        tracing::warn!(%error, "the held records could not be read: none proves a counterparty");
        Vec::new()
    });
    // The records this node holds, by id: a `cites` link to one of them is a
    // citation of a record, not of a pack.
    let held_ids: Vec<String> = held
        .iter()
        .filter_map(|h| h["capsule_id"].as_str().map(str::to_string))
        .collect();
    // The responder's records: under its key, or under an ML-DSA key the
    // registry gives the same peer (checked under that key).
    let registry = crate::peer_keys::registry();
    let responder_keys = crate::peer_keys::keys_of_peers_of(registry.as_deref(), responder_key);
    let ml_dsa = crate::peer_keys::ml_dsa_keys_in(registry.as_deref());
    held.iter()
        .filter_map(|held| {
            let key = held["key_id"].as_str()?;
            if !responder_keys.iter().any(|k| k == key)
                || crate::evidence_panes::full_counterparty_node_id(held).as_deref()
                    != Some(this_node)
                || crate::record_push_receive::signed_by(held, key, &ml_dsa)
                    != crate::record_push_receive::Signed::Yes
            {
                return None;
            }
            Some(PolicyRecordProof {
                record: crate::record_push_receive::record_id(held)?.to_string(),
                signed_by: "responder".to_string(),
                counterparty: "asker".to_string(),
                may_be_unservable: may_be_unservable(held, &held_ids),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::may_be_unservable;

    fn held() -> Vec<String> {
        vec!["a".repeat(64)]
    }

    /// An ordinary record that cites only a record this node holds shows
    /// nothing the responder might never serve: its proof keeps MISMATCH.
    #[test]
    fn an_ordinary_record_is_not_marked() {
        let record = json!({"links": [{"type": "cites", "target": "a".repeat(64)}]});
        assert!(!may_be_unservable(&record, &held()));
        assert!(!may_be_unservable(&json!({"capsule_id": "b"}), &held()));
    }

    /// A request-answered, disclosure or policy record is one the responder
    /// never serves, wherever the record names its type (#607).
    #[test]
    fn a_never_served_record_type_is_marked() {
        for kind in [
            "evidence_request_answered",
            "disclosure",
            "disclosure_policy",
        ] {
            let top = json!({ "record_type": kind });
            let nested = json!({"model_attestation": {"compute_attestation":
                {"some_block": {"record_type": kind}}}});
            assert!(may_be_unservable(&top, &held()), "{kind}");
            assert!(may_be_unservable(&nested, &held()), "{kind}");
        }
        assert!(!may_be_unservable(
            &json!({"record_type": "baseline"}),
            &held()
        ));
    }

    /// A record citing a target this node does not hold as a record may cite
    /// a conduct pack: it is marked (#607).
    #[test]
    fn a_record_citing_an_unheld_target_is_marked() {
        let record = json!({"links": [
            {"type": "cites", "target": "a".repeat(64)},
            {"type": "cites", "target": "c".repeat(64)},
        ]});
        assert!(may_be_unservable(&record, &held()));
        // Another link type names no pack.
        let other = json!({"links": [{"type": "derived_from", "target": "c".repeat(64)}]});
        assert!(!may_be_unservable(&other, &held()));
    }
}
