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
    held.into_iter()
        .filter_map(|held| {
            if held["key_id"].as_str() != Some(responder_key)
                || crate::evidence_panes::full_counterparty_node_id(&held).as_deref()
                    != Some(this_node)
                || !crate::record_push_receive::signed_by(&held, responder_key)
            {
                return None;
            }
            Some(PolicyRecordProof {
                record: crate::record_push_receive::record_id(&held)?.to_string(),
                signed_by: "responder".to_string(),
                counterparty: "asker".to_string(),
                // `false` keeps the verdict this proof gave before the field
                // existed. The store reads it as "may never be served" only
                // from what the asker's own copy shows, and this adapter does
                // not look for that, so it never relaxes a broken promise.
                may_be_unservable: false,
            })
        })
        .collect()
}
