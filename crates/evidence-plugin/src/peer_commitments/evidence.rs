//! What this node can show about who asked, for the check of a refusal
//! (disclosure pack profile v0 §6: a tier is never taken from a label).
//!
//! - It asked as an authenticated requester when the request it sealed
//!   carries its own signature, addressed to the responder, and names no
//!   other node as `requester_id`.
//! - It is the counterparty of a record when it holds that record, the key
//!   that signed the refusal signed it too, and the record itself names this
//!   node on the other side. This node's id is the one its host reported
//!   (`self_peer`), never the request's. Who pushed the record and what the
//!   citing record calls the sender are not read.
//!
//! The records an exchange or correlation subject names are never listed:
//! the asker cannot know every record the responder holds under that key, so
//! it cannot show it is the counterparty of all of them.

use ed25519_dalek::{Signature, VerifyingKey};
use evidence_request::request::Derivation;
use evidencebook::policy_check::{PolicyEvidence, PolicyRecordProof};
use serde_json::Value;

use crate::capsule_emit::CapsuleState;
use crate::requester_auth::{self, Channel, Form};
use crate::self_peer;

/// The evidence for the ask sealed as `statement` (`{request,
/// responder_ref, ...}`), refused by `reply`.
pub fn gather(capsules: &CapsuleState, statement: &Value, reply: &[u8]) -> PolicyEvidence {
    let request = &statement["request"];
    let responder = statement["responder_ref"].as_str();
    let this_node = this_node(capsules);
    // Read as a responder reads it: trimmed, and blank states nothing.
    let claimed = request["requester_id"]
        .as_str()
        .map(str::trim)
        .filter(|id| !id.is_empty());
    let authenticated = responder
        .is_some_and(|responder| signed_by_this_node(capsules, request, responder))
        && (claimed.is_none() || claimed == this_node.as_deref());
    let records = match (
        responder.and_then(|responder| refusal_signer(responder, request, reply)),
        &this_node,
    ) {
        (Some(key), Some(this_node)) if authenticated => proofs(capsules, &key, this_node),
        _ => Vec::new(),
    };
    PolicyEvidence {
        authenticated,
        subject_records: Vec::new(),
        records,
    }
}

/// This node's mesh id, as its host reported it (or the operator set it).
fn this_node(capsules: &CapsuleState) -> Option<String> {
    let learned = capsules
        .ledger_dir()
        .parent()
        .and_then(|data_dir| std::fs::read_to_string(data_dir.join(self_peer::FILE_NAME)).ok())
        .map(|id| id.trim().to_string())
        .filter(|id| !id.is_empty());
    let configured = crate::settings::var(self_peer::ENV_OVERRIDE).ok();
    self_peer::resolve(configured.as_deref(), learned)
}

/// `responder`'s announced key, when it is the key that signed `reply` as a
/// refusal of `request`. The announced keys may have changed since the reply
/// was first checked, and another key's records prove nothing about this
/// refusal.
fn refusal_signer(responder: &str, request: &Value, reply: &[u8]) -> Option<String> {
    let registry = crate::peer_keys::registry();
    let key_id = crate::peer_keys::announced_key_in(registry.as_deref(), responder)?;
    let key = crate::mesh_evidence_bridge::verifying_key(&key_id)?;
    let sent = evidence_request::jcs::to_string(request).ok()?;
    let digest = evidence_request::digest::request_digest(sent.as_bytes());
    let answer: Value = serde_json::from_slice(reply).ok()?;
    evidence_request::refusal::verify_for(&answer, &key, &digest).ok()?;
    Some(key_id)
}

/// The definition `request` asks under, when it is one built into this node.
/// An operator's Terms Pack is not counted yet
/// (Mesh-LLM/capsules-plugin#526), so a refusal of one seals `NOT_CHECKED`.
pub fn known_definitions(request: &Value) -> Vec<String> {
    let Some(digest) = request["derivation"].as_str() else {
        return Vec::new();
    };
    let derivation = Derivation::Digest(digest.to_string());
    let held = digest == crate::exchange_corroboration::DEFINITION_DIGEST
        || digest == crate::verdict_held::DEFINITION_DIGEST
        || crate::service_history::is_derivation(Some(&derivation));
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
            })
        })
        .collect()
}
