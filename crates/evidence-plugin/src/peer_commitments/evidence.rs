//! What this node can show about who asked, for the check of a refusal
//! (disclosure pack profile v0 §6: a tier is never taken from a label).
//!
//! - It asked as an authenticated requester when the request it sealed
//!   carries its own signature, addressed to the responder.
//! - It is the counterparty of a record when it holds that record, the
//!   responder signed it, and the record itself names this node on the other
//!   side. Who pushed it and what the citing record calls the sender are not
//!   read.
//!
//! The records an exchange or correlation subject names are never listed:
//! the asker cannot know every record the responder holds under that key, so
//! it cannot show it is the counterparty of all of them.

use std::io::BufRead;

use ed25519_dalek::{Signature, VerifyingKey};
use evidence_request::request::Derivation;
use evidencebook::policy_check::{PolicyEvidence, PolicyRecordProof};
use serde_json::Value;

use crate::capsule_emit::CapsuleState;
use crate::requester_auth::{self, Channel, Form};

/// The evidence for the ask sealed as `statement` (`{request,
/// responder_ref, ...}`). `responder_key` is the responder's announced key;
/// without it no record proves anything.
pub fn gather(
    capsules: &CapsuleState,
    statement: &Value,
    responder_key: Option<&str>,
) -> PolicyEvidence {
    let request = &statement["request"];
    let authenticated = statement["responder_ref"]
        .as_str()
        .is_some_and(|responder| signed_by_this_node(capsules, request, responder));
    let records = match (responder_key, request["requester_id"].as_str()) {
        (Some(key), Some(this_node)) if authenticated => proofs(capsules, key, this_node),
        _ => Vec::new(),
    };
    PolicyEvidence {
        authenticated,
        subject_records: Vec::new(),
        records,
    }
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
    let path = capsules
        .ledger_dir()
        .join(crate::record_push_receive::RECEIVED_CAPSULES_FILENAME);
    let Ok(file) = std::fs::File::open(path) else {
        return Vec::new();
    };
    std::io::BufReader::new(file)
        .lines()
        .map_while(Result::ok)
        .filter_map(|line| serde_json::from_str::<Value>(&line).ok())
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
