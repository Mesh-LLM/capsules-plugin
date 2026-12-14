//! `settlement-disclosure/mesh-v1` (#565): a node's signed count of its
//! Lightning settlements, asked for by any requester that proves who it is,
//! so a rail's count can be compared without saying who paid whom.
//!
//! It is its own type, not `settlement-disclosure/v1`: v1 states the rail's
//! ledger sequence, and Lightning has no public ledger. This form states
//! `through_log_position`, the record count under the checkpoint the answer
//! is served at, so the asker can set the count beside that checkpoint.
//!
//! The count is the settlement report's own
//! ([`crate::settlement_adapter::report`]) over the records under that
//! checkpoint. A record that cannot be read refuses the request: an unread
//! settlement is never counted as none.

use ed25519_dalek::{SigningKey, VerifyingKey};
use evidence_request::registry::Reason;
use evidence_request::request::Derivation;
use serde_json::{json, Map, Value};

use crate::evidence_log::LogView;

/// The definition document, as published beside this crate.
#[cfg(test)]
pub const DEFINITION_DOCUMENT: &str =
    include_str!("../../../../derivations/settlement-disclosure-1.json");

/// SHA-256 over the RFC 8785 bytes of the definition document: the
/// derivation's name on the wire. Pinned to the file by a test.
pub const DEFINITION_DIGEST: &str =
    "4bb371d34b195831017aff7da15cec952f0dbdb053da323b762fe44a839103db";

pub const TYPE: &str = "settlement-disclosure/mesh-v1";
/// The one rail this node's records hold.
pub const RAIL: &str = "lightning";
/// The artifact member the disclosure is carried under.
pub const MEMBER: &str = "disclosure";

/// Every member of a disclosure, sorted, and nothing else.
const MEMBERS: [&str; 7] = [
    "key_id",
    "node",
    "rail",
    "settlements",
    "sig",
    "through_log_position",
    "type",
];

/// Whether `derivation` names this one.
pub fn is_derivation(derivation: Option<&Derivation>) -> bool {
    matches!(derivation, Some(Derivation::Digest(d)) if d == DEFINITION_DIGEST)
}

/// The distinct terminal settlements among the first `covered` records,
/// read whole once for each size asked at.
fn count(view: &LogView<'_>, covered: u64) -> Result<u64, Reason> {
    let mut records = Vec::new();
    for i in 0..covered {
        // A line that no longer hashes to its id is not the record the
        // checkpoint covers, whatever it now calls itself. Only settlement
        // records are kept.
        let line = view.record_at(i).ok_or(Reason::CapacityExceeded)?;
        if crate::evidence_log::record_digest(&line.body).as_ref() != Some(&line.digest) {
            return Err(Reason::CapacityExceeded);
        }
        let record = crate::producer::jcs::decode_record(&line.body)
            .map_err(|_| Reason::CapacityExceeded)?;
        if record
            .pointer(crate::producer::capsule::SETTLEMENT_BLOCK_POINTER)
            .is_some()
        {
            records.push(record);
        }
    }
    let report = crate::settlement_adapter::report(records, None, None);
    if report["settlement_records_unread"] != 0 {
        return Err(Reason::CapacityExceeded);
    }
    report["disclosed_count"]["settlements"]
        .as_u64()
        .ok_or(Reason::CapacityExceeded)
}

/// The signed disclosure of the first `covered` records of `view`, by the
/// node `node` under `key`.
pub(crate) fn disclosure(
    view: &LogView<'_>,
    covered: u64,
    node: &str,
    key: &SigningKey,
) -> Result<Value, Reason> {
    let mut counts = view
        .index
        .settlement_counts
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let settlements = match counts.get(&covered) {
        Some(&counted) => counted,
        None => {
            let counted = count(view, covered)?;
            counts.insert(covered, counted);
            counted
        }
    };
    Ok(crate::commitment::sign(
        json!({
            "type": TYPE,
            "node": node,
            "key_id": hex::encode(key.verifying_key().to_bytes()),
            "rail": RAIL,
            "through_log_position": covered,
            "settlements": settlements,
        }),
        key,
    ))
}

/// What an asker checks of an answer's artifact: exactly the members, signed
/// by `signer` (the key that signed the answer), for the lightning rail, at
/// `covered`, the record count under the anchor checkpoint.
pub(crate) fn check(
    art: &Map<String, Value>,
    signer: &VerifyingKey,
    covered: u64,
) -> Result<(), &'static str> {
    let doc = art
        .get(MEMBER)
        .filter(|d| d.is_object())
        .ok_or("the artifact carries no disclosure")?;
    let mut members: Vec<&str> = doc
        .as_object()
        .into_iter()
        .flat_map(|m| m.keys().map(String::as_str))
        .collect();
    members.sort_unstable();
    if members != MEMBERS {
        return Err("the disclosure does not carry exactly its members");
    }
    if doc["type"] != TYPE || doc["rail"] != RAIL || !doc["node"].is_string() {
        return Err("the disclosure is of another type or rail");
    }
    if doc["key_id"] != hex::encode(signer.to_bytes()).as_str() {
        return Err("the disclosure names another key");
    }
    if !crate::commitment::signature_verifies(doc, signer) {
        return Err("the disclosure's signature does not verify");
    }
    if doc["through_log_position"].as_u64() != Some(covered) {
        return Err("the disclosure is not at the anchor's size");
    }
    if doc["settlements"].as_u64().is_none() {
        return Err("the disclosure's count is malformed");
    }
    Ok(())
}
