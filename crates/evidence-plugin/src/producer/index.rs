//! This plugin's ledger index: capsule-evidence's counterparty citation keys,
//! plus one key per settlement event and per adjudication record, so a
//! settlement or verdict already on the ledger is never recorded twice.
//! Every ledger this plugin opens uses [`open_ledger`].

use std::path::Path;

use serde_json::Value;

use crate::producer::capsule::{
    ADJUDICATION_ACK_REFUSED_BLOCK, ADJUDICATION_ISSUED_BLOCK, ADJUDICATION_RECEIVED_BLOCK,
    CHECKPOINT_EQUIVOCATION_BLOCK, CITATION_PURPOSE_CHECKPOINT_EQUIVOCATION,
    RECEIPT_AUDIT_RECEIVED_BLOCK, SETTLEMENT_EXTENSION_KEY,
};
use crate::producer::ledger::{counterparty_citation_keys, Ledger, RecoveryReport};

/// The index key of a settlement record for `event_ref`.
pub fn settlement_event_key(event_ref: &str) -> String {
    format!("{SETTLEMENT_EXTENSION_KEY}:{event_ref}")
}

/// The index key of an adjudication record: `block` is one of the
/// `ADJUDICATION_*_BLOCK` names; `subject` is the verdict's capsule id, or
/// `<verdict capsule id>/<peer>` for a refused acknowledgement.
pub fn adjudication_key(block: &str, subject: &str) -> String {
    format!("{block}:{subject}")
}

/// The index key of a settlement-records leg: one per leg kind and payment
/// (`terms`, `payer_observed`, `payee_observed` by payment hash), and one per
/// delivered leg by the terms leg it cites and its direction.
pub fn settlement_leg_key(leg: &str, subject: &str) -> String {
    format!("settlement-leg:{leg}:{subject}")
}

/// The subject of a leg's index key: its payment hash, or for a delivered leg
/// `<terms_ref>/<direction>`.
pub fn settlement_leg_subject(member: &Value) -> Option<(String, String)> {
    let leg = member.get("leg")?.as_str()?.to_string();
    let subject = if leg == "delivered" {
        format!(
            "{}/{}",
            member.get("terms_ref")?.as_str()?,
            member.pointer("/delivery/direction")?.as_str()?
        )
    } else {
        member.pointer("/payment_ref/value")?.as_str()?.to_string()
    };
    Some((leg, subject))
}

/// The index key of the `subject_root` of the exchange whose client nonce
/// hashes to `subject_id`: derived from the records on open, so a root found
/// after an interruption is reused and never sealed twice.
pub fn subject_root_key(subject_id: &str) -> String {
    format!("subject-root:{subject_id}")
}

/// The index key of a contradicting checkpoint pair's citing record: one per
/// key, log and unordered pair of signing digests, so the same pair seen in
/// either order, or from any sender, is cited once.
pub fn checkpoint_equivocation_key(key_id: &str, log_id: &str, a: &str, b: &str) -> String {
    let (low, high) = if a <= b { (a, b) } else { (b, a) };
    format!("checkpoint-equivocation:{key_id}:{log_id}:{low}/{high}")
}

/// The pair a `checkpoint_equivocation` citing record cites, as its index key.
fn checkpoint_equivocation_record_key(capsule: &Value) -> Option<String> {
    let block = capsule.pointer(&format!(
        "/model_attestation/compute_attestation/{CHECKPOINT_EQUIVOCATION_BLOCK}"
    ))?;
    let digests: Vec<&str> = capsule
        .get("references")?
        .as_array()?
        .iter()
        .filter(|r| {
            r.get("citation_purpose").and_then(Value::as_str)
                == Some(CITATION_PURPOSE_CHECKPOINT_EQUIVOCATION)
        })
        .filter_map(|r| r.get("digest").and_then(Value::as_str))
        .collect();
    let [a, b] = digests[..] else { return None };
    Some(checkpoint_equivocation_key(
        block.get("key_id")?.as_str()?,
        block.get("log_id")?.as_str()?,
        a,
        b,
    ))
}

/// Every index key `capsule` contributes.
pub fn record_index_keys(capsule: &Value) -> Vec<String> {
    let mut keys = counterparty_citation_keys(capsule);
    keys.extend(checkpoint_equivocation_record_key(capsule));
    if let Some(id) = crate::subject_seal::root_subject_id(capsule) {
        keys.push(subject_root_key(&id));
    }
    if let Some((leg, subject)) = capsule.get("settlement").and_then(settlement_leg_subject) {
        keys.push(settlement_leg_key(&leg, &subject));
    }
    let Some(attestation) = capsule.pointer("/model_attestation/compute_attestation") else {
        return keys;
    };
    if let Some(event_ref) = attestation
        .get(SETTLEMENT_EXTENSION_KEY)
        .and_then(|s| s.get("event_ref"))
        .and_then(Value::as_str)
    {
        keys.push(settlement_event_key(event_ref));
    }
    for (block, field) in [
        (ADJUDICATION_ISSUED_BLOCK, "verdict_capsule_id"),
        (ADJUDICATION_RECEIVED_BLOCK, "verdict_capsule_id"),
        (RECEIPT_AUDIT_RECEIVED_BLOCK, "audit_capsule_id"),
    ] {
        if let Some(subject) = attestation
            .get(block)
            .and_then(|b| b.get(field))
            .and_then(Value::as_str)
        {
            keys.push(adjudication_key(block, subject));
        }
    }
    if let Some(refused) = attestation.get(ADJUDICATION_ACK_REFUSED_BLOCK) {
        if let (Some(verdict), Some(peer)) = (
            refused.get("verdict_capsule_id").and_then(Value::as_str),
            refused.get("refused_by").and_then(Value::as_str),
        ) {
            keys.push(adjudication_key(
                ADJUDICATION_ACK_REFUSED_BLOCK,
                &format!("{verdict}/{peer}"),
            ));
        }
    }
    keys
}

/// Open (or recover) a ledger under this plugin's index, in its layout: the
/// chain's stores (`crate::chain_store`) where it has them, sharing the ones
/// this process holds open, else the flat files (an archived history from
/// before the stores). The node's own chain is opened by `CapsuleState`.
pub fn open_ledger(ledger_dir: &Path) -> anyhow::Result<(Ledger, RecoveryReport)> {
    if crate::chain_store::is_store_layout(ledger_dir) {
        let keys = crate::chain_store::keys_beside(ledger_dir);
        // A shelf without a chain yet starts one under a placeholder id; the
        // node's own chain is started by `CapsuleState` under its log id.
        return Ok(
            crate::chain_store::ChainStores::open(ledger_dir, "chain", &keys)?.open_ledger()?,
        );
    }
    Ok(Ledger::open_with_keys(
        ledger_dir,
        record_index_keys,
        &crate::chain_store::ml_dsa_candidates!(ledger_dir),
    )?)
}
