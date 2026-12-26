// SPDX-License-Identifier: BSD-3-Clause

//! History card asks under `evidence-interop/3` (capsules-plugin#802). This
//! node answers none, so the answers come from `capsule-evidence-store`
//! 0.0.7's own answer path, over a log it keeps.

use std::collections::BTreeMap;

use ed25519_dalek::SigningKey;
use evidence_request_v3::envelope::Binding;
use evidence_request_v3::resolve::ResolvedAnchor;
use evidencebook_v3::{answer, store, substrate::CllSubstrate};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::admission::base::{read_card, CardOutcome};
use crate::evidence_answer::{tests::mint_receipt, verify_response};

/// No record cites anything here: a history card carries checkpoints only.
struct NoRecords;
impl store::RecordSource for NoRecords {
    fn record_by_digest(&self, _: &str) -> Option<store::Record> {
        None
    }
    fn record_at(&self, _: u64) -> Option<store::Record> {
        None
    }
    fn correlation(&self, _: &str) -> Vec<u64> {
        Vec::new()
    }
    fn citing(&self, _: &str) -> Vec<u64> {
        Vec::new()
    }
}

pub(crate) struct Served {
    pub key: SigningKey,
    pub sent: Vec<u8>,
    pub reply: Value,
    /// The digest of the anchor checkpoint statement.
    pub anchor: String,
}

/// A `/3` ask for the card `form`, and its answer from a log of three
/// checkpoints.
pub(crate) fn served(form: &str) -> Served {
    let dir = tempfile::tempdir().unwrap();
    let key = SigningKey::from_bytes(&[7; 32]);
    let (mut log, _) =
        CllSubstrate::open(&dir.path().join("nodes"), &dir.path().join("cp.jsonl")).unwrap();
    for i in 0..3u64 {
        let entry: [u8; 32] = Sha256::digest(i.to_be_bytes()).into();
        log.append_leaf(&entry).unwrap();
        let cut = log
            .prepare_checkpoint(i + 1, "log", "2026-10-01T00:00:00Z", &key)
            .unwrap();
        log.commit_checkpoint(cut).unwrap();
    }
    let sent = serde_json::to_vec(&json!({
        "coverage": {"min_freshness": 1},
        "derivation": form,
        "nonce": "n",
        "profile": "evidence-interop/3",
        "subject": {"full_history": null},
    }))
    .unwrap();
    let asked = evidence_request_v3::request::parse_json(&sent).unwrap();
    let anchor = answer::anchors(&log).unwrap().pop().unwrap();
    let envelope = answer::answer(
        &log,
        &NoRecords,
        &asked,
        &sent,
        &ResolvedAnchor::Anchor(anchor),
        100,
        &key,
        "2026-10-01T00:00:00Z",
    )
    .unwrap();
    let reply = serde_json::from_slice(&envelope.encode(Binding::Json)).unwrap();
    Served {
        key,
        sent,
        reply,
        anchor: envelope.anchor.digest.clone(),
    }
}

fn verified(
    sent: &[u8],
    reply: &Value,
    key: &SigningKey,
    witnesses: &[(&str, &SigningKey)],
) -> Value {
    let witnesses: BTreeMap<String, String> = witnesses
        .iter()
        .map(|(url, key)| (url.to_string(), hex::encode(key.verifying_key().as_bytes())))
        .collect();
    verify_response(sent, reply, &key.verifying_key(), &witnesses)
}

fn card(sent: &[u8], reply: &Value, key: &SigningKey) -> CardOutcome {
    let key_id = hex::encode(key.verifying_key().as_bytes());
    read_card(sent, reply, Some(&key_id), &BTreeMap::new())
}

#[test]
fn a_v3_history_card_is_read_and_only_under_v3() {
    for form in ["history_card/1", "history_card/2"] {
        let s = served(form);
        let out = verified(&s.sent, &s.reply, &s.key, &[]);
        assert_eq!(out["state"], "artifact", "{form}: {out}");
        assert_eq!(out["checkpoints"], 3, "{form}");
        assert!(
            matches!(card(&s.sent, &s.reply, &s.key), CardOutcome::Read(_)),
            "{form}"
        );
        // Asked under /1, a /3 answer is not evidence.
        let mut v1: Value = serde_json::from_slice(&s.sent).unwrap();
        v1["profile"] = json!("evidence-interop/1");
        let v1 = serde_json::to_vec(&v1).unwrap();
        assert_eq!(
            verified(&v1, &s.reply, &s.key, &[])["state"],
            "not_evidence",
            "{form}"
        );
        assert_eq!(card(&v1, &s.reply, &s.key), CardOutcome::Unverifiable);
        // Another node's key, and a changed artifact, are refused.
        let other = SigningKey::from_bytes(&[8; 32]);
        assert_eq!(card(&s.sent, &s.reply, &other), CardOutcome::Unverifiable);
        let mut changed = s.reply.clone();
        changed["artifact"] = json!("AAAA");
        assert_eq!(card(&s.sent, &changed, &s.key), CardOutcome::Unverifiable);
    }
}

#[test]
fn a_receipt_beside_a_v3_card_is_judged_the_same_on_both_paths() {
    let s = served("history_card/1");
    let entry: [u8; 32] = hex::decode(&s.anchor).unwrap().try_into().unwrap();
    let url = "scrapi+https://witness.example";
    let service = SigningKey::from_bytes(&[41; 32]);
    let with = |checkpoint: &str| {
        let mut reply = s.reply.clone();
        reply["witness_receipts"] = json!([{
            "checkpoint": checkpoint,
            "witness": {"ts_url": url, "leaf_index": 0, "tree_size": 1,
                "entry_hash": s.anchor,
                "receipt_b64": mint_receipt(&entry, &service),
                "statement_type": "", "is_stub": false, "registered_at": ""},
        }]);
        reply
    };
    let good = with(&s.anchor);
    let out = verified(&s.sent, &good, &s.key, &[(url, &service)]);
    assert_eq!(out["state"], "artifact", "{out}");
    assert_eq!(out["witnessed"], 1, "{out}");
    let other = SigningKey::from_bytes(&[42; 32]);
    let out = verified(&s.sent, &good, &s.key, &[(url, &other)]);
    assert_eq!(out["state"], "not_evidence", "{out}");
    let elsewhere = with(&"b".repeat(64));
    let out = verified(&s.sent, &elsewhere, &s.key, &[(url, &service)]);
    assert_eq!(out["state"], "not_evidence", "{out}");
    let key_id = hex::encode(s.key.verifying_key().as_bytes());
    let read = |reply: &Value, witness: &SigningKey| {
        let keys = BTreeMap::from([(
            url.to_string(),
            hex::encode(witness.verifying_key().as_bytes()),
        )]);
        read_card(&s.sent, reply, Some(&key_id), &keys)
    };
    assert!(matches!(read(&good, &service), CardOutcome::Read(_)));
    assert_eq!(read(&good, &other), CardOutcome::Unverifiable);
    assert_eq!(read(&elsewhere, &service), CardOutcome::Unverifiable);
}
