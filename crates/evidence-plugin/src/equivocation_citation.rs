//! The citing record of a contradicting checkpoint pair.
//!
//! The receiver keeps two contradicting signed checkpoints from one sender key
//! and log in `checkpoint-equivocations.jsonl` (`record_push_receive`). This
//! node relies on that evidence, so it seals one `checkpoint_equivocation`
//! record on its own chain citing both checkpoints by signing digest
//! (evidencebook `docs/design/116-mesh-held-store.md` sections 4 and 9), the
//! way `counterparty_inclusion` cites a held checkpoint.
//!
//! [`seal_uncited`] reads the evidence file and seals every pair not yet
//! cited. The ledger's own index (rebuilt from the chain on open) dedups per
//! unordered pair, so it is safe to run after every detection, for a replay,
//! and at every start: a crash between the evidence line and the seal is
//! repaired by the next of those.

use serde_json::Value;

use crate::capsule_evidence::{CapsuleState, EmittedCapsule};
use crate::producer::capsule::EquivocationCitation;
use crate::record_push_receive::{
    checkpoint_from_value, json_lines, CHECKPOINT_EQUIVOCATIONS_FILENAME,
};

/// Seal a citing record for every contradicting pair in the evidence file
/// that the chain does not cite yet; returns the records sealed. A line that
/// does not describe two checkpoints is skipped (and logged), never fatal.
pub fn seal_uncited(capsules: &CapsuleState) -> anyhow::Result<Vec<EmittedCapsule>> {
    let mut sealed = Vec::new();
    for row in json_lines(capsules.ledger_dir(), CHECKPOINT_EQUIVOCATIONS_FILENAME)? {
        let (Some(held), Some(claimed)) = (
            checkpoint_from_value(&row["held_checkpoint"]),
            checkpoint_from_value(&row["claimed_checkpoint"]),
        ) else {
            tracing::warn!(
                "{CHECKPOINT_EQUIVOCATIONS_FILENAME}: a line without two checkpoints is not cited"
            );
            continue;
        };
        let (held_digest, claimed_digest) = (held.digest(), claimed.digest());
        // The contradicted size is the line's own: a contradiction found on a
        // checkpoint's link to its predecessor is at `prev_size`, not at the
        // claimed checkpoint's own size.
        let (Some(mmr_size), Some(detected_at)) = (
            row["mmr_size"].as_u64(),
            row["detected_at"].as_str().filter(|t| !t.is_empty()),
        ) else {
            tracing::warn!(
                "{CHECKPOINT_EQUIVOCATIONS_FILENAME}: a line without its size or detection time is not cited"
            );
            continue;
        };
        if held.key_id != claimed.key_id
            || held.log_id != claimed.log_id
            || held_digest == claimed_digest
        {
            tracing::warn!(
                "{CHECKPOINT_EQUIVOCATIONS_FILENAME}: a line whose checkpoints do not contradict is not cited"
            );
            continue;
        }
        let emitted = capsules.emit_equivocation_citing_record(&EquivocationCitation {
            key_id: &claimed.key_id,
            log_id: &claimed.log_id,
            mmr_size,
            received_from: row["received_from"].as_str(),
            detected_at,
            held_checkpoint_digest: &held_digest,
            claimed_checkpoint_digest: &claimed_digest,
        })?;
        if let Some(emitted) = emitted {
            tracing::info!(key_id = %claimed.key_id, "SEALED checkpoint_equivocation citing record");
            sealed.push(emitted);
        }
    }
    Ok(sealed)
}

/// Whether a receiver reply is the refusal for a contradicting checkpoint.
pub fn is_equivocation_refusal(reply: &Value) -> bool {
    reply.get("reason").and_then(Value::as_str)
        == Some(crate::record_push_receive::REASON_CHECKPOINT_EQUIVOCATION)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record_push_parity::{body_bytes, parity_dir, read_json};
    use crate::record_push_receive::{receive, Receiver, MAX_REJECTED_LOG_BYTES};
    use serde_json::json;
    use std::path::Path;

    const NOW: &str = "2026-09-29T00:00:42Z";

    /// The corpus case whose second push signs the same size under a
    /// different root.
    fn case() -> Value {
        named_case("history_equivocation")
    }

    fn named_case(name: &str) -> Value {
        let corpus = read_json(&parity_dir().join("corpus/record_push.json"));
        corpus["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == name)
            .expect("corpus case")
            .clone()
    }

    fn push(capsules: &CapsuleState, case: &Value, index: usize) -> Value {
        let node = Receiver {
            ledger_dir: capsules.ledger_dir(),
            signing_key: capsules.signing_key(),
            peer_keys: case["node"]["peer_keys_env"].as_str(),
            record_at_completion_off: false,
            rejected_log_limit: MAX_REJECTED_LOG_BYTES,
            announced: crate::peer_keys::NONE_ANNOUNCED,
        };
        let p = &case["pushes"][index];
        receive(&node, &body_bytes(p), p["sender"].as_str(), NOW).unwrap()
    }

    fn evidence_lines(dir: &Path) -> Vec<Value> {
        json_lines(dir, CHECKPOINT_EQUIVOCATIONS_FILENAME).unwrap()
    }

    fn digest(checkpoint: &Value) -> String {
        checkpoint_from_value(checkpoint).unwrap().digest()
    }

    /// Detect the corpus pair on a fresh node: (data dir, node).
    fn detected() -> (tempfile::TempDir, CapsuleState, Value) {
        detected_case(case())
    }

    fn detected_case(case: Value) -> (tempfile::TempDir, CapsuleState, Value) {
        let data = tempfile::tempdir().unwrap();
        let capsules = CapsuleState::open(data.path(), "node-under-test").unwrap();
        assert_eq!(push(&capsules, &case, 0)["status"], "received");
        let refusal = push(&capsules, &case, 1);
        assert!(is_equivocation_refusal(&refusal), "{refusal}");
        (data, capsules, case)
    }

    #[test]
    fn detection_seals_one_record_citing_both_checkpoints_by_digest() {
        let (_data, capsules, _) = detected();
        let lines = evidence_lines(capsules.ledger_dir());
        assert_eq!(lines.len(), 1);
        let sealed = seal_uncited(&capsules).unwrap();
        assert_eq!(sealed.len(), 1, "exactly one citing record");
        let record = &sealed[0].capsule;
        let (held, claimed) = (
            digest(&lines[0]["held_checkpoint"]),
            digest(&lines[0]["claimed_checkpoint"]),
        );
        assert_ne!(held, claimed);
        let refs = record["references"].as_array().unwrap();
        assert_eq!(refs.len(), 2);
        assert_eq!(refs[0]["digest"], json!(held));
        assert_eq!(refs[1]["digest"], json!(claimed));
        for r in refs {
            assert_eq!(r["type"], "cll-checkpoint");
            assert_eq!(r["citation_purpose"], "checkpoint_equivocation");
        }
        let block = &record["model_attestation"]["compute_attestation"]["checkpoint_equivocation"];
        assert_eq!(block["held_digest"], json!(held));
        assert_eq!(block["claimed_digest"], json!(claimed));
        assert_eq!(block["key_id"], lines[0]["key_id"]);
        assert_eq!(block["log_id"], lines[0]["log_id"]);
        assert_eq!(block["mmr_size"], lines[0]["mmr_size"]);
        assert_eq!(block["received_from"], lines[0]["received_from"]);
        assert_eq!(block["detected_at"], "2026-09-29T00:00:00Z");
        assert!(block.get("received_at").is_none());
        // A local record like the other citing records: no served exchange.
        assert_eq!(record["action_type"], "fyi");
        assert!(record
            .pointer("/model_attestation/compute_attestation/x-mesh-poc-v1")
            .is_none());
    }

    #[test]
    fn a_replay_of_the_pair_seals_nothing_more() {
        let (_data, capsules, case) = detected();
        assert_eq!(seal_uncited(&capsules).unwrap().len(), 1);
        for _ in 0..3 {
            assert!(is_equivocation_refusal(&push(&capsules, &case, 1)));
            assert!(seal_uncited(&capsules).unwrap().is_empty());
        }
        assert_eq!(evidence_lines(capsules.ledger_dir()).len(), 4);
    }

    #[test]
    fn a_restart_remembers_a_cited_pair() {
        let (data, capsules, case) = detected();
        assert_eq!(seal_uncited(&capsules).unwrap().len(), 1);
        drop(capsules);
        let reopened = CapsuleState::open(data.path(), "node-under-test").unwrap();
        assert!(
            seal_uncited(&reopened).unwrap().is_empty(),
            "index rebuilt on open"
        );
        assert!(is_equivocation_refusal(&push(&reopened, &case, 1)));
        assert!(seal_uncited(&reopened).unwrap().is_empty());
    }

    /// A crash between the evidence line and the seal: nothing sealed, the
    /// process ends; the sweep at the next start seals exactly one.
    #[test]
    fn a_crash_between_the_evidence_line_and_the_seal_is_repaired_at_start() {
        let (data, capsules, _) = detected();
        drop(capsules);
        let reopened = CapsuleState::open(data.path(), "node-under-test").unwrap();
        assert_eq!(seal_uncited(&reopened).unwrap().len(), 1);
        assert!(seal_uncited(&reopened).unwrap().is_empty());
    }

    /// The same crash, repaired by the sender's replay of the pair instead.
    #[test]
    fn a_crash_between_the_evidence_line_and_the_seal_is_repaired_by_replay() {
        let (_data, capsules, case) = detected();
        assert!(is_equivocation_refusal(&push(&capsules, &case, 1)));
        assert_eq!(seal_uncited(&capsules).unwrap().len(), 1);
        assert!(seal_uncited(&capsules).unwrap().is_empty());
    }

    #[test]
    fn the_pair_key_does_not_depend_on_order() {
        use crate::producer::index::checkpoint_equivocation_key as key;
        assert_eq!(key("k", "l", "aa", "bb"), key("k", "l", "bb", "aa"));
        assert_ne!(key("k", "l", "aa", "bb"), key("k", "l", "aa", "cc"));
    }

    #[test]
    fn a_line_without_two_checkpoints_is_skipped() {
        let data = tempfile::tempdir().unwrap();
        let capsules = CapsuleState::open(data.path(), "node-under-test").unwrap();
        crate::record_push_receive::append(
            capsules.ledger_dir(),
            CHECKPOINT_EQUIVOCATIONS_FILENAME,
            &json!({"key_id": "k"}),
        )
        .unwrap();
        assert!(seal_uncited(&capsules).unwrap().is_empty());
    }

    /// A contradiction found on the claimed checkpoint's link to its
    /// predecessor is at `prev_size`; the record states that size, not the
    /// claimed checkpoint's own.
    #[test]
    fn a_prev_link_contradiction_is_cited_at_the_contradicted_size() {
        let (_data, capsules, _) = detected_case(named_case("history_prev_link_equivocation"));
        let line = evidence_lines(capsules.ledger_dir()).remove(0);
        assert_ne!(line["mmr_size"], line["claimed_checkpoint"]["mmr_size"]);
        let sealed = seal_uncited(&capsules).unwrap();
        let block = &sealed[0].capsule["model_attestation"]["compute_attestation"]
            ["checkpoint_equivocation"];
        assert_eq!(block["mmr_size"], line["mmr_size"]);
    }

    #[test]
    fn two_distinct_pairs_seal_two_records() {
        let (_data, capsules, _) = detected();
        let mut second = evidence_lines(capsules.ledger_dir()).remove(0);
        second["claimed_checkpoint"]["root"] = json!("ab".repeat(32));
        crate::record_push_receive::append(
            capsules.ledger_dir(),
            CHECKPOINT_EQUIVOCATIONS_FILENAME,
            &second,
        )
        .unwrap();
        assert_eq!(seal_uncited(&capsules).unwrap().len(), 2);
        assert!(seal_uncited(&capsules).unwrap().is_empty());
    }

    #[test]
    fn lines_that_do_not_describe_a_contradiction_are_not_cited() {
        let (_data, capsules, _) = detected();
        let line = evidence_lines(capsules.ledger_dir()).remove(0);
        let mut same = line.clone();
        same["claimed_checkpoint"] = line["held_checkpoint"].clone();
        let mut other_log = line.clone();
        other_log["claimed_checkpoint"]["log_id"] = json!("another-log");
        let mut no_time = line.clone();
        no_time.as_object_mut().unwrap().remove("detected_at");
        let mut no_size = line.clone();
        no_size.as_object_mut().unwrap().remove("mmr_size");
        for bad in [same, other_log, no_time, no_size] {
            crate::record_push_receive::append(
                capsules.ledger_dir(),
                CHECKPOINT_EQUIVOCATIONS_FILENAME,
                &bad,
            )
            .unwrap();
        }
        assert_eq!(
            seal_uncited(&capsules).unwrap().len(),
            1,
            "only the genuine line"
        );
    }

    /// The production wiring: a contradicting push through the bridge's
    /// receive step seals the citing record before the refusal comes back,
    /// and the refusal is the receiver's own.
    #[tokio::test]
    async fn the_bridge_seals_before_it_returns_the_unchanged_refusal() {
        let case = case();
        let data = tempfile::tempdir().unwrap();
        let capsules = std::sync::Arc::new(CapsuleState::open(data.path(), "node").unwrap());
        let peer_keys = case["node"]["peer_keys_env"].as_str().map(str::to_string);
        let mut replies = Vec::new();
        for index in 0..2 {
            let p = &case["pushes"][index];
            let (reply, _) = crate::record_push_bridge::receive_record_with_for_test(
                &capsules,
                p["sender"].as_str().unwrap(),
                &body_bytes(p),
                peer_keys.clone(),
            )
            .await
            .unwrap();
            replies.push(reply);
        }
        assert_eq!(replies[0]["status"], "received");
        assert!(is_equivocation_refusal(&replies[1]), "{}", replies[1]);
        assert!(replies[1].get("checkpoint_equivocation").is_none());
        // Already on the chain: a second sweep finds nothing to seal.
        assert!(seal_uncited(&capsules).unwrap().is_empty());
        assert_eq!(evidence_lines(capsules.ledger_dir()).len(), 1);
    }
}
