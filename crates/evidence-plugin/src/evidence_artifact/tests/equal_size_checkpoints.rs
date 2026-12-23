// SPDX-License-Identifier: Apache-2.0
//! A producer with nothing new to log meets its cadence with a checkpoint of
//! the same size as the one before, carrying no `consistency_proof` (CLL -02
//! check 7). A listed chain that holds one is read; a shrinking one, or the
//! same size with another root, is not
//! (Mesh-LLM/capsules-plugin#306).

use super::*;
use base64::Engine as _;
use cll::mmr::{add_leaf, leaf_hash, MemoryNodeStore, NodeReader as _};

fn tree(leaves: &[&str]) -> MemoryNodeStore {
    let mut nodes = MemoryNodeStore::new();
    for leaf in leaves {
        add_leaf(&mut nodes, leaf_hash(&Sha256::digest(leaf).into())).expect("a leaf");
    }
    nodes
}

/// The signed statement of `nodes` at its size, after the one at `prev_size`.
fn cut(nodes: &MemoryNodeStore, prev_size: u64, minute: u8) -> Stated {
    let cut = cll::checkpoint::cut_checkpoint_legacy(
        nodes,
        nodes.size(),
        prev_size,
        "capsules/abc",
        &format!("2026-12-01T00:{minute:02}:00Z"),
        &key(),
    )
    .expect("a checkpoint");
    let statement = cut.statement.expect("a signed statement");
    stated(&statement, &key().verifying_key()).expect("the statement verifies")
}

fn art(anchor: &Stated) -> Map<String, Value> {
    let Value::Object(art) = json!({"anchor": anchor.digest, "evidence_stream": anchor.cp.log_id})
    else {
        unreachable!("an object")
    };
    art
}

#[test]
fn a_listed_chain_holds_a_checkpoint_of_the_same_size() {
    let first_nodes = tree(&["a", "b"]);
    let first = cut(&first_nodes, 0, 1);
    let heartbeat = cut(&first_nodes, first_nodes.size(), 2);
    let grown = cut(&tree(&["a", "b", "c"]), first_nodes.size(), 3);
    let anchor = art(&grown);
    let (served, listed) =
        check_chain(vec![first, heartbeat, grown], &anchor).expect("the chain is read");
    assert_eq!(listed.len(), 3);
    assert_eq!(listed[0].cp.mmr_size, listed[1].cp.mmr_size);
    assert_eq!(served.digest, listed[2].digest);
}

#[test]
fn the_same_size_with_another_root_and_a_shrinking_chain_are_refused() {
    let nodes = tree(&["a", "b"]);
    let first = cut(&nodes, 0, 1);
    // A fork: two other leaves, so the same size with another root, claiming
    // to follow the first.
    let fork_nodes = tree(&["x", "y"]);
    let mut fork = cut(&fork_nodes, fork_nodes.size(), 2);
    fork.cp.prev_root = first.cp.root.clone();
    assert!(!grows_or_holds(&first.cp, &fork.cp));
    let anchor = art(&fork);
    assert!(check_chain(vec![cut(&nodes, 0, 1), fork], &anchor).is_err());

    let smaller_nodes = tree(&["a"]);
    let smaller = cut(&smaller_nodes, 0, 3);
    assert!(!grows_or_holds(&first.cp, &smaller.cp));
}

/// A ranged list carries a proof between neighbours; between two checkpoints
/// of one size it is the old peaks with empty paths, and it holds only for
/// the same peaks.
#[test]
fn a_consistency_proof_between_equal_sizes_holds_only_for_the_same_peaks() {
    let nodes = tree(&["a", "b", "c"]);
    let first = cut(&nodes, 0, 1);
    let heartbeat = cut(&nodes, nodes.size(), 2);
    let paths = vec![ciborium::Value::Array(vec![]); first.cp.new_peak_hashes.len()];
    let mut proof = Vec::new();
    ciborium::into_writer(
        &ciborium::Value::Array(vec![
            first.cp.mmr_size.into(),
            heartbeat.cp.mmr_size.into(),
            ciborium::Value::Array(paths),
            ciborium::Value::Array(vec![]),
        ]),
        &mut proof,
    )
    .expect("encode the proof");
    let holds = |to: &Stated| {
        consistent(
            first.cp.mmr_size,
            &first.cp.new_peak_hashes,
            to.cp.mmr_size,
            &to.cp.new_peak_hashes,
            &proof,
        )
    };
    assert!(holds(&heartbeat));
    let other = tree(&["x", "y", "z"]);
    assert!(!holds(&cut(&other, 0, 3)));
}

/// The `history_card/1` answer the History page's verifier reads for a log
/// with a checkpoint of the same size
/// (`tests/fixtures/history_card_1_equal_size.json`):
/// `CAPSULES_WRITE_ANSWER_FIXTURE=1` rewrites it.
#[test]
fn the_history_card_1_of_a_log_with_an_equal_size_checkpoint_is_the_golden_fixture() {
    let nodes = tree(&["a", "b"]);
    let grown_nodes = tree(&["a", "b", "c"]);
    let listed = [
        cut(&nodes, 0, 1),
        cut(&nodes, nodes.size(), 2),
        cut(&grown_nodes, nodes.size(), 3),
    ];
    // Every old peak is still a peak, so no proof has a path; the new peaks
    // past the old ones are the proof's `right`.
    let proofs: Vec<Vec<u8>> = listed
        .windows(2)
        .map(|pair| {
            let (from, to) = (&pair[0].cp, &pair[1].cp);
            let right = to.new_peak_hashes[from.new_peak_hashes.len()..]
                .iter()
                .map(|h| ciborium::Value::Bytes(h.to_vec()))
                .collect();
            let mut proof = Vec::new();
            ciborium::into_writer(
                &ciborium::Value::Array(vec![
                    from.mmr_size.into(),
                    to.mmr_size.into(),
                    ciborium::Value::Array(vec![
                        ciborium::Value::Array(vec![]);
                        from.new_peak_hashes.len()
                    ]),
                    ciborium::Value::Array(right),
                ]),
                &mut proof,
            )
            .expect("encode the proof");
            assert!(consistent(
                from.mmr_size,
                &from.new_peak_hashes,
                to.mmr_size,
                &to.new_peak_hashes,
                &proof,
            ));
            proof
        })
        .collect();
    let history: Vec<Value> = listed
        .iter()
        .enumerate()
        .map(|(i, c)| {
            json!({
                "checkpoint": hex::encode(&c.statement),
                "consistency_from_previous": (i > 0).then(|| hex::encode(&proofs[i - 1])),
            })
        })
        .collect();
    let anchor = &listed[2];
    let artifact = serde_json::to_vec(&json!({
        "anchor": anchor.digest,
        "derivation": "history_card/1",
        "evidence_stream": anchor.cp.log_id,
        "history": history,
        "subject": {"full_history": null},
    }))
    .expect("encode the artifact");
    // A sampled card of a long log with, past a gap, a checkpoint of the size
    // of the entry before it and another root: only the root comparison is
    // between the two. Signed by the same key for the same log.
    let card: Value = serde_json::from_str(include_str!(
        "../../../tests/fixtures/history_card_2_reply.json"
    ))
    .expect("the sampled card");
    let card: Value = serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(card["artifact"].as_str().expect("an artifact"))
            .expect("base64url"),
    )
    .expect("the artifact");
    let entries = card["history"].as_array().expect("entries");
    let gap = (2..entries.len())
        .find(|&i| {
            entries[i]["position"].as_u64() != entries[i - 1]["position"].as_u64().map(|p| p + 1)
        })
        .expect("the card skips a position");
    let statement = hex::decode(
        entries[gap - 1]["checkpoint"]
            .as_str()
            .expect("a statement"),
    )
    .expect("hex");
    let before = stated(&statement, &key().verifying_key()).expect("it verifies");
    let mut fork_peaks = before.cp.new_peak_hashes.clone();
    fork_peaks[0][0] ^= 1;
    let mut fork = cll::checkpoint::cut_checkpoint_legacy(
        &nodes,
        nodes.size(),
        nodes.size(),
        &before.cp.log_id,
        "2026-12-01T00:04:00Z",
        &key(),
    )
    .expect("a checkpoint")
    .record;
    fork.mmr_size = before.cp.mmr_size;
    fork.prev_size = before.cp.mmr_size;
    fork.root = hex::encode(cll::mmr::root_from_peaks(&fork_peaks));
    fork.prev_root = fork.root.clone();
    let fork = cll::checkpoint::checkpoint_to_cose_legacy(
        &fork,
        &key(),
        &fork_peaks,
        // At one size the format carries one commitment: these peaks again.
        Some(&fork_peaks),
        None,
        None,
    )
    .expect("a signed statement");
    let reply = json!({
        "other_root_in_sampled_card": hex::encode(fork),
        "anchor": {"digest": anchor.digest},
        "artifact": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&artifact),
        "artifact_digest": sha256_hex(&artifact),
        "derivation": "history_card/1",
        "responder": hex::encode(key().verifying_key().as_bytes()),
        "subject": {"full_history": null},
    });
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/history_card_1_equal_size.json");
    let text = serde_json::to_string_pretty(&reply).expect("encode the reply") + "\n";
    if std::env::var_os("CAPSULES_WRITE_ANSWER_FIXTURE").is_some() {
        std::fs::write(&path, &text).expect("write the fixture");
    }
    assert_eq!(
        std::fs::read_to_string(&path).expect("the fixture"),
        text,
        "the golden reply changed; CAPSULES_WRITE_ANSWER_FIXTURE=1 rewrites it"
    );
}

/// The two readers that carry a proof between neighbours read a list holding
/// a checkpoint of the same size, and still need that proof.
#[test]
fn the_card_and_range_readers_read_a_checkpoint_of_the_same_size() {
    let nodes = tree(&["a", "b"]);
    let first = cut(&nodes, 0, 1);
    let heartbeat = cut(&nodes, nodes.size(), 2);
    let mut proof = Vec::new();
    ciborium::into_writer(
        &ciborium::Value::Array(vec![
            first.cp.mmr_size.into(),
            heartbeat.cp.mmr_size.into(),
            ciborium::Value::Array(vec![
                ciborium::Value::Array(vec![]);
                first.cp.new_peak_hashes.len()
            ]),
            ciborium::Value::Array(vec![]),
        ]),
        &mut proof,
    )
    .expect("encode the proof");
    let history = |second: Value| {
        json!([
            {"position": 0, "checkpoint": hex::encode(&first.statement),
             "consistency_from_previous": null},
            {"position": 1, "checkpoint": hex::encode(&heartbeat.statement),
             "consistency_from_previous": second},
        ])
    };
    let card = |second: Value| {
        let mut card = art(&heartbeat);
        card.insert("history".into(), history(second));
        card
    };
    let range = |second: Value| Envelope {
        profile: String::new(),
        request_digest: String::new(),
        subject: Subject::CheckpointRange(0, 1),
        derivation: None,
        anchor: evidence_request::envelope::Anchor {
            digest: heartbeat.digest.clone(),
            freshness: None,
        },
        artifact_digest: String::new(),
        verification: vec![evidence_request::envelope::VerificationEntry {
            kind: KIND_CHECKPOINT.into(),
            digest: heartbeat.digest.clone(),
        }],
        responder: String::new(),
        issued_at: String::new(),
        sig: String::new(),
        artifact: serde_json::to_vec(&json!({
            "history": history(second),
            "consistency_to_anchor": null,
        }))
        .expect("encode the artifact"),
        verification_content: vec![heartbeat.statement.clone()],
    };
    let verifying = key().verifying_key();
    let proof = json!(hex::encode(proof));
    let (served, listed) = card_chain(&card(proof.clone()), &verifying).expect("the card is read");
    assert_eq!((served.digest, listed.len()), (heartbeat.digest.clone(), 2));
    let (_, listed) =
        checkpoint_range(&range(proof), (0, 1), &verifying).expect("the range is read");
    assert_eq!(listed.len(), 2);
    assert!(card_chain(&card(Value::Null), &verifying).is_err());
    assert!(checkpoint_range(&range(Value::Null), (0, 1), &verifying).is_err());
}
