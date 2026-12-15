use super::*;
use crate::capsule_evidence::{CapsuleState, ExchangeRecord, ObservedHostExchange};
use evidencebook::subject::{Subject, SubjectRootStatement};
use serde_json::{json, Map};
use sha2::{Digest, Sha256};

fn state() -> (CapsuleState, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let capsules = CapsuleState::open(dir.path(), "node-under-test").expect("open state");
    (capsules, dir)
}

fn exchange(capsules: &CapsuleState, nonce: Option<&str>) -> Value {
    let exchange = ExchangeRecord {
        model: "m",
        client_nonce: nonce,
        request_bytes: br#"{"model":"m","messages":[{"role":"user","content":"hi"}]}"#,
        response_bytes: br#"{"id":"x","choices":[{"message":{"role":"assistant","content":"y"}}]}"#,
        latency_ms: 1.0,
        exchange_id: Some("e-1"),
        requesting_party: Some("party-1"),
        host_provenance: None,
    };
    capsules.emit_for_exchange(&exchange).expect("seal").capsule
}

fn digest(nonce: &str) -> String {
    hex::encode(Sha256::digest(nonce.as_bytes()))
}

/// The ledger's records, in order.
fn records(capsules: &CapsuleState) -> Vec<Value> {
    crate::evidence_panes::read_capsule_records(capsules.ledger_dir())
}

fn roots(capsules: &CapsuleState) -> Vec<(String, String)> {
    records(capsules)
        .iter()
        .filter_map(|r| Some((r["capsule_id"].as_str()?.to_string(), root_subject_id(r)?)))
        .collect()
}

fn cited(capsule: &Value) -> Vec<String> {
    capsule["links"]
        .as_array()
        .map(|l| {
            l.iter()
                .filter(|l| l["type"] == "cites")
                .map(|l| l["target"].as_str().unwrap().to_string())
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn an_exchange_with_a_nonce_seals_its_root_first_and_cites_it() {
    let (capsules, _dir) = state();
    let half = exchange(&capsules, Some("nonce-1"));
    let roots = roots(&capsules);
    assert_eq!(roots.len(), 1);
    assert_eq!(roots[0].1, digest("nonce-1"));
    assert_eq!(half["subject_id"], json!(digest("nonce-1")));
    assert_eq!(cited(&half), vec![roots[0].0.clone()]);
    // The root is the record before the half, and the half chains after it.
    let all = records(&capsules);
    assert_eq!(all[0]["capsule_id"], json!(roots[0].0));
    assert_eq!(all[1]["capsule_id"], half["capsule_id"]);
    assert_eq!(half["chain"]["parent_capsule_id"], json!(roots[0].0));
    assert_eq!(
        crate::evidence_log::client_nonce_digest(&half),
        Some(digest("nonce-1"))
    );
}

#[test]
fn the_crates_field_membership_rule_holds_on_the_record_unchanged() {
    let (capsules, _dir) = state();
    let half = exchange(&capsules, Some("nonce-1"));
    let (root, id) = roots(&capsules).remove(0);
    let statement = root_statement(&id);
    SubjectRootStatement::read(Some(&statement)).expect("the crate reads the root's statement");
    let subject = Subject {
        root,
        root_seq: 0,
        statement: SubjectRootStatement::read(Some(&statement)).unwrap(),
        close: None,
    };
    let header: Map<String, Value> = half.as_object().unwrap().clone();
    assert!(subject.is_member(&header));
    // A record of another subject is no member.
    let other = exchange(&capsules, Some("nonce-2"));
    assert!(!subject.is_member(other.as_object().unwrap()));
}

#[test]
fn a_second_exchange_of_the_same_nonce_reuses_the_root() {
    let (capsules, _dir) = state();
    let first = exchange(&capsules, Some("nonce-1"));
    let second = exchange(&capsules, Some("nonce-1"));
    assert_eq!(roots(&capsules).len(), 1, "no second root for one subject");
    assert_eq!(cited(&first), cited(&second));
}

#[test]
fn another_nonce_gets_its_own_root() {
    let (capsules, _dir) = state();
    exchange(&capsules, Some("nonce-1"));
    exchange(&capsules, Some("nonce-2"));
    let found: Vec<String> = roots(&capsules).into_iter().map(|r| r.1).collect();
    assert_eq!(found, vec![digest("nonce-1"), digest("nonce-2")]);
}

#[test]
fn a_restart_finds_the_root_the_ledger_holds_and_seals_no_second() {
    let (capsules, dir) = state();
    let first = exchange(&capsules, Some("nonce-1"));
    drop(capsules);
    forget(&dir.path().join("ledger"));
    let reopened = CapsuleState::open(dir.path(), "node-under-test").expect("reopen");
    let again = exchange(&reopened, Some("nonce-1"));
    assert_eq!(roots(&reopened).len(), 1);
    assert_eq!(cited(&first), cited(&again));
}

#[test]
fn an_empty_or_placeholder_or_missing_nonce_joins_no_subject() {
    let (capsules, _dir) = state();
    let too_long = "n".repeat(10_000);
    for nonce in [
        None,
        Some(""),
        Some(crate::evidence_log::HOST_SERVED_NO_NONCE),
        Some(too_long.as_str()),
    ] {
        let half = exchange(&capsules, nonce);
        assert!(half.get("subject_id").is_none(), "{nonce:?}");
        assert!(half.get("links").is_none(), "{nonce:?}");
    }
    assert!(
        roots(&capsules).is_empty(),
        "no root for a nonce naming no exchange"
    );
}

#[test]
fn an_observed_host_exchange_joins_the_subject_of_its_forwarded_nonce() {
    let (capsules, _dir) = state();
    let observed = |nonce| ObservedHostExchange {
        model: "m",
        exchange_id: Some("e"),
        request_digest: Some("a".repeat(64).leak()),
        response_digest: None,
        tool_calls_digest: None,
        reasoning_digest: None,
        usage: None,
        host_provenance: Default::default(),
        dispatch_path: crate::lifecycle_channel::DispatchPath::RawProxy,
        nonce,
        peer_capsule_id: None,
        peer_capsule_id_provenance: None,
        twin_bracket_id: None,
        response_text_digest: None,
        failure: None,
    };
    let with = capsules
        .emit_for_observed_host_exchange(&observed(Some("nonce-9")))
        .unwrap()
        .capsule;
    assert_eq!(with["subject_id"], json!(digest("nonce-9")));
    assert_eq!(roots(&capsules).len(), 1);
    let without = capsules
        .emit_for_observed_host_exchange(&observed(None))
        .unwrap()
        .capsule;
    assert!(without.get("subject_id").is_none());
    assert_eq!(roots(&capsules).len(), 1);
}

#[test]
fn a_root_is_served_like_a_half_and_a_policy_version_never_leaves() {
    let (capsules, _dir) = state();
    exchange(&capsules, Some("nonce-1"));
    let all = records(&capsules);
    let root = all.iter().find(|r| root_subject_id(r).is_some()).unwrap();
    // The root holds only the digest of the nonce the node already serves:
    // it must not make an interval of served halves unanswerable.
    assert!(!crate::evidence_log::never_leaves(root));
    // The half is served as any half is: it is not a local-only record.
    let half = all.iter().find(|r| r.get("subject_id").is_some()).unwrap();
    assert!(!crate::evidence_log::never_leaves(half));
}

#[test]
fn a_receiving_node_accepts_a_half_that_carries_the_membership() {
    let (sender, _a) = state();
    let (receiver_node, receiver_dir) = state();
    let half = exchange(&sender, Some("nonce-1"));
    assert!(half.get("subject_id").is_some() && half.get("links").is_some());
    let peer_keys = json!({"node-a": hex::encode(sender.public_key())}).to_string();
    let receiver = crate::record_push_receive::Receiver {
        ledger_dir: receiver_dir.path(),
        signing_key: receiver_node.signing_key(),
        peer_keys: Some(&peer_keys),
        record_at_completion_off: false,
        rejected_log_limit: crate::record_push_receive::MAX_REJECTED_LOG_BYTES,
        announced: crate::peer_keys::NONE_ANNOUNCED,
    };
    let reply = crate::record_push_receive::receive(
        &receiver,
        &serde_json::to_vec(&half).unwrap(),
        Some("node-a"),
        "2026-11-28T12:00:00Z",
    )
    .unwrap();
    assert_eq!(reply["status"], "received", "{reply}");
}

#[test]
fn an_idle_node_seals_no_policy_version_and_no_root() {
    let (capsules, _dir) = state();
    assert!(records(&capsules).is_empty());
}

#[test]
fn the_prelude_seals_the_policy_once_then_the_root_and_nothing_twice() {
    let (capsules, _dir) = state();
    capsules.seal_exchange_prelude(Some("nonce-1")).unwrap();
    capsules.seal_exchange_prelude(Some("nonce-1")).unwrap();
    let all = records(&capsules);
    assert_eq!(all.len(), 2, "one policy version, one root");
    assert!(crate::policy_seal::version_of(&all[0]).is_some());
    assert!(root_subject_id(&all[1]).is_some());
    // No nonce: the policy only, and it is already sealed.
    capsules.seal_exchange_prelude(None).unwrap();
    assert_eq!(records(&capsules).len(), 2);
}

#[test]
fn a_root_sealed_before_an_interruption_is_reused_by_the_first_member_after_restart() {
    let (capsules, dir) = state();
    // The root is on the chain; the process stops before its first member.
    capsules.ensure_subject_root(Some("nonce-1")).unwrap();
    let root = roots(&capsules).remove(0).0;
    drop(capsules);
    forget(&dir.path().join("ledger"));
    let reopened = CapsuleState::open(dir.path(), "node-under-test").expect("reopen");
    let half = exchange(&reopened, Some("nonce-1"));
    assert_eq!(roots(&reopened).len(), 1, "no second root");
    assert_eq!(cited(&half), vec![root]);
}

#[test]
fn a_root_reaches_the_counterparty_of_its_first_member_and_no_one_else() {
    let (capsules, _dir) = state();
    // Two exchanges with the same peer, each with its own nonce.
    let one = exchange(&capsules, Some("nonce-1"));
    let two = exchange(&capsules, Some("nonce-2"));
    let peer = crate::evidence_panes::full_counterparty_node_id(&one).expect("a counterparty");
    let ids: Vec<String> = roots(&capsules).into_iter().map(|r| r.0).collect();
    assert_eq!(ids.len(), 2);
    assert_eq!(
        crate::evidence_panes::full_counterparty_node_id(&two).as_deref(),
        Some(peer.as_str())
    );
    let key_id = crate::commitment::key_id(capsules.signing_key());
    let counterparties = crate::evidence_log::with_index(capsules.ledger_dir(), &key_id, |index| {
        ids.iter()
            .map(|id| index.counterparty_of(id))
            .collect::<Vec<_>>()
    })
    .unwrap();
    assert_eq!(counterparties, vec![Some(peer.clone()), Some(peer)]);
}
