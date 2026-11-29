use super::*;
use crate::commitment::Policy;
use std::collections::HashMap;

const T: &str = "2026-11-28T12:00:00Z";

fn state() -> (CapsuleState, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let capsules = CapsuleState::open(dir.path(), "node-under-test").expect("open state");
    (capsules, dir)
}

fn policy(record_at_completion: &str) -> Policy {
    let vars: HashMap<&str, &str> =
        HashMap::from([(share_policy::ENV_RECORD_AT_COMPLETION, record_at_completion)]);
    Policy::from_settings(|k| vars.get(k).map(|v| v.to_string()))
}

/// Seal a half of this node's own; the push gate asks about its id.
fn half(capsules: &CapsuleState, n: &str) -> String {
    let exchange = crate::capsule_emit::ExchangeRecord {
        model: "m",
        client_nonce: Some(n),
        request_bytes: br#"{"model":"m","messages":[{"role":"user","content":"hi"}]}"#,
        response_bytes: br#"{"id":"x","choices":[{"message":{"role":"assistant","content":"y"}}]}"#,
        latency_ms: 1.0,
        exchange_id: Some("e-1"),
        requesting_party: Some("party-1"),
        host_provenance: None,
    };
    capsules
        .emit_for_exchange(&exchange)
        .expect("seal half")
        .capsule_id
}

#[test]
fn a_version_is_sealed_once_and_the_same_settings_seal_nothing_more() {
    let (capsules, _dir) = state();
    let first = seal_policy(&capsules, T, &policy("counterparty")).unwrap();
    assert!(first.is_some());
    // Same settings again, as after a restart: nothing new.
    assert_eq!(
        seal_policy(&capsules, T, &policy("counterparty")).unwrap(),
        None
    );
    let v = latest(&capsules).unwrap().expect("sealed");
    assert_eq!(Some(v.record_id), first);
    assert!(v.pushes_at_completion);
}

#[test]
fn the_sealed_digest_is_the_commitments_policy_digest() {
    let (capsules, _dir) = state();
    let p = policy("counterparty");
    seal_policy(&capsules, T, &p).unwrap();
    let v = latest(&capsules).unwrap().unwrap();
    assert_eq!(v.policy_digest, p.digest(capsules.signing_key()));
}

#[test]
fn a_change_and_a_change_back_seal_a_version_each() {
    let (capsules, _dir) = state();
    let a = seal_policy(&capsules, T, &policy("counterparty")).unwrap();
    let b = seal_policy(&capsules, T, &policy("off")).unwrap();
    let a_again = seal_policy(&capsules, T, &policy("counterparty")).unwrap();
    assert!(a.is_some() && b.is_some() && a_again.is_some());
    assert_ne!(
        a, a_again,
        "A, B, A is three records, the latest is the third"
    );
    assert_eq!(
        latest(&capsules).unwrap().unwrap().record_id,
        a_again.unwrap()
    );
}

#[test]
fn each_half_is_governed_by_the_version_sealed_latest_before_it() {
    let (capsules, _dir) = state();
    seal_policy(&capsules, T, &policy("counterparty")).unwrap();
    let before = half(&capsules, "n-1");
    seal_policy(&capsules, T, &policy("off")).unwrap();
    let after = half(&capsules, "n-2");
    let pushes = |id: &str| match governing(&capsules, id) {
        Governing::Version(v) => v.pushes_at_completion,
        other => panic!("{other:?}"),
    };
    assert!(pushes(&before));
    assert!(!pushes(&after));
    assert_eq!(
        governing(&capsules, "no-such-record"),
        Governing::NotInChain
    );
}

#[test]
fn a_push_after_a_tightening_is_withheld_and_one_before_is_allowed() {
    let (capsules, _dir) = state();
    seal_policy(&capsules, T, &policy("counterparty")).unwrap();
    let h = half(&capsules, "n-1");
    assert!(decide(&capsules, &h, true));
    // The policy is tightened: the half sealed under the looser version is
    // not pushed, by a deferred bundle push or a retry either.
    seal_policy(&capsules, T, &policy("off")).unwrap();
    assert!(!decide(&capsules, &h, false));
    // Loosened again: the half stays governed by the version it was sealed
    // under, which allowed it, so it goes.
    seal_policy(&capsules, T, &policy("counterparty")).unwrap();
    assert!(decide(&capsules, &h, true));
}

#[test]
fn a_half_sealed_under_a_tighter_version_is_not_pushed_after_a_loosening() {
    let (capsules, _dir) = state();
    seal_policy(&capsules, T, &policy("off")).unwrap();
    let h = half(&capsules, "n-1");
    seal_policy(&capsules, T, &policy("counterparty")).unwrap();
    assert!(!decide(&capsules, &h, true));
}

#[test]
fn a_push_of_a_record_the_chain_does_not_hold_is_withheld() {
    let (capsules, _dir) = state();
    seal_policy(&capsules, T, &policy("counterparty")).unwrap();
    assert!(!decide(&capsules, "no-such-record", true));
}

#[test]
fn a_half_sealed_before_any_version_is_decided_on_the_current_policy_alone() {
    let (capsules, _dir) = state();
    let h = half(&capsules, "n-1");
    assert!(decide(&capsules, &h, true));
    assert!(!decide(&capsules, &h, false));
}

#[test]
fn a_sealed_version_never_leaves_the_node() {
    let (capsules, _dir) = state();
    seal_policy(&capsules, T, &policy("counterparty")).unwrap();
    let records = crate::evidence_panes::read_capsule_records(capsules.ledger_dir());
    let sealed = records.iter().find(|r| version_of(r).is_some()).unwrap();
    assert!(crate::evidence_log::never_leaves(sealed));
}

/// The checkpoint cadence holds the writer's turn when it asks for a
/// prelude, and a push check seals a policy: neither waits on the other
/// (a lock-order inversion here would hang this test).
#[test]
fn a_policy_seal_and_a_prelude_under_the_writers_turn_never_deadlock() {
    let (capsules, _dir) = state();
    let capsules = std::sync::Arc::new(capsules);
    let (done, finished) = std::sync::mpsc::channel();
    let a = {
        let (capsules, done) = (capsules.clone(), done.clone());
        std::thread::spawn(move || {
            for _ in 0..40 {
                let _turn = capsules.hold_appends();
                capsules.seal_exchange_prelude(Some("nonce-1")).unwrap();
            }
            done.send("prelude").unwrap();
        })
    };
    let b = {
        let (capsules, done) = (capsules.clone(), done);
        std::thread::spawn(move || {
            for i in 0..40 {
                let p = policy(if i % 2 == 0 { "off" } else { "counterparty" });
                seal_policy(&capsules, T, &p).unwrap();
            }
            done.send("policy").unwrap();
        })
    };
    for _ in 0..2 {
        finished
            .recv_timeout(std::time::Duration::from_secs(60))
            .expect("no lock-order inversion");
    }
    a.join().unwrap();
    b.join().unwrap();
}

/// Sealing a version logs its record id, digest and `stranger_safe`, once;
/// the same settings seal and log nothing more (#442).
#[test]
fn a_sealed_version_is_logged_once() {
    let (capsules, _dir) = state();
    let p = policy("counterparty");
    let out = crate::commitment::tests::logged(|| {
        let id = seal_policy(&capsules, T, &p).unwrap().expect("sealed");
        assert!(seal_policy(&capsules, T, &p).unwrap().is_none());
        let _ = id;
    });
    assert_eq!(
        out.matches("a disclosure policy version was sealed")
            .count(),
        1,
        "{out}"
    );
    assert!(out.contains("stranger_safe"), "{out}");
    assert!(out.contains("policy_digest"), "{out}");
}
