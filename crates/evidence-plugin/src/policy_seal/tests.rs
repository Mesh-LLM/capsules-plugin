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
    let exchange = crate::capsule_evidence::ExchangeRecord {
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

/// A version sealed before the member took the pack's shape still governs
/// its halves after an upgrade, read from the chain on disk.
#[test]
fn an_earlier_versions_switch_still_governs_after_an_upgrade() {
    let (capsules, dir) = state();
    let earlier = json!({"kind": "adopted", "policy_digest": "a".repeat(64),
        "policy": {"share_record_at_completion": "off"}});
    crate::ask_book::record_policy(&capsules, T, earlier).unwrap();
    let h = half(&capsules, "n-1");
    let upgraded = policy("counterparty");
    assert!(seal_policy(&capsules, T, &upgraded).unwrap().is_some());
    drop(capsules);
    // A copy, so the index is built from the files and not the cached one.
    let copy = tempfile::tempdir().unwrap();
    copy_dir(dir.path(), copy.path());
    let capsules = CapsuleState::open(copy.path(), "node-under-test").unwrap();
    assert!(!decide(&capsules, &h, true));
    assert!(seal_policy(&capsules, T, &upgraded).unwrap().is_none());
    let later = half(&capsules, "n-2");
    assert!(decide(&capsules, &later, true));
}

/// A plugin from before the pack reads the switch at the top of the sealed
/// `policy`, so a downgrade decides a newer version's halves the same way.
#[test]
fn an_earlier_plugin_finds_the_switch_in_a_version_sealed_now() {
    for value in ["off", "counterparty"] {
        let (capsules, _dir) = state();
        seal_policy(&capsules, T, &policy(value)).unwrap();
        let records = crate::evidence_panes::read_capsule_records(capsules.ledger_dir());
        let sealed = records.iter().find(|r| version_of(r).is_some()).unwrap();
        let header = crate::ask_book::entry_block(sealed).unwrap();
        let member = &header["statement"]["policy"];
        assert_eq!(member["share_record_at_completion"], json!(value));
        assert_eq!(member["profile"], json!("disclosure-pack/0"));
    }
}

fn copy_dir(from: &std::path::Path, to: &std::path::Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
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
/// (a lock-order inversion here would stop all progress). The bound is on the
/// time between two finished iterations, not on the whole run, which takes as
/// long as the machine's disk and the other tests make it (#484).
#[test]
fn a_policy_seal_and_a_prelude_under_the_writers_turn_never_deadlock() {
    const NO_PROGRESS: std::time::Duration = std::time::Duration::from_secs(60);
    const ROUNDS: usize = 40;
    let (capsules, _dir) = state();
    let capsules = std::sync::Arc::new(capsules);
    let (progress, reports) = std::sync::mpsc::channel();
    let a = {
        let (capsules, progress) = (capsules.clone(), progress.clone());
        std::thread::spawn(move || {
            for _ in 0..ROUNDS {
                {
                    let _turn = capsules.hold_appends();
                    capsules.seal_exchange_prelude(Some("nonce-1")).unwrap();
                }
                progress.send("prelude").unwrap();
            }
        })
    };
    let b = {
        let capsules = capsules.clone();
        std::thread::spawn(move || {
            for i in 0..ROUNDS {
                let p = policy(if i % 2 == 0 { "off" } else { "counterparty" });
                seal_policy(&capsules, T, &p).unwrap();
                progress.send("policy").unwrap();
            }
        })
    };
    // Disconnected once both paths have dropped their sender.
    let (mut preludes, mut policies) = (0, 0);
    loop {
        match reports.recv_timeout(NO_PROGRESS) {
            Ok("prelude") => preludes += 1,
            Ok(_) => policies += 1,
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => panic!(
                "no progress for {NO_PROGRESS:?}, a lock-order inversion? \
                 prelude {preludes}/{ROUNDS} (ended: {}), policy {policies}/{ROUNDS} (ended: {})",
                a.is_finished(),
                b.is_finished()
            ),
        }
    }
    // Joined on another thread: a join has no timeout of its own.
    let (joined, ends) = std::sync::mpsc::channel();
    std::thread::spawn(move || joined.send((a.join(), b.join())));
    let (a, b) = ends.recv_timeout(NO_PROGRESS).expect("both paths exit");
    a.expect("the prelude path");
    b.expect("the policy path");
    assert_eq!((preludes, policies), (ROUNDS, ROUNDS));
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

/// The subjects the signed policy names a stranger (`stranger_safe`) now.
fn named(capsules: &CapsuleState, now: &str) -> Vec<String> {
    crate::commitment::effective_policy(capsules, now, false)
        .pack()
        .tiers
        .stranger
        .answers
}

/// Issue 445: the exchange path passes capsule-evidence's millisecond clock; the
/// policy the node signs names the same subjects before and after an
/// exchange, and the exchange seals no narrower version.
#[test]
fn the_signed_policy_names_the_same_subjects_before_and_after_an_exchange() {
    let (capsules, _dir) = state();
    let millis = "2026-11-28T12:00:00.719Z";
    // A node with a checkpointed history, far under the answer cap: the
    // measurement only runs over a log that has a checkpoint.
    crate::evidence_request_parity::long_ledger_dir(
        capsules.ledger_dir(),
        capsules.signing_key(),
        5,
    );
    // The prelude of a first exchange, then its half, then a second prelude
    // and the push gate, as the exchange path runs them.
    capsules.seal_exchange_prelude(Some("n-1")).unwrap();
    let before = named(&capsules, T);
    assert!(before.iter().any(|s| s == "checkpoints"), "{before:?}");
    assert!(before.iter().any(|s| s == "history_card/1"), "{before:?}");
    let first = half(&capsules, "n-1");
    // The push gate seals first (its own clock is the same millisecond one);
    // whether the half is pushed is not under test, the seeded log is not
    // a chain this node's half is in.
    let _ = allows_push(&capsules, &first);
    capsules.seal_exchange_prelude(Some("n-2")).unwrap();
    let second = half(&capsules, "n-2");
    let _ = allows_push(&capsules, &second);
    assert_eq!(named(&capsules, T), before);
    assert_eq!(named(&capsules, millis), before);
}

#[test]
fn a_now_that_is_no_time_seals_nothing() {
    let (capsules, _dir) = state();
    assert!(seal_if_changed(&capsules, "not a time").is_err());
    assert!(latest(&capsules).unwrap().is_none());
    // A millisecond clock, the one capsule-evidence has, is a time.
    assert!(seal_if_changed(&capsules, "2026-11-28T12:00:00.719Z")
        .unwrap()
        .is_some());
}
