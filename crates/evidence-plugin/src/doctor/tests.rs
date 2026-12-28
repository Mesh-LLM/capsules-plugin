use super::*;
use crate::commitment::tests::{defaults, NODE};
use crate::evidence_request_parity::{corpus_ledger_dir, NODE_KEY_SEED};
use crate::requester_auth::{Keys, ReplayCache};
use ed25519_dalek::SigningKey;
use std::path::Path;

const NOW: &str = "2026-10-28T00:00:00Z";

fn key() -> SigningKey {
    SigningKey::from_bytes(&NODE_KEY_SEED)
}

/// Run `f` with a responder over `dir` under `policy`, as
/// `commitment::with_responder` builds one.
fn with<T>(dir: &Path, policy: &Policy, f: impl FnOnce(&Responder<'_>) -> T) -> T {
    let key = key();
    let digest = policy.digest(&key);
    let announced = BTreeMap::new();
    let replay = ReplayCache::default();
    let responder = Responder {
        ledger_dir: dir,
        signing_key: &key,
        now: NOW,
        history_segments: policy.history_segments,
        share_standard_history: policy.share_standard_history,
        share_exchange_corroboration: policy.share_exchange_corroboration,
        share_settlement_count: true,
        keys: Keys {
            announced: &announced,
            configured: None,
            own_key: None,
        },
        replay: &replay,
        node_id: Some(NODE),
        policy_digest: Some(&digest),
    };
    f(&responder)
}

fn corpus() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    corpus_ledger_dir(dir.path(), &key());
    dir
}

/// The commitment `commitment/1` would serve over `dir` under `policy`, as
/// `commitment_bridge::own` builds it.
fn serve(dir: &Path, policy: &Policy, node: Option<&str>) -> Served {
    let node = node.ok_or("this node's mesh id is not known yet")?;
    with(dir, policy, |r| {
        commitment::build(r, node, policy, None, None, commitment::ANSWERS_WITHIN)
            .map_err(|u| u.why)
    })
}

fn doctor(dir: &Path, node: Option<&str>, probe: bool) -> Vec<Finding> {
    let policy = defaults();
    let served = serve(dir, &policy, node);
    with(dir, &policy, |r| {
        findings(r, &policy, &served, &Witnesses::default(), None, probe).unwrap()
    })
}

fn state<'a>(found: &'a [Finding], check: &str) -> &'a Finding {
    found
        .iter()
        .find(|f| f.check == check)
        .unwrap_or_else(|| panic!("no {check} finding"))
}

#[test]
fn the_findings_are_evidencebooks_checks_in_its_order() {
    let dir = corpus();
    // `exchange_grant` depends on the environment's MESH_LLM_CONFIG, so the
    // order is checked without it (its finding has its own test).
    let names: Vec<_> = doctor(dir.path(), Some(NODE), true)
        .iter()
        .map(|f| f.check)
        .filter(|c| *c != EXCHANGE_GRANT)
        .collect();
    assert_eq!(
        names,
        [
            SELF_ATTESTED,
            CONTROLLER_BINDING,
            CHECKPOINT,
            WITNESS,
            NOT_CHECKED,
            UNSUPPORTED,
            SHARING,
            NOSTR_ANNOUNCE,
            POLICY_IN_COMMITMENT,
            STRANGER_VIEW,
            IDENTIFIED_VIEW,
            PROBE_CHECKPOINTS,
            PROBE_HISTORY_CARD,
        ]
    );
    // Without probe, the two probe findings are absent and nothing else changes.
    let without: Vec<_> = doctor(dir.path(), Some(NODE), false)
        .into_iter()
        .filter(|f| f.check != EXCHANGE_GRANT)
        .collect();
    assert_eq!(without.len(), 11);
}

#[test]
fn a_healthy_node_matches_both_probes_and_has_its_policy_in_its_commitment() {
    let dir = corpus();
    let found = doctor(dir.path(), Some(NODE), true);
    assert_eq!(state(&found, CHECKPOINT).state, STATE_PRESENT);
    assert_eq!(state(&found, POLICY_IN_COMMITMENT).state, STATE_PRESENT);
    assert_eq!(
        state(&found, POLICY_IN_COMMITMENT).records,
        [defaults().digest(&key())]
    );
    for check in [PROBE_CHECKPOINTS, PROBE_HISTORY_CARD] {
        let f = state(&found, check);
        assert_eq!(f.state, STATE_MATCH, "{check}: {}", f.detail);
        assert_eq!(f.records.len(), 1, "the anchor answered at");
    }
    assert_eq!(state(&found, CONTROLLER_BINDING).state, STATE_UNBOUND);
    assert_eq!(state(&found, WITNESS).state, STATE_UNWITNESSED);
    // The defaults share the record at completion with the counterparty (#72).
    assert_eq!(state(&found, SHARING).state, STATE_ON);
}

#[test]
fn doctor_with_probe_seals_nothing_and_cuts_no_checkpoint() {
    let dir = corpus();
    let read = |name: &str| std::fs::read(dir.path().join(name)).unwrap();
    let before = (
        read(crate::evidence_log::CAPSULES_FILE),
        read(crate::evidence_log::CHECKPOINTS_FILE),
    );
    doctor(dir.path(), Some(NODE), true);
    let after = (
        read(crate::evidence_log::CAPSULES_FILE),
        read(crate::evidence_log::CHECKPOINTS_FILE),
    );
    assert_eq!(before, after);
}

#[test]
fn a_fresh_node_names_its_checkpoint_missing_and_checks_no_probe() {
    let dir = tempfile::tempdir().unwrap();
    let found = doctor(dir.path(), Some(NODE), true);
    assert_eq!(state(&found, CHECKPOINT).state, STATE_MISSING);
    assert_eq!(state(&found, POLICY_IN_COMMITMENT).state, STATE_NOT_CHECKED);
    assert_eq!(state(&found, WITNESS).state, STATE_UNWITNESSED);
    for check in [PROBE_CHECKPOINTS, PROBE_HISTORY_CARD] {
        assert_eq!(state(&found, check).state, STATE_NOT_CHECKED);
    }
    assert!(state(&found, STRANGER_VIEW)
        .detail
        .starts_with("refusals only"));
    assert_eq!(
        state(&found, SELF_ATTESTED).detail,
        "the book has no records yet"
    );
}

#[test]
fn with_no_commitment_served_the_probe_checks_under_the_nodes_own_key() {
    let dir = corpus();
    let found = doctor(dir.path(), None, true);
    let f = state(&found, POLICY_IN_COMMITMENT);
    assert_eq!(f.state, STATE_NOT_CHECKED);
    assert!(f.detail.contains("mesh id"), "{}", f.detail);
    for check in [PROBE_CHECKPOINTS, PROBE_HISTORY_CARD] {
        let f = state(&found, check);
        assert_eq!(f.state, STATE_MATCH, "{check}: {}", f.detail);
        assert!(f.detail.contains("own key"), "{}", f.detail);
    }
}

#[test]
fn a_served_commitment_under_another_policy_is_not_the_policy_in_commitment() {
    let dir = corpus();
    let served = serve(dir.path(), &defaults(), Some(NODE));
    let wider = Policy {
        share_exchange_corroboration: false,
        share_settlement_count: true,
        ..defaults()
    };
    let found = with(dir.path(), &wider, |r| {
        findings(r, &wider, &served, &Witnesses::default(), None, false).unwrap()
    });
    let f = state(&found, POLICY_IN_COMMITMENT);
    assert_eq!(f.state, STATE_MISSING);
    assert!(
        f.detail.contains("but this node answers under"),
        "{}",
        f.detail
    );
}

#[test]
fn a_served_commitment_that_verifies_under_this_policy_is_present() {
    let dir = corpus();
    let served = serve(dir.path(), &defaults(), Some(NODE));
    let found = with(dir.path(), &defaults(), |r| {
        findings(r, &defaults(), &served, &Witnesses::default(), None, false).unwrap()
    });
    assert_eq!(state(&found, POLICY_IN_COMMITMENT).state, STATE_PRESENT);
}

#[test]
fn a_served_commitment_that_does_not_verify_is_missing() {
    let dir = corpus();
    let mut signed = serve(dir.path(), &defaults(), Some(NODE)).unwrap();
    signed.policy.push(0);
    let served: Served = Ok(signed);
    let found = with(dir.path(), &defaults(), |r| {
        findings(r, &defaults(), &served, &Witnesses::default(), None, false).unwrap()
    });
    let f = state(&found, POLICY_IN_COMMITMENT);
    assert_eq!(f.state, STATE_MISSING);
    assert!(f.detail.contains("does not verify"), "{}", f.detail);
}

#[test]
fn an_answer_at_a_checkpoint_cut_after_doctor_read_the_book_still_matches() {
    let dir = corpus();
    let served = serve(dir.path(), &defaults(), Some(NODE));
    with(dir.path(), &defaults(), |r| {
        // The book as read before the latest checkpoint was cut.
        let mut before = read_book(r).unwrap();
        before.anchors.pop();
        assert!(
            !before.anchors.is_empty(),
            "the corpus has two checkpoints or more"
        );
        for (check, request) in probe_requests() {
            let asked = if check == PROBE_CHECKPOINTS {
                "checkpoints"
            } else {
                "history_card/2"
            };
            let f = probe_one(check, asked, &request, r, &before, served.as_ref().ok());
            assert_eq!(f.state, STATE_MATCH, "{check}: {}", f.detail);
        }
    });
}

#[test]
fn a_book_past_the_answer_cap_names_the_issue_that_owns_it() {
    let long = Book {
        records: 1,
        leaves: 1,
        anchors: vec!["00".repeat(32); MAX_ANSWER_CHECKPOINTS as usize + 1],
        covered: 1,
        latest_signed: Some("s1".into()),
    };
    assert!(long_log_note(&long).contains(LONG_LOG_ISSUE));
    let dir = corpus();
    with(dir.path(), &defaults(), |r| {
        let refused: Served =
            Err("this node refused its own history_card/1: policy_declined".into());
        let f = policy_in_commitment(r, &refused, &long);
        assert_eq!(f.state, STATE_NOT_CHECKED);
        assert!(f.detail.contains(LONG_LOG_ISSUE), "{}", f.detail);
        let short = read_book(r).unwrap();
        assert!(!policy_in_commitment(r, &refused, &short)
            .detail
            .contains(LONG_LOG_ISSUE));
    });
}

#[test]
fn an_answer_under_another_policy_than_advertised_is_a_mismatch() {
    let dir = corpus();
    // The commitment advertises the defaults; the node now answers with
    // exchange corroboration off.
    let advertised = with(dir.path(), &defaults(), |r| {
        commitment::build(r, NODE, &defaults(), None, None, commitment::ANSWERS_WITHIN).unwrap()
    });
    let wider = Policy {
        share_exchange_corroboration: false,
        share_settlement_count: true,
        ..defaults()
    };
    with(dir.path(), &wider, |r| {
        let book = read_book(r).unwrap();
        for (check, request) in probe_requests() {
            let f = probe_one(check, "the probe", &request, r, &book, Some(&advertised));
            assert_eq!(f.state, STATE_MISMATCH, "{check}");
            assert!(f.detail.contains("not the"), "{}", f.detail);
        }
    });
}

#[test]
fn an_answer_under_another_key_than_advertised_is_a_mismatch() {
    let dir = corpus();
    let advertised = with(dir.path(), &defaults(), |r| {
        commitment::build(r, NODE, &defaults(), None, None, commitment::ANSWERS_WITHIN).unwrap()
    });
    // The same commitment, re-signed by another key: the answers do not
    // verify under the key it now names.
    let other = SigningKey::from_bytes(&[0x11; 32]);
    let mut doc = advertised.commitment.clone();
    doc["key_id"] = json!(commitment::key_id(&other));
    let forged = Signed {
        commitment: doc,
        policy: advertised.policy.clone(),
    };
    with(dir.path(), &defaults(), |r| {
        let book = read_book(r).unwrap();
        let (check, request) = &probe_requests()[0];
        let f = probe_one(check, "checkpoints", request, r, &book, Some(&forged));
        assert_eq!(f.state, STATE_MISMATCH);
        assert!(f.detail.contains("does not verify"), "{}", f.detail);
    });
}

#[test]
fn the_witness_finding_says_which_witness_holds_the_latest_checkpoint() {
    let none = Witnesses::default();
    assert_eq!(witness(Some("s7"), &none, 3).state, STATE_UNWITNESSED);
    assert!(witness(Some("s7"), &none, 3)
        .detail
        .contains("no witness is configured"));
    let configured = vec!["https://w.example".to_string()];
    let unheld = Witnesses {
        configured: configured.clone(),
        held: BTreeMap::new(),
        unpassed: BTreeMap::new(),
    };
    assert_eq!(witness(Some("s7"), &unheld, 3).state, STATE_UNWITNESSED);
    assert!(witness(Some("s7"), &unheld, 3)
        .detail
        .starts_with("no witness receipt is held"));
    // A receipt held that does not count is never a pass, and is not called
    // none; each case has its own words.
    for (failed, words) in [
        (true, "did not pass the check"),
        (false, "could not be checked"),
    ] {
        let f = witness(
            Some("s7"),
            &Witnesses {
                unpassed: BTreeMap::from([("s7".to_string(), (failed, "why".to_string()))]),
                configured: unheld.configured.clone(),
                held: BTreeMap::new(),
            },
            3,
        );
        assert_eq!(f.state, STATE_UNWITNESSED);
        assert_eq!(
            f.detail,
            format!("a witness receipt is held, but {words}: why (checkpoint 3)")
        );
    }
    // A receipt for an earlier checkpoint does not witness the latest one,
    // one of the same size included: a heartbeat is a checkpoint of its own.
    let earlier = Witnesses {
        configured: configured.clone(),
        held: BTreeMap::from([("s4".to_string(), vec!["w.example".to_string()])]),
        unpassed: BTreeMap::new(),
    };
    assert_eq!(witness(Some("s7"), &earlier, 3).state, STATE_UNWITNESSED);
    let held = Witnesses {
        configured,
        held: BTreeMap::from([("s7".to_string(), vec!["w.example".to_string()])]),
        unpassed: BTreeMap::new(),
    };
    let f = witness(Some("s7"), &held, 3);
    assert_eq!(f.state, STATE_WITNESSED);
    assert!(f.detail.contains("w.example"));
    assert_eq!(witness(None, &held, 0).state, STATE_UNWITNESSED);
    // A receipt that checks still witnesses after the witness is removed
    // from the settings.
    let removed = Witnesses {
        configured: vec![],
        ..held
    };
    assert_eq!(witness(Some("s7"), &removed, 3).state, STATE_WITNESSED);
}

#[test]
fn witnesses_are_read_from_the_checkpoint_lines_whose_receipts_check() {
    use crate::witness_status::fixture;
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("witness-keys.json"), fixture::keys_json()).unwrap();
    let mut first = fixture::held_line();
    first["signature"] = json!("first");
    // A heartbeat: a checkpoint of the same size, signed apart, unwitnessed.
    let mut heartbeat = first.clone();
    heartbeat["prev_size"] = first["mmr_size"].clone();
    heartbeat["prev_root"] = first["root"].clone();
    heartbeat["timestamp"] = json!("2026-10-04T01:00:00Z");
    heartbeat["signature"] = json!("heartbeat");
    heartbeat["witnesses"] = json!([]);
    // The witnessed line again, wearing the heartbeat's signature: its
    // receipt is still for the first one's fields.
    let mut relabelled = first.clone();
    relabelled["signature"] = json!("heartbeat");
    let signed = signing_body(&first).unwrap();
    let heartbeat_signed = signing_body(&heartbeat).unwrap();
    let lines = [first, heartbeat, relabelled];
    let text: String = lines.iter().map(|l| format!("{l}\n")).collect();
    std::fs::write(dir.path().join(crate::evidence_log::CHECKPOINTS_FILE), text).unwrap();
    let read = Witnesses::read_with(
        dir.path(),
        vec![fixture::WITNESS.to_string()],
        &BTreeMap::new(),
    );
    assert_eq!(read.held.keys().collect::<Vec<_>>(), [&signed]);
    assert_eq!(
        witness(Some(&heartbeat_signed), &read, 2).state,
        STATE_UNWITNESSED
    );
    assert_eq!(
        read.held[&signed],
        [crate::witness_status::display_url(fixture::WITNESS)]
    );
}

/// Past the cap the stranger view names what the policy names, not `/1`.
#[test]
fn the_stranger_view_names_only_what_the_policy_names() {
    let dir = corpus();
    let long = Policy {
        history_card_1: false,
        checkpoints: false,
        ..Policy::from_settings(|_| None)
    };
    let served = serve(dir.path(), &long, Some(NODE));
    let found = with(dir.path(), &long, |r| {
        findings(r, &long, &served, &Witnesses::default(), None, false).unwrap()
    });
    let detail = state(&found, STRANGER_VIEW).detail.clone();
    assert!(
        detail.starts_with("history_card/2 and checkpoint_range to anyone"),
        "{detail}"
    );
    assert!(!detail.contains("history_card/1"), "{detail}");
    assert!(!detail.contains("checkpoints"), "{detail}");
}

/// Step 12's probe on a node past the cap (capsules-plugin#317): the policy
/// no longer names `checkpoints`, so the probe asks the range the policy does
/// name and matches, instead of reporting the node's own size refusal of the
/// whole list as a mismatch with its policy.
#[test]
fn the_probe_of_a_node_past_the_cap_asks_what_its_policy_names() {
    let dir = tempfile::tempdir().unwrap();
    crate::evidence_request_parity::long_ledger_dir(dir.path(), &key(), 400);
    let fit = commitment::answers_fit(dir.path(), &key(), NOW);
    assert!(!fit.history_card_1 && !fit.checkpoints, "{fit:?}");
    let long = Policy {
        history_card_1: fit.history_card_1,
        checkpoints: fit.checkpoints,
        ..Policy::from_settings(|_| None)
    };
    let served = serve(dir.path(), &long, Some(NODE));
    let found = with(dir.path(), &long, |r| {
        findings(r, &long, &served, &Witnesses::default(), None, true).unwrap()
    });
    for check in [PROBE_CHECKPOINTS, PROBE_HISTORY_CARD] {
        let f = state(&found, check);
        assert_eq!(f.state, STATE_MATCH, "{check}: {}", f.detail);
    }
    assert!(
        state(&found, PROBE_CHECKPOINTS)
            .detail
            .contains("asking checkpoint_range"),
        "{}",
        state(&found, PROBE_CHECKPOINTS).detail
    );
    // The same node probed as if it still named `checkpoints` is the
    // mismatch this fix removes: its own responder refuses the whole list.
    let stale = Policy {
        checkpoints: true,
        ..long.clone()
    };
    let found = with(dir.path(), &long, |r| {
        findings(r, &stale, &served, &Witnesses::default(), None, true).unwrap()
    });
    assert_eq!(state(&found, PROBE_CHECKPOINTS).state, STATE_MISMATCH);
}

#[test]
fn sharing_is_off_only_when_every_switch_is_off() {
    let dir = corpus();
    let off = Policy {
        history_card_1: true,
        checkpoints: true,
        service_history: false,
        service_history_revision: crate::service_history::Revision::One,
        record_at_completion: false,
        history_segments: "off",
        history_segments_narrowed: false,
        share_standard_history: false,
        share_exchange_corroboration: false,
        share_settlement_count: true,
        advertise_evidence_requests: false,
        adjudications_delivered: false,
    };
    let served = serve(dir.path(), &off, Some(NODE));
    let sharing = |count: &str| {
        crate::evidence_answer::SETTLEMENT_COUNT_SETTING
            .with(|s| *s.borrow_mut() = Some(count.to_string()));
        let found = with(dir.path(), &off, |r| {
            findings(r, &off, &served, &Witnesses::default(), None, false).unwrap()
        });
        let f = state(&found, SHARING);
        (f.state, f.detail.clone())
    };
    let (state, detail) = sharing("off");
    assert_eq!(state, STATE_OFF);
    assert!(detail.contains("share_settlement_count=off"), "{detail}");
    let (state, detail) = sharing("on");
    assert_eq!(state, STATE_ON);
    assert!(detail.contains("share_settlement_count=on"), "{detail}");
    crate::evidence_answer::SETTLEMENT_COUNT_SETTING.with(|s| *s.borrow_mut() = None);
}

#[test]
fn a_node_set_to_peers_is_told_it_was_narrowed() {
    let dir = corpus();
    let sharing = |value: &str| {
        let policy = Policy::from_settings(|e| {
            (e == crate::share_policy::ENV_HISTORY_SEGMENTS).then(|| value.to_string())
        });
        let served = serve(dir.path(), &policy, Some(NODE));
        let found = with(dir.path(), &policy, |r| {
            findings(r, &policy, &served, &Witnesses::default(), None, false).unwrap()
        });
        (
            state(&found, SHARING).detail.clone(),
            state(&found, IDENTIFIED_VIEW).detail.clone(),
        )
    };
    let (switches, identified) = sharing("peers");
    assert!(
        switches.contains("share_history_segments=counterparties")
            && switches.contains("set to peers, which is narrowed to counterparties"),
        "{switches}"
    );
    assert_eq!(identified, sharing("counterparties").1);
    let (switches, _) = sharing("counterparties");
    assert!(!switches.contains("narrowed"), "{switches}");
    assert!(
        switches.contains("share_record_at_completion=counterparty")
            && switches.contains("share_standard_history=off")
            && switches.contains("share_exchange_corroboration=on"),
        "{switches}"
    );
}

#[test]
fn join_is_idempotent_and_complete_on_a_node_with_a_checkpoint() {
    let dir = corpus();
    let policy = defaults();
    let served = serve(dir.path(), &policy, Some(NODE));
    let run = || {
        with(dir.path(), &policy, |r| {
            join_report(r, &policy, &served, &Witnesses::default(), None).unwrap()
        })
    };
    let first = run();
    assert_eq!(first["joined"], json!(true), "{first:#}");
    assert_eq!(first["pending"], json!([]));
    assert_eq!(
        first["commitment"],
        served.as_ref().unwrap().to_wire(),
        "join returns the commitment served, not another build"
    );
    assert_eq!(first["unbound"].as_array().unwrap().len(), 1);
    assert_eq!(first["unwitnessed"].as_array().unwrap().len(), 1);
    assert_eq!(run(), first, "a second join changes nothing");
}

#[test]
fn join_on_a_fresh_node_names_the_missing_checkpoint() {
    let dir = tempfile::tempdir().unwrap();
    let policy = defaults();
    let served = serve(dir.path(), &policy, Some(NODE));
    let report = with(dir.path(), &policy, |r| {
        join_report(r, &policy, &served, &Witnesses::default(), None).unwrap()
    });
    assert_eq!(report["joined"], json!(false));
    let pending = report["pending"].as_array().unwrap();
    assert!(
        pending[0]
            .as_str()
            .unwrap()
            .starts_with("the first checkpoint"),
        "{pending:?}"
    );
    assert!(report["commitment"].is_null());
    // A fresh node's book stays empty: join sealed nothing.
    assert!(!dir.path().join(crate::evidence_log::CAPSULES_FILE).exists());
}

#[test]
fn install_md_carries_the_generated_quickstart() {
    let install = include_str!("../../../../INSTALL.md");
    let begin = install
        .find(QUICKSTART_BEGIN)
        .expect("INSTALL.md has the quickstart's begin marker");
    let end = install
        .find(QUICKSTART_END)
        .expect("INSTALL.md has the quickstart's end marker");
    let carried = install[begin + QUICKSTART_BEGIN.len()..end].trim();
    assert_eq!(
        carried,
        quickstart(crate::PLUGIN_ID).trim(),
        "INSTALL.md's join quickstart differs from `capsules --print-join-quickstart`; \
         paste its output between the markers"
    );
}

fn doctor_with(binding: Option<&Value>) -> Finding {
    let dir = corpus();
    let policy = defaults();
    let served = serve(dir.path(), &policy, Some(NODE));
    let found = with(dir.path(), &policy, |r| {
        findings(r, &policy, &served, &Witnesses::default(), binding, false).unwrap()
    });
    state(&found, CONTROLLER_BINDING).clone()
}

/// A binding of this node's key to its operator's, signed by both and in
/// its window, reads `bound` and names the binding, never the operator's key.
#[test]
fn a_held_binding_of_this_nodes_key_reads_bound() {
    let operator = SigningKey::from_bytes(&[9; 32]);
    let record = crate::controller_binding::bind_for_test(
        &key(),
        &operator,
        "2026-10-01T00:00:00Z",
        "2027-10-01T00:00:00Z",
    );
    let f = doctor_with(Some(&record));
    assert_eq!(f.state, STATE_BOUND, "{}", f.detail);
    assert!(
        !f.detail
            .contains(&hex::encode(operator.verifying_key().to_bytes())),
        "{}",
        f.detail
    );
    let digest = crate::controller_binding::evaluate(&record, &[])
        .digest
        .unwrap();
    assert_eq!(f.records, [digest]);
}

/// Every binding that does not count reads `unbound`, with the reason.
#[test]
fn a_binding_that_does_not_count_reads_unbound() {
    let operator = SigningKey::from_bytes(&[9; 32]);
    let other_node = SigningKey::from_bytes(&[8; 32]);
    let (from, until) = ("2026-10-01T00:00:00Z", "2027-10-01T00:00:00Z");
    let good = crate::controller_binding::bind_for_test(&key(), &operator, from, until);
    let mut one_signed = good.clone();
    one_signed["sigs"].as_array_mut().unwrap().pop();
    let mut unsigned = good.clone();
    unsigned["sigs"] = json!([]);
    let mut mismatched = good.clone();
    mismatched["nonce"] = json!("changed after signing");
    let mut wrong_signer = good.clone();
    let stranger = SigningKey::from_bytes(&[7; 32]);
    let input = {
        let mut covered = good.as_object().unwrap().clone();
        covered.remove("sigs");
        evidence_request::jcs::to_string(&Value::Object(covered)).unwrap()
    };
    let i = usize::from(wrong_signer["sigs"][0]["key_id"] == json!(commitment::key_id(&key())));
    {
        use ed25519_dalek::Signer;
        wrong_signer["sigs"][i]["sig"] =
            json!(hex::encode(stranger.sign(input.as_bytes()).to_bytes()));
    }
    let corpus: Value = serde_json::from_str(
        &std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../vectors/controller-binding-v0/vectors.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let binding_of = |id: &str| -> Value {
        let case = corpus["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == id)
            .unwrap();
        serde_json::from_str(case["inputs"]["binding"]["octets_text"].as_str().unwrap()).unwrap()
    };
    // An unknown key type is refused before its signatures are checked, so
    // this record need not be signed again; the corpus's record binds other
    // keys, and its signature failure is reached first.
    let mut unknown_type = crate::controller_binding::bind_for_test(&key(), &operator, from, until);
    unknown_type["key_types"] = json!(["ed25519", "org.example.key-type"]);
    let read_as_ed25519 = binding_of("nostr-key-read-as-ed25519");
    for (why, record, says) in [
        ("one signature", one_signed, "do not both verify"),
        ("no signatures", unsigned, "do not both verify"),
        ("changed after signing", mismatched, "do not both verify"),
        (
            "the operator half signed by another key",
            wrong_signer,
            "do not both verify",
        ),
        (
            "another node's key",
            crate::controller_binding::bind_for_test(&other_node, &operator, from, until),
            "does not bind this node's key",
        ),
        (
            "expired",
            crate::controller_binding::bind_for_test(
                &key(),
                &operator,
                "2025-10-01T00:00:00Z",
                "2026-10-01T00:00:00Z",
            ),
            "outside its window",
        ),
        ("not a record", Value::Null, "not a well-formed"),
        (
            "an unknown key type",
            unknown_type,
            "its key type org.example.key-type",
        ),
        (
            "a Nostr key read as Ed25519",
            read_as_ed25519,
            "do not both verify",
        ),
    ] {
        let f = doctor_with(Some(&record));
        assert_eq!(f.state, STATE_UNBOUND, "{why}: {}", f.detail);
        assert!(f.detail.contains(says), "{why}: {}", f.detail);
        assert!(f.records.is_empty(), "{why}");
    }
    assert_eq!(doctor_with(None).state, STATE_UNBOUND);
}

/// `join` takes one binding operation per call, refused before any write.
#[test]
fn join_takes_one_binding_operation_at_a_time() {
    let args = |b: bool, c: bool, e: bool| JoinArgs {
        controller_binding: b.then(|| json!({})),
        controller: c.then(|| "ab".repeat(32)),
        controller_event: e.then(|| json!({})),
    };
    for (b, c, e) in [
        (false, false, false),
        (true, false, false),
        (false, true, false),
        (false, false, true),
    ] {
        assert!(args(b, c, e).one_binding_operation().is_ok());
    }
    for (b, c, e) in [
        (true, true, false),
        (true, false, true),
        (false, true, true),
        (true, true, true),
    ] {
        assert!(
            args(b, c, e).one_binding_operation().is_err(),
            "{b} {c} {e}"
        );
    }
}

#[test]
fn nostr_announce_is_off_by_default_and_says_nothing_is_published() {
    let dir = corpus();
    let found = doctor(dir.path(), Some(NODE), false);
    let f = state(&found, NOSTR_ANNOUNCE);
    assert_eq!(f.state, STATE_OFF);
    assert!(f.detail.contains("nothing is published"));
}

#[test]
fn nostr_announce_on_says_the_mailbox_is_read() {
    let found = {
        let policy = Policy {
            advertise_evidence_requests: true,
            ..defaults()
        };
        let dir = corpus();
        let served = serve(dir.path(), &policy, Some(NODE));
        with(dir.path(), &policy, |r| {
            findings(r, &policy, &served, &Witnesses::default(), None, false).unwrap()
        })
    };
    let f = state(&found, NOSTR_ANNOUNCE);
    assert_eq!(f.state, STATE_ON);
    assert!(f.detail.contains("answers evidence requests") && f.detail.contains("not encrypted"));
}

#[test]
fn a_grant_that_replaces_the_installs_must_carry_the_join() {
    use crate::settings::{ExplicitGrant, GrantView};
    let full = ExplicitGrant {
        admission: true,
        metadata: true,
        endpoints: vec![
            "chat_completions".into(),
            "completions".into(),
            "responses".into(),
        ],
        phases: vec!["request_received".into(), "backend_selected".into()],
        headers: vec![
            crate::exchange_ctx::NONCE_HEADER.into(),
            // The host compares header names without regard to case.
            crate::exchange_ctx::TWIN_HEADER.to_uppercase(),
        ],
    };
    // Nothing to say for the install's own grant or a grant that carries the
    // join; an unknown grant (#657) gets a finding that names the variable.
    assert!(exchange_grant(&GrantView::Package).is_none());
    let unknown = exchange_grant(&GrantView::Unknown).expect("a finding for an unknown grant");
    assert_eq!(unknown.check, EXCHANGE_GRANT);
    assert_eq!(unknown.state, STATE_NOT_CHECKED);
    assert!(
        unknown.detail.contains("MESH_LLM_CONFIG"),
        "{}",
        unknown.detail
    );
    assert!(unknown.detail.contains("config.toml"), "{}", unknown.detail);
    assert!(exchange_grant(&GrantView::Explicit(full.clone())).is_none());
    // The old minimal grant (the one INSTALL.md gave before #655) loses the nonce.
    let old = ExplicitGrant {
        phases: vec!["backend_selected".into()],
        headers: vec![],
        ..full.clone()
    };
    let found = exchange_grant(&GrantView::Explicit(old)).expect("a finding");
    assert_eq!(found.check, EXCHANGE_GRANT);
    assert_eq!(found.state, STATE_MISMATCH);
    for part in [
        "request_received",
        "x-capsule-client-nonce",
        "x-mesh-twin-bracket",
    ] {
        assert!(found.detail.contains(part), "{}", found.detail);
    }
    assert!(!found.detail.contains("the phase backend_selected"));
    // Each part reports its own cost: a grant without the twin header still
    // carries the nonce, one without an endpoint loses that endpoint only,
    // and admission needs backend_selected.
    let twin = ExplicitGrant {
        headers: vec![crate::exchange_ctx::NONCE_HEADER.into()],
        ..full.clone()
    };
    let found = exchange_grant(&GrantView::Explicit(twin)).expect("a finding");
    assert!(
        found.detail.contains("no twin bracket id"),
        "{}",
        found.detail
    );
    assert!(
        !found.detail.contains("no client nonce"),
        "{}",
        found.detail
    );
    let narrow = ExplicitGrant {
        endpoints: vec!["chat_completions".into()],
        ..full.clone()
    };
    let found = exchange_grant(&GrantView::Explicit(narrow)).expect("a finding");
    assert!(
        found.detail.contains("the endpoint responses"),
        "{}",
        found.detail
    );
    assert!(
        found.detail.contains("the endpoint completions"),
        "{}",
        found.detail
    );
    let no_pick = ExplicitGrant {
        phases: vec!["request_received".into()],
        ..full
    };
    let found = exchange_grant(&GrantView::Explicit(no_pick)).expect("a finding");
    assert!(
        found.detail.contains("admission is never asked"),
        "{}",
        found.detail
    );
}

/// Mesh-LLM/capsules-plugin#392: on a host that sends no prices the price rule
/// is `doctor`'s first finding, worded for what the node then does.
#[test]
fn an_inactive_price_rule_is_the_first_finding_in_plain_words() {
    let other = || vec![Finding::new(SELF_ATTESTED, STATE_SELF_ATTESTED, "x")];
    for (described, words) in [
        (
            json!({"host_sends_prices": false, "operator_profile": false}),
            "A rate cap here stops no payment.",
        ),
        (
            json!({"host_sends_prices": false, "operator_profile": true}),
            "With a price profile of your own set, every mesh peer gets NO.",
        ),
        (
            json!({"host_sends_prices": false, "state": "unreadable_or_not_loaded"}),
            "every mesh peer gets NO until you fix it and restart mesh-llm",
        ),
    ] {
        let findings = price_rule_first(other(), &described);
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].check, PRICE_RULE);
        assert_eq!(findings[0].state, STATE_NOT_CHECKED);
        let line = crate::terminal::finding_text(&serde_json::to_value(&findings[0]).unwrap());
        assert!(
            line.starts_with("price rule: not checked - inactive: "),
            "{line}"
        );
        assert!(line.contains(words), "{line}");
    }
    let priced = json!({"host_sends_prices": true, "operator_profile": true});
    assert_eq!(price_rule_first(other(), &priced), other());
}

#[test]
fn a_probe_that_fails_says_so_in_this_nodes_words() {
    let dir = corpus();
    with(dir.path(), &defaults(), |r| {
        let book = read_book(r).unwrap();
        // A request the responder refuses: the reason, in this node's words.
        let request = serde_json::to_vec(&json!({
            "coverage": {"min_freshness": 1},
            "profile": evidence_request::envelope::PROFILE,
            "subject": {"full_history": null},
        }))
        .unwrap();
        let (check, _) = &probe_requests()[0];
        let f = probe_one(check, "checkpoints", &request, r, &book, None);
        assert_eq!(f.state, STATE_MISMATCH);
        assert!(
            f.detail
                .starts_with("a stranger asking checkpoints is refused "),
            "{}",
            f.detail
        );
    });
}

/// Mesh-LLM/capsules-plugin#845.
#[test]
fn doctor_counts_paid_exchanges_with_no_deal_and_says_why() {
    let line = |id: &str, reason: &str| serde_json::json!({"exchange_capsule_id": id, "no_deal": true, "reason": reason});
    let why = [("a".to_string(), crate::deal_flow::MISS_NO_MODEL.to_string())]
        .into_iter()
        .collect();
    // Free and served exchanges are not counted.
    let none = paid_deals_finding(&[line("f", "no_invoice"), line("s", "served")], &why);
    assert_eq!(none.detail, "every paid exchange has its deal");
    let older = paid_deals_finding(&[line("o", "paid")], &why);
    assert_eq!(older.state, STATE_PRESENT);
    let found = paid_deals_finding(
        &[line("a", "missed"), line("b", "missed"), line("o", "paid")],
        &why,
    );
    assert_eq!(found.state, STATE_MISSING);
    assert_eq!(
        found.detail,
        "paid exchanges with no deal: 3 (1: nothing named the one model used; 1: no reason was \
         kept; 1: sealed before 0.1.27, which did not seal every one)"
    );
    assert_eq!(found.records, ["b"]);
}
