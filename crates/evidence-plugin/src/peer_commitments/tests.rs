use super::*;

use crate::commitment::tests::{built, defaults, NODE};
use evidencebook::policy_check::PolicyEvidence;

/// The check as a requester that showed nothing about itself gets it.
fn policy_check(pinned: Option<&Value>, request: &Value, reason: &str) -> Value {
    let evidence = PolicyEvidence {
        authenticated: false,
        subject_records: Vec::new(),
        records: Vec::new(),
        checkpoints: Vec::new(),
    };
    super::policy_check(
        pinned,
        request,
        reason,
        evidence,
        Vec::new(),
        &"e".repeat(64),
    )
}

fn held() -> (tempfile::TempDir, Value) {
    let dir = tempfile::tempdir().unwrap();
    hold(dir.path(), NODE, &built(&defaults()).to_wire()).unwrap();
    let pinned = pinned(dir.path(), NODE).expect("a held commitment");
    (dir, pinned)
}

/// [`held`] with the member this plugin signed before the pack, which a peer
/// not yet upgraded still serves.
fn held_earlier() -> (tempfile::TempDir, Value) {
    let (dir, mut pinned) = held();
    pinned["policy"] = json!({
        "advertise_evidence_requests": "off",
        "share_adjudications": "deliver_to_subjects",
        "share_exchange_corroboration": "on",
        "share_history_segments": "counterparties",
        "share_record_at_completion": "counterparty",
        "share_standard_history": "off",
        "stranger_safe": ["checkpoints", "history_card/1", "history_card/2", "checkpoint_range"],
    });
    (dir, pinned)
}

fn pinned_of(dir: &std::path::Path) -> Value {
    pinned(dir, NODE).expect("a held commitment")
}

fn history_card() -> Value {
    json!({"subject": {"full_history": null}, "coverage": {"min_freshness": 1}, "derivation": "history_card/1"})
}

#[test]
fn an_ask_pins_the_held_commitment_its_policy_and_what_it_answers() {
    let signed = built(&defaults());
    let (_dir, pinned) = held();
    assert_eq!(
        pinned["digest"],
        json!(hex::encode(Sha256::digest(
            evidence_request::jcs::to_string(&signed.commitment).unwrap()
        )))
    );
    assert_eq!(
        pinned["policy_digest"],
        signed.commitment["lcap"]["policy_digest"]
    );
    assert_eq!(pinned["policy"], defaults().body());
    assert_eq!(pinned["subjects"], signed.commitment["answers"]["subjects"]);
}

#[test]
fn nothing_is_pinned_without_a_held_commitment_that_still_checks() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(pinned(dir.path(), NODE), None, "none held");

    let mut wire = built(&defaults()).to_wire();
    wire["commitment"]["issued_at"] = json!("2030-01-01T00:00:00Z");
    hold(dir.path(), NODE, &wire).unwrap();
    assert_eq!(pinned(dir.path(), NODE), None, "no longer verifies");

    hold(dir.path(), &"ab".repeat(32), &built(&defaults()).to_wire()).unwrap();
    assert_eq!(
        pinned(dir.path(), &"ab".repeat(32)),
        None,
        "it names another node"
    );
    assert!(hold(dir.path(), "../escape", &wire).is_err());
}

#[test]
fn withholding_what_the_policy_gives_any_asker_is_a_mismatch() {
    let (_dir, pinned) = held();
    let checkpoints = json!({"subject": {"checkpoints": null}, "coverage": {"min_freshness": 1}});
    let mut card_over_checkpoints = checkpoints.clone();
    card_over_checkpoints["derivation"] = json!("history_card/1");
    for request in [history_card(), checkpoints, card_over_checkpoints] {
        for reason in ["derivation_unsupported", "no_such_subject"] {
            let check = policy_check(Some(&pinned), &request, reason);
            assert_eq!(check["status"], "MISMATCH", "{request} {reason}: {check}");
            assert_eq!(check["policy_digest"], pinned["policy_digest"]);
        }
    }
}

/// A range of checkpoints is its own subject form (ER -03 §8.1.3): a node
/// that lists it answers it to any asker, a refusal withholding it is a
/// mismatch, and a node past the size where it stopped listing `checkpoints`
/// is still held to the range, while a refusal of the unranged form is the
/// commitment's own word.
#[test]
fn a_range_of_checkpoints_is_held_to_the_listing_of_its_own_form() {
    let range = json!({"subject": {"checkpoint_range": [0, 1]}, "coverage": {"min_freshness": 1}});
    let all = json!({"subject": {"checkpoints": null}, "coverage": {"min_freshness": 1}});
    let (_dir, pinned) = held();
    let check = policy_check(Some(&pinned), &range, "derivation_unsupported");
    assert_eq!(check["status"], "MISMATCH", "{check}");
    let past_cap = crate::commitment::Policy {
        history_card_1: false,
        checkpoints: false,
        ..defaults()
    };
    let dir = tempfile::tempdir().unwrap();
    hold(dir.path(), NODE, &built(&past_cap).to_wire()).unwrap();
    let pinned = pinned_of(dir.path());
    assert_eq!(
        policy_check(Some(&pinned), &range, "derivation_unsupported")["status"],
        "MISMATCH"
    );
    assert_eq!(
        policy_check(Some(&pinned), &all, "no_such_subject")["status"],
        "MATCH",
        "the commitment does not answer this subject form"
    );
}

#[test]
fn a_reason_honest_limits_also_send_is_not_checked() {
    let (_dir, pinned) = held();
    for reason in ["policy_declined", "not_authorized"] {
        assert_eq!(
            policy_check(Some(&pinned), &history_card(), reason)["status"],
            "NOT_CHECKED",
            "{reason}"
        );
    }
}

/// Under evidence-interop/1 (IP v1 §6.3) `policy_declined` and
/// `not_authorized` are statements about policy: withholding by policy what
/// the pinned policy gives any asker is a MISMATCH. `capacity_exceeded`
/// reads NOT_CHECKED under either identifier, and `request_unauthenticated`
/// blames the request.
#[test]
fn under_v1_a_policy_reason_is_judged_against_the_pinned_policy() {
    let (_dir, pinned) = held();
    let mut v1 = history_card();
    v1["profile"] = json!("evidence-interop/1");
    // A policy_declined also stands for coverage the responder cannot meet,
    // so with no checkpoint shown it is not read (profile §6).
    assert_eq!(
        policy_check(Some(&pinned), &v1, "policy_declined")["status"],
        "NOT_CHECKED"
    );
    let check = policy_check(Some(&pinned), &v1, "not_authorized");
    assert_eq!(check["status"], "MISMATCH", "{check}");
    for reason in ["policy_declined", "not_authorized"] {
        let mut v0 = history_card();
        v0["profile"] = json!("evidence-interop/0");
        assert_eq!(
            policy_check(Some(&pinned), &v0, reason)["status"],
            "NOT_CHECKED",
            "{reason}"
        );
    }
    for request in [v1.clone(), history_card()] {
        assert_eq!(
            policy_check(Some(&pinned), &request, "capacity_exceeded")["status"],
            "NOT_CHECKED"
        );
    }
    assert_eq!(
        policy_check(Some(&pinned), &v1, "request_unauthenticated")["status"],
        "MATCH"
    );
    // A request over the responder's size limit is refused before its
    // profile is read: its policy_declined is that limit.
    let mut big = v1.clone();
    big["nonce"] = json!("x".repeat(crate::evidence_answer::MAX_REQUEST_BYTES));
    assert_eq!(
        policy_check(Some(&pinned), &big, "policy_declined")["status"],
        "NOT_CHECKED"
    );
    // A record-carrying ask: whether a counterparty is answered depends on
    // who asks, which the refusal alone does not settle.
    let record = json!({"subject": {"record": "ab".repeat(32)}, "coverage": {"min_freshness": 1},
                        "profile": "evidence-interop/1"});
    assert_ne!(
        policy_check(Some(&pinned), &record, "not_authorized")["status"],
        "MISMATCH"
    );
}

#[test]
fn a_refusal_the_policy_allows_is_a_match() {
    let (_dir, pinned) = held();
    for reason in [
        "request_malformed",
        "deadline_unmet",
        "coverage_unsatisfiable",
        "retention_expired",
    ] {
        assert_eq!(
            policy_check(Some(&pinned), &history_card(), reason)["status"],
            "MATCH",
            "{reason} blames the request"
        );
    }
    let mut standard = history_card();
    standard["derivation"] = json!("standard_history/1");
    // No tier of a pack may list `standard_history/1`, so refusing it is
    // what the policy says; the earlier member left it to who asks.
    for (member, status) in [(pinned, "MATCH"), (held_earlier().1, "NOT_CHECKED")] {
        assert_eq!(
            policy_check(Some(&member), &standard, "no_such_subject")["status"],
            status
        );
    }
}

#[test]
fn a_refusal_of_a_subject_form_the_commitment_does_not_answer_is_a_match() {
    let segments_off = crate::commitment::Policy::from_settings(|env| {
        (env == crate::share_policy::ENV_HISTORY_SEGMENTS).then(|| "off".to_string())
    });
    let dir = tempfile::tempdir().unwrap();
    hold(dir.path(), NODE, &built(&segments_off).to_wire()).unwrap();
    let pinned = pinned(dir.path(), NODE).unwrap();
    let record = json!({"subject": {"record": "a".repeat(64)}, "coverage": {"min_freshness": 1}});
    assert_eq!(
        policy_check(Some(&pinned), &record, "no_such_subject")["status"],
        "MATCH"
    );
}

#[test]
fn without_a_commitment_a_refusal_is_not_checked_never_a_mismatch() {
    let check = policy_check(None, &history_card(), "no_such_subject");
    // The whole object, wording included: readers of records sealed before
    // `checker` existed match this sentence.
    assert_eq!(
        check,
        json!({"status": "NOT_CHECKED", "why": "no commitment held for the peer",
               "checker": "policy_check/0"})
    );
}

#[test]
fn a_mismatch_seals_its_finding_over_the_three_digests() {
    let (_dir, pinned) = held();
    let request = history_card();
    let check = policy_check(Some(&pinned), &request, "no_such_subject");
    let request_digest = hex::encode(Sha256::digest(
        evidence_request::jcs::to_string(&request).unwrap(),
    ));
    assert_eq!(check["checker"], "policy_check/0");
    assert_eq!(check["policy_digest"], pinned["policy_digest"]);
    assert_eq!(
        check["finding"],
        json!({"finding": "policy_mismatch", "policy_digest": pinned["policy_digest"],
               "request_digest": request_digest, "refusal_digest": "e".repeat(64)})
    );
    let matched = policy_check(Some(&pinned), &request, "request_malformed");
    assert_eq!(matched["status"], "MATCH");
    assert_eq!(matched["checker"], "policy_check/0");
    assert_eq!(matched.get("finding"), None);
}

#[test]
fn a_retained_member_the_check_cannot_read_is_not_checked() {
    let (_dir, held) = held();
    let mut not_an_object = held.clone();
    not_an_object["policy"] = json!([]);
    let mut other_profile = held.clone();
    other_profile["policy"] = json!({"profile": "disclosure-pack/9"});
    for pinned in [not_an_object, other_profile] {
        let check = policy_check(Some(&pinned), &history_card(), "no_such_subject");
        assert_eq!(check["status"], "NOT_CHECKED", "{pinned}: {check}");
        assert_eq!(check["policy_digest"], pinned["policy_digest"]);
        assert_eq!(check["checker"], "policy_check/0");
    }
}

#[test]
fn a_policy_file_that_repeats_a_name_is_retained_as_unreadable() {
    let once = br#"{"policy":{"stranger_safe":["checkpoints"]}}"#;
    assert_eq!(
        retained_member(once),
        Some(json!({"stranger_safe": ["checkpoints"]}))
    );
    let twice = br#"{"policy":{"stranger_safe":[],"stranger_safe":["checkpoints"]}}"#;
    let (_dir, mut pinned) = held();
    pinned["policy"] = retained_member(twice).unwrap();
    let ask = json!({"subject": {"checkpoints": null}, "coverage": {"min_freshness": 1}});
    let check = policy_check(Some(&pinned), &ask, "no_such_subject");
    assert_eq!(check["status"], "NOT_CHECKED", "{check}");
}

/// A `null` or empty `derivation` asks under none, as it did before the
/// check moved to the library.
#[test]
fn a_null_or_empty_derivation_is_no_derivation() {
    let (_dir, pinned) = held();
    let bare = json!({"subject": {"checkpoints": null}, "coverage": {"min_freshness": 1}});
    for derivation in [json!(null), json!("")] {
        let mut request = bare.clone();
        request["derivation"] = derivation;
        assert_eq!(
            policy_check(Some(&pinned), &request, "no_such_subject")["status"],
            "MISMATCH",
            "{request}"
        );
    }
}

/// A reader that does not know the pack reads the earlier member's names, so
/// it loses the stranger `MISMATCH` it had; this node's reader keeps it
/// (evidencebook `docs/design/117-disclosure-pack.md` §11: readers move
/// before writers). The commitment's own checks pass either way.
#[test]
fn a_reader_that_does_not_know_the_pack_loses_the_mismatch_this_one_keeps() {
    let signed = built(&defaults());
    assert_eq!(crate::commitment::verify(&signed), Vec::<String>::new());
    let (_dir, pinned) = held();
    assert_eq!(pinned["policy"]["profile"], "disclosure-pack/0");
    let check = |pinned: &Value| policy_check(Some(pinned), &history_card(), "no_such_subject");

    let (_dir, earlier) = held_earlier();
    assert_eq!(check(&earlier)["status"], "MISMATCH");
    // The earlier rules ignore `profile`, so they read the pack as a member
    // with none of the names they look for.
    let mut unknowing = pinned.clone();
    unknowing["policy"]
        .as_object_mut()
        .unwrap()
        .remove("profile");
    assert_eq!(check(&unknowing)["status"], "NOT_CHECKED");

    let kept = check(&pinned);
    assert_eq!(kept["status"], "MISMATCH", "{kept}");
    assert_eq!(kept["finding"]["policy_digest"], pinned["policy_digest"]);
    assert_eq!(kept["finding"]["refusal_digest"], "e".repeat(64));
    assert_eq!(
        kept["finding"]["request_digest"],
        json!(hex::encode(Sha256::digest(
            evidence_request::jcs::to_string(&history_card()).unwrap()
        )))
    );
}

#[test]
fn a_terms_pack_the_operator_opted_in_counts_as_a_definition_held() {
    let dir = tempfile::tempdir().unwrap();
    let document = json!({"pack": "terms", "version": 1});
    let pack = evidencebook::derivation::Derivations::new()
        .register(evidencebook::derivation::DerivationDefinition {
            document: serde_json::to_vec(&document).unwrap(),
            forms: vec![evidencebook::request::SubjectKind::Record],
            fields: vec!["seq".into()],
            ..Default::default()
        })
        .unwrap();
    let held =
        |digest: &str| evidence::known_definitions(dir.path(), &json!({"derivation": digest}));
    assert!(held(&pack).is_empty(), "not opted in");
    let packs = dir.path().join("terms-packs");
    std::fs::create_dir_all(&packs).unwrap();
    let file = json!({"document": document, "recipients": ["node-a"],
                      "forms": ["record"], "fields": ["seq"]});
    std::fs::write(packs.join("terms.json"), file.to_string()).unwrap();
    assert_eq!(held(&pack), [pack.as_str()]);
    let built_in = crate::exchange_corroboration::DEFINITION_DIGEST;
    assert_eq!(held(built_in), [built_in]);
    assert!(held("history_card/1").is_empty());
}

/// The profile's shared cases (evidencebook `testdata/disclosure-pack`),
/// each run through this node's adapter.
#[test]
fn the_shared_check_cases_give_their_statuses_through_the_adapter() {
    let file: Value = serde_json::from_str(include_str!(
        "../../../../vectors/disclosure-pack/check-cases.json"
    ))
    .unwrap();
    let definitions: Vec<String> = file["known_definitions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["digest"].as_str().unwrap().to_string())
        .collect();
    let cases = file["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 188);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let strings = |v: &Value| -> Vec<String> {
            v.as_array()
                .into_iter()
                .flatten()
                .map(|s| s.as_str().unwrap().to_string())
                .collect()
        };
        let evidence = &case["evidence"];
        let evidence = PolicyEvidence {
            authenticated: evidence["authenticated"].as_bool().unwrap_or(false),
            subject_records: strings(&evidence["subject_records"]),
            records: serde_json::from_value(evidence.get("records").cloned().unwrap_or(json!([])))
                .unwrap(),
            checkpoints: serde_json::from_value(
                evidence.get("checkpoints").cloned().unwrap_or(json!([])),
            )
            .unwrap(),
        };
        let pinned = case.get("retained").filter(|r| !r.is_null());
        let request = &case["request"];
        let request_digest = hex::encode(Sha256::digest(
            evidence_request::jcs::to_string(request).unwrap(),
        ));
        // The case's log evidence: the inclusion proofs the asker verified
        // and whether the carriage authenticated it. This node shows
        // neither (`policy_check`), so only these cases carry them.
        let log: evidencebook::policy_check::PolicyLogEvidence =
            serde_json::from_value(case["evidence"].clone()).unwrap_or_default();
        let sealed = super::policy_check_with_log(
            pinned,
            request,
            case["reason"].as_str().unwrap(),
            evidence,
            &log,
            definitions.clone(),
            "the-reply",
        );
        assert_eq!(sealed["status"], case["expect"], "{name}: {sealed}");
        assert_eq!(sealed["checker"], "policy_check/0", "{name}");
        assert_eq!(
            sealed.get("finding").is_some(),
            sealed["status"] == "MISMATCH",
            "{name}"
        );
        if let Some(finding) = sealed.get("finding") {
            assert_eq!(
                finding["policy_digest"], case["finding"]["policy_digest"],
                "{name}"
            );
            assert_eq!(finding["refusal_digest"], "the-reply", "{name}");
            assert_eq!(finding["request_digest"], request_digest, "{name}");
        }
    }
}

#[test]
fn whether_a_counterparty_is_answered_is_not_checked() {
    let (_dir, pinned) = held();
    let record = json!({"subject": {"record": "a".repeat(64)}, "coverage": {"min_freshness": 1}});
    assert_eq!(
        policy_check(Some(&pinned), &record, "no_such_subject")["status"],
        "NOT_CHECKED"
    );
}

#[test]
fn two_holds_of_one_peer_at_once_leave_one_whole_commitment() {
    let dir = tempfile::tempdir().unwrap();
    let frame = built(&defaults()).to_wire();
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| hold(dir.path(), NODE, &frame).unwrap());
        }
    });
    assert!(pinned(dir.path(), NODE).is_some());
    let left: Vec<_> = std::fs::read_dir(dir.path().join(DIR))
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(left, [std::ffi::OsString::from(format!("{NODE}.json"))]);
}

/// Under evidence-interop/1 a policy refusal of record bodies the pinned
/// policy gives no one is what the policy says for every asker: `MATCH`, not
/// `NOT_CHECKED` (#172). With records shared to counterparties it still
/// depends on who asks, and under /0 the reason stays ambiguous.
#[test]
fn a_policy_refusal_of_what_the_policy_gives_no_one_matches() {
    let (_dir, mut pinned) = held_earlier();
    let half = "ab".repeat(32);
    let exchange = json!({"subject": {"exchange": half}, "coverage": {"expected_pin": half},
                          "profile": "evidence-interop/1"});
    pinned["subjects"] = json!(["checkpoints", "record", "exchange", "correlation", "range"]);
    let check = |pinned: &Value, request: &Value| {
        policy_check(Some(pinned), request, "not_authorized")["status"].clone()
    };
    pinned["policy"]["share_history_segments"] = json!("counterparties");
    assert_eq!(check(&pinned, &exchange), "NOT_CHECKED");
    pinned["policy"]["share_history_segments"] = json!("off");
    assert_eq!(check(&pinned, &exchange), "MATCH");
    let mut v0 = exchange.clone();
    v0["profile"] = json!("evidence-interop/0");
    assert_eq!(check(&pinned, &v0), "NOT_CHECKED");

    pinned["policy"]["share_history_segments"] = json!("peers");
    let range = json!({"subject": {"range": [0, 3]}, "coverage": {"min_freshness": 1},
                       "profile": "evidence-interop/1"});
    assert_eq!(check(&pinned, &range), "MATCH", "a range goes to no one");
    let mut corroboration = json!({"subject": {"correlation": half}, "coverage": {"min_freshness": 1},
                                   "profile": "evidence-interop/1",
                                   "derivation": crate::exchange_corroboration::DEFINITION_DIGEST});
    pinned["policy"]["share_history_segments"] = json!("off");
    assert_eq!(
        check(&pinned, &corroboration),
        "NOT_CHECKED",
        "a derivation has its own rules"
    );
    corroboration.as_object_mut().unwrap().remove("derivation");
    assert_eq!(check(&pinned, &corroboration), "MATCH");
}

/// The checks below run as a node runs them: an ask recorded under the
/// commitment fetched for it, then the peer's signed refusal sealed.
mod through_the_adapter {
    use super::super::{could_read_a_decline, pinned, pinned_fetched, reread_kept};
    use super::*;
    use crate::capsule_evidence::CapsuleState;
    use ed25519_dalek::SigningKey;
    use evidence_request::registry::Reason;

    const ASKED_AT: &str = "2026-10-29T12:00:00Z";

    /// The key `commitment::tests::built` signs the commitment, its
    /// checkpoint and so the peer's refusals with.
    fn peer_key() -> SigningKey {
        SigningKey::from_bytes(&crate::evidence_request_parity::NODE_KEY_SEED)
    }

    fn fetched() -> Value {
        let frame = built(&defaults()).to_wire();
        pinned_fetched(&frame, NODE, None).expect("a commitment that checks")
    }

    /// The fetch's time is kept beside the ask's own, so a reader of a
    /// `MISMATCH` sees how long the peer had to change logs between them. A
    /// commitment not fetched for the ask claims no such time.
    #[test]
    fn a_fetched_commitment_keeps_when_it_was_fetched() {
        let at = fetched()["fetched_at"].as_str().unwrap().to_string();
        assert!(chrono::DateTime::parse_from_rfc3339(&at).is_ok(), "{at}");
        let dir = tempfile::tempdir().unwrap();
        hold(dir.path(), NODE, &built(&defaults()).to_wire()).unwrap();
        let unfetched = super::super::pinned_unfetched(dir.path(), NODE).unwrap();
        assert_eq!(unfetched.get("fetched_at"), None);
    }

    fn anchor(pinned: &Value) -> &str {
        pinned["checkpoints"][0]["checkpoint"].as_str().unwrap()
    }

    fn card_at(pin: &str) -> Value {
        json!({"profile": "evidence-interop/1", "subject": {"full_history": null},
               "coverage": {"expected_pin": pin}, "derivation": "history_card/1"})
    }

    /// The ask of `request` recorded with `commitment`, and the reply to it:
    /// `key`'s signed refusal for `reason`, verified, with `kept` added to
    /// the verification as a reply intent carries it. The sealed check.
    fn sealed_with(
        commitment: Value,
        request: &Value,
        reason: Reason,
        key: &SigningKey,
        kept: Option<Value>,
    ) -> Value {
        let dir = tempfile::tempdir().unwrap();
        let capsules = CapsuleState::open(dir.path(), "node-under-test").unwrap();
        let asked =
            crate::ask_book::record_request(&capsules, request, NODE, Some(commitment), ASKED_AT)
                .unwrap();
        let sent = evidence_request::jcs::to_string(request).unwrap();
        let digest = evidence_request::digest::request_digest(sent.as_bytes());
        let refusal =
            evidence_request::refusal::sign(&digest, reason, "2026-10-29T12:00:01Z", key).unwrap();
        let reply = serde_json::to_vec(&refusal.to_json()).unwrap();
        let mut verification = crate::evidence_answer::verify_response(
            sent.as_bytes(),
            &serde_json::from_slice(&reply).unwrap(),
            &key.verifying_key(),
            &Default::default(),
        );
        assert_eq!(verification["state"], "refusal", "{verification}");
        if let Some(kept) = kept {
            verification["policy_check"] = kept;
        }
        let (_, verification) = crate::ask_book::record_response(
            &capsules,
            &asked.record_id,
            &digest,
            &reply,
            &verification,
            "2026-10-29T12:00:02Z",
            None,
            None,
        )
        .unwrap();
        verification["policy_check"].clone()
    }

    fn sealed(commitment: Value, request: &Value, reason: Reason) -> Value {
        sealed_with(commitment, request, reason, &peer_key(), None)
    }

    #[test]
    fn declining_a_card_pinned_to_the_checkpoint_the_node_held_is_a_mismatch() {
        let commitment = fetched();
        let pin = anchor(&commitment).to_string();
        let checkpoints = json!({"profile": "evidence-interop/1", "subject": {"checkpoints": null},
                                 "coverage": {"expected_pin": pin}});
        for request in [card_at(&pin), checkpoints] {
            assert!(could_read_a_decline(&request), "{request}");
            let check = sealed(commitment.clone(), &request, Reason::PolicyDeclined);
            assert_eq!(check["status"], "MISMATCH", "{request}: {check}");
            assert_eq!(check["finding"]["finding"], "policy_mismatch");
        }
    }

    #[test]
    fn an_earlier_checkpoint_of_the_same_log_and_key_counts_and_no_other() {
        let frame = built(&defaults()).to_wire();
        let fresh = pinned_fetched(&frame, NODE, None).unwrap()["checkpoints"][0].clone();
        let earlier = "1".repeat(64);
        let held = |log_id: &Value, key_id: &Value| {
            let held = json!({"checkpoint": earlier, "log_id": log_id, "key_id": key_id});
            pinned_fetched(&frame, NODE, Some(held)).unwrap()
        };
        let status = |commitment: Value| {
            sealed(commitment, &card_at(&earlier), Reason::PolicyDeclined)["status"].clone()
        };
        assert_eq!(status(held(&fresh["log_id"], &fresh["key_id"])), "MISMATCH");
        // The log rolled before the fetch: the earlier one is of another log.
        assert_eq!(
            status(held(&json!("an-earlier-log"), &fresh["key_id"])),
            "NOT_CHECKED"
        );
        // The key changed: the same log id under another key proves nothing.
        assert_eq!(
            status(held(&fresh["log_id"], &json!("ab".repeat(32)))),
            "NOT_CHECKED"
        );
    }

    #[test]
    fn an_honest_decline_is_never_a_mismatch() {
        let commitment = fetched();
        let pin = anchor(&commitment).to_string();
        let unheld = "0".repeat(64);
        let mut floor = card_at(&pin);
        floor["coverage"] = json!({"min_freshness": 1});
        let range = json!({"profile": "evidence-interop/1", "subject": {"checkpoint_range": [0, 1]},
                           "coverage": {"expected_pin": pin}});
        let mut service = card_at(&pin);
        service["derivation"] = json!(crate::service_history::definition_digest());
        let mut v0 = card_at(&pin);
        v0["profile"] = json!("evidence-interop/0");
        for request in [card_at(&unheld), floor, range, service, v0] {
            let check = sealed(commitment.clone(), &request, Reason::PolicyDeclined);
            assert_ne!(check["status"], "MISMATCH", "{request}: {check}");
        }
        // A refusal under another key than the checkpoint's.
        let other = SigningKey::from_bytes(&[9; 32]);
        let check = sealed_with(
            commitment,
            &card_at(&pin),
            Reason::PolicyDeclined,
            &other,
            None,
        );
        assert_eq!(check["status"], "NOT_CHECKED", "{check}");
    }

    /// With no commitment fetched for the ask, the one already held is
    /// pinned: it may be of a log the peer has since left.
    #[test]
    fn a_decline_under_a_commitment_not_fetched_for_the_ask_is_not_checked() {
        let dir = tempfile::tempdir().unwrap();
        hold(dir.path(), NODE, &built(&defaults()).to_wire()).unwrap();
        let cached = pinned(dir.path(), NODE).unwrap();
        assert_eq!(cached.get("log_id"), None);
        let pin = anchor(&fetched()).to_string();
        let check = sealed(cached, &card_at(&pin), Reason::PolicyDeclined);
        assert_eq!(check["status"], "NOT_CHECKED", "{check}");
    }

    #[test]
    fn a_checkpoint_that_does_not_verify_under_the_commitments_key_is_not_kept() {
        let signed = built(&defaults());
        assert!(super::super::carried_checkpoint(&signed).is_some());
        let mut bad = signed.clone();
        bad.commitment["checkpoint"]["bytes"] = json!("bm90IGEgY2hlY2twb2ludA==");
        assert_eq!(super::super::carried_checkpoint(&bad), None);
        let mut other = signed;
        other.commitment["key_id"] = json!("ab".repeat(32));
        assert_eq!(super::super::carried_checkpoint(&other), None);
    }

    /// A reply read before the upgrade is sealed with the check it was kept
    /// with, but not as a mismatch the profile no longer reads.
    #[test]
    fn a_kept_mismatch_of_a_decline_with_no_checkpoint_evidence_is_recorded_not_checked() {
        let dir = tempfile::tempdir().unwrap();
        hold(dir.path(), NODE, &built(&defaults()).to_wire()).unwrap();
        let old = pinned(dir.path(), NODE).unwrap();
        let kept = json!({"status": "MISMATCH", "why": "the policy answers this",
                          "finding": {"finding": "policy_mismatch"}, "checker": "policy_check/0",
                          "policy_digest": old["policy_digest"]});
        let pin = anchor(&fetched()).to_string();
        let check = sealed_with(
            old,
            &card_at(&pin),
            Reason::PolicyDeclined,
            &peer_key(),
            Some(kept.clone()),
        );
        assert_eq!(check["status"], "NOT_CHECKED", "{check}");
        assert!(check["why"].as_str().unwrap().contains("no checkpoint"));
        assert_eq!(check.get("finding"), None);
        // A new reply's kept result stands, as does an old one of another
        // reason.
        let commitment = fetched();
        for (commitment, reason) in [
            (Some(&commitment), "policy_declined"),
            (None, "derivation_unsupported"),
        ] {
            let mut verification = json!({"reason": reason, "policy_check": kept});
            reread_kept(&mut verification, commitment);
            assert_eq!(verification["policy_check"], kept, "{reason}");
        }
    }

    /// A held commitment kept because the fetch failed may be out of date,
    /// so a decline is not read as keeping it either.
    #[test]
    fn a_decline_after_a_failed_fetch_is_not_checked() {
        let dir = tempfile::tempdir().unwrap();
        hold(dir.path(), NODE, &built(&defaults()).to_wire()).unwrap();
        let pin = anchor(&fetched()).to_string();
        let mut held = pinned(dir.path(), NODE).unwrap();
        held["subjects"] = json!(["full_history"]);
        let mut unfetched = super::super::pinned_unfetched(dir.path(), NODE).unwrap();
        unfetched["subjects"] = held["subjects"].clone();
        let request = json!({"profile": "evidence-interop/1", "subject": {"checkpoints": null},
                             "coverage": {"expected_pin": pin}});
        let check = sealed(held, &request, Reason::PolicyDeclined);
        assert_eq!(check["status"], "MATCH", "{check}");
        let check = sealed(unfetched, &request, Reason::PolicyDeclined);
        assert_eq!(check["status"], "NOT_CHECKED", "{check}");
    }

    /// Only a request the library reads a decline of costs the peer a fetch.
    #[test]
    fn no_commitment_is_fetched_for_a_request_no_decline_could_be_read_from() {
        let pin = "a".repeat(64);
        let asked = |coverage: Value| {
            json!({"profile": "evidence-interop/1", "subject": {"checkpoints": null},
                   "coverage": coverage})
        };
        assert!(super::super::could_read_a_decline(&asked(
            json!({"expected_pin": pin})
        )));
        for coverage in [
            json!({"expected_pin": pin, "min_freshness": 1}),
            json!({"expected_pin": "not a digest"}),
            json!({"min_freshness": 1}),
        ] {
            assert!(
                !super::super::could_read_a_decline(&asked(coverage.clone())),
                "{coverage}"
            );
        }
    }

    /// A history card is not answered over a checkpoint range, so refusing
    /// one keeps the policy (capsule-evidence#820).
    #[test]
    fn refusing_a_history_card_over_a_checkpoint_range_is_not_a_mismatch() {
        let commitment = fetched();
        let pin = anchor(&commitment).to_string();
        for card in ["history_card/1", "history_card/2"] {
            let request = json!({"profile": "evidence-interop/1",
                                 "subject": {"checkpoint_range": [0, 1]},
                                 "coverage": {"expected_pin": pin}, "derivation": card});
            let check = sealed(commitment.clone(), &request, Reason::NoSuchSubject);
            assert_eq!(check["status"], "MATCH", "{card}: {check}");
        }
    }
}

/// A fetch whose write is stalled while a later fetch of the same peer is
/// held must not replace the later commitment when it finally lands (#535).
#[test]
fn an_earlier_fetchs_late_write_does_not_replace_a_later_one() {
    let dir = tempfile::tempdir().unwrap();
    let published = super::Published::default();
    let older = built(&defaults()).to_wire();
    let newer = built(&crate::commitment::Policy {
        history_card_1: false,
        ..defaults()
    })
    .to_wire();
    // The later fetch (order 2) is held first; the earlier one (order 1) lands after.
    super::hold_if_newest(&published, dir.path(), NODE, &newer, 2).unwrap();
    let held = super::pinned(dir.path(), NODE).unwrap();
    super::hold_if_newest(&published, dir.path(), NODE, &older, 1).unwrap();
    assert_eq!(super::pinned(dir.path(), NODE).unwrap(), held);
    // In order, a later fetch still replaces an earlier one.
    super::hold_if_newest(&published, dir.path(), NODE, &older, 3).unwrap();
    assert_ne!(super::pinned(dir.path(), NODE).unwrap(), held);
}

/// The commitment `tests/mesh_evidence_bridge_interop.rs` has its fake peer
/// serve. `CAPSULES_WRITE_FIXTURES=1` rewrites it.
#[test]
fn the_interop_commitment_fixture_still_checks() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/peer-commitment/frame.json");
    if std::env::var_os("CAPSULES_WRITE_FIXTURES").is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, built(&defaults()).to_wire().to_string()).unwrap();
    }
    let frame: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let pinned = super::pinned_fetched(&frame, NODE, None).expect("the fixture checks");
    assert!(pinned["log_id"].is_string(), "{pinned}");
}

/// A refusal `no_such_subject` of a record the responder signed and this node
/// is the counterparty of reads MISMATCH, unless this node's own copy shows the
/// record may be one the responder never serves: then it is not checked
/// (disclosure pack profile v0 §6, #607).
#[test]
fn a_no_such_subject_for_a_record_that_may_be_unservable_is_not_checked() {
    let (_dir, pinned) = held();
    let id = "a".repeat(64);
    let request = json!({"subject": {"record": id}, "coverage": {"min_freshness": 1}});
    let status_as = |authenticated: bool, unservable: bool| {
        let evidence = PolicyEvidence {
            authenticated,
            subject_records: Vec::new(),
            records: vec![evidencebook::policy_check::PolicyRecordProof {
                record: id.clone(),
                signed_by: "responder".to_string(),
                counterparty: "asker".to_string(),
                may_be_unservable: unservable,
            }],
            checkpoints: Vec::new(),
        };
        super::policy_check(
            Some(&pinned),
            &request,
            "no_such_subject",
            evidence,
            Vec::new(),
            &"e".repeat(64),
        )["status"]
            .clone()
    };
    let status = |unservable: bool| status_as(true, unservable);
    assert_eq!(status(false), "MISMATCH");
    assert_eq!(status(true), "NOT_CHECKED");
    // capsule-evidence#836: a carriage that did not authenticate the asker
    // never yields MISMATCH, whatever the records show.
    assert_eq!(status_as(false, false), "NOT_CHECKED");
}
