use super::*;

use sha2::{Digest, Sha256};

const ASKED_AT: &str = "2026-10-29T12:00:00Z";
const PEER: &str = "peer-asked";

fn state() -> (CapsuleState, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let capsules = CapsuleState::open(dir.path(), "node-under-test").expect("open state");
    (capsules, dir)
}

fn request(deadline: Option<&str>) -> Value {
    let mut request = json!({
        "subject": {"full_history": null},
        "coverage": {"min_freshness": 1},
        "derivation": "history_card/1",
        "audience": PEER,
        "nonce": "n-1",
    });
    if let Some(deadline) = deadline {
        request["deadline"] = json!(deadline);
    }
    request
}

fn digest_of(request: &Value) -> String {
    hex::encode(Sha256::digest(
        evidence_request::jcs::to_string(request).unwrap(),
    ))
}

/// `answer` as the bytes a peer sent.
fn reply(answer: &Value) -> Vec<u8> {
    serde_json::to_vec(answer).unwrap()
}

/// The book's records, as `(record id, header)`, in ledger order.
fn records(capsules: &CapsuleState) -> Vec<(String, Map<String, Value>)> {
    AskBook::open(capsules, ASKED_AT).unwrap().records
}

fn header_of(capsules: &CapsuleState, id: &str) -> Map<String, Value> {
    records(capsules)
        .into_iter()
        .find(|(rid, _)| rid == id)
        .expect("recorded")
        .1
}

fn cites(header: &Map<String, Value>) -> Vec<String> {
    header["links"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|l| l["type"] == "cites")
        .map(|l| l["target"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn the_ask_is_sealed_as_an_evidence_request_holding_the_request_sent() {
    let (capsules, _dir) = state();
    let sent = request(None);
    let asked = record_request(&capsules, &sent, PEER, None, ASKED_AT).unwrap();

    let header = header_of(&capsules, &asked.record_id);
    assert_eq!(header["record_type"], "evidence_request");
    assert_eq!(header["epistemic_type"], "observed_event");
    assert_eq!(header["committed_at"], ASKED_AT);
    assert_eq!(header["statement"]["request"], sent);
    assert_eq!(header["statement"]["responder_ref"], PEER);
    assert_eq!(
        capsules.chain_head().as_deref(),
        Some(asked.record_id.as_str())
    );
    assert_eq!(asked.window_closes, "2026-10-29T12:01:00Z");
}

#[test]
fn an_ask_record_never_leaves_this_node() {
    let (capsules, _dir) = state();
    let asked = record_request(&capsules, &request(None), PEER, None, ASKED_AT).unwrap();
    let record = capsules.lookup(&asked.record_id).unwrap().unwrap().capsule;
    assert!(is_ask_record(&record));
    let index = crate::evidence_log::with_index(capsules.ledger_dir(), "k", |index| {
        index
            .leaves
            .iter()
            .map(|l| l.never_leaves)
            .collect::<Vec<_>>()
    })
    .unwrap();
    assert_eq!(index, [true], "the request record is holder-only");
}

#[test]
fn the_window_closes_at_the_later_of_the_deadline_and_the_minimum() {
    assert_eq!(
        window_closes(None, ASKED_AT).as_deref(),
        Some("2026-10-29T12:01:00Z"),
        "never before the crate's 60 s minimum"
    );
    assert_eq!(
        window_closes(Some("2026-10-29T12:02:00Z"), ASKED_AT).as_deref(),
        Some("2026-10-29T12:02:00Z"),
        "never before the request's own deadline"
    );
    assert_eq!(
        window_closes(Some("2026-10-29T12:00:30Z"), ASKED_AT).as_deref(),
        Some("2026-10-29T12:01:00Z")
    );
    assert_eq!(
        window_closes(None, "2026-10-29T12:00:00.250Z").as_deref(),
        Some("2026-10-29T12:01:01Z"),
        "rounded up to a whole second"
    );
    assert_eq!(window_closes(Some("tomorrow"), ASKED_AT), None);
}

#[test]
fn a_request_the_book_could_not_resolve_is_never_recorded() {
    let (capsules, _dir) = state();
    let refused = |request: Value| {
        let result = record_request(&capsules, &request, PEER, None, ASKED_AT);
        assert!(
            matches!(result, Err(AskError::Invalid(_))),
            "{request}: {result:?}"
        );
    };
    refused(request(Some("tomorrow")));
    refused(json!({"subject": {"kind": "record", "capsule_id": "aa"}}));
    let mut bad_derivation = request(None);
    bad_derivation["derivation"] = json!("Foo");
    refused(bad_derivation);
    assert!(records(&capsules).is_empty(), "nothing sealed");
    assert_eq!(capsules.chain_head(), None);
}

/// Two asks racing with one nonce: the scan of the book and the seal are one
/// turn, so exactly one is recorded (#535).
#[test]
fn two_concurrent_asks_with_one_nonce_record_once() {
    let (capsules, _dir) = state();
    let capsules = std::sync::Arc::new(capsules);
    let sent = request(None);
    let attempts: Vec<_> = (0..4)
        .map(|_| {
            let (capsules, sent) = (capsules.clone(), sent.clone());
            std::thread::spawn(move || record_request(&capsules, &sent, PEER, None, ASKED_AT))
        })
        .collect();
    let recorded = attempts
        .into_iter()
        .map(|a| a.join().unwrap())
        .filter(Result::is_ok)
        .count();
    assert_eq!(recorded, 1);
}

#[test]
fn a_nonce_is_never_used_twice() {
    let (capsules, _dir) = state();
    record_request(&capsules, &request(None), PEER, None, ASKED_AT).unwrap();
    let again = record_request(&capsules, &request(None), PEER, None, ASKED_AT);
    assert!(matches!(again, Err(AskError::Invalid(_))), "{again:?}");
    let mut fresh = request(None);
    fresh["nonce"] = json!("n-2");
    record_request(&capsules, &fresh, PEER, None, ASKED_AT).unwrap();
    assert_eq!(records(&capsules).len(), 2);

    // An empty nonce is refused every time, nothing sealed: the crate reads
    // it as none, so a second such ask could not be told apart.
    for _ in 0..2 {
        let empty = record_request(
            &capsules,
            &with_nonce(request(None), ""),
            PEER,
            None,
            ASKED_AT,
        );
        assert!(
            matches!(&empty, Err(AskError::Invalid(m)) if m.contains("nonce is empty")),
            "{empty:?}"
        );
    }
    assert_eq!(records(&capsules).len(), 2);
}

#[test]
fn no_answer_by_the_close_is_a_recorded_absence_citing_the_request() {
    let (capsules, _dir) = state();
    let sent = request(None);
    let asked = record_request(&capsules, &sent, PEER, None, ASKED_AT).unwrap();

    let absence = record_absence(
        &capsules,
        &asked.record_id,
        &asked.window_closes,
        "2026-10-29T12:01:01Z",
    )
    .unwrap();
    let header = header_of(&capsules, &absence.record_id);
    assert_eq!(header["record_type"], "recorded_absence");
    assert_eq!(cites(&header), std::slice::from_ref(&asked.record_id));
    let statement = &header["statement"];
    assert_eq!(statement["outcome"], "recorded_absence");
    assert_eq!(statement["request_digest"], digest_of(&sent));
    assert_eq!(
        statement["window"],
        json!({"opened": ASKED_AT, "closed": "2026-10-29T12:01:00Z"})
    );
    assert_eq!(statement["recorded_at"], "2026-10-29T12:01:01Z");
}

#[test]
fn a_pending_request_is_never_recorded_as_absent() {
    let (capsules, _dir) = state();
    let asked = record_request(&capsules, &request(None), PEER, None, ASKED_AT).unwrap();
    let early = record_absence(
        &capsules,
        &asked.record_id,
        &asked.window_closes,
        "2026-10-29T12:00:30Z",
    );
    assert!(matches!(early, Err(AskError::Invalid(_))), "{early:?}");
    let short = record_absence(
        &capsules,
        &asked.record_id,
        "2026-10-29T12:00:10Z",
        "2026-10-29T12:05:00Z",
    );
    assert!(matches!(short, Err(AskError::Invalid(_))), "{short:?}");
    assert_eq!(records(&capsules).len(), 1, "nothing but the request");
}

#[test]
fn a_reply_in_the_window_is_the_response_and_forecloses_an_absence() {
    let (capsules, _dir) = state();
    let sent = request(None);
    let asked = record_request(&capsules, &sent, PEER, None, ASKED_AT).unwrap();
    let answer = json!({"artifact": "AAAA", "derivation": "history_card/1"});
    let verification = json!({"state": "artifact", "anchor": "a", "records": [], "checkpoints": 1});

    let response = record_response(
        &capsules,
        &asked.record_id,
        &digest_of(&sent),
        &reply(&answer),
        &verification,
        "2026-10-29T12:00:02Z",
        None,
        None,
    )
    .unwrap();
    let header = header_of(&capsules, &response.0.record_id);
    assert_eq!(header["record_type"], "evidence_response");
    assert_eq!(cites(&header), std::slice::from_ref(&asked.record_id));
    assert_eq!(
        header["statement"],
        json!({
            "outcome": "artifact",
            "request_digest": digest_of(&sent),
            "response_digest": hex::encode(Sha256::digest(reply(&answer))),
            "verification": verification,
        })
    );

    let absence = record_absence(
        &capsules,
        &asked.record_id,
        &asked.window_closes,
        "2026-10-29T12:01:01Z",
    );
    assert!(matches!(absence, Err(AskError::Invalid(_))), "{absence:?}");
}

#[test]
fn a_late_reply_never_replaces_the_absence() {
    let (capsules, _dir) = state();
    let sent = request(None);
    let asked = record_request(&capsules, &sent, PEER, None, ASKED_AT).unwrap();
    record_absence(
        &capsules,
        &asked.record_id,
        &asked.window_closes,
        "2026-10-29T12:01:01Z",
    )
    .unwrap();

    let late = record_response(
        &capsules,
        &asked.record_id,
        &digest_of(&sent),
        &reply(&json!({"reason": "policy_declined"})),
        &json!({"state": "refusal", "reason": "policy_declined"}),
        "2026-10-29T12:01:05Z",
        None,
        None,
    );
    assert!(matches!(late, Err(AskError::Invalid(_))), "{late:?}");
    assert!(
        !capsules.ledger_dir().join(REPLIES_DIR).exists(),
        "a refused reply is not kept"
    );
    let kinds: Vec<_> = records(&capsules)
        .into_iter()
        .map(|(_, h)| h["record_type"].clone())
        .collect();
    assert_eq!(kinds, ["evidence_request", "recorded_absence"]);
}

#[test]
fn a_response_cites_only_a_recorded_request() {
    let (capsules, _dir) = state();
    let late = record_response(
        &capsules,
        &"0".repeat(64),
        "d",
        &reply(&json!({})),
        &json!({"state": "artifact"}),
        ASKED_AT,
        None,
        None,
    );
    assert!(matches!(late, Err(AskError::NotFound(_))), "{late:?}");
}

#[test]
fn each_reply_is_recorded_as_what_it_is_never_as_an_absence() {
    let refusal = json!({"reason": "not_authorized", "sig": "s"});
    let artifact = json!({"artifact": "AAAA"});
    let state = |s: &str| json!({"state": s});
    assert_eq!(outcome(&artifact, &state("artifact")), "artifact");
    assert_eq!(outcome(&refusal, &state("refusal")), "refusal");
    assert_eq!(
        outcome(&refusal, &state("not_evidence")),
        "refusal_nonconformant"
    );
    assert_eq!(
        outcome(&artifact, &state("not_evidence")),
        "artifact_verification_failed"
    );
    assert_eq!(outcome(&refusal, &state("no_announced_key")), "refusal");
    assert_eq!(outcome(&artifact, &state("no_announced_key")), "artifact");
}

fn with_nonce(mut request: Value, nonce: &str) -> Value {
    request["nonce"] = json!(nonce);
    request
}

#[test]
fn at_start_the_absences_owed_are_sealed_once_and_open_windows_returned() {
    let (capsules, _dir) = state();
    let overdue = record_request(&capsules, &request(None), PEER, None, ASKED_AT).unwrap();
    let answered = record_request(
        &capsules,
        &with_nonce(request(None), "n-2"),
        PEER,
        None,
        ASKED_AT,
    )
    .unwrap();
    record_response(
        &capsules,
        &answered.record_id,
        "d",
        &reply(&json!({"artifact": "AAAA"})),
        &json!({"state": "artifact"}),
        "2026-10-29T12:00:01Z",
        None,
        None,
    )
    .unwrap();
    let still_open = record_request(
        &capsules,
        &with_nonce(request(Some("2026-10-29T12:10:00Z")), "n-3"),
        PEER,
        None,
        ASKED_AT,
    )
    .unwrap();

    let now = "2026-10-29T12:05:00Z";
    let (sealed, open) = resume_asks(&capsules, now);
    assert_eq!(sealed, 1);
    assert_eq!(
        open,
        std::slice::from_ref(&still_open),
        "the open window is the caller's to close"
    );
    assert_eq!(still_open.window_closes, "2026-10-29T12:10:00Z");
    let absences: Vec<_> = records(&capsules)
        .into_iter()
        .filter(|(_, h)| h["record_type"] == "recorded_absence")
        .map(|(_, h)| (cites(&h), h["statement"]["window"]["closed"].clone()))
        .collect();
    assert_eq!(
        absences,
        [(vec![overdue.record_id], json!("2026-10-29T12:01:00Z"))]
    );
    assert_eq!(resume_asks(&capsules, now).0, 0, "once");

    let (sealed, open) = resume_asks(&capsules, "2026-10-29T12:10:00Z");
    assert_eq!(
        (sealed, open.len()),
        (1, 0),
        "the third, once its deadline passed"
    );
    let last = records(&capsules).pop().expect("a record").1;
    assert_eq!(last["record_type"], "recorded_absence");
    assert_eq!(cites(&last), [still_open.record_id]);
}

#[test]
fn a_signed_refusal_is_checked_against_the_commitment_the_ask_recorded() {
    let (capsules, _dir) = state();
    let commitment = json!({
        "digest": "c".repeat(64),
        "policy_digest": "p".repeat(64),
        "policy": {"stranger_safe": ["checkpoints", "history_card/1"]},
        "subjects": ["checkpoints", "full_history"],
    });
    let sent = request(None);
    let asked = record_request(&capsules, &sent, PEER, Some(commitment.clone()), ASKED_AT).unwrap();
    assert_eq!(
        header_of(&capsules, &asked.record_id)["statement"]["commitment"],
        commitment
    );

    let (response, verification) = record_response(
        &capsules,
        &asked.record_id,
        &digest_of(&sent),
        &reply(&json!({"reason": "no_such_subject"})),
        &json!({"state": "refusal", "reason": "no_such_subject"}),
        "2026-10-29T12:00:02Z",
        None,
        None,
    )
    .unwrap();
    assert_eq!(verification["policy_check"]["status"], "MISMATCH");
    let header = header_of(&capsules, &response.record_id);
    assert_eq!(header["statement"]["outcome"], "refusal");
    assert_eq!(header["statement"]["verification"], verification);
}

/// A reply read before an upgrade keeps the result it was read with. A
/// `MISMATCH` of a `policy_declined` whose ask kept no checkpoint evidence is
/// recorded at start as `NOT_CHECKED`.
#[test]
fn a_kept_mismatch_of_a_decline_is_recorded_at_start_as_not_checked() {
    let (capsules, _dir) = state();
    let sent = request(None);
    let old_commitment = json!({
        "digest": "c".repeat(64),
        "policy_digest": "p".repeat(64),
        "policy": {"stranger_safe": ["checkpoints"]},
        "subjects": ["checkpoints"],
    });
    let asked = record_request(&capsules, &sent, PEER, Some(old_commitment), ASKED_AT).unwrap();
    let bytes = reply(&json!({"reason": "policy_declined"}));
    crate::record_push_receive::append(
        capsules.ledger_dir(),
        REPLY_INTENTS_FILENAME,
        &json!({
            "request_record_id": asked.record_id,
            "request_digest": digest_of(&sent),
            "response_digest": hex::encode(Sha256::digest(&bytes)),
            "reply": String::from_utf8_lossy(&bytes),
            "verification": {"state": "refusal", "reason": "policy_declined",
                             "policy_check": {"status": "MISMATCH", "why": "old",
                                              "finding": {"finding": "policy_mismatch"}}},
            "received_at": "2026-10-29T12:00:02Z",
        }),
    )
    .unwrap();

    assert_eq!(resume_asks(&capsules, "2026-10-29T12:05:00Z").0, 1);
    let (_, response) = records(&capsules)
        .into_iter()
        .find(|(_, h)| h["record_type"] == "evidence_response")
        .expect("the response is recorded");
    let check = &response["statement"]["verification"]["policy_check"];
    assert_eq!(check["status"], "NOT_CHECKED", "{check}");
    assert_eq!(check.get("finding"), None);
}

#[test]
fn the_ask_record_takes_the_books_shape_with_the_commitment_held() {
    let (capsules, _dir) = state();
    let commitment = json!({"digest": "c".repeat(64), "policy": {"stranger_safe": []}});
    let sent = request(None);
    let asked = record_request(&capsules, &sent, PEER, Some(commitment.clone()), ASKED_AT).unwrap();
    let statement = &header_of(&capsules, &asked.record_id)["statement"];
    assert_eq!(statement["request"], sent);
    assert_eq!(statement["responder_ref"], PEER);
    assert_eq!(statement["composed_elsewhere"], true);
    assert_eq!(statement["commitment"], commitment);

    // A commitment that is not a JSON object is refused, and nothing sealed.
    let before = records(&capsules).len();
    let refused = record_request(
        &capsules,
        &with_nonce(request(None), "n-2"),
        PEER,
        Some(json!(["not", "an", "object"])),
        ASKED_AT,
    );
    assert!(matches!(refused, Err(AskError::Invalid(_))), "{refused:?}");
    assert_eq!(records(&capsules).len(), before);
}

/// Request records sealed by this plugin before it called evidencebook's
/// `request_sent_with_commitment` (Mesh-LLM/capsules-plugin main at
/// 21923241, throwaway keys): no `composed_elsewhere`, and one with the
/// `commitment` held beside the request. Frozen bytes, never rebuilt here.
const OLD_SHAPE: &str = include_str!("../../../../vectors/ask-book/old-shape-request.json");
const OLD_SHAPE_HELD: &str =
    include_str!("../../../../vectors/ask-book/old-shape-request-with-commitment.json");

/// `line`'s record as the ledger checks it on read (capsule-evidence's
/// `to_record`): its id recomputes, and its producer envelope verifies over
/// that id under the `key_id` it names. Returns the record's id and entry.
fn verified_old_record(line: &str) -> (String, Map<String, Value>) {
    let mut record: Map<String, Value> = serde_json::from_str(line).unwrap();
    let signature = record.remove("signature").unwrap();
    let key_id = record.remove("key_id").unwrap();
    let id = record["capsule_id"].as_str().unwrap().to_string();
    assert_eq!(
        agent_action_capsule::canonical::compute_capsule_id(&record).unwrap(),
        id
    );
    let envelope = hex::decode(signature.as_str().unwrap()).unwrap();
    let verified = agent_action_capsule::envelope::verify(&id, &envelope);
    assert!(verified.ok, "{:?}", verified.findings);
    assert_eq!(key_id, hex::encode(&verified.public_key));
    let entry = entry_block(&Value::Object(record)).unwrap().clone();
    (id, entry)
}

#[test]
fn requests_sealed_in_the_old_shape_still_verify_and_read() {
    // Each frozen record verifies as a ledger line. Its book entry, byte for
    // byte as frozen, is then sealed through this node's own ledger at its
    // own commit time, so the reader and the functions below take it from
    // the ledger as they take any record this book holds.
    let (capsules, _dir) = state();
    let mut ids = Vec::new();
    for line in [OLD_SHAPE, OLD_SHAPE_HELD] {
        let (_, frozen) = verified_old_record(line);
        assert_eq!(frozen["record_type"], "evidence_request");
        assert!(frozen["statement"].get("composed_elsewhere").is_none());
        let committed_at = frozen["committed_at"].as_str().unwrap();
        let sealed = AskBook::open(&capsules, committed_at)
            .unwrap()
            .seal(&Entry {
                record_type: record_types::REQUEST.into(),
                epistemic_type: EpistemicType::ObservedEvent,
                links: Vec::new(),
                statement: frozen["statement"].clone(),
            })
            .unwrap();
        assert_eq!(header_of(&capsules, &sealed.record_id), frozen);
        ids.push(sealed.record_id);
    }
    assert!(header_of(&capsules, &ids[1])["statement"]["commitment"].is_object());

    // Their nonces stay used: a new ask with either is refused, nothing sealed.
    for nonce in ["n-1", "n-2"] {
        let again = record_request(
            &capsules,
            &with_nonce(request(None), nonce),
            PEER,
            None,
            ASKED_AT,
        );
        assert!(
            matches!(&again, Err(AskError::Invalid(m)) if m.contains("nonce already used")),
            "{nonce}: {again:?}"
        );
    }
    assert_eq!(records(&capsules).len(), 2);

    // A refusal is judged against the commitment the old record holds.
    let held = header_of(&capsules, &ids[1])["statement"].clone();
    let (_, verification) = record_response(
        &capsules,
        &ids[1],
        &digest_of(&held["request"]),
        &reply(&json!({"reason": "no_such_subject"})),
        &json!({"state": "refusal", "reason": "no_such_subject"}),
        "2026-10-29T12:00:02Z",
        None,
        None,
    )
    .unwrap();
    assert_eq!(verification["policy_check"]["status"], "MISMATCH");

    // And a window closes into an absence citing the old record.
    let absent = record_absence(
        &capsules,
        &ids[0],
        "2026-10-29T12:05:00Z",
        "2026-10-29T12:10:00Z",
    );
    assert!(absent.is_ok(), "{absent:?}");
    assert_eq!(
        cites(&header_of(&capsules, &absent.unwrap().record_id)),
        vec![ids[0].clone()]
    );
}

#[test]
fn an_artifact_carries_no_policy_check() {
    let (capsules, _dir) = state();
    let sent = request(None);
    let asked = record_request(&capsules, &sent, PEER, None, ASKED_AT).unwrap();
    let (_, verification) = record_response(
        &capsules,
        &asked.record_id,
        &digest_of(&sent),
        &reply(&json!({"artifact": "AAAA"})),
        &json!({"state": "artifact"}),
        "2026-10-29T12:00:02Z",
        None,
        None,
    )
    .unwrap();
    assert_eq!(verification, json!({"state": "artifact"}));
}

/// The reply as a peer sent it: not canonical JSON, so keeping it "as read"
/// is visible.
const SENT_REPLY: &[u8] = b"{ \"reason\" : \"policy_declined\",\n  \"sig\": \"s\" }";

fn answered(capsules: &CapsuleState) -> String {
    let sent = request(None);
    let asked = record_request(capsules, &sent, PEER, None, ASKED_AT).unwrap();
    record_response(
        capsules,
        &asked.record_id,
        &digest_of(&sent),
        SENT_REPLY,
        &json!({"state": "refusal", "reason": "policy_declined"}),
        "2026-10-29T12:00:02Z",
        None,
        None,
    )
    .unwrap()
    .0
    .record_id
}

#[test]
fn the_reply_is_kept_as_read_under_the_digest_its_response_seals() {
    let (capsules, _dir) = state();
    let response = answered(&capsules);
    let digest = hex::encode(Sha256::digest(SENT_REPLY));
    assert_eq!(
        header_of(&capsules, &response)["statement"]["response_digest"],
        json!(digest)
    );
    assert_eq!(
        std::fs::read(capsules.ledger_dir().join(REPLIES_DIR).join(&digest)).unwrap(),
        SENT_REPLY
    );
    assert_eq!(
        kept_reply(capsules.ledger_dir(), &response).unwrap(),
        SENT_REPLY
    );
    // The record that seals the digest is one of this book's, which never
    // leaves this node in an answer.
    let record = crate::evidence_panes::read_capsule_records(capsules.ledger_dir())
        .into_iter()
        .find(|r| r["capsule_id"] == json!(response))
        .unwrap();
    assert!(crate::evidence_log::never_leaves(&record));
}

#[test]
fn a_kept_reply_is_read_only_for_a_response_with_its_bytes_intact() {
    let (capsules, _dir) = state();
    let response = answered(&capsules);
    let ledger = capsules.ledger_dir();
    let kept = ledger
        .join(REPLIES_DIR)
        .join(hex::encode(Sha256::digest(SENT_REPLY)));

    let request_record = records(&capsules)[0].0.clone();
    let not_a_response = kept_reply(ledger, &request_record);
    assert!(
        matches!(&not_a_response, Err(AskError::NotFound(m)) if m.contains(&request_record)),
        "{not_a_response:?}"
    );

    std::fs::write(&kept, b"{}").unwrap();
    let altered = kept_reply(ledger, &response);
    assert!(
        matches!(&altered, Err(AskError::Corrupt(m)) if m.contains(&response)),
        "{altered:?}"
    );

    std::fs::remove_file(&kept).unwrap();
    let missing = kept_reply(ledger, &response);
    assert!(
        matches!(&missing, Err(AskError::Corrupt(m)) if m.contains(&response)),
        "{missing:?}"
    );
}

#[test]
fn a_response_sealed_before_replies_were_kept_is_refused_by_name() {
    let (capsules, _dir) = state();
    let sent = request(None);
    let asked = record_request(&capsules, &sent, PEER, None, ASKED_AT).unwrap();
    // The statement `record_response` sealed before it kept replies.
    let old = AskBook::open(&capsules, "2026-10-29T12:00:02Z")
        .unwrap()
        .seal(&Entry {
            record_type: record_types::RESPONSE.into(),
            epistemic_type: EpistemicType::ObservedEvent,
            links: vec![Link {
                link_type: LinkType::Cites,
                target: asked.record_id,
            }],
            statement: json!({
                "outcome": "refusal",
                "request_digest": digest_of(&sent),
                "verification": {"state": "refusal"},
            }),
        })
        .unwrap();
    let refused = kept_reply(capsules.ledger_dir(), &old.record_id);
    assert!(
        matches!(&refused, Err(AskError::Invalid(m)) if m.contains(&old.record_id)),
        "{refused:?}"
    );
}

#[test]
fn identical_replies_kept_at_once_are_kept_whole_once() {
    let dir = tempfile::tempdir().unwrap();
    let digest = hex::encode(Sha256::digest(SENT_REPLY));
    std::thread::scope(|scope| {
        let keeps: Vec<_> = (0..8)
            .map(|_| scope.spawn(|| keep_reply(dir.path(), &digest, SENT_REPLY)))
            .collect();
        for keep in keeps {
            keep.join().unwrap().unwrap();
        }
    });
    let replies = dir.path().join(REPLIES_DIR);
    assert_eq!(std::fs::read(replies.join(&digest)).unwrap(), SENT_REPLY);
    let names: Vec<_> = std::fs::read_dir(&replies)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(
        names,
        [std::ffi::OsString::from(&digest)],
        "no temporary file is left"
    );
}

#[test]
fn a_reply_that_is_not_json_is_neither_kept_nor_recorded() {
    let (capsules, _dir) = state();
    let sent = request(None);
    let asked = record_request(&capsules, &sent, PEER, None, ASKED_AT).unwrap();
    let refused = record_response(
        &capsules,
        &asked.record_id,
        &digest_of(&sent),
        b"not json",
        &json!({"state": "not_evidence"}),
        "2026-10-29T12:00:02Z",
        None,
        None,
    );
    assert!(matches!(refused, Err(AskError::Invalid(_))), "{refused:?}");
    assert!(!capsules.ledger_dir().join(REPLIES_DIR).exists());
    assert_eq!(records(&capsules).len(), 1);
}

/// The crash the issue names: the reply was read in time and made durable,
/// the node stopped before the response was sealed. At start the response is
/// sealed from the intent; no absence is.
#[test]
fn a_reply_kept_before_a_crash_is_recorded_at_start_not_as_an_absence() {
    let (capsules, _dir) = state();
    let sent = request(None);
    let asked = record_request(&capsules, &sent, PEER, None, ASKED_AT).unwrap();
    let bytes = reply(&json!({"artifact": "AAAA", "derivation": "history_card/1"}));
    let verification = json!({"state": "artifact", "anchor": "a", "records": [], "checkpoints": 1});
    // The writer, interrupted right after its first durable step.
    crate::record_push_receive::append(
        capsules.ledger_dir(),
        REPLY_INTENTS_FILENAME,
        &json!({
            "request_record_id": asked.record_id,
            "request_digest": digest_of(&sent),
            "response_digest": hex::encode(Sha256::digest(&bytes)),
            "reply": String::from_utf8_lossy(&bytes),
            "verification": verification,
            "received_at": "2026-10-29T12:00:02Z",
        }),
    )
    .unwrap();

    // Restart after the window closed.
    let (sealed, open) = resume_asks(&capsules, "2026-10-29T12:05:00Z");
    assert_eq!(sealed, 1);
    assert!(open.is_empty());
    let kinds: Vec<String> = records(&capsules)
        .iter()
        .map(|(_, h)| h["record_type"].as_str().unwrap().to_string())
        .collect();
    assert!(
        kinds.contains(&"evidence_response".to_string()),
        "{kinds:?}"
    );
    assert!(
        !kinds.contains(&"recorded_absence".to_string()),
        "{kinds:?}"
    );
    let response = records(&capsules)
        .into_iter()
        .find(|(_, h)| h["record_type"] == "evidence_response")
        .unwrap();
    assert_eq!(
        kept_reply(capsules.ledger_dir(), &response.0).unwrap(),
        bytes
    );
    // Once: a second start finds the outcome recorded.
    assert_eq!(resume_asks(&capsules, "2026-10-29T12:06:00Z").0, 0);
}

/// An intent line whose reply does not hash to its digest is a damaged line,
/// not a receipt: it is not recorded, and the absence the window owes stands.
#[test]
fn an_intent_whose_reply_is_damaged_is_skipped_and_the_absence_stands() {
    let (capsules, _dir) = state();
    let sent = request(None);
    let asked = record_request(&capsules, &sent, PEER, None, ASKED_AT).unwrap();
    crate::record_push_receive::append(
        capsules.ledger_dir(),
        REPLY_INTENTS_FILENAME,
        &json!({
            "request_record_id": asked.record_id,
            "request_digest": digest_of(&sent),
            "response_digest": "00".repeat(32),
            "reply": "{\"artifact\": \"AAAA\"}",
            "verification": {"state": "artifact"},
            "received_at": "2026-10-29T12:00:02Z",
        }),
    )
    .unwrap();
    let (sealed, _) = resume_asks(&capsules, "2026-10-29T12:05:00Z");
    assert_eq!(sealed, 1);
    assert!(records(&capsules)
        .iter()
        .any(|(_, h)| h["record_type"] == "recorded_absence"));
}

fn durable_intent(capsules: &CapsuleState, asked: &Asked, sent: &Value) {
    let bytes = reply(&json!({"artifact": "AAAA"}));
    crate::record_push_receive::append(
        capsules.ledger_dir(),
        REPLY_INTENTS_FILENAME,
        &json!({
            "request_record_id": asked.record_id,
            "request_digest": digest_of(sent),
            "response_digest": hex::encode(Sha256::digest(&bytes)),
            "reply": String::from_utf8_lossy(&bytes),
            "verification": {"state": "artifact"},
            "received_at": "2026-10-29T12:00:02Z",
        }),
    )
    .unwrap();
}

/// A reply that is durable but cannot be sealed this start (the replies
/// directory cannot be written) is never given an absence, before or after
/// its window closes: it stays pending and is retried at the next start.
#[test]
fn a_durable_reply_that_cannot_be_sealed_is_never_given_an_absence() {
    for now in ["2026-10-29T12:00:30Z", "2026-10-29T12:05:00Z"] {
        let (capsules, _dir) = state();
        let sent = request(None);
        let asked = record_request(&capsules, &sent, PEER, None, ASKED_AT).unwrap();
        durable_intent(&capsules, &asked, &sent);
        // A file where the replies directory must be.
        std::fs::write(capsules.ledger_dir().join(REPLIES_DIR), b"x").unwrap();
        let (sealed, open) = resume_asks(&capsules, now);
        assert_eq!(sealed, 0, "{now}");
        assert!(open.is_empty(), "{now}: not scheduled for an absence");
        assert!(records(&capsules)
            .iter()
            .all(|(_, h)| h["record_type"] != "recorded_absence"));
        // Once the directory works, the next start records the response.
        std::fs::remove_file(capsules.ledger_dir().join(REPLIES_DIR)).unwrap();
        assert_eq!(resume_asks(&capsules, "2026-10-29T12:06:00Z").0, 1);
    }
}

/// Intents that cannot be read at all hold every absence back.
#[test]
fn unreadable_reply_intents_hold_every_absence_back() {
    let (capsules, _dir) = state();
    let sent = request(None);
    record_request(&capsules, &sent, PEER, None, ASKED_AT).unwrap();
    std::fs::create_dir(capsules.ledger_dir().join(REPLY_INTENTS_FILENAME)).unwrap();
    let (sealed, open) = resume_asks(&capsules, "2026-10-29T12:05:00Z");
    assert_eq!(sealed, 0);
    assert!(open.is_empty());
    assert!(records(&capsules)
        .iter()
        .all(|(_, h)| h["record_type"] != "recorded_absence"));
}

/// The refusal check from a recorded ask to the sealed result: what this node
/// can show about itself decides the tier the peer's pack is read at.
mod refusal_check {
    use super::*;
    use crate::requester_auth::{self, Channel};

    const ME: &str = "node-asking";
    /// The peer asked. No key is announced for it here: a refusal reaches
    /// the book already verified, and names its own signer.
    const KNOWN_PEER: &str = "peer-that-signs-its-refusals";

    fn peer_key() -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[41; 32])
    }

    /// The disclosure pack of the shared cases: a stranger is not answered
    /// `standard_history/5` or a record; a signed asker is answered the
    /// first, a counterparty the second.
    fn commitment() -> Value {
        let file: Value = serde_json::from_str(include_str!(
            "../../../../vectors/disclosure-pack/check-cases.json"
        ))
        .unwrap();
        let mut held = file["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == "counterparty of the subject: record refused")
            .unwrap()["retained"]
            .clone();
        held["digest"] = json!("c".repeat(64));
        held
    }

    fn history_ask() -> Value {
        json!({"profile": "evidence-interop/1", "subject": {"full_history": null},
               "coverage": {"min_freshness": 1}, "derivation": "standard_history/5",
               "requester_id": ME})
    }

    fn ask_about(subject: Value) -> Value {
        json!({"profile": "evidence-interop/1", "subject": subject,
               "coverage": {"min_freshness": 1}, "requester_id": ME})
    }

    fn signed(capsules: &CapsuleState, mut request: Value) -> Value {
        let at = chrono::DateTime::parse_from_rfc3339(ASKED_AT).unwrap();
        requester_auth::sign(
            Channel::EvidenceRequest,
            &mut request,
            capsules.signing_key(),
            at.to_utc(),
            KNOWN_PEER,
        );
        request
    }

    /// A record `key` signed that names `counterparty` as who asked for it,
    /// held by this node as a pushed half. Returns its id.
    fn hold_half(
        capsules: &CapsuleState,
        key: &ed25519_dalek::SigningKey,
        counterparty: &str,
        nonce: &str,
    ) -> String {
        use crate::record_push_parity::{body_bytes, parity_dir, read_json};
        let corpus = read_json(&parity_dir().join("corpus/record_push.json"));
        let push = &corpus["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["name"] == "bare_valid")
            .unwrap()["pushes"][0];
        let mut half: Value = serde_json::from_slice(&body_bytes(push)).unwrap();
        half.as_object_mut().unwrap().remove("signature");
        half["key_id"] = json!(hex::encode(key.verifying_key().to_bytes()));
        half["model_attestation"]["compute_attestation"]["x-mesh-poc-v1"] = json!({
            "role": "served", "nonce": nonce,
            "serving_provenance": {"requesting_party": counterparty},
        });
        let id = capsule_evidence_lib::jcs::compute_capsule_id(&half).unwrap();
        half["capsule_id"] = json!(id);
        capsule_evidence_lib::capsule::attach_producer_envelope(&mut half, key).unwrap();
        crate::record_push_receive::append(
            capsules.ledger_dir(),
            crate::record_push_receive::RECEIVED_CAPSULES_FILENAME,
            &half,
        )
        .unwrap();
        id
    }

    /// The bytes of `key`'s signed refusal of `request` for `reason`.
    fn signed_refusal(key: &ed25519_dalek::SigningKey, request: &Value, reason: &str) -> Vec<u8> {
        use evidence_request::registry::Reason;
        let reason = match reason {
            "derivation_unsupported" => Reason::DerivationUnsupported,
            "no_such_subject" => Reason::NoSuchSubject,
            other => panic!("no test reason {other}"),
        };
        let sent = evidence_request::jcs::to_string(request).unwrap();
        let digest = evidence_request::digest::request_digest(sent.as_bytes());
        let refusal =
            evidence_request::refusal::sign(&digest, reason, "2026-10-29T12:00:01Z", key).unwrap();
        serde_json::to_vec(&refusal.to_json()).unwrap()
    }

    /// Record `request` as asked of [`KNOWN_PEER`], then its signed refusal
    /// for `reason`; the sealed `policy_check`.
    fn refused(capsules: &CapsuleState, request: &Value, reason: &str) -> Value {
        refused_as(capsules, request, reason, Some(ME))
    }

    /// [`refused`], for an ask sent as `this_node`.
    fn refused_as(
        capsules: &CapsuleState,
        request: &Value,
        reason: &str,
        this_node: Option<&str>,
    ) -> Value {
        let asked =
            record_request(capsules, request, KNOWN_PEER, Some(commitment()), ASKED_AT).unwrap();
        let answer = signed_refusal(&peer_key(), request, reason);
        let verification = crate::evidence_answer::verify_response(
            evidence_request::jcs::to_string(request)
                .unwrap()
                .as_bytes(),
            &serde_json::from_slice(&answer).unwrap(),
            &peer_key().verifying_key(),
            &Default::default(),
        );
        assert_eq!(verification, json!({"state": "refusal", "reason": reason}));
        let (response, verification) = record_response(
            capsules,
            &asked.record_id,
            &digest_of(request),
            &answer,
            &verification,
            "2026-10-29T12:00:02Z",
            this_node,
            None,
        )
        .unwrap();
        let sealed = header_of(capsules, &response.record_id)["statement"].clone();
        assert_eq!(sealed["verification"], verification);
        let check = verification["policy_check"].clone();
        assert_eq!(check["checker"], "policy_check/0");
        assert_eq!(check["policy_digest"], commitment()["policy_digest"]);
        if check["status"] == "MISMATCH" {
            assert_eq!(
                check["finding"],
                json!({"finding": "policy_mismatch",
                       "policy_digest": commitment()["policy_digest"],
                       "request_digest": digest_of(request),
                       "refusal_digest": hex::encode(Sha256::digest(&answer))})
            );
        } else {
            assert_eq!(check.get("finding"), None);
        }
        check
    }

    #[test]
    fn only_a_request_this_node_signed_is_read_as_an_identified_asker() {
        let (capsules, _dir) = state();
        let unsigned = refused(&capsules, &history_ask(), "derivation_unsupported");
        assert_eq!(unsigned["status"], "MATCH", "{unsigned}");

        let mut forged = signed(&capsules, history_ask());
        forged["requester_auth"]["sig"] = json!("00".repeat(64));
        let forged = refused(&capsules, &forged, "derivation_unsupported");
        assert_eq!(forged["status"], "MATCH", "{forged}");

        let own = signed(&capsules, history_ask());
        let own = refused(&capsules, &own, "derivation_unsupported");
        assert_eq!(own["status"], "MISMATCH", "{own}");
    }

    #[test]
    fn a_counterparty_is_only_one_a_record_the_peer_signed_names() {
        let (capsules, _dir) = state();
        let ask = |id: &str| signed(&capsules, ask_about(json!({"record": id})));
        let stranger = ed25519_dalek::SigningKey::from_bytes(&[42; 32]);

        let by_another_key = hold_half(&capsules, &stranger, ME, "a");
        let for_another_node = hold_half(&capsules, &peer_key(), "somebody-else", "b");
        let not_held = "ab".repeat(32);
        for id in [&by_another_key, &for_another_node, &not_held] {
            let check = refused(&capsules, &ask(id), "derivation_unsupported");
            assert_eq!(check["status"], "MATCH", "{check}");
            let check = refused(&capsules, &ask(id), "no_such_subject");
            assert_eq!(check["status"], "NOT_CHECKED", "{check}");
        }

        let mine = hold_half(&capsules, &peer_key(), ME, "c");
        for reason in ["derivation_unsupported", "no_such_subject"] {
            let check = refused(&capsules, &ask(&mine), reason);
            assert_eq!(check["status"], "MISMATCH", "{reason}: {check}");
        }
    }

    #[test]
    fn a_requester_id_is_read_trimmed_and_blank_states_none() {
        let (capsules, _dir) = state();
        let mine = hold_half(&capsules, &peer_key(), ME, "a");
        for stated in [format!(" {ME} "), " ".to_string()] {
            let mut request = ask_about(json!({"record": mine}));
            request["requester_id"] = json!(stated);
            let request = signed(&capsules, request);
            let check = refused(&capsules, &request, "derivation_unsupported");
            assert_eq!(check["status"], "MISMATCH", "{stated:?}: {check}");
        }
    }

    /// The request's `requester_id` is the caller's word: naming another node
    /// there gives this node none of that node's records.
    #[test]
    fn a_request_naming_another_node_proves_nothing() {
        let (capsules, _dir) = state();
        let theirs = hold_half(&capsules, &peer_key(), "somebody-else", "a");
        let mut request = ask_about(json!({"record": theirs}));
        request["requester_id"] = json!("somebody-else");
        let request = signed(&capsules, request);
        let check = refused(&capsules, &request, "derivation_unsupported");
        assert_eq!(check["status"], "MATCH", "{check}");
    }

    /// A signed request stays an identified asker's whatever id it states, so
    /// an id this node has wrong never reads it as a stranger's.
    #[test]
    fn a_signed_request_is_identified_whatever_id_it_states() {
        let (capsules, _dir) = state();
        let mut request = history_ask();
        request["requester_id"] = json!("an-id-this-node-no-longer-has");
        let request = signed(&capsules, request);
        let check = refused(&capsules, &request, "derivation_unsupported");
        assert_eq!(check["status"], "MISMATCH", "{check}");
    }

    /// The id a record must name is the one the ask was sent as, so the
    /// proof holds whatever the `self-peer-id` file says: stale, missing, or
    /// holding the learned id while the operator's override is another.
    #[test]
    fn the_check_takes_the_id_the_ask_was_sent_as() {
        let sent_as = crate::self_peer::resolve(Some(ME), Some("the-learned-id".into()));
        assert_eq!(sent_as.as_deref(), Some(ME));
        for file in [Some("a-stale-id"), None, Some("the-learned-id")] {
            let (capsules, dir) = state();
            if let Some(id) = file {
                std::fs::write(dir.path().join(crate::self_peer::FILE_NAME), id).unwrap();
            }
            let mine = hold_half(&capsules, &peer_key(), ME, "a");
            let request = signed(&capsules, ask_about(json!({"record": mine})));
            let check = refused_as(&capsules, &request, "no_such_subject", sent_as.as_deref());
            assert_eq!(check["status"], "MISMATCH", "{file:?}: {check}");
        }
    }

    #[test]
    fn a_sender_that_knows_no_id_proves_no_counterparty() {
        let (capsules, _dir) = state();
        let mine = hold_half(&capsules, &peer_key(), ME, "a");
        let request = signed(&capsules, ask_about(json!({"record": mine})));
        let check = refused_as(&capsules, &request, "no_such_subject", None);
        assert_eq!(check["status"], "NOT_CHECKED", "{check}");
    }

    #[test]
    fn a_torn_line_among_the_held_records_hides_none_after_it() {
        use std::io::Write;
        let (capsules, _dir) = state();
        std::fs::create_dir_all(capsules.ledger_dir()).unwrap();
        let path = capsules
            .ledger_dir()
            .join(crate::record_push_receive::RECEIVED_CAPSULES_FILENAME);
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .unwrap();
        // A write cut inside a multi-byte character.
        file.write_all(b"{\"note\":\"\xe2\x82\n").unwrap();
        let mine = hold_half(&capsules, &peer_key(), ME, "a");
        let request = signed(&capsules, ask_about(json!({"record": mine})));
        let check = refused(&capsules, &request, "no_such_subject");
        assert_eq!(check["status"], "MISMATCH", "{check}");
    }

    /// A reply made durable before a crash is sealed with the check made when
    /// it arrived, whatever this node holds at the restart.
    #[test]
    fn a_restart_seals_the_check_made_when_the_reply_arrived() {
        let (capsules, _dir) = state();
        let mine = hold_half(&capsules, &peer_key(), ME, "a");
        let request = signed(&capsules, ask_about(json!({"record": mine})));
        let asked = record_request(
            &capsules,
            &request,
            KNOWN_PEER,
            Some(commitment()),
            ASKED_AT,
        )
        .unwrap();
        let bytes = signed_refusal(&peer_key(), &request, "no_such_subject");
        let statement = json!(header_of(&capsules, &asked.record_id))["statement"].clone();
        let verification = with_policy_check(
            &capsules,
            &statement,
            &bytes,
            &json!({"state": "refusal", "reason": "no_such_subject"}),
            Some(ME),
        );
        assert_eq!(verification["policy_check"]["status"], "MISMATCH");
        crate::record_push_receive::append(
            capsules.ledger_dir(),
            REPLY_INTENTS_FILENAME,
            &json!({
                "request_record_id": asked.record_id,
                "request_digest": digest_of(&request),
                "response_digest": hex::encode(Sha256::digest(&bytes)),
                "reply": String::from_utf8_lossy(&bytes),
                "verification": verification,
                "received_at": "2026-10-29T12:00:02Z",
            }),
        )
        .unwrap();
        std::fs::remove_file(
            capsules
                .ledger_dir()
                .join(crate::record_push_receive::RECEIVED_CAPSULES_FILENAME),
        )
        .unwrap();

        assert_eq!(resume_asks(&capsules, "2026-10-29T12:05:00Z").0, 1);
        let sealed = records(&capsules)
            .into_iter()
            .find(|(_, h)| h["record_type"] == "evidence_response")
            .unwrap()
            .1;
        assert_eq!(sealed["statement"]["verification"], verification);
    }

    /// The asker cannot know every record the peer holds under an exchange or
    /// correlation, so holding some of them never makes it their counterparty.
    #[test]
    fn a_keyed_subject_is_never_proven() {
        let (capsules, _dir) = state();
        let held = hold_half(&capsules, &peer_key(), ME, "a");
        for subject in [json!({"exchange": held}), json!({"correlation": held})] {
            let request = signed(&capsules, ask_about(subject));
            let check = refused(&capsules, &request, "no_such_subject");
            assert_eq!(check["status"], "NOT_CHECKED", "{check}");
        }
    }

    #[test]
    fn a_definition_this_node_does_not_hold_is_not_checked() {
        let (capsules, _dir) = state();
        let mut request = history_ask();
        request["derivation"] = json!("d".repeat(64));
        let request = signed(&capsules, request);
        let check = refused(&capsules, &request, "derivation_unsupported");
        assert_eq!(check["status"], "NOT_CHECKED", "{check}");
    }

    #[test]
    fn a_commitment_fetched_after_the_ask_changes_nothing() {
        use crate::commitment::tests::{built, defaults, NODE};
        let (capsules, dir) = state();
        let hold = |policy: &crate::commitment::Policy| {
            crate::peer_commitments::hold(dir.path(), NODE, &built(policy).to_wire()).unwrap();
            crate::peer_commitments::pinned(dir.path(), NODE).unwrap()
        };
        let before = hold(&defaults());
        let sent = request(None);
        let asked = record_request(&capsules, &sent, NODE, Some(before.clone()), ASKED_AT).unwrap();
        let after = hold(&crate::commitment::Policy {
            history_card_1: false,
            ..defaults()
        });
        assert_ne!(after["policy_digest"], before["policy_digest"]);
        let (_, verification) = record_response(
            &capsules,
            &asked.record_id,
            &digest_of(&sent),
            &reply(&json!({"reason": "no_such_subject"})),
            &json!({"state": "refusal", "reason": "no_such_subject"}),
            "2026-10-29T12:00:02Z",
            None,
            None,
        )
        .unwrap();
        assert_eq!(verification["policy_check"]["status"], "MISMATCH");
        assert_eq!(
            verification["policy_check"]["policy_digest"],
            before["policy_digest"]
        );
    }
}

/// Under the pinned keys, a reply the responder signed is recorded with the
/// crate's statement; one it did not sign, which the crate records nothing
/// for, is still recorded as received, so no absence follows it.
#[test]
fn a_signed_reply_is_the_crates_statement_and_an_unsigned_one_still_closes_the_ask() {
    use ed25519_dalek::SigningKey;
    let key = SigningKey::from_bytes(&[7; 32]);
    let id = hex::encode(key.verifying_key().to_bytes());
    let pinned = Pinned {
        signer: id.clone(),
        checkpoint: id.clone(),
    };
    for signed in [true, false] {
        let (capsules, _dir) = state();
        let sent = request(None);
        let asked = record_request(&capsules, &sent, PEER, None, ASKED_AT).unwrap();
        // Signed as a responder signs it, by the pinned key or by another.
        let signer = if signed {
            key.clone()
        } else {
            SigningKey::from_bytes(&[8; 32])
        };
        let refusal = evidence_request::refusal::sign(
            &digest_of(&sent),
            evidence_request::registry::Reason::PolicyDeclined,
            "2026-10-29T12:00:01Z",
            &signer,
        )
        .unwrap()
        .to_json();
        let checked = json!({"state": if signed { "refusal" } else { "not_evidence" }});

        let (response, _) = record_response(
            &capsules,
            &asked.record_id,
            &digest_of(&sent),
            &reply(&refusal),
            &checked,
            "2026-10-29T12:00:02Z",
            None,
            Some(&pinned),
        )
        .unwrap();
        let statement = header_of(&capsules, &response.record_id)["statement"].clone();
        assert_eq!(statement["verification"]["state"], checked["state"]);
        assert_eq!(
            statement["response_digest"],
            hex::encode(Sha256::digest(reply(&refusal)))
        );
        if signed {
            assert_eq!(statement["outcome"], "refusal");
            assert_eq!(statement["key_id"], json!(id));
            assert_eq!(statement["checkpoint_key_id"], json!(id));
            assert_eq!(statement["reason"], "policy_declined");
        } else {
            assert_eq!(statement["outcome"], "refusal_nonconformant");
            assert!(statement.get("key_id").is_none(), "{statement}");
        }
        assert_eq!(
            kept_reply(capsules.ledger_dir(), &response.record_id).unwrap(),
            reply(&refusal)
        );
        assert!(record_absence(
            &capsules,
            &asked.record_id,
            &asked.window_closes,
            "2026-10-29T12:01:01Z",
        )
        .is_err());
    }
}

/// A reply made durable with the keys it was read under is finished through
/// the crate after a restart.
#[test]
fn an_intent_with_pinned_keys_is_recorded_through_the_crate_at_start() {
    use ed25519_dalek::SigningKey;
    let key = SigningKey::from_bytes(&[7; 32]);
    let id = hex::encode(key.verifying_key().to_bytes());
    let (capsules, _dir) = state();
    let sent = request(None);
    let asked = record_request(&capsules, &sent, PEER, None, ASKED_AT).unwrap();
    let refusal = evidence_request::refusal::sign(
        &digest_of(&sent),
        evidence_request::registry::Reason::PolicyDeclined,
        "2026-10-29T12:00:01Z",
        &key,
    )
    .unwrap()
    .to_json();
    let bytes = reply(&refusal);
    crate::record_push_receive::append(
        capsules.ledger_dir(),
        REPLY_INTENTS_FILENAME,
        &json!({
            "request_record_id": asked.record_id,
            "request_digest": digest_of(&sent),
            "response_digest": hex::encode(Sha256::digest(&bytes)),
            "reply": String::from_utf8_lossy(&bytes),
            "verification": {"state": "refusal"},
            "responder_keys": [id, id],
            "received_at": "2026-10-29T12:00:02Z",
        }),
    )
    .unwrap();

    assert_eq!(resume_asks(&capsules, "2026-10-29T12:05:00Z").0, 1);
    let (_, response) = records(&capsules)
        .into_iter()
        .find(|(_, h)| h["record_type"] == "evidence_response")
        .unwrap();
    assert_eq!(response["statement"]["key_id"], json!(id));
    assert_eq!(response["statement"]["outcome"], "refusal");
}

/// Where the crate's verdict is not this node's, the record carries this
/// node's outcome alone, never both.
#[test]
fn a_reply_the_crate_judges_otherwise_keeps_this_nodes_outcome() {
    use ed25519_dalek::SigningKey;
    let key = SigningKey::from_bytes(&[7; 32]);
    let id = hex::encode(key.verifying_key().to_bytes());
    let pinned = Pinned {
        signer: id.clone(),
        checkpoint: id,
    };
    let (capsules, _dir) = state();
    let sent = request(None);
    let asked = record_request(&capsules, &sent, PEER, None, ASKED_AT).unwrap();
    let refusal = evidence_request::refusal::sign(
        &digest_of(&sent),
        evidence_request::registry::Reason::PolicyDeclined,
        "2026-10-29T12:00:01Z",
        &key,
    )
    .unwrap()
    .to_json();
    let (response, _) = record_response(
        &capsules,
        &asked.record_id,
        &digest_of(&sent),
        &reply(&refusal),
        &json!({"state": "not_evidence"}),
        "2026-10-29T12:00:02Z",
        None,
        Some(&pinned),
    )
    .unwrap();
    let statement = header_of(&capsules, &response.record_id)["statement"].clone();
    assert_eq!(statement["outcome"], "refusal_nonconformant");
    assert!(statement.get("key_id").is_none(), "{statement}");
    assert!(statement.get("reason").is_none(), "{statement}");
}

/// A ledger that cannot be read hides whether a request already has an
/// outcome: nothing is asked, answered or closed over it, and each refusal
/// says why (#762).
#[test]
fn an_unreadable_ledger_refuses_every_ask_and_outcome() {
    let (capsules, _dir) = state();
    let sent = request(None);
    let asked = record_request(&capsules, &sent, PEER, None, ASKED_AT).unwrap();
    let shelf = rusqlite::Connection::open(capsules.ledger_dir().join("shelf.db")).unwrap();
    shelf
        .execute("ALTER TABLE cll_entries RENAME TO cll_entries_gone", [])
        .unwrap();

    let refused = |result: Result<(), AskError>| match result {
        Err(AskError::Corrupt(why)) => assert!(why.contains("could not be read"), "{why}"),
        other => panic!("{other:?}"),
    };
    let mut again = request(None);
    again["nonce"] = json!("n-2");
    refused(record_request(&capsules, &again, PEER, None, ASKED_AT).map(|_| ()));
    refused(
        record_response(
            &capsules,
            &asked.record_id,
            &digest_of(&sent),
            &reply(&json!({"artifact": "AAAA"})),
            &json!({"state": "artifact"}),
            "2026-10-29T12:00:02Z",
            None,
            None,
        )
        .map(|_| ()),
    );
    refused(
        record_absence(
            &capsules,
            &asked.record_id,
            &asked.window_closes,
            "2026-10-29T12:05:00Z",
        )
        .map(|_| ()),
    );
    assert_eq!(
        resume_asks(&capsules, "2026-10-29T12:05:00Z"),
        (0, Vec::new())
    );
}

/// A line that does not parse could be the outcome: the read is refused.
#[test]
fn a_ledger_line_that_does_not_parse_refuses_the_read() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("capsules.jsonl"),
        "{\"capsule_id\":\"a\"}\nnot a record\n",
    )
    .unwrap();
    let why = read_entries(dir.path(), None).unwrap_err();
    assert!(why.contains("line 2"), "{why}");
    // So could a line that is JSON and no record.
    std::fs::write(dir.path().join("capsules.jsonl"), "{}\n").unwrap();
    assert!(read_entries(dir.path(), None)
        .unwrap_err()
        .contains("line 1"));
    // A torn last line is no record yet.
    let record = "{\"capsule_id\":\"a\"}\n{\"half";
    std::fs::write(dir.path().join("capsules.jsonl"), record).unwrap();
    assert!(read_entries(dir.path(), None).unwrap().is_empty());
}

/// An entry or a record gone from a chain already read, at its end or inside
/// it, is a ledger that is not whole: nothing is asked over it.
#[test]
fn a_chain_that_lost_an_entry_refuses_the_ask() {
    let entry =
        |seq: &str| format!("DELETE FROM cll_entries WHERE seq = (SELECT {seq} FROM cll_entries)");
    let body = "DELETE FROM capsule_store_capsules WHERE capsule_id = \
                (SELECT lower(hex(value)) FROM cll_entries ORDER BY seq LIMIT 1 OFFSET 1)";
    for lost in [entry("MAX(seq)"), entry("MIN(seq) + 1"), body.to_string()] {
        let (capsules, _dir) = state();
        for nonce in ["n-1", "n-2", "n-3"] {
            let mut sent = request(None);
            sent["nonce"] = json!(nonce);
            // Each ask reads the chain, which is then held in memory.
            record_request(&capsules, &sent, PEER, None, ASKED_AT).unwrap();
        }
        let shelf = rusqlite::Connection::open(capsules.ledger_dir().join("shelf.db")).unwrap();
        shelf.pragma_update(None, "foreign_keys", false).unwrap();
        let deleted = shelf.execute(&lost, []).unwrap();
        assert_eq!(deleted, 1, "{lost}");
        let mut again = request(None);
        again["nonce"] = json!("n-4");
        let refused = record_request(&capsules, &again, PEER, None, ASKED_AT);
        assert!(
            matches!(refused, Err(AskError::Corrupt(_))),
            "{lost}: {refused:?}"
        );
    }
}

/// An ask naming `evidence-interop/3` is sealed, answered and closed by the
/// newer store's book, over the same ledger, and checked under its rules.
#[test]
fn a_v3_ask_is_recorded_with_its_answer_and_its_absence() {
    let file: Value = serde_json::from_str(include_str!(
        "../../tests/fixtures/interop_v3_record_answers.json"
    ))
    .unwrap();
    let case = &file["cases"][0];
    let policy = &case["pins"]["trust_policy"];
    let sent = case["inputs"]["request"]["octets_text"].as_str().unwrap();
    let answered: Value = serde_json::from_str(
        case["inputs"]["replies"][0]["octets_text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let asked: Value = serde_json::from_str(sent).unwrap();
    let (capsules, _dir) = state();
    let key = |k: &Value| k.as_str().unwrap().to_string();
    let pinned = Pinned {
        signer: key(&policy["responder_keys"][0]),
        checkpoint: key(&policy["log_keys"][0]["kid"]),
    };
    let now = "2026-10-01T00:00:00Z";
    let ask = record_request(&capsules, &asked, PEER, None, now).unwrap();
    record_response(
        &capsules,
        &ask.record_id,
        &digest_of(&asked),
        &reply(&answered),
        &json!({"state": "artifact"}),
        now,
        None,
        Some(&pinned),
    )
    .unwrap();
    let mut second = asked.clone();
    second["nonce"] = json!("n-absent");
    let ask = record_request(&capsules, &second, PEER, None, now).unwrap();
    record_absence(
        &capsules,
        &ask.record_id,
        &ask.window_closes,
        "2026-10-01T01:00:00Z",
    )
    .unwrap();
    let types: Vec<String> = records(&capsules)
        .iter()
        .map(|(_, h)| h["record_type"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        types,
        [
            "evidence_request",
            "evidence_response",
            "evidence_request",
            "recorded_absence"
        ]
    );
}

/// A history card ask under `/3` is sealed with its answer and nothing else.
#[test]
fn a_v3_card_ask_is_recorded_with_its_answer() {
    let s = crate::evidence_artifact::v3::card_tests::served("history_card/2");
    let asked: Value = serde_json::from_slice(&s.sent).unwrap();
    let (capsules, _dir) = state();
    let key = hex::encode(s.key.verifying_key().as_bytes());
    let pinned = Pinned {
        signer: key.clone(),
        checkpoint: key,
    };
    let now = "2026-10-01T00:00:00Z";
    let ask = record_request(&capsules, &asked, PEER, None, now).unwrap();
    record_response(
        &capsules,
        &ask.record_id,
        &digest_of(&asked),
        &reply(&s.reply),
        &json!({"state": "artifact"}),
        now,
        None,
        Some(&pinned),
    )
    .unwrap();
    let types: Vec<String> = records(&capsules)
        .iter()
        .map(|(_, h)| h["record_type"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(types, ["evidence_request", "evidence_response"]);
}

/// A derived ask naming `evidence-interop/3` is neither recorded nor sent.
#[test]
fn a_derived_v3_ask_is_refused_and_not_recorded() {
    let (capsules, _dir) = state();
    let mut derived = request(None);
    derived["derivation"] = json!("b".repeat(64));
    derived["profile"] = json!("evidence-interop/3");
    let why = record_request(&capsules, &derived, PEER, None, ASKED_AT)
        .unwrap_err()
        .to_string();
    assert!(why.contains("evidence-interop/3"), "{why}");
    assert!(records(&capsules).is_empty());
}

/// A peer that lacks `/3` refuses a caller-named `/3` ask in an earlier
/// version's terms: that is a refusal, recorded as one, and only
/// `request_malformed` is read so (#771).
#[test]
fn an_earlier_refusal_of_a_v3_ask_is_recorded_as_a_refusal() {
    use crate::evidence_answer::{verify_response, EARLIER_RULES};
    use crate::evidence_artifact::v3::PROFILE_V3;
    use evidence_request::envelope::PROFILE_V1;
    use evidence_request_v3::{refusal, registry::Reason};
    let signer = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
    let key = signer.verifying_key();
    let mut asked = request(None);
    asked["profile"] = json!(PROFILE_V3);
    asked["subject"] = json!({"record": "a".repeat(64)});
    asked.as_object_mut().unwrap().remove("derivation");
    let sent = evidence_request::jcs::to_string(&asked).unwrap();
    let digest = evidence_request::digest::request_digest(sent.as_bytes());
    let policy = "b".repeat(64);
    // As a peer sends it: signed, then `policy_digest` beside it, unsigned.
    let refused = |profile: &str, digest: &str, reason| {
        let mut wire = refusal::sign_with_profile(
            profile,
            digest,
            reason,
            "2026-10-01T00:00:00Z",
            None,
            None,
            &signer,
        )
        .unwrap()
        .to_json();
        wire["policy_digest"] = json!(policy);
        wire
    };
    let checked =
        |answer: &Value| verify_response(sent.as_bytes(), answer, &key, &Default::default());

    let older = refused(PROFILE_V1, &digest, Reason::RequestMalformed);
    let unsigned_added = refused(PROFILE_V3, &digest, Reason::RequestMalformed);
    for answer in [&older, &unsigned_added] {
        let verification = checked(answer);
        assert_eq!(verification["state"], "refusal", "{verification}");
        assert_eq!(verification["why"], EARLIER_RULES, "{verification}");
    }

    let mut bad_signature = older.clone();
    bad_signature["sig"] = json!("0".repeat(128));
    for answer in [
        bad_signature,
        refused(PROFILE_V1, &digest, Reason::PolicyDeclined),
        refused(PROFILE_V1, &"c".repeat(64), Reason::RequestMalformed),
    ] {
        assert_eq!(checked(&answer)["state"], "not_evidence", "{answer}");
    }

    let (capsules, _dir) = state();
    let now = "2026-10-01T00:00:00Z";
    let ask = record_request(&capsules, &asked, PEER, None, now).unwrap();
    let pinned = Pinned {
        signer: hex::encode(key.to_bytes()),
        checkpoint: hex::encode(key.to_bytes()),
    };
    let (_, verification) = record_response(
        &capsules,
        &ask.record_id,
        &digest,
        &reply(&older),
        &checked(&older),
        now,
        None,
        Some(&pinned),
    )
    .unwrap();
    assert_eq!(verification["why"], EARLIER_RULES, "{verification}");
    let sealed = records(&capsules);
    let response = &sealed.last().unwrap().1;
    let statement = &response["statement"];
    assert_eq!(statement["outcome"], "refusal", "{response:?}");
    assert_eq!(
        statement["verification"]["why"], EARLIER_RULES,
        "{response:?}"
    );
}
