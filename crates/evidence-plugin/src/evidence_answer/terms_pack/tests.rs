use super::*;
use crate::evidence_answer::{answer, answer_log_and_seal, Disclosure, Outcome};
use crate::evidence_request_parity::{
    announced_keys, asker_key, corpus_checkpoints, corpus_ledger, sealed, write_jsonl,
    NODE_KEY_SEED, RESPONDER_NODE,
};
use crate::requester_auth::{self, Keys, ReplayCache};
use ed25519_dalek::SigningKey;
use evidence_request::envelope::{parse_reply, Binding, Envelope, Reply};
use evidencebook::derived::verify_set_inclusion;
use std::cell::RefCell;

const NOW: &str = "2026-09-29T00:00:00Z";
/// The members of a row a pack with [`FIELDS`] may be shown.
const FIELDS: [&str; 2] = ["epistemic_type", "event_time_claim"];

fn key() -> SigningKey {
    SigningKey::from_bytes(&NODE_KEY_SEED)
}

/// `record` sealed as a half of an exchange node-a asked for, so node-a is
/// its counterparty.
fn of_node_a(mut record: Value) -> Value {
    record["model_attestation"] = json!({"compute_attestation": {"x-mesh-poc-v1": {
        "role": "served", "serving_provenance": {"requesting_party": "node-a"},
    }}});
    sealed(record)
}

/// The corpus with, near its start, a deal report that never leaves the node
/// and cites `ex-1` as the served record beside it does, and after it a deal
/// step with its own record header. The first record states both members a
/// capsule's header has.
fn ledger() -> Vec<Value> {
    let mut ledger = corpus_ledger();
    let mut first = ledger[0].clone();
    first.as_object_mut().unwrap().remove("capsule_id");
    first["timestamp"] = json!("2026-09-24T10:00:00Z");
    first["model_attestation"]["compute_attestation"]["epistemic_type"] = json!("producer_claim");
    ledger[0] = sealed(first);
    ledger.insert(
        3,
        sealed(json!({
            "action_id": "capsulectl-deal-report",
            "action_type": "fyi",
            "timestamp": "2026-09-25T00:00:00Z",
            "model_attestation": {"compute_attestation": {"x-mesh-poc-v1": {"exchange_id": "ex-1"}}},
        })),
    );
    ledger.insert(
        4,
        of_node_a(json!({
            "action_type": "fyi",
            "timestamp": "2026-09-25T00:00:00Z",
            "evidence_record_header": {"epistemic_type": "observed_event", "seq": 7},
        })),
    );
    ledger
}

fn id(ledger: &[Value], i: usize) -> &str {
    ledger[i]["capsule_id"].as_str().unwrap()
}

fn node(ledger: &[Value]) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    write_jsonl(&dir.path().join("capsules.jsonl"), ledger);
    let cps: Vec<Value> = corpus_checkpoints(ledger, &key())
        .iter()
        .map(|cp| cp.line())
        .collect();
    write_jsonl(&dir.path().join("checkpoints.jsonl"), &cps);
    dir
}

fn pack_file(version: u32, extra: Value) -> Value {
    let mut pack = json!({
        "document": {"pack": "terms", "version": version},
        "recipients": ["node-a"],
        "forms": ["record", "exchange", "correlation", "range", "full_history"],
        "fields": FIELDS,
    });
    for (name, value) in extra.as_object().unwrap() {
        pack[name] = value.clone();
    }
    pack
}

fn write_pack(dir: &Path, name: &str, text: &str) {
    let packs = dir.join(PACK_DIR);
    std::fs::create_dir_all(&packs).unwrap();
    std::fs::write(packs.join(name), text).unwrap();
}

fn digest_of(version: u32) -> String {
    let mut registry = Derivations::new();
    registry
        .register(DerivationDefinition {
            document: serde_json::to_vec(&json!({"pack": "terms", "version": version})).unwrap(),
            forms: vec![SubjectKind::Record],
            fields: vec!["seq".into()],
            ..Default::default()
        })
        .unwrap()
}

/// A node with the version-1 pack opted in.
fn node_with_pack() -> (tempfile::TempDir, Vec<Value>) {
    let ledger = ledger();
    let dir = node(&ledger);
    write_pack(
        dir.path(),
        "terms.json",
        &pack_file(1, json!({})).to_string(),
    );
    (dir, ledger)
}

fn request(ledger: &[Value], subject: Value, checkpoint: usize, digest: &str) -> Value {
    let pin = corpus_checkpoints(ledger, &key())[checkpoint].anchor();
    json!({
        "profile": "evidence-interop/1",
        "subject": subject,
        "coverage": {"expected_pin": pin},
        "derivation": digest,
    })
}

fn signed(node: &str, request: &Value) -> Vec<u8> {
    let mut request = request.clone();
    requester_auth::sign(
        requester_auth::Channel::EvidenceRequest,
        &mut request,
        &asker_key(node),
        chrono::DateTime::parse_from_rfc3339(NOW).unwrap().into(),
        RESPONDER_NODE,
    );
    serde_json::to_vec(&request).unwrap()
}

fn with_responder<T>(dir: &Path, segments: &str, f: impl FnOnce(&Responder<'_>) -> T) -> T {
    let (key, announced, replay) = (key(), announced_keys(), ReplayCache::default());
    f(&Responder {
        ledger_dir: dir,
        signing_key: &key,
        now: NOW,
        history_segments: segments,
        share_standard_history: true,
        share_exchange_corroboration: true,
        share_settlement_count: true,
        keys: Keys {
            announced: &announced,
            configured: None,
            own_key: None,
        },
        replay: &replay,
        node_id: Some(RESPONDER_NODE),
        policy_digest: None,
    })
}

fn ask(dir: &Path, bytes: &[u8], segments: &str) -> Outcome {
    with_responder(dir, segments, |r| answer(bytes, r))
}

fn refused(outcome: &Outcome) -> Option<Reason> {
    match outcome {
        Outcome::Refused { reason, .. } => Some(*reason),
        _ => None,
    }
}

fn envelope(outcome: &Outcome) -> Envelope {
    let Outcome::Answered { wire, .. } = outcome else {
        panic!("answered: {outcome:?}");
    };
    let mut frame = wire.clone();
    frame
        .as_object_mut()
        .unwrap()
        .remove(evidence_artifact::WITNESS_RECEIPTS);
    match parse_reply(&serde_json::to_vec(&frame).unwrap(), Binding::Json).unwrap() {
        Reply::Envelope(e) => *e,
        Reply::Refusal(_) => panic!("a refusal"),
    }
}

/// The rows of an answer, after the requester's check of its proofs.
fn proven_rows(bytes: &[u8], outcome: &Outcome) -> Vec<Value> {
    let envelope = envelope(outcome);
    let request = evidence_request::request::parse_json(bytes).unwrap();
    let node_key = hex::encode(key().verifying_key().to_bytes());
    verify_set_inclusion(&envelope, &request, &node_key).expect("the rows are proven");
    let artifact: Value = serde_json::from_slice(&envelope.artifact).unwrap();
    assert_eq!(
        artifact
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect::<BTreeSet<_>>(),
        [
            "anchor",
            "derivation",
            "evidence_stream",
            "records",
            "subject"
        ]
        .into()
    );
    artifact["records"].as_array().unwrap().clone()
}

fn assert_only_declared(rows: &[Value]) {
    let allowed: BTreeSet<&str> = ["digest", "leaf_index"].into_iter().chain(FIELDS).collect();
    for row in rows {
        for name in row.as_object().unwrap().keys() {
            assert!(allowed.contains(name.as_str()), "{name} in {row}");
        }
    }
}

#[test]
fn a_granted_requester_is_answered_the_declared_fields_with_proofs() {
    let (dir, ledger) = node_with_pack();
    let bytes = signed(
        "node-a",
        &request(&ledger, json!({"record": id(&ledger, 0)}), 1, &digest_of(1)),
    );
    let rows = proven_rows(&bytes, &ask(dir.path(), &bytes, "counterparties"));
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows,
        [json!({
            "digest": id(&ledger, 0),
            "leaf_index": 0,
            "epistemic_type": "producer_claim",
            "event_time_claim": "2026-09-24T10:00:00Z",
        })]
    );
}

/// `statement` is the signed record: a pack reads the paths it declares in it,
/// and a member beside a declared path is not shown.
#[test]
fn a_pack_reads_the_paths_it_declares_in_the_record_and_no_other() {
    let ledger = ledger();
    let dir = node(&ledger);
    let fields = [
        "statement.timestamp",
        "statement.model_attestation.compute_attestation.epistemic_type",
        "statement.model_attestation.compute_attestation.absent",
    ];
    write_pack(
        dir.path(),
        "terms.json",
        &pack_file(1, json!({"fields": fields})).to_string(),
    );
    let bytes = signed(
        "node-a",
        &request(&ledger, json!({"record": id(&ledger, 0)}), 1, &digest_of(1)),
    );
    let rows = proven_rows(&bytes, &ask(dir.path(), &bytes, "counterparties"));
    assert_eq!(
        rows,
        [json!({
            "digest": id(&ledger, 0),
            "leaf_index": 0,
            "statement": {
                "timestamp": "2026-09-24T10:00:00Z",
                "model_attestation": {"compute_attestation": {"epistemic_type": "producer_claim"}},
            },
        })]
    );
}

/// A pack may declare the whole record, and gets it as the log holds it.
#[test]
fn a_pack_declaring_statement_reads_the_whole_record() {
    let ledger = ledger();
    let dir = node(&ledger);
    write_pack(
        dir.path(),
        "terms.json",
        &pack_file(1, json!({"fields": ["statement"]})).to_string(),
    );
    let bytes = signed(
        "node-a",
        &request(&ledger, json!({"correlation": "ex-1"}), 1, &digest_of(1)),
    );
    let rows = proven_rows(&bytes, &ask(dir.path(), &bytes, "counterparties"));
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["statement"], ledger[2]);
}

/// A row is shown from the record its proof is for: a line whose content no
/// longer hashes to its id is not projected.
#[test]
fn a_line_that_no_longer_hashes_to_its_id_is_not_projected() {
    let mut ledger = ledger();
    ledger[0]["timestamp"] = json!("2030-01-01T00:00:00Z");
    let dir = node(&ledger);
    write_pack(
        dir.path(),
        "terms.json",
        &pack_file(1, json!({})).to_string(),
    );
    let bytes = signed(
        "node-a",
        &request(&ledger, json!({"record": id(&ledger, 0)}), 1, &digest_of(1)),
    );
    assert_eq!(
        refused(&ask(dir.path(), &bytes, "counterparties")),
        Some(Reason::NoSuchSubject)
    );
}

/// The producer's envelope is outside the id a row's proof is for, so a pack
/// is never shown it.
#[test]
fn the_producer_envelope_is_never_part_of_a_row() {
    let mut ledger = ledger();
    ledger[2]["signature"] = json!("rewritten");
    ledger[2]["key_id"] = json!("rewritten");
    let dir = node(&ledger);
    write_pack(
        dir.path(),
        "terms.json",
        &pack_file(
            1,
            json!({"fields": ["statement.signature", "statement.key_id", "statement.action_type"]}),
        )
        .to_string(),
    );
    let bytes = signed(
        "node-a",
        &request(&ledger, json!({"record": id(&ledger, 2)}), 1, &digest_of(1)),
    );
    assert_eq!(
        proven_rows(&bytes, &ask(dir.path(), &bytes, "counterparties")),
        [json!({
            "digest": id(&ledger, 2),
            "leaf_index": 2,
            "statement": {"action_type": ledger[2]["action_type"]},
        })]
    );
}

/// A value is shown as it was sealed, also one a plain JSON decoder would read
/// as a number.
#[test]
fn a_declared_value_is_shown_as_it_was_sealed() {
    let odd = r#"{"$serde_json::private::Number":"1"}"#;
    let value = crate::producer::jcs::decode_record(odd.as_bytes()).unwrap();
    assert!(value.is_object());
    let mut ledger = ledger();
    ledger[4] = of_node_a(json!({"action_type": "fyi", "detail": value}));
    let dir = node(&ledger);
    write_pack(
        dir.path(),
        "terms.json",
        &pack_file(1, json!({"fields": ["statement.detail"]})).to_string(),
    );
    let bytes = signed(
        "node-a",
        &request(&ledger, json!({"record": id(&ledger, 4)}), 1, &digest_of(1)),
    );
    let artifact = envelope(&ask(dir.path(), &bytes, "counterparties")).artifact;
    // Read the bytes: a plain decoder in the test would turn it into 1 too.
    assert!(String::from_utf8(artifact)
        .unwrap()
        .contains(&format!(r#""detail":{odd}"#)));
}

/// 32 levels is what a requester reads: the artifact, its records, a row and
/// 29 below it.
#[test]
fn an_answer_nested_past_what_a_requester_reads_is_refused() {
    let nested = |levels: usize| (1..levels).fold(json!({}), |inner, _| json!({"a": inner}));
    for (levels, refusal) in [(28, None), (29, Some(Reason::CapacityExceeded))] {
        let mut ledger = ledger();
        ledger[4] = of_node_a(json!({"action_type": "fyi", "detail": nested(levels)}));
        let dir = node(&ledger);
        write_pack(
            dir.path(),
            "terms.json",
            &pack_file(1, json!({"fields": ["statement"]})).to_string(),
        );
        let bytes = signed(
            "node-a",
            &request(&ledger, json!({"record": id(&ledger, 4)}), 1, &digest_of(1)),
        );
        let outcome = ask(dir.path(), &bytes, "counterparties");
        match refusal {
            None => assert_eq!(proven_rows(&bytes, &outcome).len(), 1, "{levels}"),
            Some(_) => assert_eq!(refused(&outcome), refusal, "{levels}"),
        }
    }
}

/// A member name may hold a `-` after its first character: a pack names a
/// leaf inside `x-mesh-poc-v1`, and nothing beside it is shown.
#[test]
fn a_pack_naming_a_hyphenated_member_shows_only_that_leaf() {
    let ledger = ledger();
    let dir = node(&ledger);
    let fields = ["statement.model_attestation.compute_attestation.x-mesh-poc-v1.exchange_id"];
    write_pack(
        dir.path(),
        "terms.json",
        &pack_file(1, json!({"fields": fields})).to_string(),
    );
    let bytes = signed(
        "node-a",
        &request(&ledger, json!({"correlation": "ex-1"}), 1, &digest_of(1)),
    );
    let rows = proven_rows(&bytes, &ask(dir.path(), &bytes, "counterparties"));
    // The served record holds a role, a latency and its provenance beside it.
    assert!(
        ledger[2]["model_attestation"]["compute_attestation"]["x-mesh-poc-v1"]["role"].is_string()
    );
    assert_eq!(
        rows,
        [json!({
            "digest": id(&ledger, 2),
            "leaf_index": 2,
            "statement": {"model_attestation": {"compute_attestation":
                {"x-mesh-poc-v1": {"exchange_id": "ex-1"}}}},
        })]
    );
}

/// A deal step's header members are its own record header's, and a `statement`
/// that header has stays.
#[test]
fn a_deal_step_keeps_a_statement_of_its_own() {
    let mut ledger = ledger();
    ledger[4] = of_node_a(json!({
        "action_type": "fyi",
        "timestamp": "2026-09-25T00:00:00Z",
        "evidence_record_header": {"seq": 7, "statement": {"item": "widget"}},
    }));
    let dir = node(&ledger);
    write_pack(
        dir.path(),
        "terms.json",
        &pack_file(
            1,
            json!({"fields": ["seq", "statement.item", "statement.action_type"]}),
        )
        .to_string(),
    );
    let bytes = signed(
        "node-a",
        &request(&ledger, json!({"record": id(&ledger, 4)}), 1, &digest_of(1)),
    );
    assert_eq!(
        proven_rows(&bytes, &ask(dir.path(), &bytes, "counterparties")),
        [
            json!({"digest": id(&ledger, 4), "leaf_index": 4, "seq": 7, "statement": {"item": "widget"}})
        ]
    );
}

/// A deal step's row comes from its own record header, not from the capsule.
#[test]
fn a_deal_step_is_read_by_its_own_record_header() {
    let (dir, ledger) = node_with_pack();
    let bytes = signed(
        "node-a",
        &request(&ledger, json!({"record": id(&ledger, 4)}), 1, &digest_of(1)),
    );
    let rows = proven_rows(&bytes, &ask(dir.path(), &bytes, "counterparties"));
    assert_eq!(
        rows,
        [json!({"digest": id(&ledger, 4), "leaf_index": 4, "epistemic_type": "observed_event"})]
    );
}

#[test]
fn rows_are_in_ledger_order_each_proven_without_those_that_never_leave() {
    let (dir, ledger) = node_with_pack();
    let bytes = signed(
        "node-a",
        &request(&ledger, json!({"range": [2, 6]}), 1, &digest_of(1)),
    );
    let rows = proven_rows(&bytes, &ask(dir.path(), &bytes, "counterparties"));
    let leaves: Vec<u64> = rows
        .iter()
        .map(|r| r["leaf_index"].as_u64().unwrap())
        .collect();
    assert_eq!(leaves, [2, 4, 5, 6]); // leaf 3 never leaves
    assert_only_declared(&rows);
    // A range that reaches another peer's row is refused whole.
    let wider = signed(
        "node-a",
        &request(&ledger, json!({"range": [0, 8]}), 1, &digest_of(1)),
    );
    assert_eq!(
        refused(&ask(dir.path(), &wider, "counterparties")),
        Some(Reason::NotAuthorized)
    );
    assert_eq!(
        refused(&ask(dir.path(), &bytes, "off")),
        Some(Reason::NotAuthorized)
    );
}

/// A pin of the later checkpoint carries the proof that it extends the
/// earlier one.
#[test]
fn a_later_checkpoint_comes_with_its_consistency_proof() {
    let (dir, ledger) = node_with_pack();
    let bytes = signed(
        "node-a",
        &request(&ledger, json!({"record": id(&ledger, 0)}), 1, &digest_of(1)),
    );
    let outcome = ask(dir.path(), &bytes, "counterparties");
    proven_rows(&bytes, &outcome);
    let kinds: Vec<String> = envelope(&outcome)
        .verification
        .iter()
        .map(|v| v.kind.clone())
        .collect();
    assert!(
        kinds.iter().any(|k| k == "cll-consistency-proof"),
        "{kinds:?}"
    );
}

#[test]
fn a_record_that_never_leaves_reads_as_one_that_does_not_exist() {
    let (dir, ledger) = node_with_pack();
    for digest in [id(&ledger, 3).to_string(), "9".repeat(64)] {
        let bytes = signed(
            "node-a",
            &request(&ledger, json!({"record": digest}), 1, &digest_of(1)),
        );
        assert_eq!(
            refused(&ask(dir.path(), &bytes, "counterparties")),
            Some(Reason::NoSuchSubject)
        );
    }
    let bytes = signed(
        "node-a",
        &request(&ledger, json!({"correlation": "ex-1"}), 1, &digest_of(1)),
    );
    let rows = proven_rows(&bytes, &ask(dir.path(), &bytes, "counterparties"));
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["leaf_index"], json!(2));
}

/// 256 rows are answered and 257 are not; a row the requester may not have
/// refuses the whole answer wherever it lies, past the limit too.
#[test]
fn the_row_limit_is_applied_after_every_row_is_gated() {
    let served = |node: &str, i: usize| {
        crate::evidence_request_parity::served(
            node,
            "model-x",
            "confirmed",
            "10.000",
            json!({"nonce": format!("n-{i}")}),
        )
    };
    let ledger: Vec<Value> = (0..300)
        .map(|i| served(if i == 270 { "node-b" } else { "node-a" }, i))
        .collect();
    let dir = node(&ledger);
    write_pack(
        dir.path(),
        "terms.json",
        &pack_file(1, json!({})).to_string(),
    );
    let ask_range = |first: u64, last: u64| {
        let subject = json!({"range": [first, last]});
        let bytes = signed("node-a", &request(&ledger, subject, 1, &digest_of(1)));
        (bytes.clone(), ask(dir.path(), &bytes, "counterparties"))
    };
    let (bytes, outcome) = ask_range(0, 255);
    assert_eq!(proven_rows(&bytes, &outcome).len(), 256);
    assert_eq!(
        refused(&ask_range(0, 256).1),
        Some(Reason::CapacityExceeded)
    );
    assert_eq!(refused(&ask_range(0, 299).1), Some(Reason::NotAuthorized));
}

/// An asker no row could go to is refused the same whether or not the record
/// exists.
#[test]
fn an_asker_with_no_records_here_learns_nothing_of_the_log() {
    let ledger = ledger();
    let dir = node(&ledger);
    write_pack(
        dir.path(),
        "terms.json",
        &pack_file(1, json!({"recipients": ["node-z"]})).to_string(),
    );
    // A granted node no record names: an operator's `peers` gives it nothing.
    let peers = crate::share_policy::history_segments_for(Some("peers"));
    for (digest, segments) in [
        (id(&ledger, 0).to_string(), peers),
        (id(&ledger, 0).to_string(), "counterparties"),
        ("9".repeat(64), "counterparties"),
        (id(&ledger, 0).to_string(), "off"),
        ("9".repeat(64), "off"),
    ] {
        let bytes = signed(
            "node-z",
            &request(&ledger, json!({"record": digest}), 1, &digest_of(1)),
        );
        assert_eq!(
            refused(&ask(dir.path(), &bytes, segments)),
            Some(Reason::NotAuthorized)
        );
    }
}

#[test]
fn only_a_signed_request_of_a_granted_node_is_answered() {
    let (dir, ledger) = node_with_pack();
    let request = request(&ledger, json!({"record": id(&ledger, 1)}), 1, &digest_of(1));
    let reads = crate::evidence_log::index_reads();
    assert_eq!(
        refused(&ask(
            dir.path(),
            &signed("node-b", &request),
            "counterparties"
        )),
        Some(Reason::NotAuthorized)
    );
    assert_eq!(crate::evidence_log::index_reads(), reads, "no ledger read");
    // Unsigned, the pack's digest is refused like any other derivation
    // (#532): no file is read.
    let unsigned = serde_json::to_vec(&request).unwrap();
    assert_eq!(
        refused(&ask(dir.path(), &unsigned, "counterparties")),
        Some(Reason::PolicyDeclined)
    );
}

#[test]
fn a_subject_form_the_pack_does_not_declare_is_no_such_subject() {
    let ledger = ledger();
    let dir = node(&ledger);
    write_pack(
        dir.path(),
        "terms.json",
        &pack_file(1, json!({"forms": ["range"]})).to_string(),
    );
    let bytes = signed(
        "node-a",
        &request(&ledger, json!({"record": id(&ledger, 0)}), 1, &digest_of(1)),
    );
    assert_eq!(
        refused(&ask(dir.path(), &bytes, "counterparties")),
        Some(Reason::NoSuchSubject)
    );
}

/// A digest no file opts in is refused as it was before packs, whatever other
/// packs there are.
#[test]
fn a_pack_not_opted_in_is_derivation_unsupported() {
    let ledger = ledger();
    let subject = json!({"record": id(&ledger, 0)});
    let bytes = signed("node-a", &request(&ledger, subject, 1, &digest_of(2)));
    let (with_other, _) = node_with_pack();
    for dir in [node(&ledger), with_other] {
        assert_eq!(
            refused(&ask(dir.path(), &bytes, "counterparties")),
            Some(Reason::DerivationUnsupported)
        );
    }
}

/// Each bad file leaves its own digest unserved and the good pack beside it
/// served.
#[test]
fn a_pack_file_that_is_not_exact_is_not_served() {
    let good = pack_file(2, json!({}));
    let two = pack_file(1, json!({})).to_string();
    let bad = [
        pack_file(1, json!({"proofs": false})).to_string(),
        pack_file(1, json!({"proofs": null})).to_string(),
        pack_file(1, json!({"recipients": []})).to_string(),
        pack_file(1, json!({"recipients": null})).to_string(),
        pack_file(1, json!({"extra": 1})).to_string(),
        pack_file(1, json!({"forms": ["checkpoints"]})).to_string(),
        pack_file(1, json!({"forms": ["nothing"]})).to_string(),
        pack_file(1, json!({"fields": ["compute_attestation"]})).to_string(),
        two.replacen('{', r#"{"proofs":true,"proofs":true,"#, 1),
        " ".repeat(MAX_PACK_BYTES as usize) + &two,
    ];
    for text in bad {
        let dir = tempfile::tempdir().unwrap();
        write_pack(dir.path(), "a.json", &text);
        write_pack(dir.path(), "b.json", &good.to_string());
        let registry = load(&dir.path().join(PACK_DIR));
        assert!(registry.get(&digest_of(1)).is_none(), "{text}");
        assert!(registry.get(&digest_of(2)).is_some(), "{text}");
    }
}

/// A file past the limit could declare a document narrower, so none is served.
#[test]
fn more_pack_files_than_the_limit_serve_none() {
    let dir = tempfile::tempdir().unwrap();
    for i in 0..MAX_PACK_FILES {
        write_pack(
            dir.path(),
            &format!("{i:03}.json"),
            &pack_file(1, json!({})).to_string(),
        );
    }
    let packs = dir.path().join(PACK_DIR);
    assert!(load(&packs).get(&digest_of(1)).is_some());
    write_pack(dir.path(), "z.json", &pack_file(2, json!({})).to_string());
    assert!(load(&packs).get(&digest_of(1)).is_none());
}

#[test]
fn two_declarations_of_one_document_serve_neither_in_either_order() {
    let narrow = pack_file(1, json!({"fields": ["epistemic_type"]})).to_string();
    let wide = pack_file(1, json!({})).to_string();
    for (a, b) in [(&narrow, &wide), (&wide, &narrow)] {
        let dir = tempfile::tempdir().unwrap();
        write_pack(dir.path(), "a.json", a);
        write_pack(dir.path(), "b.json", b);
        assert!(load(&dir.path().join(PACK_DIR))
            .get(&digest_of(1))
            .is_none());
    }
}

/// A file whose document is one of this node's own definitions never takes it
/// over.
#[test]
fn a_pack_cannot_take_over_a_definition_this_node_answers() {
    let ledger = ledger();
    let dir = node(&ledger);
    use crate::evidence_artifact::settlement_count;
    for (i, (document, digest)) in [
        (
            crate::verdict_held::DEFINITION_DOCUMENT,
            crate::verdict_held::DEFINITION_DIGEST,
        ),
        (
            settlement_count::DEFINITION_DOCUMENT,
            settlement_count::DEFINITION_DIGEST,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let document: Value = serde_json::from_str(document).unwrap();
        write_pack(
            dir.path(),
            &format!("own-{i}.json"),
            &pack_file(1, json!({"document": document})).to_string(),
        );
        let derivation = Derivation::Digest(digest.to_string());
        assert!(registry_for(dir.path(), Some(&derivation)).is_none());
    }
}

#[test]
fn an_answer_is_sealed_as_a_disclosure_and_refused_when_it_is_not() {
    let (dir, ledger) = node_with_pack();
    let bytes = signed(
        "node-a",
        &request(&ledger, json!({"record": id(&ledger, 0)}), 1, &digest_of(1)),
    );
    let sealed = RefCell::new(Vec::<Disclosure>::new());
    let seal = |d: &Disclosure| {
        sealed.borrow_mut().push(d.clone());
        Ok(())
    };
    let outcome = with_responder(dir.path(), "counterparties", |r| {
        answer_log_and_seal(&bytes, false, r, None, Some(&seal))
    });
    assert!(matches!(outcome, Outcome::Answered { .. }), "{outcome:?}");
    assert_eq!(sealed.borrow().len(), 1);
    assert_eq!(sealed.borrow()[0].derivation, Some(digest_of(1)));

    let broken = |_: &Disclosure| Err("no".to_string());
    let outcome = with_responder(dir.path(), "counterparties", |r| {
        answer_log_and_seal(&bytes, false, r, None, Some(&broken))
    });
    assert_eq!(refused(&outcome), Some(Reason::CapacityExceeded));
}
