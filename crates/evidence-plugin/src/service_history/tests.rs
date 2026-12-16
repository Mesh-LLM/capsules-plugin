use std::path::Path;

use ed25519_dalek::SigningKey;
use evidence_request::jcs;
use evidence_request::registry::Reason;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use super::*;
use crate::evidence_answer::{self, Outcome, Responder};
use crate::evidence_request_parity::{
    announced_keys, checkpoints_cut_at, served, write_jsonl, CorpusCheckpoint, NODE_KEY_SEED,
    RESPONDER_NODE,
};
use crate::requester_auth::{Keys, ReplayCache};

const NOW: &str = "2026-01-27T00:00:00Z";

/// Mondays, 00:00 UTC: the policy's boundaries.
const WEEK_1: &str = "2026-01-12T00:00:00Z";
const WEEK_2: &str = "2026-01-19T00:00:00Z";
const WEEK_3: &str = "2026-01-26T00:00:00Z";

fn key() -> SigningKey {
    SigningKey::from_bytes(&NODE_KEY_SEED)
}

fn digest_of_document(text: &str) -> String {
    let document: Value = serde_json::from_str(text).unwrap();
    hex::encode(Sha256::digest(
        jcs::to_string(&document).unwrap().as_bytes(),
    ))
}

fn definition() -> Value {
    serde_json::from_str(DEFINITION_DOCUMENT).unwrap()
}

#[test]
fn the_digests_are_those_of_the_definition_file() {
    assert_eq!(digest_of_document(DEFINITION_DOCUMENT), DEFINITION_DIGEST);
    let d = definition();
    assert_eq!(
        hex::encode(Sha256::digest(
            jcs::to_string(&d["period_policy"]).unwrap().as_bytes()
        )),
        POLICY_DIGEST
    );
}

/// ISH §4.1's frame for the Standard level, with the values Steven ruled
/// (evidencebook#46, 2026-10-22), and no other member.
#[test]
fn the_definition_carries_the_standard_frame_and_nothing_else() {
    let d = definition();
    let mut keys: Vec<&str> = d.as_object().unwrap().keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "coverage_declaration",
            "embeds",
            "excludes",
            "kind",
            "level",
            "members",
            "name",
            "period_policy",
            "profile",
            "reads",
            "spec",
            "subjects",
        ]
    );
    assert_eq!(d["profile"], json!("inference-service-history/1"));
    assert_eq!(d["name"], json!("service_history/3"));
    assert_eq!(d["kind"], json!("projection"));
    assert_eq!(d["level"], json!("standard"));
    assert_eq!(d["embeds"], json!(["history_card/1"]));
    assert_eq!(d["subjects"], json!(["full_history"]));
    assert_eq!(
        d["coverage_declaration"],
        json!({"kind": "stream_interval", "rule": "all_records"})
    );
    assert_eq!(
        d["period_policy"],
        json!({"epoch": "2026-01-05T00:00:00Z", "length_s": 604800, "min_length_s": 86400,
               "floor": 5, "suppression": "complementary"})
    );
    assert_eq!(
        d["spec"],
        json!("https://github.com/Mesh-LLM/capsules-plugin/blob/main/docs/SERVICE-HISTORY.md")
    );
    assert!(d["excludes"]
        .as_array()
        .unwrap()
        .contains(&json!("requester identity")));
    // The members, in order, each required, the counts in one unit.
    let members = d["members"].as_array().unwrap();
    let names: Vec<&str> = members
        .iter()
        .map(|m| m["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["history_card", "period_counts"]);
    assert!(members.iter().all(|m| m["required"] == json!(true)));
    assert_eq!(members[0]["derivation"], json!("history_card/1"));
    assert_eq!(
        members[1]["units"],
        json!([{"where": "periods[].cells[]", "unit": "exchanges_served"}])
    );
    // `reads` is the ordered union of the members', and reads no latency
    // and no requester-identity field.
    let mut union: Vec<&Value> = Vec::new();
    for read in members.iter().flat_map(|m| m["reads"].as_array().unwrap()) {
        if !union.contains(&read) {
            union.push(read);
        }
    }
    assert_eq!(
        d["reads"].as_array().unwrap().iter().collect::<Vec<_>>(),
        union
    );
    let reads = d["reads"].to_string();
    for field in [
        "latency",
        "requesting_party",
        "counterparty_ref",
        "initiator_ref",
    ] {
        assert!(!reads.contains(field), "{field}");
    }
}

#[test]
fn boundaries_are_the_mondays_from_the_epoch() {
    assert!(is_boundary("2026-01-05T00:00:00Z"));
    assert!(is_boundary(WEEK_1));
    assert!(is_boundary("2025-12-29T00:00:00Z"));
    assert!(!is_boundary("2026-01-12T00:01:00Z"));
    assert!(!is_boundary("2026-01-13T00:00:00Z"));
    assert!(!is_boundary("2026-01-12T00:00:00.5Z"));
    assert!(!is_boundary("not a time"));
}

/// A model per leaf, from a list.
fn models<'a>(list: &'a [Option<&'a str>]) -> impl Fn(u64) -> Option<String> + 'a {
    move |i| list.get(i as usize).copied().flatten().map(str::to_string)
}

fn cuts<'a>(list: &[(&'a str, u64)]) -> Vec<Cut<'a>> {
    list.iter()
        .map(|&(timestamp, leaves)| Cut { timestamp, leaves })
        .collect()
}

fn cell(model: Option<&str>, value: Result<u64, &str>) -> Value {
    let mut c = json!({
        "dimension": model.map(|m| json!({"model": m})),
        "label": "self_reported",
        "unit": "exchanges_served",
        "value": value.ok(),
    });
    if let Err(why) = value {
        c["suppressed"] = json!(why);
    }
    c
}

/// ISH §9.1's day two, by the week: a's 9 and b's 3 under a total of 12.
#[test]
fn a_model_a_published_total_gives_away_is_withheld_with_it() {
    let mut list = vec![Some("a"); 9];
    list.extend([Some("b"); 3]);
    let counts = period_counts(
        &cuts(&[("2026-01-06T09:00:00Z", 12), (WEEK_1, 12)]),
        &models(&list),
    )
    .unwrap();
    assert_eq!(
        counts["periods"][0]["cells"],
        json!([
            cell(Some("a"), Err("complementary")),
            cell(Some("b"), Err("below_floor")),
            cell(None, Ok(12)),
        ])
    );
}

#[test]
fn every_closed_period_is_counted_in_order_and_the_open_one_never() {
    // Week 0 (from the epoch): 6 a and 5 b. Week 1: 7 a, committed by the
    // checkpoint that closes it. Week 2: none.
    let mut list = vec![Some("a"); 6];
    list.extend([Some("b"); 5]);
    list.push(None); // not a served exchange
    list.extend([Some("a"); 7]);
    let counts = period_counts(
        &cuts(&[("2026-01-07T12:00:00Z", 12), (WEEK_2, 19), (WEEK_3, 19)]),
        &models(&list),
    )
    .unwrap();
    assert_eq!(counts["policy"], json!(POLICY_DIGEST));
    assert_eq!(
        counts["periods"],
        json!([
            {"from": "2026-01-05T00:00:00Z", "to": WEEK_1, "cells": [
                cell(Some("a"), Ok(6)), cell(Some("b"), Ok(5)), cell(None, Ok(11))]},
            {"from": WEEK_1, "to": WEEK_2, "cells": [cell(Some("a"), Ok(7)), cell(None, Ok(7))]},
            {"from": WEEK_2, "to": WEEK_3, "cells": [cell(None, Err("below_floor"))]},
        ])
    );
    // At the week-2 anchor, week 2 is open and not listed.
    let earlier = period_counts(
        &cuts(&[("2026-01-07T12:00:00Z", 12), (WEEK_2, 19)]),
        &models(&list),
    )
    .unwrap();
    assert_eq!(earlier["periods"].as_array().unwrap().len(), 2);
    // ... and the weeks both list are the same cells (ISH §6.1 item 4).
    assert_eq!(
        earlier["periods"].as_array().unwrap()[..],
        counts["periods"].as_array().unwrap()[..2]
    );
}

#[test]
fn a_checkpoint_time_that_goes_back_never_adds_to_a_closed_period() {
    let list = vec![Some("a"); 12];
    let at_week_1 = period_counts(
        &cuts(&[("2026-01-07T00:00:00Z", 6), (WEEK_1, 6)]),
        &models(&list),
    )
    .unwrap();
    let later = period_counts(
        &cuts(&[
            ("2026-01-07T00:00:00Z", 6),
            (WEEK_1, 6),
            ("2026-01-08T00:00:00Z", 12),
            (WEEK_2, 12),
        ]),
        &models(&list),
    )
    .unwrap();
    assert_eq!(at_week_1["periods"][0], later["periods"][0]);
    assert_eq!(later["periods"][1]["cells"][1], cell(None, Ok(6)));
}

#[test]
fn an_anchor_off_a_boundary_is_declined() {
    for anchor in ["2026-01-12T00:01:00Z", "2026-01-13T00:00:00Z", "garbage"] {
        assert_eq!(
            period_counts(&cuts(&[(anchor, 1)]), &models(&[])),
            Err(Reason::PolicyDeclined),
            "{anchor}"
        );
    }
}

/// A stream whose first checkpoint is at a boundary: that checkpoint closes
/// the period before it, and its records are in it.
#[test]
fn a_first_checkpoint_at_a_boundary_closes_the_period_before_it() {
    let counts = period_counts(&cuts(&[(WEEK_1, 3)]), &models(&[Some("a"); 3])).unwrap();
    assert_eq!(
        counts["periods"],
        json!([{"from": "2026-01-05T00:00:00Z", "to": WEEK_1, "cells": [
            cell(Some("a"), Err("below_floor")), cell(None, Err("below_floor"))]}])
    );
}

/// A second checkpoint at the same boundary (a push cut in the same
/// minute) commits into the period that boundary opens, never the one the
/// first closed.
#[test]
fn a_second_checkpoint_at_a_boundary_never_reopens_the_period_closed() {
    let list = vec![Some("a"); 12];
    let first = period_counts(
        &cuts(&[("2026-01-07T00:00:00Z", 2), (WEEK_1, 6)]),
        &models(&list),
    )
    .unwrap();
    let both = period_counts(
        &cuts(&[("2026-01-07T00:00:00Z", 2), (WEEK_1, 6), (WEEK_1, 12)]),
        &models(&list),
    )
    .unwrap();
    assert_eq!(first, both);
    assert_eq!(first["periods"][0]["cells"][1], cell(None, Ok(6)));
}

// ---------------------------------------------------------------------
// Through this node's answer and a requester's check
// ---------------------------------------------------------------------

/// 30 lines: 9 of model a and 3 of b in week 0, then 6 of a and 12 of b in
/// week 1; checkpoints inside week 0, at week 1's start, inside week 1, at
/// week 2's start and inside week 2.
fn ledger() -> Vec<Value> {
    let mut ledger = Vec::new();
    for (model, n) in [("a", 9), ("b", 3), ("a", 6), ("b", 12)] {
        for i in 0..n {
            ledger.push(served(
                "node-a",
                model,
                "confirmed",
                "10.000",
                json!({ "nonce": format!("{model}-{}-{i}", ledger.len()) }),
            ));
        }
    }
    ledger
}

fn checkpoints() -> Vec<CorpusCheckpoint> {
    checkpoints_cut_at(
        &ledger(),
        &key(),
        &[
            (6, "2026-01-07T10:00:00Z"),
            (12, WEEK_1),
            (20, "2026-01-14T08:00:00Z"),
            (30, WEEK_2),
        ],
    )
}

fn node() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    write_jsonl(&dir.path().join("capsules.jsonl"), &ledger());
    let lines: Vec<Value> = checkpoints().iter().map(CorpusCheckpoint::line).collect();
    write_jsonl(&dir.path().join("checkpoints.jsonl"), &lines);
    record_for_test(dir.path(), &key());
    dir
}

/// `request` as a proven node that no record names signs it: an unsigned
/// request gets no Service History (#532). The nonce is the request's own
/// digest, so the same request signs to the same bytes wherever it is read.
fn signed(request: &Value) -> Vec<u8> {
    let mut request = request.clone();
    if request.get("nonce").is_none() {
        let nonce = hex::encode(Sha256::digest(request.to_string().as_bytes()));
        request["nonce"] = json!(nonce[..32]);
    }
    crate::requester_auth::sign(
        crate::requester_auth::Channel::EvidenceRequest,
        &mut request,
        &crate::evidence_request_parity::asker_key("node-z"),
        chrono::DateTime::parse_from_rfc3339(NOW).unwrap().into(),
        RESPONDER_NODE,
    );
    serde_json::to_vec(&request).unwrap()
}

fn ask(dir: &Path, request: &Value) -> Outcome {
    ask_sharing(dir, request, true)
}

fn ask_sharing(dir: &Path, request: &Value, share_standard_history: bool) -> Outcome {
    let key = key();
    let announced = announced_keys();
    evidence_answer::answer(
        &signed(request),
        &Responder {
            ledger_dir: dir,
            signing_key: &key,
            now: NOW,
            history_segments: "counterparties",
            share_standard_history,
            share_exchange_corroboration: false,
            share_settlement_count: true,
            keys: Keys {
                announced: &announced,
                configured: None,
                own_key: None,
            },
            replay: &ReplayCache::default(),
            node_id: Some(RESPONDER_NODE),
            policy_digest: None,
        },
    )
}

fn history_request(pin: &str) -> Value {
    json!({"profile": "evidence-interop/1", "subject": {"full_history": null},
           "coverage": {"expected_pin": pin}, "derivation": DEFINITION_DIGEST})
}

fn answered(outcome: Outcome) -> Value {
    match outcome {
        Outcome::Answered { wire, .. } => wire,
        other => panic!("not answered: {other:?}"),
    }
}

fn artifact_of(wire: &Value) -> Map<String, Value> {
    use evidence_request::envelope::{parse_reply, Binding, Reply};
    let Ok(Reply::Envelope(env)) = parse_reply(&serde_json::to_vec(wire).unwrap(), Binding::Json)
    else {
        panic!("not an envelope: {wire}");
    };
    serde_json::from_slice(&env.artifact).unwrap()
}

fn verified(request: &Value, wire: &Value) -> Value {
    evidence_answer::verify_response(
        &signed(request),
        wire,
        &key().verifying_key(),
        &Default::default(),
    )
}

#[test]
fn a_history_at_a_boundary_is_answered_and_checks() {
    let dir = node();
    let anchor = checkpoints()[3].anchor();
    let request = history_request(&anchor);
    let wire = answered(ask(dir.path(), &request));
    let art = artifact_of(&wire);
    assert_eq!(art["anchor"], json!(anchor));
    assert_eq!(art["derivation"], json!(DEFINITION_DIGEST));
    assert_eq!(art["declared"], json!(["history_card", "period_counts"]));
    assert_eq!(
        art["coverage_declaration"]["live_set"],
        json!([{"checkpoint": anchor, "count": 30, "start": 0, "stream": "corpus-node-log"}])
    );
    // Week 0: 9 a and 3 b, the first two checkpoints. Week 1: 6 a and 12 b.
    assert_eq!(
        art["period_counts"]["periods"],
        json!([
            {"from": "2026-01-05T00:00:00Z", "to": WEEK_1, "cells": [
                cell(Some("a"), Err("complementary")),
                cell(Some("b"), Err("below_floor")),
                cell(None, Ok(12))]},
            {"from": WEEK_1, "to": WEEK_2, "cells": [
                cell(Some("a"), Ok(6)), cell(Some("b"), Ok(12)), cell(None, Ok(18))]},
        ])
    );
    // No verification material (ISH §8.1); the card's receipts ride beside.
    assert!(wire.get("verification").is_none() && wire.get("verification_content").is_none());
    assert_eq!(wire["witness_receipts"].as_array().unwrap().len(), 3);

    let v = verified(&request, &wire);
    assert_eq!(v["state"], json!("artifact"), "{v}");
    assert_eq!(v["checkpoints"], json!(4));
    let lines: Vec<&str> = v["lines"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| l.as_str().unwrap())
        .collect();
    assert!(lines.contains(
        &"2026-01-12T00:00:00Z to 2026-01-19T00:00:00Z: exchanges served, model b (as the provider states it): 12 (self_reported)"
    ));
    // The corpus's receipts are stubs: none counted, none read as a witness.
    assert!(lines.contains(&"witness receipts counted: 0 of 3"));
    assert!(lines
        .contains(&"3 receipts not counted: they are placeholders the witness never registered"));
    let text = lines.join("\n").to_lowercase();
    assert!(!text.contains("detectable"));
    for word in DENY_LIST {
        assert!(!text.contains(word), "{word}");
    }
}

/// `inference-service-history/1` is served under `evidence-interop/1` only
/// (ISH, Interop profile revision): asked under /1 it is answered under /1
/// and a requester's check of it passes; asked under `evidence-interop/0`,
/// or with no `profile` (which asks for /0, IP §3.3), it is
/// `policy_declined`, for both of this node's definitions.
#[test]
fn a_history_is_answered_under_v1_only() {
    let dir = node();
    let anchor = checkpoints()[3].anchor();
    let request = history_request(&anchor);
    let v1 = answered(ask(dir.path(), &request));
    assert_eq!(v1["profile"], json!("evidence-interop/1"));
    let v = verified(&request, &v1);
    assert_eq!(v["state"], json!("artifact"), "{v}");
    for derivation in [DEFINITION_DIGEST, DEFINITION_DIGEST_VERDICTS] {
        let mut v0 = history_request(&anchor);
        v0["derivation"] = json!(derivation);
        v0["profile"] = json!("evidence-interop/0");
        let mut bare = v0.clone();
        bare.as_object_mut().unwrap().remove("profile");
        for asked in [v0, bare] {
            assert!(
                matches!(
                    ask(dir.path(), &asked),
                    Outcome::Refused {
                        reason: Reason::PolicyDeclined,
                        ..
                    }
                ),
                "{asked}"
            );
        }
    }
}

/// The embedded card is byte for byte the direct `history_card/1` artifact
/// at the same anchor, and `history_card_digest` its SHA-256.
#[test]
fn the_embedded_card_is_the_direct_card() {
    let dir = node();
    let anchor = checkpoints()[3].anchor();
    let art = artifact_of(&answered(ask(dir.path(), &history_request(&anchor))));
    let card = artifact_of(&answered(ask(
        dir.path(),
        &json!({"subject": {"full_history": null}, "coverage": {"expected_pin": anchor},
                "derivation": "history_card/1"}),
    )));
    let direct = jcs::to_string(&Value::Object(card)).unwrap();
    assert_eq!(jcs::to_string(&art["history_card"]).unwrap(), direct);
    assert_eq!(
        art["history_card_digest"],
        json!(hex::encode(Sha256::digest(direct.as_bytes())))
    );
}

/// Every refusal ISH §8.4 gives a Standard History: the same token, signed,
/// for every requester.
#[test]
fn every_case_the_definition_refuses_is_policy_declined() {
    let dir = node();
    let cps = checkpoints();
    let mut range = history_request(&cps[3].anchor());
    range["subject"] = json!({"range": [0, 5]});
    let mut fresh = history_request(&cps[3].anchor());
    fresh["coverage"] = json!({"min_freshness": 1});
    for request in [
        history_request(&cps[2].anchor()), // inside week 1
        history_request(&cps[0].anchor()), // inside week 0
        range,
        fresh,
    ] {
        for asker in [None, Some("node-z")] {
            let mut request = request.clone();
            if let Some(asker) = asker {
                request["requester_id"] = json!(asker);
            }
            match ask(dir.path(), &request) {
                Outcome::Refused { reason, .. } => {
                    assert_eq!(reason, Reason::PolicyDeclined, "{request}")
                }
                other => panic!("{request}: {other:?}"),
            }
        }
    }
}

// ---------------------------------------------------------------------
// What a requester rejects, one rule at a time
// ---------------------------------------------------------------------

/// The answered artifact at week 2, and the card's checkpoint times.
fn checked_parts() -> (Map<String, Value>, Vec<(String, u64)>, String) {
    let dir = node();
    let anchor = checkpoints()[3].anchor();
    let art = artifact_of(&answered(ask(dir.path(), &history_request(&anchor))));
    let times = checkpoints()
        .iter()
        .map(|c| {
            (
                c.record.timestamp.clone(),
                cll::mmr::leaf_count(c.record.mmr_size).unwrap(),
            )
        })
        .collect();
    (art, times, anchor)
}

fn check(
    art: &Map<String, Value>,
    times: &[(String, u64)],
    anchor: &str,
) -> Result<Counts, String> {
    let chain: Vec<Cut<'_>> = times
        .iter()
        .map(|(timestamp, leaves)| Cut {
            timestamp,
            leaves: *leaves,
        })
        .collect();
    check_artifact(Definition::active(), art, &chain, anchor, "corpus-node-log")
}

#[test]
fn the_answered_artifact_checks() {
    let (art, times, anchor) = checked_parts();
    let counts = check(&art, &times, &anchor).unwrap();
    assert_eq!(counts.periods.len(), 2);
    assert_eq!(
        counts.periods[1].cells[1],
        Cell {
            model: Some("b".into()),
            value: Ok(12)
        }
    );
}

/// The periods of a History artifact.
fn periods(a: &mut Map<String, Value>) -> &mut Vec<Value> {
    a.get_mut("period_counts").unwrap()["periods"]
        .as_array_mut()
        .unwrap()
}

/// One change to a History artifact.
type Tamper = Box<dyn Fn(&mut Map<String, Value>)>;

#[test]
fn a_tampered_history_does_not_check() {
    let (art, times, anchor) = checked_parts();
    let cases: Vec<(&str, Tamper)> = vec![
        (
            "a closed period dropped",
            Box::new(|a| {
                periods(a).remove(0);
            }),
        ),
        (
            "the last closed period dropped",
            Box::new(|a| {
                periods(a).pop();
            }),
        ),
        ("no period listed", Box::new(|a| periods(a).clear())),
        (
            "a period twice",
            Box::new(|a| {
                let p = periods(a)[1].clone();
                periods(a).push(p);
            }),
        ),
        (
            "the open period counted",
            Box::new(|a| {
                periods(a).push(json!({"from": WEEK_2, "to": WEEK_3, "cells": [cell(None, Err("below_floor"))]}));
            }),
        ),
        (
            "a start in another time form",
            Box::new(|a| {
                periods(a)[0]["from"] = json!("2026-01-05T00:00:00+00:00");
            }),
        ),
        (
            "a cell below the floor published",
            Box::new(|a| {
                periods(a)[0]["cells"][1] = cell(Some("b"), Ok(3));
            }),
        ),
        (
            "the complementary cell published",
            Box::new(|a| {
                periods(a)[0]["cells"][0] = cell(Some("a"), Ok(9));
            }),
        ),
        (
            "a cell twice",
            Box::new(|a| {
                let c = periods(a)[1]["cells"][0].clone();
                periods(a)[1]["cells"].as_array_mut().unwrap().insert(0, c);
            }),
        ),
        (
            "two totals",
            Box::new(|a| {
                periods(a)[1]["cells"]
                    .as_array_mut()
                    .unwrap()
                    .push(cell(None, Err("below_floor")));
            }),
        ),
        (
            "models that do not add up",
            Box::new(|a| {
                periods(a)[1]["cells"][2] = cell(None, Ok(19));
            }),
        ),
        (
            "a sum past u64",
            Box::new(|a| {
                periods(a)[1]["cells"][0] = cell(Some("a"), Ok(u64::MAX));
            }),
        ),
        (
            "a count labelled peer_confirmed",
            Box::new(|a| {
                periods(a)[1]["cells"][2]["label"] = json!("peer_confirmed");
            }),
        ),
        (
            "served and requested counted together",
            Box::new(|a| {
                periods(a)[1]["cells"][2]["unit"] = json!("exchanges");
            }),
        ),
        (
            "another policy",
            Box::new(|a| {
                a.get_mut("period_counts").unwrap()["policy"] = json!("00".repeat(32));
            }),
        ),
        (
            "a wrong live-set count",
            Box::new(|a| {
                a.get_mut("coverage_declaration").unwrap()["live_set"][0]["count"] = json!(29);
            }),
        ),
        (
            "an interval that starts later",
            Box::new(|a| {
                a.get_mut("coverage_declaration").unwrap()["interval"]["from"] =
                    json!("00".repeat(32));
            }),
        ),
        (
            "the card for another subject",
            Box::new(|a| {
                a.get_mut("history_card").unwrap()["subject"] = json!({"checkpoints": null});
            }),
        ),
        (
            "a member the definition does not list",
            Box::new(|a| {
                a.insert("served_summary".into(), json!({}));
            }),
        ),
        (
            "a member dropped",
            Box::new(|a| {
                a.remove("period_counts");
            }),
        ),
    ];
    for (name, change) in cases {
        let mut tampered = art.clone();
        change(&mut tampered);
        // Keep the card digest true to the card, so the change itself is
        // what fails.
        let card = jcs::to_string(&tampered["history_card"]).unwrap();
        tampered.insert(
            "history_card_digest".into(),
            json!(hex::encode(Sha256::digest(card.as_bytes()))),
        );
        assert!(check(&tampered, &times, &anchor).is_err(), "{name}");
    }
}

#[test]
fn an_anchor_off_a_boundary_does_not_check() {
    let (art, mut times, anchor) = checked_parts();
    times.last_mut().unwrap().0 = "2026-01-19T00:01:00Z".into();
    let why = check(&art, &times, &anchor).unwrap_err();
    assert!(why.starts_with("period_anchor"), "{why}");
}

#[test]
fn a_card_digest_that_is_not_the_card_does_not_check() {
    let (mut art, times, anchor) = checked_parts();
    art.insert("history_card_digest".into(), json!("00".repeat(32)));
    assert!(check(&art, &times, &anchor).is_err());
}

/// An answer re-signed by the node over `request`, with `artifact` and
/// `verification`, as a requester would receive it.
fn resigned(
    request: &Value,
    artifact: &Map<String, Value>,
    verification: Vec<(String, Vec<u8>)>,
) -> Value {
    use evidence_request::envelope::{self, Anchor, Binding, EnvelopeParts};
    let bytes = signed(request);
    let req = evidence_request::request::parse_json(&bytes).unwrap();
    let profile = request["profile"]
        .as_str()
        .unwrap_or(evidence_request::envelope::PROFILE);
    let env = envelope::sign_with_profile(
        profile,
        &bytes,
        EnvelopeParts {
            subject: req.subject,
            derivation: req.derivation,
            anchor: Anchor {
                digest: artifact["anchor"].as_str().unwrap().to_string(),
                freshness: None,
            },
            artifact: jcs::to_string(&Value::Object(artifact.clone()))
                .unwrap()
                .into_bytes(),
            verification,
            issued_at: NOW.into(),
        },
        &key(),
    )
    .unwrap();
    serde_json::from_slice(&env.encode(Binding::Json)).unwrap()
}

#[test]
fn an_answer_with_material_or_without_a_pin_is_not_evidence() {
    let (art, _, anchor) = checked_parts();
    let request = history_request(&anchor);
    // The same artifact, re-signed with no change, checks.
    let same = verified(&request, &resigned(&request, &art, Vec::new()));
    assert_eq!(same["state"], json!("artifact"), "{same}");
    let material = vec![(
        "cll-checkpoint".to_string(),
        checkpoints()[3].statement.clone(),
    )];
    let v = verified(&request, &resigned(&request, &art, material));
    assert_eq!(v["state"], json!("not_evidence"), "{v}");
    let mut fresh = request.clone();
    fresh["coverage"] = json!({"min_freshness": 1});
    let v = verified(&fresh, &resigned(&fresh, &art, Vec::new()));
    assert_eq!(v["state"], json!("not_evidence"), "{v}");
}

/// Two models withheld and one published above the total: not the
/// complementary rule, the sum.
#[test]
fn a_published_model_above_the_total_does_not_check() {
    let (mut art, times, anchor) = checked_parts();
    periods(&mut art)[1]["cells"] = json!([
        cell(Some("a"), Err("below_floor")),
        cell(Some("b"), Err("below_floor")),
        cell(Some("c"), Ok(20)),
        cell(None, Ok(12)),
    ]);
    let why = check(&art, &times, &anchor).unwrap_err();
    assert!(why.contains("do not add up"), "{why}");
}

/// What the History page is given, for a node whose switch is `share`.
fn page_given(dir: &Path, share: bool) -> Value {
    let key = key();
    let announced = announced_keys();
    let replay = ReplayCache::default();
    let policy = crate::commitment::Policy::from_settings(|_| None);
    crate::history_page::serve(
        &Responder {
            ledger_dir: dir,
            signing_key: &key,
            now: NOW,
            history_segments: "counterparties",
            share_standard_history: share,
            share_exchange_corroboration: false,
            share_settlement_count: true,
            keys: Keys {
                announced: &announced,
                configured: None,
                own_key: None,
            },
            replay: &replay,
            node_id: Some(RESPONDER_NODE),
            policy_digest: None,
        },
        &policy,
    )
    .unwrap()
}

fn reply_of(page: &Value) -> Value {
    serde_json::from_str(page["reply"].as_str().unwrap()).unwrap()
}

/// The History page carries the card whatever `share_standard_history` says:
/// a stranger is given nothing else (#532).
#[test]
fn the_history_page_carries_the_card_under_either_switch() {
    let dir = node();
    for share in [false, true] {
        let page = page_given(dir.path(), share);
        assert_eq!(page["form"], "history_card/2");
        assert_eq!(page["outcome"], "answered");
        assert_eq!(reply_of(&page)["responder"], page["node_key_id"]);
    }
}

/// The Service History reply the History page's tests open
/// (`tests/fixtures/service_history_reply.json`), regenerated here: the node
/// is deterministic (fixed key, ledger and clock), so a drift in the wire
/// shape fails this test. `UPDATE_FIXTURES=1 cargo test` rewrites it.
#[test]
fn the_service_history_reply_fixture_is_what_the_node_serves() {
    let dir = node();
    let key = key();
    let anchor = checkpoints().last().unwrap().anchor();
    let served = answered(ask(dir.path(), &history_request(&anchor)));
    let text = format!("{}\n", serde_json::to_string(&served).unwrap());
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/service_history_reply.json");
    if std::env::var_os("UPDATE_FIXTURES").is_some() {
        std::fs::write(&path, &text).unwrap();
    }
    assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
    assert_eq!(
        served["responder"],
        hex::encode(key.verifying_key().as_bytes())
    );
}

// ---------------------------------------------------------------------
// service_history/2: the verdicts this node holds about itself
// ---------------------------------------------------------------------

fn verdict_id(i: usize) -> String {
    hex::encode(Sha256::digest(format!("verdict-{i}")))
}

/// A verdict delivered to this node (node-a): `n` of them judge node-a
/// contradicted, one per referee and pair.
fn received(i: usize, verdict: &str, model_hash: &str) -> Value {
    crate::evidence_request_parity::sealed(json!({
        "action_type": "inference",
        "model_attestation": {"compute_attestation": {"adjudication_received": {
            "verdict": verdict,
            "verdict_capsule_id": verdict_id(i),
            "referee_node_id": "referee",
            "halves": [format!("half-{i}-a"), format!("half-{i}-b")],
            "half_node_ids": ["node-a", "node-z"],
            "held_half_capsule_id": format!("half-{i}-a"),
            "held_as": "judged",
            "model_hash": model_hash,
            "received_at": "2026-01-14T07:00:00Z",
        }}},
    }))
}

/// The same 30 lines, with leaves 12 to 17 (week 1) the verdicts the node
/// holds: 5 contradicted of model h1 and 1 corroborated.
fn ledger_with_verdicts() -> Vec<Value> {
    let mut ledger = ledger();
    for i in 0..5 {
        ledger[12 + i] = received(i, "contradicted:node-a", "h1");
    }
    ledger[17] = received(5, "corroborated", "h1");
    ledger
}

fn node_with_verdicts() -> (tempfile::TempDir, Vec<CorpusCheckpoint>) {
    let dir = tempfile::tempdir().unwrap();
    let ledger = ledger_with_verdicts();
    write_jsonl(&dir.path().join("capsules.jsonl"), &ledger);
    let cps = checkpoints_cut_at(
        &ledger,
        &key(),
        &[
            (6, "2026-01-07T10:00:00Z"),
            (12, WEEK_1),
            (20, "2026-01-14T08:00:00Z"),
            (30, WEEK_2),
        ],
    );
    let lines: Vec<Value> = cps.iter().map(CorpusCheckpoint::line).collect();
    write_jsonl(&dir.path().join("checkpoints.jsonl"), &lines);
    record_for_test(dir.path(), &key());
    (dir, cps)
}

#[test]
fn the_second_definition_is_the_file_and_names_the_verdict_member() {
    assert_eq!(
        digest_of_document(DEFINITION_DOCUMENT_VERDICTS),
        DEFINITION_DIGEST_VERDICTS
    );
    assert_ne!(DEFINITION_DIGEST, DEFINITION_DIGEST_VERDICTS);
    let d: Value = serde_json::from_str(DEFINITION_DOCUMENT_VERDICTS).unwrap();
    assert_eq!(d["name"], json!("service_history/4"));
    assert_eq!(d["period_policy"], definition()["period_policy"]);
    assert!(Definition::active_verdicts().has_verdict_counts());
    assert!(!Definition::active().has_verdict_counts());
    assert_eq!(definition_digest_verdicts(), DEFINITION_DIGEST_VERDICTS);
}

#[test]
fn the_verdicts_the_node_holds_are_counted_by_period_and_check() {
    let (dir, cps) = node_with_verdicts();
    let anchor = cps[3].anchor();
    let request = json!({"profile": "evidence-interop/1", "subject": {"full_history": null},
                         "coverage": {"expected_pin": anchor}, "derivation": DEFINITION_DIGEST_VERDICTS});
    let wire = answered(ask(dir.path(), &request));
    let art = artifact_of(&wire);
    assert_eq!(art["derivation"], json!(DEFINITION_DIGEST_VERDICTS));
    assert_eq!(
        art["declared"],
        json!(["history_card", "period_counts", "verdict_counts"])
    );
    let v = &art["verdict_counts"];
    assert_eq!(v["check"], json!("referee_verdict"));
    assert_eq!(v["signed_by"], json!("checker"));
    // Week 0 holds no verdict; week 1 holds 5 contradicted and 1 corroborated.
    let cell_of = |period: usize, result: &str, hash: Option<&str>| -> Value {
        v["periods"][period]["cells"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| {
                c["dimension"]["result"] == json!(result)
                    && c["dimension"].get("model_hash").and_then(Value::as_str) == hash
            })
            .unwrap()
            .clone()
    };
    assert_eq!(
        cell_of(0, "contradicted", None)["suppressed"],
        json!("below_floor")
    );
    assert_eq!(cell_of(1, "contradicted", None)["value"], json!(5));
    assert_eq!(cell_of(1, "contradicted", Some("h1"))["value"], json!(5));
    // One corroborated verdict is under the floor: withheld, never a count of 1.
    assert_eq!(
        cell_of(1, "corroborated", None)["suppressed"],
        json!("below_floor")
    );
    assert_eq!(cell_of(1, "corroborated", None)["value"], Value::Null);
    // The served counts of /2 are /1's, over the leaves that are served.
    assert!(art["period_counts"]["periods"].is_array());

    let verified = verified(&request, &wire);
    assert_eq!(verified["state"], json!("artifact"), "{verified}");
    let lines: Vec<&str> = verified["lines"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| l.as_str().unwrap())
        .collect();
    assert!(lines.contains(
        &"2026-01-12T00:00:00Z to 2026-01-19T00:00:00Z: referee verdicts contradicted, all models: 5 (self_reported, held by this node, signed by the referee)"
    ), "{lines:?}");
    // /3 is still answered, with no verdict member.
    let one = answered(ask(dir.path(), &history_request(&cps[3].anchor())));
    assert_eq!(
        artifact_of(&one)["declared"],
        json!(["history_card", "period_counts"])
    );
}

#[test]
fn a_verdict_counts_once_per_referee_and_pair_and_never_when_the_referee_is_a_party() {
    use crate::verdict_counts::{counted_in_order, held_about_self};
    let first = received(0, "contradicted:node-a", "h1");
    let again = received(0, "contradicted:node-a", "h1");
    let mut same_pair_other_ruling = received(0, "corroborated", "h1");
    same_pair_other_ruling["x"] = json!(1);
    let held: Vec<_> = [&first, &again, &same_pair_other_ruling]
        .iter()
        .map(|r| held_about_self(r))
        .collect();
    assert!(held.iter().all(Option::is_some));
    let counted = counted_in_order(&held);
    assert_eq!(
        counted[0],
        Some(("h1".to_string(), "contradicted".to_string()))
    );
    assert_eq!(counted[1], None);
    assert_eq!(counted[2], None);
    // A contradiction naming the other node corroborates this one.
    let other = received(1, "contradicted:node-z", "h1");
    assert_eq!(held_about_self(&other).unwrap().result, "corroborated");
    // The referee being one of the two nodes counts nowhere.
    let mut party = received(2, "contradicted:node-a", "h1");
    party["model_attestation"]["compute_attestation"]["adjudication_received"]["referee_node_id"] =
        json!("node-z");
    assert_eq!(held_about_self(&party), None);
    // A verdict about a half this node does not hold counts nowhere, and a
    // served record is no verdict.
    let mut foreign = received(3, "contradicted:node-a", "h1");
    foreign["model_attestation"]["compute_attestation"]["adjudication_received"]
        ["held_half_capsule_id"] = json!("not-a-half");
    assert_eq!(held_about_self(&foreign), None);
    assert_eq!(held_about_self(&ledger()[0]), None);
    // No model hash sealed: the cell is "unknown", not dropped.
    let mut bare = received(4, "corroborated", "h1");
    bare["model_attestation"]["compute_attestation"]["adjudication_received"]
        .as_object_mut()
        .unwrap()
        .remove("model_hash");
    assert_eq!(held_about_self(&bare).unwrap().model_hash, "unknown");
}

// ---------------------------------------------------------------------
// verdict_held/1: whether the node holds a verdict, asked by its id
// ---------------------------------------------------------------------

#[test]
fn the_verdict_held_definition_is_the_file() {
    use crate::verdict_held::{DEFINITION_DIGEST, DEFINITION_DOCUMENT};
    assert_eq!(digest_of_document(DEFINITION_DOCUMENT), DEFINITION_DIGEST);
}

#[test]
fn a_held_verdict_is_answered_with_its_record_and_a_dropped_one_is_not_held() {
    use crate::verdict_held::{request_for, DEFINITION_DIGEST};
    let (dir, cps) = node_with_verdicts();
    let anchor = cps[3].anchor();
    // Held: verdict 0 sits in the record at leaf 12.
    let request = request_for(&verdict_id(0), &anchor);
    let wire = answered(ask(dir.path(), &request));
    let art = artifact_of(&wire);
    assert_eq!(art["derivation"], json!(DEFINITION_DIGEST));
    let entries = art["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["verdict"], json!(verdict_id(0)));
    // Ids, a digest and a proof only: never the ruling, the referee or a body.
    let mut keys: Vec<&String> = entries[0].as_object().unwrap().keys().collect();
    keys.sort();
    assert_eq!(keys, ["inclusion", "record", "verdict"]);
    let v = verified(&request, &wire);
    assert_eq!(v["state"], json!("artifact"), "{v}");
    assert_eq!(v["held"], json!(1));
    // The same bytes for every requester at one anchor.
    assert_eq!(wire, answered(ask(dir.path(), &request)));

    // Not held: a verdict this node never sealed is the signed
    // `no_such_subject`, which the asker sets beside the delivery it holds.
    let missing = request_for(&verdict_id(99), &anchor);
    let Outcome::Refused { .. } = ask(dir.path(), &missing) else {
        panic!("a verdict that is not held must be refused");
    };
    let refusal = match ask(dir.path(), &missing) {
        Outcome::Refused { wire, .. } => wire,
        other => panic!("{other:?}"),
    };
    assert_eq!(
        verified(&missing, &refusal)["reason"],
        json!("no_such_subject")
    );
}

#[test]
fn verdict_counts_and_the_ask_by_digest_follow_share_standard_history() {
    use crate::verdict_held::request_for;
    let (dir, cps) = node_with_verdicts();
    let anchor = cps[3].anchor();
    let counts = json!({"profile": "evidence-interop/1", "subject": {"full_history": null},
                        "coverage": {"expected_pin": anchor}, "derivation": DEFINITION_DIGEST_VERDICTS});
    for request in [counts, request_for(&verdict_id(0), &anchor)] {
        match ask_sharing(dir.path(), &request, false) {
            Outcome::Refused { .. } => {}
            other => panic!("a stranger must be refused when sharing is off: {other:?}"),
        }
    }
}

#[test]
fn only_a_verdict_judging_this_node_counts_not_one_its_requester_role_holds() {
    use crate::verdict_counts::held_about_self;
    // A requester that asked a referee about two other nodes' halves holds the
    // verdict without `held_as: judged`: it is about them, not about this node.
    let mut asked = received(0, "contradicted:node-a", "h1");
    asked["model_attestation"]["compute_attestation"]["adjudication_received"]
        .as_object_mut()
        .unwrap()
        .remove("held_as");
    assert_eq!(held_about_self(&asked), None);
    assert!(held_about_self(&received(0, "contradicted:node-a", "h1")).is_some());
}

#[test]
fn an_entry_repeated_does_not_count_as_two_records_held() {
    use crate::verdict_held::request_for;
    use evidence_request::envelope::{parse_reply, Binding, Reply};
    let (dir, cps) = node_with_verdicts();
    let request = request_for(&verdict_id(0), &cps[3].anchor());
    let wire = answered(ask(dir.path(), &request));
    // The one honest entry verifies; the same signed answer with the entry
    // listed twice does not, with the anchor checkpoint carried as before.
    assert_eq!(verified(&request, &wire)["held"], json!(1));
    let Ok(Reply::Envelope(env)) = parse_reply(&serde_json::to_vec(&wire).unwrap(), Binding::Json)
    else {
        panic!("not an envelope");
    };
    let mut art = artifact_of(&wire);
    let entry = art["entries"][0].clone();
    art.get_mut("entries")
        .unwrap()
        .as_array_mut()
        .unwrap()
        .push(entry);
    let material: Vec<(String, Vec<u8>)> = env
        .verification
        .iter()
        .zip(&env.verification_content)
        .map(|(entry, bytes)| (entry.kind.clone(), bytes.clone()))
        .collect();
    let doubled = resigned(&request, &art, material);
    let v = verified(&request, &doubled);
    assert_eq!(v["state"], json!("not_evidence"), "{v}");
    assert!(
        v["reason"]
            .as_str()
            .unwrap_or_default()
            .contains("repeats a record")
            || v.to_string().contains("repeats a record"),
        "{v}"
    );
}

// ---------------------------------------------------------------------
// Which key serves a Service History (ISH §6.1 item 9)
// ---------------------------------------------------------------------

/// What a request for `derivation` under `profile` gets from the node at
/// `dir`, whose key may or may not have a revision record.
fn refusal_for(dir: &Path, derivation: &str, profile: Option<&str>) -> Option<Reason> {
    let mut request = history_request(&checkpoints()[3].anchor());
    request["derivation"] = json!(derivation);
    match profile {
        Some(p) => request["profile"] = json!(p),
        None => {
            request.as_object_mut().unwrap().remove("profile");
        }
    }
    match ask(dir, &request) {
        Outcome::Refused { reason, .. } => Some(reason),
        Outcome::Answered { .. } => None,
        other => panic!("{other:?}"),
    }
}

/// A key with no revision record, which every key an earlier release minted
/// is, serves no Service History: all four definitions, `/0` included, are
/// `derivation_unsupported` under either profile, and the page holds the
/// card. A key with a record serves `/3` and `/4` and never the `/0` ones.
#[test]
fn only_a_key_recorded_for_revision_1_serves_and_never_the_legacy_definitions() {
    let with = node();
    let without = node();
    std::fs::remove_file(without.path().join(KEY_REVISION_FILE)).unwrap();
    let all = [
        DEFINITION_DIGEST,
        DEFINITION_DIGEST_VERDICTS,
        LEGACY_DIGEST_1,
        LEGACY_DIGEST_2,
    ];
    for derivation in all {
        for profile in [Some("evidence-interop/1"), Some("evidence-interop/0"), None] {
            assert_eq!(
                refusal_for(without.path(), derivation, profile),
                Some(Reason::DerivationUnsupported),
                "{derivation} {profile:?}"
            );
        }
    }
    for derivation in [LEGACY_DIGEST_1, LEGACY_DIGEST_2] {
        for profile in [Some("evidence-interop/1"), Some("evidence-interop/0"), None] {
            assert_eq!(
                refusal_for(with.path(), derivation, profile),
                Some(Reason::DerivationUnsupported),
                "{derivation} {profile:?}"
            );
        }
    }
    assert_eq!(
        refusal_for(with.path(), DEFINITION_DIGEST, Some("evidence-interop/1")),
        None
    );
    assert_eq!(page_given(without.path(), true)["form"], "history_card/2");
    assert_eq!(page_given(with.path(), true)["form"], "history_card/2");
}

/// The record is honoured only for the key it names and the revision `/1`:
/// another key's record (a `/0` key restored beside a `/1` key's record), a
/// record naming `/0`, and a malformed one all serve nothing.
#[test]
fn a_record_for_another_key_or_revision_serves_nothing() {
    let dir = node();
    let path = dir.path().join(KEY_REVISION_FILE);
    assert!(key_serves(dir.path(), &key()));
    let other = SigningKey::from_bytes(&[0x42; 32]);
    assert!(!key_serves(dir.path(), &other));
    for text in [
        json!({"key_id": crate::commitment::key_id(&key()), "profile": "inference-service-history/0"})
            .to_string(),
        json!({"key_id": crate::commitment::key_id(&other), "profile": "inference-service-history/1"})
            .to_string(),
        "not json".to_string(),
        String::new(),
    ] {
        std::fs::write(&path, &text).unwrap();
        assert!(!key_serves(dir.path(), &key()), "{text}");
        assert_eq!(
            refusal_for(dir.path(), DEFINITION_DIGEST, Some("evidence-interop/1")),
            Some(Reason::DerivationUnsupported),
            "{text}"
        );
    }
}

/// A node started for the first time mints its key and records it as `/3`
/// beside it (`<data dir>/keys/ish-revision`), lists `/5` and `/6` in its
/// commitment's answers, and keeps the same record when it starts again. A
/// node whose key is already on disk and has no record (an earlier
/// release's) is given none, so it lists neither.
#[test]
fn a_key_minted_here_is_recorded_once_and_an_older_key_never_is() {
    use crate::capsule_evidence::CapsuleState;
    let lists = |capsules: &CapsuleState| {
        crate::commitment::with_responder(capsules, NOW, Some(RESPONDER_NODE), |_, policy| {
            let derivations = policy.derivations();
            assert_eq!(
                derivations.contains(&DEFINITION_DIGEST_REV3),
                derivations.contains(&DEFINITION_DIGEST_VERDICTS_REV3)
            );
            // A key minted here serves `/3`, never `/1` beside it.
            assert!(!derivations.contains(&DEFINITION_DIGEST));
            assert!(!derivations.contains(&DEFINITION_DIGEST_VERDICTS));
            assert!(!derivations.contains(&LEGACY_DIGEST_1));
            assert!(!derivations.contains(&LEGACY_DIGEST_2));
            derivations.contains(&DEFINITION_DIGEST_REV3)
        })
    };
    let fresh = tempfile::tempdir().unwrap();
    let record = fresh.path().join("keys").join(KEY_REVISION_FILE);
    let written = {
        let capsules = CapsuleState::open(fresh.path(), "node-under-test").unwrap();
        let written = std::fs::read_to_string(&record).unwrap();
        let value: Value = serde_json::from_str(&written).unwrap();
        assert_eq!(
            value,
            json!({"key_id": crate::commitment::key_id(capsules.signing_key()),
                   "profile": "inference-service-history/3"})
        );
        assert!(key_serves(capsules.ledger_dir(), capsules.signing_key()));
        assert!(lists(&capsules));
        written
    };
    {
        let capsules = CapsuleState::open(fresh.path(), "node-under-test").unwrap();
        assert_eq!(std::fs::read_to_string(&record).unwrap(), written);
        assert!(lists(&capsules));
    }
    // The same key on disk with its record gone: never recorded again.
    std::fs::remove_file(&record).unwrap();
    let capsules = CapsuleState::open(fresh.path(), "node-under-test").unwrap();
    assert!(!record.exists());
    assert!(!key_serves(capsules.ledger_dir(), capsules.signing_key()));
    assert!(!lists(&capsules));
}

/// A requester checks a History under the revision its definition names
/// (ISH, Revisions): `/3` and `/4` only in an `evidence-interop/1` envelope
/// (ISH, Interop profile revision), however correctly signed an
/// `evidence-interop/0` one is, explicit or by an absent `profile`.
#[test]
fn a_revision_1_history_in_an_interop_0_envelope_is_not_evidence() {
    let (art, _, anchor) = checked_parts();
    let (vdir, cps) = node_with_verdicts();
    let mut verdicts = history_request(&cps[3].anchor());
    verdicts["derivation"] = json!(DEFINITION_DIGEST_VERDICTS);
    let verdict_art = artifact_of(&answered(ask(vdir.path(), &verdicts)));
    for (request, art) in [(history_request(&anchor), &art), (verdicts, &verdict_art)] {
        // Under /1, as served, it checks.
        let v = verified(&request, &resigned(&request, art, Vec::new()));
        assert_eq!(v["state"], json!("artifact"), "{v}");
        let mut v0 = request.clone();
        v0["profile"] = json!("evidence-interop/0");
        let mut bare = request.clone();
        bare.as_object_mut().unwrap().remove("profile");
        for asked in [v0, bare] {
            let v = verified(&asked, &resigned(&asked, art, Vec::new()));
            assert_eq!(v["state"], json!("not_evidence"), "{asked}: {v}");
        }
    }
}

/// A peer on an earlier release still serves `service_history/1` under
/// `inference-service-history/0`, and this node still checks it through the
/// requester's path, under `/0`'s rules: a total beside two models of 4
/// withheld under the floor is published there, and the same table under
/// `/3` fails `period_floor` (ISH §6.2 item 5, which `/0` does not have).
#[test]
fn a_legacy_history_from_an_older_peer_still_checks_under_its_own_rules() {
    let (art, _, anchor) = checked_parts();
    let mut legacy = art.clone();
    legacy["derivation"] = json!(LEGACY_DIGEST_1);
    let mut request = history_request(&anchor);
    request["derivation"] = json!(LEGACY_DIGEST_1);
    request.as_object_mut().unwrap().remove("profile");
    let v = verified(&request, &resigned(&request, &legacy, Vec::new()));
    assert_eq!(v["state"], json!("artifact"), "{v}");

    // Week 1 as 4 and 4 with the total of 8 published.
    let pinning = json!([
        cell(Some("a"), Err("below_floor")),
        cell(Some("b"), Err("below_floor")),
        cell(None, Ok(8)),
    ]);
    periods(&mut legacy)[1]["cells"] = pinning.clone();
    let v = verified(&request, &resigned(&request, &legacy, Vec::new()));
    assert_eq!(v["state"], json!("artifact"), "/0 publishes it: {v}");
    let mut current = art.clone();
    periods(&mut current)[1]["cells"] = pinning;
    let request = history_request(&anchor);
    let v = verified(&request, &resigned(&request, &current, Vec::new()));
    assert_eq!(v["state"], json!("not_evidence"), "/1 withholds it: {v}");

    // `service_history/2` too: the verdict member under `/0`.
    let (vdir, cps) = node_with_verdicts();
    let mut verdicts = history_request(&cps[3].anchor());
    verdicts["derivation"] = json!(DEFINITION_DIGEST_VERDICTS);
    let mut legacy_2 = artifact_of(&answered(ask(vdir.path(), &verdicts)));
    legacy_2["derivation"] = json!(LEGACY_DIGEST_2);
    verdicts["derivation"] = json!(LEGACY_DIGEST_2);
    verdicts["profile"] = json!("evidence-interop/0");
    let v = verified(&verdicts, &resigned(&verdicts, &legacy_2, Vec::new()));
    assert_eq!(v["state"], json!("artifact"), "{v}");
}

/// `/3`'s definitions are their own, under their own profile, and a key
/// serves one revision's pair, never the other's (ISH §6.1 item 10).
#[test]
fn the_revision_three_definitions_are_pinned_and_belong_to_their_revision() {
    assert_eq!(Definition::active_rev3().digest(), DEFINITION_DIGEST_REV3);
    assert_eq!(
        Definition::active_verdicts_rev3().digest(),
        DEFINITION_DIGEST_VERDICTS_REV3
    );
    assert!(Definition::active_rev3().is_revision_3());
    assert!(!Definition::active_rev3().has_verdict_counts());
    assert!(Definition::active_verdicts_rev3().has_verdict_counts());
    assert!(!Definition::active().is_revision_3());
    assert_eq!(Definition::active_rev3().revision(), Some(Revision::Three));
    assert_eq!(Definition::active().revision(), Some(Revision::One));
    assert_eq!(Definition::legacy_1().revision(), None);
    assert_eq!(
        definition_digests(Revision::Three),
        [
            DEFINITION_DIGEST_REV3,
            DEFINITION_DIGEST_VERDICTS_REV3,
            DEFINITION_DIGEST_AUDITS
        ]
    );
    // `/7` (`inference-service-history/4`) is served under a `/3` key beside
    // `/5` and `/6`, and is the one that counts receipt audits (ISH §5.4,
    // §6.1 item 10).
    assert_eq!(
        Definition::active_audits().digest(),
        DEFINITION_DIGEST_AUDITS
    );
    assert_eq!(
        Definition::active_audits().revision(),
        Some(Revision::Three)
    );
    assert!(Definition::active_audits().has_audit_counts());
    assert!(Definition::active_audits().has_verdict_counts());
    assert!(Definition::active_audits().is_revision_3());
    assert!(!Definition::active_verdicts_rev3().has_audit_counts());
    assert_eq!(
        digest_of_document(DEFINITION_DOCUMENT_AUDITS),
        DEFINITION_DIGEST_AUDITS
    );
    assert_eq!(
        definition_for(Some(&Derivation::Digest(DEFINITION_DIGEST_REV3.into())))
            .map(Definition::digest),
        Some(DEFINITION_DIGEST_REV3)
    );
}

/// A key's record names the revision it serves: a minted key `/3`, an older
/// one `/1`, a key another record names nothing.
#[test]
fn a_key_serves_the_revision_its_record_names() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(key_revision(dir.path(), &key()), None);
    record_for_test(dir.path(), &key());
    assert_eq!(key_revision(dir.path(), &key()), Some(Revision::One));
    record_minted_key(dir.path(), &key()).unwrap();
    assert_eq!(key_revision(dir.path(), &key()), Some(Revision::Three));
    let other = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
    assert_eq!(key_revision(dir.path(), &other), None);
}

// ---------------------------------------------------------------------
// inference-service-history/3 (ISH §5.2, §8.2, §8.4)
// ---------------------------------------------------------------------

/// A node whose key serves `/3`, and which kept `named` as its witness
/// configuration when it cut every checkpoint (`None`: it kept none).
fn node_rev3(named: Option<bool>) -> tempfile::TempDir {
    let dir = node();
    record_for_test_at(dir.path(), &key(), Revision::Three);
    if let Some(named) = named {
        crate::witness_named::record_start(dir.path(), 0, named).unwrap();
    }
    dir
}

fn rev3_request() -> Value {
    let mut request = history_request(&checkpoints()[3].anchor());
    request["derivation"] = json!(DEFINITION_DIGEST_REV3);
    request
}

fn lines_of(v: &Value) -> Vec<String> {
    v["lines"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| l.as_str().unwrap().to_string())
        .collect()
}

/// A `/3` History states `witness_named` as the node held it when it cut the
/// anchor's checkpoint, and a requester's check reads it back; a reply with
/// no receipt beside it reads "witness named, no receipt yet", or "no witness
/// named" where the node named none.
#[test]
fn a_revision_3_history_states_witness_named_and_checks() {
    for (named, line) in [
        (true, "witness receipts: witness named, no receipt yet"),
        (false, "witness receipts: no witness named"),
    ] {
        let dir = node_rev3(Some(named));
        let request = rev3_request();
        let mut wire = answered(ask(dir.path(), &request));
        let art = artifact_of(&wire);
        assert_eq!(art["derivation"], json!(DEFINITION_DIGEST_REV3));
        assert_eq!(art["witness_named"], json!(named));
        assert_eq!(art["declared"], json!(["history_card", "period_counts"]));
        // The reply's receipts are unsigned: with none beside it, the
        // History carries none.
        wire.as_object_mut().unwrap().remove("witness_receipts");
        let v = verified(&request, &wire);
        assert_eq!(v["state"], json!("artifact"), "{v}");
        assert!(lines_of(&v).contains(&line.to_string()), "{named}: {v}");
    }
}

/// `witness_named` is a signed member: a `/3` artifact without it, or with
/// a value that is not a boolean, does not check.
#[test]
fn witness_named_is_a_member_a_revision_3_artifact_cannot_lack() {
    let dir = node_rev3(Some(true));
    let anchor = checkpoints()[3].anchor();
    let art = artifact_of(&answered(ask(dir.path(), &rev3_request())));
    let times: Vec<(String, u64)> = checkpoints()
        .iter()
        .map(|c| {
            (
                c.record.timestamp.clone(),
                cll::mmr::leaf_count(c.record.mmr_size).unwrap(),
            )
        })
        .collect();
    let chain: Vec<Cut<'_>> = times
        .iter()
        .map(|(timestamp, leaves)| Cut {
            timestamp,
            leaves: *leaves,
        })
        .collect();
    let check = |a: &Map<String, Value>| {
        check_artifact(
            Definition::active_rev3(),
            a,
            &chain,
            &anchor,
            "corpus-node-log",
        )
    };
    assert_eq!(check(&art).unwrap().witness_named, Some(true));
    let mut lacking = art.clone();
    lacking.remove("witness_named");
    assert!(check(&lacking).is_err());
    let mut not_boolean = art.clone();
    not_boolean.insert("witness_named".into(), json!("yes"));
    assert!(check(&not_boolean).is_err());
    // A `/1` definition has no such member.
    assert!(check_artifact(
        Definition::active(),
        &art,
        &chain,
        &anchor,
        "corpus-node-log"
    )
    .is_err());
}

/// A node that holds no `witness_named` value for the anchor's checkpoint
/// (one cut before it kept the value) refuses `policy_declined`, and never
/// guesses it from its configuration now (ISH §8.4).
#[test]
fn a_node_with_no_value_for_the_anchor_declines_a_revision_3_history() {
    let none = node_rev3(None);
    assert_eq!(
        refusal_for(
            none.path(),
            DEFINITION_DIGEST_REV3,
            Some("evidence-interop/1")
        ),
        Some(Reason::PolicyDeclined)
    );
    // A start recorded after the anchor's checkpoint holds nothing for it.
    let late = node_rev3(None);
    crate::witness_named::record_start(late.path(), u64::MAX - 1, true).unwrap();
    assert_eq!(
        refusal_for(
            late.path(),
            DEFINITION_DIGEST_REV3,
            Some("evidence-interop/1")
        ),
        Some(Reason::PolicyDeclined)
    );
    let held = node_rev3(Some(false));
    assert_eq!(
        refusal_for(
            held.path(),
            DEFINITION_DIGEST_REV3,
            Some("evidence-interop/1")
        ),
        None
    );
}

/// A key serves one revision (ISH §6.1 item 10): a `/1` key refuses the
/// `/3` definitions, a `/3` key the `/1` ones, and an unrecorded key all.
#[test]
fn a_key_serves_only_the_definitions_of_its_own_revision() {
    let one = node_rev3(Some(true));
    record_for_test(one.path(), &key());
    let three = node_rev3(Some(true));
    for (dir, serves, refuses) in [
        (one.path(), DEFINITION_DIGEST, DEFINITION_DIGEST_REV3),
        (
            one.path(),
            DEFINITION_DIGEST_VERDICTS,
            DEFINITION_DIGEST_VERDICTS_REV3,
        ),
        (three.path(), DEFINITION_DIGEST_REV3, DEFINITION_DIGEST),
        (
            three.path(),
            DEFINITION_DIGEST_VERDICTS_REV3,
            DEFINITION_DIGEST_VERDICTS,
        ),
    ] {
        assert_eq!(
            refusal_for(dir, serves, Some("evidence-interop/1")),
            None,
            "{serves}"
        );
        assert_eq!(
            refusal_for(dir, refuses, Some("evidence-interop/1")),
            Some(Reason::DerivationUnsupported),
            "{refuses}"
        );
    }
    // Asked under `evidence-interop/0`, `/3` is `policy_declined` as `/1` is.
    assert_eq!(
        refusal_for(
            three.path(),
            DEFINITION_DIGEST_REV3,
            Some("evidence-interop/0")
        ),
        Some(Reason::PolicyDeclined)
    );
}

/// Receipts beside a `/3` History are unsigned: one that does not verify,
/// covers no checkpoint of the card, or repeats a counted one is shown, not
/// counted, and fails nothing. Under `/1` the same receipts fail the answer.
#[test]
fn receipts_beside_a_revision_3_history_that_do_not_count_fail_nothing() {
    let dir = node_rev3(Some(true));
    let request = rev3_request();
    let wire = answered(ask(dir.path(), &request));
    let receipts = wire["witness_receipts"].as_array().unwrap().clone();
    assert_eq!(receipts.len(), 3);

    // Covers no checkpoint of the card.
    let mut unrelated = receipts.clone();
    unrelated[0]["checkpoint"] = json!("e".repeat(64));
    // Not a stub, not for its checkpoint, and not verifiable.
    let mut unverified = receipts.clone();
    unverified[1]["witness"]["is_stub"] = json!(false);
    unverified[1]["witness"]["receipt_b64"] = json!("AAAA");
    let mut repeated = receipts.clone();
    repeated.push(receipts[2].clone());
    for (carried, line) in [
        (
            unrelated,
            "1 receipt not counted: it covers no checkpoint of this History",
        ),
        (
            unverified,
            "1 receipt not counted: it does not verify under its witness's key",
        ),
    ] {
        let mut wire = wire.clone();
        wire["witness_receipts"] = json!(carried);
        let v = verified(&request, &wire);
        assert_eq!(v["state"], json!("artifact"), "{v}");
        assert!(lines_of(&v).contains(&line.to_string()), "{v}");
        assert!(lines_of(&v).contains(&"witness receipts counted: 0 of 3".to_string()));
    }
    // Every receipt covering none of the card's checkpoints: no receipt yet,
    // and the receipts shown, not counted.
    let mut none = receipts.clone();
    for r in &mut none {
        r["checkpoint"] = json!("e".repeat(64));
    }
    let mut wire_none = wire.clone();
    wire_none["witness_receipts"] = json!(none);
    let lines = lines_of(&verified(&request, &wire_none));
    assert!(lines.contains(&"witness receipts: witness named, no receipt yet".to_string()));
    assert!(lines
        .contains(&"3 receipts not counted: they cover no checkpoint of this History".to_string()));
    assert!(!lines
        .iter()
        .any(|l| l.starts_with("witness receipts counted")));
    // A repeat is taken once and shown nowhere: the total leaves it out.
    let mut wire_repeated = wire.clone();
    wire_repeated["witness_receipts"] = json!(repeated);
    let v = verified(&request, &wire_repeated);
    assert_eq!(v["state"], json!("artifact"));
    assert!(!lines_of(&v).iter().any(|l| l.contains("repeat")), "{v}");

    // A receipt member that is not a list, or holds over 10,000 items: under
    // `/3` it counts nowhere and the History stands; under `/1` the answer
    // fails.
    let one = node();
    let request_1 = history_request(&checkpoints()[3].anchor());
    let wire_1 = answered(ask(one.path(), &request_1));
    for bad in [json!("receipts"), json!(vec![receipts[0].clone(); 10_001])] {
        let mut wire_3 = wire.clone();
        wire_3["witness_receipts"] = bad.clone();
        let v = verified(&request, &wire_3);
        assert_eq!(v["state"], json!("artifact"), "{v}");
        assert!(
            lines_of(&v).contains(&"witness receipts: witness named, no receipt yet".to_string())
        );
        let mut wire_1 = wire_1.clone();
        wire_1["witness_receipts"] = bad;
        assert_ne!(verified(&request_1, &wire_1)["state"], json!("artifact"));
    }

    // The same unrelated receipt fails a `/1` History's answer.
    let mut wire_1 = wire_1;
    wire_1["witness_receipts"][0]["checkpoint"] = json!("e".repeat(64));
    assert_ne!(verified(&request_1, &wire_1)["state"], json!("artifact"));
}

/// The not-counted line agrees in number with the receipts it counts.
#[test]
fn the_not_counted_line_agrees_in_number() {
    assert_eq!(
        not_counted(1, "it covers none", "they cover none"),
        "1 receipt not counted: it covers none"
    );
    assert_eq!(
        not_counted(3, "it covers none", "they cover none"),
        "3 receipts not counted: they cover none"
    );
}

/// Real receipts beside a `/3` History: one verified receipt counts once per
/// checkpoint and witness key however often it is carried, a second witness
/// key on the same checkpoint counts again, a receipt that does not verify
/// under its witness's key is shown, not counted, and nothing fails.
#[test]
fn real_receipts_beside_a_revision_3_history_count_once_per_checkpoint_and_key() {
    use crate::evidence_answer::tests::{mint_receipt, WITNESS};
    const OTHER: &str = "https://other-witness.example";
    const THIRD: &str = "https://third-witness.example";
    let (k1, k2, wrong) = (
        SigningKey::from_bytes(&[21; 32]),
        SigningKey::from_bytes(&[22; 32]),
        SigningKey::from_bytes(&[23; 32]),
    );
    let dir = node_rev3(Some(true));
    let lines: Vec<Value> = checkpoints()
        .iter()
        .map(|c| {
            let entry: [u8; 32] = Sha256::digest(hex::decode(c.record.digest()).unwrap()).into();
            let w = |url: &str, key: &SigningKey| {
                json!({"ts_url": url, "entry_hash": hex::encode(entry),
                       "receipt_b64": mint_receipt(&entry, key),
                       "leaf_index": 0, "tree_size": 1})
            };
            let mut line = c.line();
            // The first witness's receipt twice, a second witness's once, and
            // a third whose receipt was signed under another key than the one
            // configured for it.
            line["witnesses"] = json!([
                w(WITNESS, &k1),
                w(WITNESS, &k1),
                w(OTHER, &k2),
                w(THIRD, &wrong)
            ]);
            line
        })
        .collect();
    write_jsonl(&dir.path().join("checkpoints.jsonl"), &lines);
    let request = rev3_request();
    let wire = answered(ask(dir.path(), &request));
    let carried = wire["witness_receipts"].as_array().unwrap();
    let on: std::collections::BTreeSet<_> = carried
        .iter()
        .map(|r| r["checkpoint"].as_str().unwrap())
        .collect();
    let n = on.len();
    assert!(n > 0 && carried.len() == 4 * n, "{}", carried.len());
    let keys = [(WITNESS, &k1), (OTHER, &k2), (THIRD, &k1)]
        .iter()
        .map(|(url, k)| (url.to_string(), hex::encode(k.verifying_key().to_bytes())))
        .collect();
    let v =
        evidence_answer::verify_response(&signed(&request), &wire, &key().verifying_key(), &keys);
    assert_eq!(v["state"], json!("artifact"), "{v}");
    let lines = lines_of(&v);
    // Two keys per checkpoint count; the repeats are left out of the total.
    assert!(
        lines.contains(&format!("witness receipts counted: {} of {}", 2 * n, 3 * n)),
        "{lines:?}"
    );
    assert!(
        lines.contains(&not_counted(
            n,
            "it does not verify under its witness's key",
            "they do not verify under their witnesses' keys"
        )),
        "{lines:?}"
    );
    assert!(!lines.iter().any(|l| l.contains("repeat")), "{lines:?}");
}

// ---------------------------------------------------------------------
// Admission reads a peer's published verdict counts (#289 acceptance 4)
// ---------------------------------------------------------------------

/// A node whose week 1 holds 5 corroborated verdicts, the floor.
fn node_with_corroborated(n: usize) -> (tempfile::TempDir, Vec<CorpusCheckpoint>) {
    let dir = tempfile::tempdir().unwrap();
    let mut ledger = ledger();
    for i in 0..n {
        ledger[12 + i] = received(i, "corroborated", "h1");
    }
    write_jsonl(&dir.path().join("capsules.jsonl"), &ledger);
    let cps = checkpoints_cut_at(
        &ledger,
        &key(),
        &[
            (6, "2026-01-07T10:00:00Z"),
            (12, WEEK_1),
            (20, "2026-01-14T08:00:00Z"),
            (30, WEEK_2),
        ],
    );
    let lines: Vec<Value> = cps.iter().map(CorpusCheckpoint::line).collect();
    write_jsonl(&dir.path().join("checkpoints.jsonl"), &lines);
    record_for_test(dir.path(), &key());
    (dir, cps)
}

fn key_hex() -> String {
    hex::encode(key().verifying_key().to_bytes())
}

/// What admission reads from the node's answer to its verdicts request.
fn read_peer_verdicts(dir: &Path, anchor: &str) -> Option<crate::admission::base::PeerVerdicts> {
    let request =
        crate::admission::base::verdicts_request(anchor, super::definition_digest_verdicts());
    let wire = answered(ask(dir, &request));
    crate::admission::base::read_verdicts(&signed(&request), &wire, &key_hex(), &Default::default())
}

#[test]
fn admission_reads_a_peers_published_corroborated_counts() {
    let (dir, cps) = node_with_corroborated(5);
    let read = read_peer_verdicts(dir.path(), &cps[3].anchor()).expect("the History verifies");
    let periods = &read.corroborated;
    // Week 0 holds none (below the floor); week 1 holds 5, which the floor
    // lets through; week 2 starts after the anchor's last period.
    assert_eq!(periods[0].total, None);
    assert_eq!(periods[0].suppressed, "below_floor");
    assert_eq!(periods[1].total, Some(5));
    assert_eq!(periods[1].suppressed, "");
    // The other class is read apart: week 1's published corroborated total
    // is "another class published" for the contradicted row, whose own cell
    // there is under the floor.
    assert!(read.contradicted[1].other_published);
    assert_eq!(read.contradicted[1].cell.total, None);
    assert_eq!(read.contradicted[1].cell.suppressed, "below_floor");
}

#[test]
fn admission_reads_verdict_counts_from_a_peer_whose_key_serves_the_third_revision() {
    // A `/3` key refuses `/4` and serves `/6`: the same counts, one ask later.
    let (dir, cps) = node_with_corroborated(5);
    record_for_test_at(dir.path(), &key(), Revision::Three);
    crate::witness_named::record_start(dir.path(), 0, false).unwrap();
    let anchor = cps[3].anchor();
    let refused =
        crate::admission::base::verdicts_request(&anchor, super::definition_digest_verdicts());
    assert!(matches!(
        ask(dir.path(), &refused),
        Outcome::Refused {
            reason: Reason::DerivationUnsupported,
            ..
        }
    ));
    let request =
        crate::admission::base::verdicts_request(&anchor, super::definition_digest_verdicts_rev3());
    let wire = answered(ask(dir.path(), &request));
    let read = crate::admission::base::read_verdicts(
        &signed(&request),
        &wire,
        &key_hex(),
        &Default::default(),
    )
    .expect("/6 verifies under a /3 key");
    assert_eq!(read.corroborated[1].total, Some(5));
}

#[test]
fn counts_below_the_floor_stay_suppressed_in_what_admission_reads() {
    // 4 corroborated verdicts is under the floor of 5: no count is read.
    let (dir, cps) = node_with_corroborated(4);
    let read = read_peer_verdicts(dir.path(), &cps[3].anchor()).expect("the History verifies");
    let periods = &read.corroborated;
    assert!(periods.iter().all(|p| p.total.is_none()), "{periods:?}");
    assert_eq!(periods[1].suppressed, "below_floor");
    assert!(read.contradicted.iter().all(|p| !p.other_published));
    // Adverse verdicts are a different class: 5 contradicted add nothing to
    // the corroborated reading, and are published in their own cell.
    let (dir, cps) = node_with_verdicts();
    let read = read_peer_verdicts(dir.path(), &cps[3].anchor()).unwrap();
    assert!(
        read.corroborated.iter().all(|p| p.total.is_none()),
        "{read:?}"
    );
    assert_eq!(read.contradicted[1].cell.total, Some(5));
}

#[test]
fn a_history_without_verdict_counts_or_a_refusal_reads_as_none() {
    let (dir, cps) = node_with_corroborated(5);
    // `service_history/3` carries no verdict member.
    let request = history_request(&cps[3].anchor());
    let wire = answered(ask(dir.path(), &request));
    assert!(crate::admission::base::read_verdicts(
        &signed(&request),
        &wire,
        &key_hex(),
        &Default::default()
    )
    .is_none());
    // A refusal, and a key that is not the responder's, read nothing.
    let refusal = json!({"reason": "policy_declined"});
    assert!(crate::admission::base::read_verdicts(
        &signed(&request),
        &refusal,
        &key_hex(),
        &Default::default()
    )
    .is_none());
    let request = crate::admission::base::verdicts_request(
        &cps[3].anchor(),
        super::definition_digest_verdicts(),
    );
    let wire = answered(ask(dir.path(), &request));
    let other = hex::encode(SigningKey::from_bytes(&[9; 32]).verifying_key().to_bytes());
    assert!(crate::admission::base::read_verdicts(
        &signed(&request),
        &wire,
        &other,
        &Default::default()
    )
    .is_none());
}

#[test]
fn a_card_names_the_boundary_anchor_the_verdicts_ask_is_pinned_to() {
    let (dir, cps) = node_with_corroborated(5);
    let request = json!({"subject": {"full_history": null},
                         "coverage": {"expected_pin": cps[3].anchor()},
                         "derivation": "history_card/2"});
    let wire = answered(ask(dir.path(), &request));
    let crate::admission::base::CardOutcome::Read(card) = crate::admission::base::read_card(
        &signed(&request),
        &wire,
        Some(&key_hex()),
        &Default::default(),
    ) else {
        panic!("the card reads");
    };
    // The newest listed checkpoint on a week boundary: the 3rd cut (WEEK_1)
    // or the last (WEEK_2), whichever the card lists last.
    assert_eq!(
        card.boundary_anchor.as_deref(),
        Some(cps[3].anchor().as_str())
    );
    assert!(card.verdicts.is_none());
}

// ---------------------------------------------------------------------
// service_history/7: receipt audits this node holds about itself (#613)
// ---------------------------------------------------------------------

/// One receipt audit delivered to node-a by `requester` and held: attempt
/// `attempt` of `exchange`, with `status`.
fn audit_received(i: usize, requester: &str, exchange: &str, attempt: &str, status: &str) -> Value {
    crate::evidence_request_parity::sealed(json!({
        "action_type": "inference",
        "model_attestation": {"compute_attestation": {"receipt_audit_received": {
            "audit_capsule_id": hex::encode(Sha256::digest(format!("audit-{i}"))),
            "status": status,
            "requesting_node_id": requester,
            "exchange_capsule_id": exchange,
            "attempt_id": attempt,
            "held_exchange_capsule_id": format!("served-{exchange}"),
            "received_at": "2026-01-14T07:00:00Z",
        }}},
    }))
}

/// A node whose week 1 holds the given audit records (leaves 12 and on), and
/// whose key serves `/3`, so it serves `/7` too.
fn node_with_audits(audits: Vec<Value>) -> (tempfile::TempDir, Vec<CorpusCheckpoint>) {
    node_with_audits_after(Vec::new(), audits)
}

/// [`node_with_audits`] with `early` audits sealed in week 0.
fn node_with_audits_after(
    early: Vec<Value>,
    audits: Vec<Value>,
) -> (tempfile::TempDir, Vec<CorpusCheckpoint>) {
    node_with_audits_naming("node-z", early, audits)
}

/// [`node_with_audits_after`] whose only named counterparty is `party`.
fn node_with_audits_naming(
    party: &str,
    early: Vec<Value>,
    audits: Vec<Value>,
) -> (tempfile::TempDir, Vec<CorpusCheckpoint>) {
    let dir = tempfile::tempdir().unwrap();
    let mut ledger = ledger();
    for (i, audit) in early.into_iter().enumerate() {
        ledger[2 + i] = audit;
    }
    // The asker (node-z) must be a counterparty some record names, or the
    // node answers it nothing; one verdict in week 0 names it.
    // `/7` goes only to a counterparty: a served record names node-z as one.
    ledger[11] = served(
        party,
        "a",
        "confirmed",
        "10.000",
        json!({"nonce": "z-nonce"}),
    );
    for (i, audit) in audits.into_iter().enumerate() {
        ledger[12 + i] = audit;
    }
    write_jsonl(&dir.path().join("capsules.jsonl"), &ledger);
    let cps = checkpoints_cut_at(
        &ledger,
        &key(),
        &[
            (6, "2026-01-07T10:00:00Z"),
            (12, WEEK_1),
            (20, "2026-01-14T08:00:00Z"),
            (30, WEEK_2),
        ],
    );
    let lines: Vec<Value> = cps.iter().map(CorpusCheckpoint::line).collect();
    write_jsonl(&dir.path().join("checkpoints.jsonl"), &lines);
    record_for_test(dir.path(), &key());
    record_for_test_at(dir.path(), &key(), Revision::Three);
    crate::witness_named::record_start(dir.path(), 0, false).unwrap();
    (dir, cps)
}

fn audits_request(cps: &[CorpusCheckpoint]) -> Value {
    json!({"profile": "evidence-interop/1", "subject": {"full_history": null},
           "coverage": {"expected_pin": cps[3].anchor()}, "derivation": DEFINITION_DIGEST_AUDITS})
}

/// The cell of `result` in period `period` of `/7`'s `receipt_audit_counts`.
fn audit_cell(art: &Map<String, Value>, period: usize, result: &str) -> Value {
    art["receipt_audit_counts"]["periods"][period]["cells"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["dimension"]["result"] == json!(result))
        .unwrap()
        .clone()
}

#[test]
fn receipt_audits_are_counted_once_per_attempt_beside_the_verdicts() {
    // Five distinct attempts passed; a repeat of attempt a0 that contradicts
    // it (failed) and a repeat that agrees are counted nowhere; one `failed`
    // is under the floor.
    let mut audits: Vec<Value> = (0..5)
        .map(|i| audit_received(i, "node-z", &format!("ex{i}"), &format!("a{i}"), "passed"))
        .collect();
    audits.push(audit_received(5, "node-z", "ex0", "a0", "failed"));
    audits.push(audit_received(6, "node-z", "ex0", "a0", "passed"));
    audits.push(audit_received(7, "node-z", "ex9", "a9", "failed"));
    let (dir, cps) = node_with_audits(audits);
    let request = audits_request(&cps);
    let wire = answered(ask(dir.path(), &request));
    let art = artifact_of(&wire);
    assert_eq!(art["derivation"], json!(DEFINITION_DIGEST_AUDITS));
    assert_eq!(
        art["declared"],
        json!([
            "history_card",
            "period_counts",
            "receipt_audit_counts",
            "verdict_counts"
        ])
    );
    let m = &art["receipt_audit_counts"];
    assert_eq!(m["check"], json!("receipt_audit"));
    assert_eq!(m["signed_by"], json!("requesting_node"));
    assert_eq!(audit_cell(&art, 1, "passed")["value"], json!(5));
    assert_eq!(audit_cell(&art, 1, "failed")["value"], Value::Null);
    assert_eq!(
        audit_cell(&art, 1, "failed")["suppressed"],
        json!("below_floor")
    );
    // Week 0 holds none: both withheld, never a count of 0.
    assert_eq!(
        audit_cell(&art, 0, "passed")["suppressed"],
        json!("below_floor")
    );
    // Audits are never a verdict: the referee cells hold nothing for them.
    assert_eq!(
        art["verdict_counts"]["periods"][1]["cells"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|c| c["value"].as_u64().is_some())
            .count(),
        0
    );
    let v = verified(&request, &wire);
    assert_eq!(v["state"], json!("artifact"), "{v}");
    assert!(lines_of(&v).contains(
        &"2026-01-12T00:00:00Z to 2026-01-19T00:00:00Z: receipt audits passed: 5 (self_reported, held by this node, run by the requesting node, a party to the exchange)".to_string()
    ), "{v}");
}

#[test]
fn four_audits_are_under_the_floor_and_the_same_attempt_id_on_two_exchanges_counts_twice() {
    // Four attempts: withheld.
    let four: Vec<Value> = (0..4)
        .map(|i| audit_received(i, "node-z", &format!("ex{i}"), &format!("a{i}"), "passed"))
        .collect();
    let (dir, cps) = node_with_audits(four);
    let art = artifact_of(&answered(ask(dir.path(), &audits_request(&cps))));
    assert_eq!(
        audit_cell(&art, 1, "passed")["suppressed"],
        json!("below_floor")
    );
    // The same attempt id on five exchanges is five attempts, and two
    // requesters' identical (exchange, attempt) are two attempts.
    let mut same_id: Vec<Value> = (0..5)
        .map(|i| audit_received(i, "node-z", &format!("ex{i}"), "a0", "passed"))
        .collect();
    same_id.truncate(3);
    same_id.push(audit_received(3, "other", "ex0", "a0", "passed"));
    same_id.push(audit_received(4, "other", "ex1", "a0", "passed"));
    let (dir, cps) = node_with_audits(same_id);
    let art = artifact_of(&answered(ask(dir.path(), &audits_request(&cps))));
    assert_eq!(audit_cell(&art, 1, "passed")["value"], json!(5));
}

#[test]
fn one_attempt_on_one_served_exchange_counts_once_however_the_requester_reseals_its_half() {
    // Five audits of one attempt, each citing a different requester record of
    // the exchange but the same served record here: one attempt, under the
    // floor. Five distinct served exchanges are five attempts.
    let same_served: Vec<Value> = (0..5)
        .map(|i| {
            let mut a = audit_received(i, "node-z", &format!("variant{i}"), "a0", "passed");
            a["model_attestation"]["compute_attestation"]["receipt_audit_received"]
                ["held_exchange_capsule_id"] = json!("served-one");
            crate::evidence_request_parity::sealed(a)
        })
        .collect();
    let (dir, cps) = node_with_audits(same_served);
    let art = artifact_of(&answered(ask(dir.path(), &audits_request(&cps))));
    assert_eq!(
        audit_cell(&art, 1, "passed")["suppressed"],
        json!("below_floor"),
        "{art:?}"
    );
}

#[test]
fn receipt_audit_counts_go_only_to_a_counterparty_never_to_an_identified_asker() {
    let audits = |n: usize| -> Vec<Value> {
        (0..n)
            .map(|i| audit_received(i, "node-z", &format!("ex{i}"), &format!("a{i}"), "passed"))
            .collect()
    };
    // No record names the asker (node-z) here: it is a proven node, not a
    // counterparty, and gets no `/7`.
    let others: Vec<Value> = (0..5)
        .map(|i| audit_received(i, "node-q", &format!("ex{i}"), &format!("a{i}"), "passed"))
        .collect();
    let (dir, cps) = node_with_audits_naming("node-a", Vec::new(), others);
    let outcome = ask(dir.path(), &audits_request(&cps));
    assert!(matches!(outcome, Outcome::Refused { .. }), "{outcome:?}");
    // Named as a counterparty, the same asker is answered.
    let (dir, cps) = node_with_audits(audits(5));
    answered(ask(dir.path(), &audits_request(&cps)));
}

#[test]
fn an_attempt_counted_in_an_earlier_period_is_not_counted_again_in_a_later_one() {
    // a0 failed in week 0; its later `passed` in week 1 counts nowhere, so
    // week 1's five rows are four attempts: under the floor.
    let early = vec![audit_received(50, "node-z", "ex0", "a0", "failed")];
    let audits: Vec<Value> = (0..5)
        .map(|i| audit_received(i, "node-z", &format!("ex{i}"), &format!("a{i}"), "passed"))
        .collect();
    let (dir, cps) = node_with_audits_after(early, audits);
    let art = artifact_of(&answered(ask(dir.path(), &audits_request(&cps))));
    assert_eq!(
        audit_cell(&art, 1, "passed")["suppressed"],
        json!("below_floor"),
        "{art:?}"
    );
}

#[test]
fn a_result_after_an_unverified_audit_counts_and_an_unverified_never_does() {
    let mut audits: Vec<Value> = (0..4)
        .map(|i| audit_received(i, "node-z", &format!("ex{i}"), &format!("a{i}"), "passed"))
        .collect();
    // An `unverified` record of attempt a4 is held by nobody (never delivered),
    // but should one be sealed it counts for no one; its result then does.
    audits.push(audit_received(4, "node-z", "ex4", "a4", "unverified"));
    audits.push(audit_received(5, "node-z", "ex4", "a4", "passed"));
    let (dir, cps) = node_with_audits(audits);
    let art = artifact_of(&answered(ask(dir.path(), &audits_request(&cps))));
    assert_eq!(audit_cell(&art, 1, "passed")["value"], json!(5));
}

#[test]
fn a_definition_without_audits_keeps_its_answer_and_a_node_on_one_still_serves_six() {
    let (dir, cps) = node_with_audits(
        (0..5)
            .map(|i| audit_received(i, "node-z", &format!("ex{i}"), &format!("a{i}"), "passed"))
            .collect(),
    );
    let mut six = audits_request(&cps);
    six["derivation"] = json!(DEFINITION_DIGEST_VERDICTS_REV3);
    let art = artifact_of(&answered(ask(dir.path(), &six)));
    assert_eq!(
        art["declared"],
        json!(["history_card", "period_counts", "verdict_counts"])
    );
    assert!(art.get("receipt_audit_counts").is_none());
}

// ---------------------------------------------------------------------
// receipt_audit_held/1 (#613): whether the node holds a receipt audit
// ---------------------------------------------------------------------

#[test]
fn the_receipt_audit_held_definition_is_the_file_and_differs_from_verdict_held() {
    use crate::verdict_held::{
        AUDIT_DEFINITION_DIGEST, AUDIT_DEFINITION_DOCUMENT, DEFINITION_DIGEST,
    };
    assert_eq!(
        digest_of_document(AUDIT_DEFINITION_DOCUMENT),
        AUDIT_DEFINITION_DIGEST
    );
    assert_ne!(AUDIT_DEFINITION_DIGEST, DEFINITION_DIGEST);
}

fn audit_id(i: usize) -> String {
    hex::encode(Sha256::digest(format!("audit-{i}")))
}

fn audit_held_request(id: &str, pin: &str) -> Value {
    json!({"subject": {"correlation": id}, "coverage": {"expected_pin": pin},
           "derivation": crate::verdict_held::AUDIT_DEFINITION_DIGEST})
}

#[test]
fn a_held_audit_is_answered_and_it_is_never_a_held_verdict() {
    use crate::verdict_held::{request_for, AUDIT_DEFINITION_DIGEST};
    let (dir, cps) = node_with_audits(
        (0..5)
            .map(|i| audit_received(i, "node-z", &format!("ex{i}"), &format!("a{i}"), "passed"))
            .collect(),
    );
    let anchor = cps[3].anchor();
    let request = audit_held_request(&audit_id(0), &anchor);
    let wire = answered(ask(dir.path(), &request));
    let art = artifact_of(&wire);
    assert_eq!(art["derivation"], json!(AUDIT_DEFINITION_DIGEST));
    let entries = art["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["audit"], json!(audit_id(0)));
    // Ids, a digest and a proof only: never the result, the requester or the exchange.
    let mut keys: Vec<&String> = entries[0].as_object().unwrap().keys().collect();
    keys.sort();
    assert_eq!(keys, ["audit", "inclusion", "record"]);
    let v = verified(&request, &wire);
    assert_eq!(v["state"], json!("artifact"), "{v}");
    assert_eq!(v["held"], json!(1));
    // Not held: an audit this node never sealed is the signed `no_such_subject`.
    let missing = audit_held_request(&audit_id(99), &anchor);
    let Outcome::Refused { wire: refusal, .. } = ask(dir.path(), &missing) else {
        panic!("an audit that is not held must be refused");
    };
    assert_eq!(
        verified(&missing, &refusal)["reason"],
        json!("no_such_subject")
    );
    // `verdict_held/1` is referee-only: the same id is not a verdict held, and
    // a verdict id is not an audit held.
    let as_verdict = request_for(&audit_id(0), &anchor);
    assert!(matches!(
        ask(dir.path(), &as_verdict),
        Outcome::Refused { .. }
    ));
    let (vdir, vcps) = node_with_verdicts();
    let verdict_as_audit = audit_held_request(&verdict_id(0), &vcps[3].anchor());
    assert!(matches!(
        ask(vdir.path(), &verdict_as_audit),
        Outcome::Refused { .. }
    ));
}

// ---------------------------------------------------------------------
// Lab setup (#289): verdicts for a provider's served exchanges, from a test referee
// ---------------------------------------------------------------------

/// The lab's referee: a node id and a key a test announces to both nodes.
const LAB_REFEREE: &str = "lab-referee";

fn lab_referee_key() -> SigningKey {
    SigningKey::from_bytes(&[0x77; 32])
}

/// Run by the lab script while the nodes are up, not by `cargo test`:
/// `LAB_CHAIN` is the provider's chain lines, `LAB_PROVIDER` its node id and
/// `LAB_OUT` where the referee's key and five signed `corroborated` verdicts
/// go, each judging one of the provider's own served records against a twin
/// that is neither it nor the referee.
#[test]
#[ignore = "run by the lab script with LAB_CHAIN, LAB_PROVIDER and LAB_OUT set"]
fn lab_write_referee_verdicts() {
    let chain = std::fs::read_to_string(std::env::var("LAB_CHAIN").unwrap()).unwrap();
    let provider = std::env::var("LAB_PROVIDER").unwrap();
    let out = std::path::PathBuf::from(std::env::var("LAB_OUT").unwrap());
    let served: Vec<String> = chain
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .filter(|r| crate::referee::half::served_by(r) == Some(provider.as_str()))
        .filter_map(|r| r["capsule_id"].as_str().map(str::to_string))
        .collect();
    assert!(
        served.len() >= 5,
        "the provider served {} exchanges",
        served.len()
    );
    let key = lab_referee_key();
    std::fs::write(
        out.join("referee-key.txt"),
        hex::encode(key.verifying_key().to_bytes()),
    )
    .unwrap();
    for (i, half) in served.iter().take(5).enumerate() {
        let mut block = Map::new();
        block.insert("verdict".into(), json!("corroborated"));
        block.insert("referee_node_id".into(), json!(LAB_REFEREE));
        block.insert("half_a_capsule_id".into(), json!(half));
        block.insert(
            "half_b_capsule_id".into(),
            json!(hex::encode(Sha256::digest(format!("lab-twin-{i}")))),
        );
        block.insert("half_a_node_id".into(), json!(provider));
        block.insert("half_b_node_id".into(), json!("lab-twin"));
        block.insert("model_hash".into(), json!("lab-model"));
        let verdict = crate::producer::capsule::seal_verdict_record(block, half, &key).unwrap();
        std::fs::write(out.join(format!("verdict-{i}.json")), verdict.to_string()).unwrap();
    }
}
