//! The responder side of the evidence interoperability profile's conformance
//! vectors, answered by this node's own entry ([`evidence_answer::answer`]),
//! as evidencebook's `responder` bin answers them with the crate. It writes
//! the `responder.json` that evidencebook's
//! `test/interop/python-profile/verify_responder.py` checks with the
//! profile's reference verifier, into `$CAPSULES_INTEROP_DIR` when that is
//! set. Its requests are signed: this node gives record bodies only to a
//! requester that proves who it is.

use std::collections::BTreeMap;

use ed25519_dalek::SigningKey;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::evidence_answer::{self, Outcome, Responder};
use crate::evidence_request_parity::{checkpoints_cut_at, sealed, write_jsonl};

/// The vectors' responder test key, public by design.
const RESPONDER_LABEL: &str =
    "draft-mih-agent-evidence-request-00 conformance vectors: primary responder key";
const NODE: &str = "node-r";
const ALICE: &str = "alice";
const NOW: &str = "2026-10-12T00:00:50Z";
const JSON_TYPE: &str = "application/json";
const CBOR_TYPE: &str = "application/cbor";

fn seeded(label: &str) -> SigningKey {
    SigningKey::from_bytes(&Sha256::digest(label.as_bytes()).into())
}

fn det_cbor(v: &Value) -> ciborium::Value {
    use ciborium::Value as Cbor;
    match v {
        Value::Null => Cbor::Null,
        Value::Bool(b) => Cbor::Bool(*b),
        Value::Number(n) => Cbor::Integer(n.as_u64().expect("an unsigned integer").into()),
        Value::String(s) => Cbor::Text(s.clone()),
        Value::Array(items) => Cbor::Array(items.iter().map(det_cbor).collect()),
        Value::Object(members) => {
            let mut keys: Vec<&String> = members.keys().collect();
            keys.sort_by_key(|k| (k.len(), k.as_bytes().to_vec()));
            Cbor::Map(
                keys.into_iter()
                    .map(|k| (Cbor::Text(k.clone()), det_cbor(&members[k])))
                    .collect(),
            )
        }
    }
}

#[derive(Clone)]
struct Message {
    octets: Vec<u8>,
    media_type: &'static str,
}

impl Message {
    fn carry(&self) -> Value {
        match self.media_type {
            JSON_TYPE => json!({"media_type": self.media_type,
                                "octets_text": String::from_utf8(self.octets.clone()).unwrap()}),
            _ => json!({"media_type": self.media_type, "octets_hex": hex::encode(&self.octets)}),
        }
    }
}

/// Alice's signed request for `subject`.
fn request(subject: Value, pin: &str, nonce: &str, profile: &str, media: &'static str) -> Message {
    let mut request = json!({"subject": subject, "coverage": {"expected_pin": pin},
                             "nonce": nonce, "profile": profile});
    crate::requester_auth::sign(
        crate::requester_auth::Channel::EvidenceRequest,
        &mut request,
        &seeded(ALICE),
        chrono::DateTime::parse_from_rfc3339(NOW).unwrap().into(),
        NODE,
    );
    let octets = if media == JSON_TYPE {
        evidence_request::jcs::to_string(&request)
            .unwrap()
            .into_bytes()
    } else {
        let mut out = Vec::new();
        ciborium::into_writer(&det_cbor(&request), &mut out).unwrap();
        out
    };
    Message {
        octets,
        media_type: media,
    }
}

/// The node's reply to `message`, in its binding, and the artifact of an
/// envelope.
fn answer(dir: &std::path::Path, message: &Message) -> (Message, Option<Vec<u8>>) {
    let key = seeded(RESPONDER_LABEL);
    let announced = BTreeMap::from([(
        ALICE.to_string(),
        hex::encode(seeded(ALICE).verifying_key().to_bytes()),
    )]);
    let outcome = evidence_answer::answer(
        &message.octets,
        &Responder {
            ledger_dir: dir,
            signing_key: &key,
            now: NOW,
            history_segments: "counterparties",
            share_standard_history: true,
            share_exchange_corroboration: false,
            share_settlement_count: true,
            keys: crate::requester_auth::Keys {
                announced: &announced,
                configured: None,
                own_key: None,
            },
            replay: &crate::requester_auth::ReplayCache::default(),
            node_id: Some(NODE),
            policy_digest: None,
        },
    );
    if let Outcome::Refused { reason, .. } = &outcome {
        eprintln!("refused: {reason}");
    }
    let wire = outcome.wire_bytes().expect("a reply on the wire");
    let octets =
        crate::request_binding::reply_octets(&message.octets, wire).expect("the reply's binding");
    let binding = if message.media_type == JSON_TYPE {
        evidence_request::envelope::Binding::Json
    } else {
        evidence_request::envelope::Binding::Cbor
    };
    let artifact = match evidence_request::envelope::parse_reply(&octets, binding).expect("a reply")
    {
        evidence_request::envelope::Reply::Envelope(e) => Some(e.artifact),
        evidence_request::envelope::Reply::Refusal(_) => None,
    };
    let reply = Message {
        octets,
        media_type: message.media_type,
    };
    (reply, artifact)
}

/// One exchange this node served `alice`, citing `cites` when given.
fn observation(i: usize, cites: Option<&str>) -> Value {
    let mut body = json!({
        "action_type": "inference",
        "effect": {"status": "confirmed"},
        "model_attestation": {"compute_attestation": {"x-mesh-poc-v1": {
            "role": "served",
            "latency_ms": format!("{i}.000"),
            "serving_provenance": {"model_canonical_ref": "model-x", "quantization": "q4_k_m",
                                   "requesting_party": ALICE},
        }}},
    });
    if let Some(digest) = cites {
        body["references"] = json!([{"type": "capsule", "digest_alg": "SHA-256",
                                     "digest": digest, "citation_purpose": "counterparty_half"}]);
    }
    sealed(body)
}

fn run(profile: &str) -> Value {
    let key = seeded(RESPONDER_LABEL);
    let mut ledger: Vec<Value> = (0..3).map(|i| observation(i, None)).collect();
    let third = ledger[2]["capsule_id"].as_str().unwrap().to_string();
    let second = ledger[1]["capsule_id"].as_str().unwrap().to_string();
    // The later records cite the third, so its exchange is a record set.
    ledger.extend((3..7).map(|i| observation(i, Some(&third))));
    let cps = checkpoints_cut_at(
        &ledger,
        &key,
        &[(3, "2026-10-12T00:00:00Z"), (7, "2026-10-12T00:00:05Z")],
    );
    let (earlier, pin) = (cps[0].anchor(), cps[1].anchor());
    let dir = tempfile::tempdir().unwrap();
    write_jsonl(
        &dir.path().join(crate::evidence_log::CAPSULES_FILE),
        &ledger,
    );
    write_jsonl(
        &dir.path().join("checkpoints.jsonl"),
        &cps.iter().map(|c| c.line()).collect::<Vec<_>>(),
    );
    let subject = json!({"record": third});
    let mut exchanges = Map::new();
    let exchange = |requests: &[&Message], replies: &[&Message]| {
        json!({"requests": requests.iter().map(|m| m.carry()).collect::<Vec<_>>(),
               "replies": replies.iter().map(|m| m.carry()).collect::<Vec<_>>()})
    };
    const C: &str = "2026-10-12T00:00:10Z/c";
    const D: &str = "2026-10-12T00:00:20Z/d";

    let req_c = request(subject.clone(), &pin, C, profile, JSON_TYPE);
    let req_d = request(subject.clone(), &pin, D, profile, CBOR_TYPE);
    let (reply_c, artifact_c) = answer(dir.path(), &req_c);
    let (reply_d, artifact_d) = answer(dir.path(), &req_d);
    let artifact_c = artifact_c.expect("request C was refused");
    let artifact_d = artifact_d.expect("request D was refused");
    exchanges.insert("valid-exchange".into(), exchange(&[&req_c], &[&reply_c]));
    exchanges.insert(
        "invariance-two-nonces-two-transports".into(),
        exchange(&[&req_c, &req_d], &[&reply_c, &reply_d]),
    );

    let mut record_sets = Map::new();
    for (name, nonce, media) in [
        ("exchange-alice-json-nonce-c", C, JSON_TYPE),
        ("exchange-bob-cbor-nonce-d", D, CBOR_TYPE),
    ] {
        let m = request(json!({"exchange": third}), &pin, nonce, profile, media);
        let artifact = answer(dir.path(), &m)
            .1
            .expect("an exchange request was refused");
        record_sets.insert(name.into(), json!(hex::encode(artifact)));
    }

    let missing = hex::encode(Sha256::digest(b"never recorded"));
    for (name, m) in [
        (
            "missing-evidence-no-such-subject",
            request(json!({"record": missing}), &pin, C, profile, JSON_TYPE),
        ),
        (
            "unsupported-version-refused",
            request(
                subject.clone(),
                &pin,
                "2026-10-12T00:00:40Z/v9",
                "evidence-interop/9",
                JSON_TYPE,
            ),
        ),
    ] {
        let (reply, artifact) = answer(dir.path(), &m);
        assert!(artifact.is_none(), "{name} was answered");
        exchanges.insert(name.into(), exchange(&[&m], &[&reply]));
    }

    let others = json!({
        "another-record": request(json!({"record": second}), &pin, C, profile, JSON_TYPE).carry(),
        "another-pin": request(subject.clone(), &earlier, C, profile, JSON_TYPE).carry(),
    });

    // The same request C to a node whose limit declines it.
    let key_hex = hex::encode(key.verifying_key().to_bytes());
    let declining = Responder {
        ledger_dir: dir.path(),
        signing_key: &key,
        now: NOW,
        history_segments: "counterparties",
        share_standard_history: true,
        share_exchange_corroboration: false,
        share_settlement_count: true,
        keys: crate::requester_auth::Keys {
            announced: &BTreeMap::new(),
            configured: None,
            own_key: None,
        },
        replay: &crate::requester_auth::ReplayCache::default(),
        node_id: Some(NODE),
        policy_digest: None,
    };
    let busy = evidence_answer::decline_busy(&req_c.octets, &declining);
    let busy = Message {
        octets: busy.wire_bytes().expect("a refusal"),
        media_type: JSON_TYPE,
    };
    if profile == "evidence-interop/1" {
        exchanges.insert("capacity-exceeded".into(), exchange(&[&req_c], &[&busy]));
        // Policy: record bodies are shared with nobody.
        let off = evidence_answer::answer(
            &req_c.octets,
            &Responder {
                history_segments: "off",
                ..declining
            },
        );
        let off = Message {
            octets: off.wire_bytes().expect("a refusal"),
            media_type: JSON_TYPE,
        };
        exchanges.insert("declined".into(), exchange(&[&req_c], &[&off]));
    } else {
        exchanges.insert("declined".into(), exchange(&[&req_c], &[&busy]));
    }

    // Request C again, as requester, with no reply inside its window.
    let (sent, absence) = recorded_absence(&req_c);
    let mut entry = exchange(&[&sent], &[]);
    entry["absence_record"] = absence.carry();
    exchanges.insert("missing-evidence-recorded-absence".into(), entry);

    let log_keys: Vec<Value> = cps
        .iter()
        .map(|c| json!({"iss": c.record.log_id, "kid": c.record.key_id, "sub": c.record.log_id}))
        .collect();
    let mut out = json!({
        "responder_key": key_hex,
        "log_keys": log_keys,
        "exchanges": exchanges,
        "invariance_artifacts_hex": {
            "alice-json-nonce-c": hex::encode(artifact_c),
            "bob-cbor-nonce-d": hex::encode(artifact_d),
        },
        "invariance_record_set_artifacts_hex": record_sets,
        "other_requests": others,
    });
    if profile != "evidence-interop/0" {
        out["profile"] = json!(profile);
    }
    out
}

/// The request this node's ask book sent for `asked`, and the absence it
/// recorded when the window closed with no reply.
fn recorded_absence(asked: &Message) -> (Message, Message) {
    let dir = tempfile::tempdir().unwrap();
    let capsules =
        crate::capsule_evidence::CapsuleState::open(dir.path(), "requester").expect("open state");
    // The request C sent, signature and deadline included.
    let request: Value = serde_json::from_slice(&asked.octets).unwrap();
    let sent = crate::ask_book::record_request(&capsules, &request, "example-responder", None, NOW)
        .expect("the request is recorded");
    let octets = evidence_request::jcs::to_string(&request)
        .unwrap()
        .into_bytes();
    assert_eq!(octets, asked.octets);
    let later = "2026-10-12T01:00:00Z";
    let absent =
        crate::ask_book::record_absence(&capsules, &sent.record_id, &sent.window_closes, later)
            .expect("the absence is recorded");
    let (_, block) = crate::ask_book::entries(capsules.ledger_dir())
        .into_iter()
        .find(|(id, _)| *id == absent.record_id)
        .expect("the absence is on the ledger");
    let statement = block.get("statement").expect("an absence states itself");
    (
        Message {
            octets,
            media_type: JSON_TYPE,
        },
        Message {
            octets: evidence_request::jcs::to_string(statement)
                .unwrap()
                .into_bytes(),
            media_type: JSON_TYPE,
        },
    )
}

#[test]
fn the_interop_profile_requests_are_answered() {
    let out = std::env::var_os("CAPSULES_INTEROP_DIR").map(std::path::PathBuf::from);
    for (profile, file) in [
        ("evidence-interop/0", "responder-v0.json"),
        ("evidence-interop/1", "responder-v1.json"),
    ] {
        let produced = run(profile);
        let sets = &produced["invariance_record_set_artifacts_hex"];
        assert_eq!(
            sets["exchange-alice-json-nonce-c"],
            sets["exchange-bob-cbor-nonce-d"]
        );
        if let Some(dir) = &out {
            std::fs::write(dir.join(file), produced.to_string()).unwrap();
        }
    }
}
