// SPDX-License-Identifier: BSD-3-Clause

//! Reading an `evidence-interop/3` answer to a plain `record` ask
//! (capsules-plugin#771) or a history card ask (#802). Nothing here writes one: this node answers `/0` and
//! `/1`. The envelope and the profile's `anchor_inclusion` are
//! `evidence-request`'s own checks; what it leaves to the requester is done
//! here: the asked coverage and the producer's signature.

use cll::mmr::leaf_count;
use ed25519_dalek::VerifyingKey;
use evidence_request_v3::cll_material::{
    check_anchor_inclusion, check_history_card_2_with_keys, KeyDecision, LogKeyPolicy, Status,
    TrustedKey, KIND_CHECKPOINT, KIND_INCLUSION,
};
use evidence_request_v3::envelope::{self, AnchorFreshness, Binding, Reply};
use evidence_request_v3::refusal;
use evidence_request_v3::request::derivation_from_text;
use serde_json::{json, Map, Value};

use evidence_request::registry::{Reason, DERIVATION_HISTORY_CARD, DERIVATION_HISTORY_CARD_2};
use evidence_request::time::parse_utc;

use super::{
    check_names, check_receipts, hex_member, inclusion_leaf, own_octets, sha256_hex, stated,
    CheckError, ReceiptCheck, Receipted, Stated, MAX_ITEMS, PRODUCER_ENVELOPE, WITNESS_RECEIPTS,
};

/// The identifier a `/3` ask names.
pub(crate) const PROFILE_V3: &str = envelope::PROFILE;

/// Whether `request` asks for a history card, `history_card/1` or `/2`, over
/// a subject a card is served for: `full_history` or `checkpoints`.
pub(crate) fn asks_card(request: &Value) -> bool {
    let subject = &request["subject"];
    (subject.get("full_history").is_some() || subject.get("checkpoints").is_some())
        && request["derivation"]
            .as_str()
            .is_some_and(|d| d == DERIVATION_HISTORY_CARD || d == DERIVATION_HISTORY_CARD_2)
}

/// `time` without its fraction of a second, its zone kept.
fn whole_seconds(time: &str) -> String {
    match time.split_once('.') {
        Some((seconds, rest)) => {
            let zone = rest.trim_start_matches(|c: char| c.is_ascii_digit());
            format!("{seconds}{zone}")
        }
        None => time.to_string(),
    }
}

/// Whether the anchor's stated `freshness`, when it is a time, is the time
/// the anchor checkpoint itself states (`issued_at`), to the second, as the
/// profile writes a time. No proof of the answer ties the two for a card, so
/// the requester does.
pub(super) fn states_time(freshness: Option<&AnchorFreshness>, issued_at: &str) -> bool {
    match freshness {
        Some(AnchorFreshness::Time(at)) => parse_utc(at)
            .zip(parse_utc(&whole_seconds(issued_at)))
            .is_some_and(|(said, signed)| said == signed),
        _ => true,
    }
}

/// Why `request` is not sent: it names `/3` and asks for something this
/// version reads no `/3` answer to. It reads one to a plain `record` ask and
/// to a history card ask.
pub(crate) fn unsent(request: &Value) -> Option<String> {
    let plain_record =
        request["subject"].get("record").is_some() && request.get("derivation").is_none();
    (request["profile"] == PROFILE_V3 && !plain_record && !asks_card(request)).then(|| {
        format!(
            "this version asks under {PROFILE_V3} for a plain record or a history card only: ask for this under evidence-interop/1"
        )
    })
}

/// A `/3` history card answer whose envelope verified, for the checkpoint
/// list it carries to be checked (`super::check_card_v3`).
pub(crate) struct CardEnvelope {
    pub artifact: Vec<u8>,
    pub artifact_digest: String,
    pub anchor: String,
    pub freshness: Option<AnchorFreshness>,
}

/// The envelope of `response` to the `/3` history card ask whose octets as
/// sent are `sent`, under the responder's `key`.
pub(crate) fn card_envelope(
    sent: &[u8],
    response: &Value,
    key: &VerifyingKey,
) -> Result<CardEnvelope, String> {
    let request: Value = serde_json::from_slice(sent).map_err(|e| e.to_string())?;
    if !asks_card(&request) {
        return Err("only a record or a history card is read under evidence-interop/3".into());
    }
    let env = verified(sent, &request, response, key)?;
    // A derivation's artifact is its own material (/3 §6.1).
    if !env.verification.is_empty() {
        return Err("a history card carries no verification material".into());
    }
    Ok(CardEnvelope {
        artifact: env.artifact,
        artifact_digest: env.artifact_digest,
        anchor: env.anchor.digest,
        freshness: env.anchor.freshness,
    })
}

/// A `/3` `history_card/2` artifact's checkpoint list, under the card's own
/// checks as `evidence-request` makes them for this form of checkpoint.
/// Returns the anchor and the list.
pub(super) fn card_2_chain(
    anchor: &str,
    art: &Map<String, Value>,
    key: &VerifyingKey,
) -> Result<(Stated, Vec<Stated>), CheckError> {
    let history = art
        .get("history")
        .and_then(Value::as_array)
        .filter(|h| !h.is_empty() && h.len() <= MAX_ITEMS)
        .ok_or_else(|| CheckError::Answer("the history is malformed".into()))?;
    let listed = history
        .iter()
        .map(|entry| stated(&hex_member(entry, "checkpoint")?, key))
        .collect::<Result<Vec<_>, _>>()?;
    // One key for the card's stream, under either Ed25519 identifier.
    let trusted = TrustedKey {
        log_id: listed.last().expect("not empty").cp.log_id.clone(),
        public_key: key.as_bytes().to_vec(),
    };
    if let Some(finding) =
        check_history_card_2_with_keys(&Value::Object(art.clone()), anchor, &[trusted])
    {
        return Err(CheckError::Answer(format!(
            "the history_card/2 fails {finding}"
        )));
    }
    let last = listed.last().expect("not empty");
    check_names(art, last)?;
    let served = Stated {
        digest: last.digest.clone(),
        cp: last.cp.clone(),
        statement: last.statement.clone(),
    };
    Ok((served, listed))
}

/// The signed `/3` envelope in `response`, for the request `sent`.
fn verified(
    sent: &[u8],
    request: &Value,
    response: &Value,
    key: &VerifyingKey,
) -> Result<Box<envelope::Envelope>, String> {
    let octets = serde_json::to_vec(response).map_err(|e| e.to_string())?;
    let env = match envelope::parse_reply(&octets, Binding::Json).map_err(|e| e.to_string())? {
        Reply::Envelope(env) => env,
        Reply::Refusal(_) => return Err("a refusal, not an answer".into()),
    };
    env.verify_for_profile(PROFILE_V3, key, sent)
        .map_err(|e| e.to_string())?;
    let asked = match request["derivation"].as_str() {
        Some(d) => Some(derivation_from_text(d).map_err(|e| e.to_string())?),
        None => None,
    };
    if envelope::subject_value(&env.subject) != request["subject"] || env.derivation != asked {
        return Err("the answer is not for the requested subject or derivation".into());
    }
    Ok(env)
}

/// The one log key this requester accepts: the responder's checkpoint key.
struct Responder(VerifyingKey);

impl LogKeyPolicy for Responder {
    fn resolve(&self, _iss: &str, _sub: &str, kid: &[u8], _issued_at: &str) -> KeyDecision {
        if kid == self.0.as_bytes() {
            KeyDecision::Accept(self.0.to_bytes().to_vec())
        } else {
            KeyDecision::Reject
        }
    }
}

/// Why an answer to a `/3` ask is not evidence.
pub(crate) struct Rejected {
    pub why: String,
    /// It was a witness receipt that failed, not the answer itself.
    pub receipt: bool,
}

impl<T: Into<String>> From<T> for Rejected {
    fn from(why: T) -> Self {
        Self {
            why: why.into(),
            receipt: false,
        }
    }
}

/// The `artifact` result and its witness receipts' standing for the reply
/// `response` to the `/3` ask whose octets as sent are `sent`, or why it is
/// not evidence. Receipts are checked under `witness_key`, as on every other
/// answer.
pub(crate) fn verify_record(
    sent: &[u8],
    response: &Value,
    key: &VerifyingKey,
    checkpoint_key: Option<&VerifyingKey>,
    witness_key: &dyn Fn(&str) -> Option<VerifyingKey>,
) -> Result<(Value, Vec<ReceiptCheck>), Rejected> {
    let log_key = checkpoint_key.unwrap_or(key);
    let (out, checkpoint) = check(sent, response, key, log_key)?;
    let carried = response.get(WITNESS_RECEIPTS);
    if carried.is_none() {
        return Ok((out, Vec::new()));
    }
    let checkpoint = Receipted {
        digest: sha256_hex(&checkpoint),
        statement: checkpoint,
        record: None,
    };
    let receipts =
        check_receipts(carried, &[checkpoint], witness_key, false).map_err(|e| Rejected {
            receipt: matches!(e, CheckError::ReceiptBinding | CheckError::ReceiptMalformed),
            why: e.to_string(),
        })?;
    Ok((out, receipts))
}

/// The reason of a refusal to a `/3` ask, checked under /3's signing rules: a
/// `policy_digest` beside the reason is part of what the responder signed.
pub(crate) fn verify_refusal(
    response: &Value,
    key: &VerifyingKey,
    request_digest: &str,
) -> Result<Reason, String> {
    let reason = refusal::verify_for_profile(response, PROFILE_V3, key, request_digest)
        .map_err(|e| e.to_string())?;
    Reason::from_token(reason.token()).ok_or_else(|| format!("unknown refusal reason {reason}"))
}

fn check(
    sent: &[u8],
    response: &Value,
    key: &VerifyingKey,
    log_key: &VerifyingKey,
) -> Result<(Value, Vec<u8>), String> {
    let request: Value = serde_json::from_slice(sent).map_err(|e| e.to_string())?;
    let digest = request["subject"]["record"]
        .as_str()
        .filter(|_| request.get("derivation").is_none())
        .ok_or("only a plain record ask is read under evidence-interop/3")?;
    let env = verified(sent, &request, response, key)?;
    let report = check_anchor_inclusion(&env, &Responder(*log_key));
    if report.status != Status::Pass {
        return Err(format!("anchor_inclusion: {}", report.detail));
    }
    // The check passed, so each kind is there exactly once.
    let item = |kind: &str| {
        env.verification
            .iter()
            .position(|v| v.kind == kind)
            .map(|i| env.verification_content[i].as_slice())
            .unwrap_or_default()
    };
    let checkpoint = item(KIND_CHECKPOINT).to_vec();
    check_coverage(
        &request["coverage"],
        &env.anchor.digest,
        env.anchor.freshness.as_ref(),
        &checkpoint,
    )?;
    let leaf = inclusion_leaf(item(KIND_INCLUSION)).ok_or("the inclusion proof is malformed")?;
    let registry = crate::settings::var(crate::peer_keys::ENV_PEER_KEYS).ok();
    let signature = own_octets::check(
        &env.artifact,
        digest,
        response.get(PRODUCER_ENVELOPE),
        &crate::peer_keys::ml_dsa_keys_in(registry.as_deref()),
    )?;
    let mut out = json!({
        "state": "artifact",
        "anchor": env.anchor.digest,
        "records": [leaf],
        "checkpoints": 0,
        "producer_signature": signature.token(),
    });
    if let own_octets::ProducerSignature::Verified { key_id } = signature {
        out["producer_key_id"] = json!(key_id);
    }
    Ok((out, checkpoint))
}

/// The `log_size` claim of a `cll-checkpoint` COSE_Sign1, which the coverage
/// is judged on.
fn log_size(checkpoint: &[u8]) -> Option<u64> {
    use ciborium::Value as Cbor;
    let Cbor::Tag(18, sign1) = ciborium::from_reader(checkpoint).ok()? else {
        return None;
    };
    let payload = sign1.as_array()?.get(2)?.as_bytes()?;
    let map: Cbor = ciborium::from_reader(payload.as_slice()).ok()?;
    let (_, size) = map
        .as_map()?
        .iter()
        .find(|(k, _)| k.as_text() == Some("log_size"))?;
    u64::try_from(size.as_integer()?).ok()
}

/// The pinned anchor, or one at least as fresh as asked; a request asks for
/// one of the two. `anchor_inclusion` has already held a stated time to the
/// checkpoint's `issued_at`, in UTC.
pub(super) fn check_coverage(
    coverage: &Value,
    anchor: &str,
    freshness: Option<&AnchorFreshness>,
    checkpoint: &[u8],
) -> Result<(), String> {
    match (coverage.get("expected_pin"), coverage.get("min_freshness")) {
        (Some(pin), None) => match freshness {
            None if pin == anchor => Ok(()),
            _ => Err("the anchor is not the pinned one".into()),
        },
        (None, Some(asked)) => {
            let fresh = match (asked.as_u64(), freshness) {
                (Some(n), Some(AnchorFreshness::Size(size))) => log_size(checkpoint)
                    .is_some_and(|at| at == *size && leaf_count(at).unwrap_or(0) >= n),
                (None, Some(AnchorFreshness::Time(at))) => asked
                    .as_str()
                    .and_then(parse_utc)
                    .zip(parse_utc(at))
                    .is_some_and(|(asked, at)| at >= asked),
                _ => false,
            };
            fresh
                .then_some(())
                .ok_or_else(|| "the anchor is not as fresh as asked".into())
        }
        _ => Err("the request does not ask for exactly one coverage".into()),
    }
}

#[cfg(test)]
pub(crate) mod card_tests;

#[cfg(test)]
mod tests {
    use super::*;

    /// The coverage a request asks for is one of the two, and a stated time
    /// is compared as a time.
    #[test]
    fn coverage_is_one_of_pin_or_freshness() {
        let time = AnchorFreshness::Time("2026-10-15T00:00:00Z".into());
        let asked = json!({"min_freshness": "2026-10-15T00:00:00Z"});
        assert!(check_coverage(&asked, "a", Some(&time), &[]).is_ok());
        let later = json!({"min_freshness": "2026-10-15T00:00:01Z"});
        assert!(check_coverage(&later, "a", Some(&time), &[]).is_err());
        let pin = json!({"expected_pin": "a"});
        assert!(check_coverage(&pin, "a", None, &[]).is_ok());
        assert!(check_coverage(&pin, "b", None, &[]).is_err());
        let both = json!({"expected_pin": "a", "min_freshness": "2026-10-15T00:00:00Z"});
        assert!(check_coverage(&both, "a", None, &[]).is_err());
    }

    /// A receipt beside a /3 answer is checked against the checkpoint it is
    /// served under: a stub is listed, one that cannot be bound to a /3
    /// checkpoint counts nowhere, one for no such checkpoint refuses.
    #[test]
    fn witness_receipts_beside_a_v3_answer_are_checked() {
        let file: Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/interop_v3_record_answers.json"
        ))
        .unwrap();
        let case = &file["cases"][0];
        let policy = &case["pins"]["trust_policy"];
        let key = |hex_key: &Value| {
            let bytes = hex::decode(hex_key.as_str().unwrap()).unwrap();
            VerifyingKey::from_bytes(&bytes.try_into().unwrap()).unwrap()
        };
        let (responder, log) = (
            key(&policy["responder_keys"][0]),
            key(&policy["log_keys"][0]["kid"]),
        );
        let sent = case["inputs"]["request"]["octets_text"].as_str().unwrap();
        let reply: Value = serde_json::from_str(
            case["inputs"]["replies"][0]["octets_text"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        let (out, _) = check(sent.as_bytes(), &reply, &responder, &log).unwrap();
        let with = |checkpoint: &Value| {
            let mut reply = reply.clone();
            reply[WITNESS_RECEIPTS] = json!([{
                "checkpoint": checkpoint,
                "witness": {"ts_url": "https://witness.example", "leaf_index": 0,
                    "tree_size": 1, "entry_hash": "", "receipt_b64": "",
                    "statement_type": "", "is_stub": true, "registered_at": ""},
            }]);
            verify_record(sent.as_bytes(), &reply, &responder, Some(&log), &|_| None)
        };
        let listed = with(&out["anchor"]).map_err(|e| e.why).unwrap().1;
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].status, super::super::ReceiptStatus::Stub);
        assert!(with(&json!("0".repeat(64))).is_err_and(|e| e.receipt));
        let mut reply = reply.clone();
        reply[WITNESS_RECEIPTS] = json!([{
            "checkpoint": out["anchor"],
            "witness": {"ts_url": "https://witness.example", "leaf_index": 0,
                "tree_size": 1, "entry_hash": "00", "receipt_b64": "",
                "statement_type": "", "is_stub": false, "registered_at": ""},
        }]);
        let listed = verify_record(sent.as_bytes(), &reply, &responder, Some(&log), &|_| None)
            .map_err(|e| e.why)
            .unwrap()
            .1;
        assert_eq!(listed[0].status, super::super::ReceiptStatus::Unverified);
    }

    /// Through the whole check: a SCRAPI receipt over the /3 statement counts
    /// under the service's configured key and refuses under another.
    #[test]
    fn a_scrapi_receipt_beside_a_v3_answer_is_checked_under_the_configured_key() {
        use sha2::{Digest, Sha256};
        let file: Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/interop_v3_record_answers.json"
        ))
        .unwrap();
        let case = &file["cases"][0];
        let policy = &case["pins"]["trust_policy"];
        let responder = VerifyingKey::from_bytes(
            &hex::decode(policy["responder_keys"][0].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap(),
        )
        .unwrap();
        let log = VerifyingKey::from_bytes(
            &hex::decode(policy["log_keys"][0]["kid"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap(),
        )
        .unwrap();
        let sent = case["inputs"]["request"]["octets_text"].as_str().unwrap();
        let mut reply: Value = serde_json::from_str(
            case["inputs"]["replies"][0]["octets_text"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        let (out, statement) = check(sent.as_bytes(), &reply, &responder, &log).unwrap();
        let entry: [u8; 32] = Sha256::digest(&statement).into();
        let service = ed25519_dalek::SigningKey::from_bytes(&[41; 32]);
        let url = "scrapi+https://witness.example";
        reply[WITNESS_RECEIPTS] = json!([{
            "checkpoint": out["anchor"],
            "witness": {"ts_url": url, "leaf_index": 0, "tree_size": 1,
                "entry_hash": hex::encode(entry),
                "receipt_b64": crate::evidence_answer::tests::mint_receipt(&entry, &service),
                "statement_type": "", "is_stub": false, "registered_at": ""},
        }]);
        let checked = |key: &ed25519_dalek::SigningKey| {
            let keys = std::collections::BTreeMap::from([(
                url.to_string(),
                hex::encode(key.verifying_key().as_bytes()),
            )]);
            crate::evidence_answer::verify_response_with(
                sent.as_bytes(),
                &reply,
                &responder,
                Some(&log),
                &keys,
            )
        };
        let counted = checked(&service);
        assert_eq!(counted["state"], "artifact", "{counted}");
        assert_eq!(counted["witnessed"], 1, "{counted}");
        let refused = checked(&ed25519_dalek::SigningKey::from_bytes(&[42; 32]));
        assert_eq!(refused["reason"], "witness_receipt_unverified", "{refused}");
    }

    /// A card is asked under /3 only over a subject it is served for, and its
    /// anchor's stated time is the checkpoint's own.
    #[test]
    fn a_v3_card_is_for_its_subjects_and_states_its_checkpoints_time() {
        let card = |subject: Value| json!({"subject": subject, "derivation": "history_card/1"});
        assert!(asks_card(&card(json!({"full_history": null}))));
        assert!(asks_card(&card(json!({"checkpoints": null}))));
        for subject in [json!({"record": "a"}), json!({"correlation": "n"})] {
            assert!(!asks_card(&card(subject)));
        }
        let said = AnchorFreshness::Time("2026-10-15T00:00:00Z".into());
        assert!(states_time(Some(&said), "2026-10-15T00:00:00Z"));
        assert!(!states_time(Some(&said), "2026-10-14T00:00:00Z"));
        assert!(states_time(None, "2026-10-14T00:00:00Z"));
        assert!(states_time(Some(&said), "2026-10-15T00:00:00.123Z"));
        // A time with an offset is not UTC, and is never read as if it were.
        assert!(!states_time(Some(&said), "2026-10-15T01:30:00.123+01:30"));
        assert!(!states_time(Some(&said), "2026-10-15T00:00:00.123+01:30"));
    }

    #[test]
    fn a_derived_ask_naming_v3_is_not_sent() {
        let ask = |profile: &str, derivation: Option<&str>| {
            let mut ask = json!({"profile": profile, "subject": {"full_history": null}});
            if let Some(derivation) = derivation {
                ask["derivation"] = json!(derivation);
            }
            unsent(&ask)
        };
        let digest = "b".repeat(64);
        let why = ask(PROFILE_V3, Some(&digest)).unwrap();
        assert!(why.contains("evidence-interop/3"), "{why}");
        assert!(ask(PROFILE_V3, None).is_some());
        assert!(ask("evidence-interop/1", Some(&digest)).is_none());
        assert!(ask(PROFILE_V3, Some("history_card/1")).is_none());
        assert!(ask(PROFILE_V3, Some("history_card/2")).is_none());
        assert!(unsent(&json!({"profile": PROFILE_V3, "subject": {"record": "a"}})).is_none());
    }

    /// A /3 refusal's `policy_digest` is signed with it: changing or adding one
    /// afterwards leaves no refusal.
    #[test]
    fn a_v3_refusal_is_checked_with_its_policy_digest() {
        use evidence_request_v3::registry::Reason as V3Reason;
        let signer = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
        let key = signer.verifying_key();
        let request = "a".repeat(64);
        let policy = "b".repeat(64);
        let refused = |policy: Option<&str>| {
            refusal::sign_with_profile(
                PROFILE_V3,
                &request,
                V3Reason::NotAuthorized,
                "2026-11-01T00:00:00Z",
                None,
                policy,
                &signer,
            )
            .unwrap()
            .to_json()
        };
        for signed in [refused(Some(&policy)), refused(None)] {
            assert_eq!(
                verify_refusal(&signed, &key, &request),
                Ok(Reason::NotAuthorized)
            );
        }
        let mut changed = refused(Some(&policy));
        changed["policy_digest"] = json!("c".repeat(64));
        assert!(verify_refusal(&changed, &key, &request).is_err());
        let mut added = refused(None);
        added["policy_digest"] = json!(policy);
        assert!(verify_refusal(&added, &key, &request).is_err());
    }

    /// The profile's own record vectors, read as this node reads an answer:
    /// the valid one is evidence, each broken one is not.
    #[test]
    fn the_v3_record_vectors_are_read() {
        let file: Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/interop_v3_record_answers.json"
        ))
        .unwrap();
        let cases = file["cases"].as_array().unwrap();
        assert_eq!(cases.len(), 6);
        for case in cases {
            let id = case["id"].as_str().unwrap();
            let policy = &case["pins"]["trust_policy"];
            let key = |hex_key: &Value| {
                let bytes = hex::decode(hex_key.as_str().unwrap()).unwrap();
                VerifyingKey::from_bytes(&bytes.try_into().unwrap()).unwrap()
            };
            let sent = case["inputs"]["request"]["octets_text"].as_str().unwrap();
            let reply = case["inputs"]["replies"][0]["octets_text"]
                .as_str()
                .unwrap();
            let out = match verify_record(
                sent.as_bytes(),
                &serde_json::from_str(reply).unwrap(),
                &key(&policy["responder_keys"][0]),
                Some(&key(&policy["log_keys"][0]["kid"])),
                &|_| None,
            ) {
                Ok((out, _)) => out,
                Err(e) => json!({"state": "not_evidence", "why": e.why}),
            };
            let want = if id == "valid-exchange" {
                "artifact"
            } else {
                "not_evidence"
            };
            assert_eq!(out["state"], want, "{id}: {out}");
        }
    }
}
