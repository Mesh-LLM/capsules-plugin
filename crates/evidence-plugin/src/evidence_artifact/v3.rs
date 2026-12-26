// SPDX-License-Identifier: BSD-3-Clause

//! Reading an `evidence-interop/3` answer to a plain `record` ask
//! (capsules-plugin#771). Nothing here writes one: this node answers `/0` and
//! `/1`. The envelope and the profile's `anchor_inclusion` are
//! `evidence-request`'s own checks; what it leaves to the requester is done
//! here: the asked coverage and the producer's signature.

use cll::mmr::leaf_count;
use ed25519_dalek::VerifyingKey;
use evidence_request_v3::cll_material::{
    check_anchor_inclusion, KeyDecision, LogKeyPolicy, Status, KIND_CHECKPOINT, KIND_INCLUSION,
};
use evidence_request_v3::envelope::{self, AnchorFreshness, Binding, Reply};
use evidence_request_v3::refusal;
use serde_json::{json, Value};

use evidence_request::registry::Reason;
use evidence_request::time::parse_utc;

use super::{inclusion_leaf, own_octets, profile_time, PRODUCER_ENVELOPE};

/// The identifier a `/3` ask names.
pub(crate) const PROFILE_V3: &str = envelope::PROFILE;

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

/// `verify_response`'s result for the reply `response` to the `/3` ask whose
/// octets as sent are `sent`: an `artifact`, or why it is not evidence.
pub(crate) fn verify_record(
    sent: &[u8],
    response: &Value,
    key: &VerifyingKey,
    checkpoint_key: Option<&VerifyingKey>,
) -> Value {
    match check(sent, response, key, checkpoint_key.unwrap_or(key)) {
        Ok(out) => out,
        Err(why) => json!({"state": "not_evidence", "why": why}),
    }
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
) -> Result<Value, String> {
    let request: Value = serde_json::from_slice(sent).map_err(|e| e.to_string())?;
    let digest = request["subject"]["record"]
        .as_str()
        .filter(|_| request.get("derivation").is_none())
        .ok_or("only a plain record ask is read under evidence-interop/3")?;
    let octets = serde_json::to_vec(response).map_err(|e| e.to_string())?;
    let env = match envelope::parse_reply(&octets, Binding::Json).map_err(|e| e.to_string())? {
        Reply::Envelope(env) => env,
        Reply::Refusal(_) => return Err("a refusal, not an answer".into()),
    };
    env.verify_for_profile(PROFILE_V3, key, sent)
        .map_err(|e| e.to_string())?;
    if envelope::subject_value(&env.subject) != request["subject"] || env.derivation.is_some() {
        return Err("the answer is not for the requested subject or derivation".into());
    }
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
    check_coverage(
        &request["coverage"],
        &env.anchor.digest,
        env.anchor.freshness.as_ref(),
        item(KIND_CHECKPOINT),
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
    Ok(out)
}

/// The claims of a `cll-checkpoint` COSE_Sign1 that the coverage is judged on:
/// `log_size` and `issued_at`.
fn claims(checkpoint: &[u8]) -> Option<(u64, String)> {
    use ciborium::Value as Cbor;
    let Cbor::Tag(18, sign1) = ciborium::from_reader(checkpoint).ok()? else {
        return None;
    };
    let payload = sign1.as_array()?.get(2)?.as_bytes()?;
    let map: Cbor = ciborium::from_reader(payload.as_slice()).ok()?;
    let claim = |name: &str| {
        map.as_map()?
            .iter()
            .find(|(k, _)| k.as_text() == Some(name))
            .map(|(_, v)| v)
    };
    Some((
        u64::try_from(claim("log_size")?.as_integer()?).ok()?,
        claim("issued_at")?.as_text()?.to_string(),
    ))
}

/// The pinned anchor, or one at least as fresh as asked, which the envelope
/// states as the checkpoint attains it.
fn check_coverage(
    coverage: &Value,
    anchor: &str,
    freshness: Option<&AnchorFreshness>,
    checkpoint: &[u8],
) -> Result<(), String> {
    if let Some(pin) = coverage.get("expected_pin") {
        return match freshness {
            None if pin == anchor => Ok(()),
            _ => Err("the anchor is not the pinned one".into()),
        };
    }
    let stale = || "the anchor is not as fresh as asked".to_string();
    let (size, at) = claims(checkpoint).ok_or("the checkpoint's claims are unreadable")?;
    let asked = &coverage["min_freshness"];
    if let Some(n) = asked.as_u64() {
        let covered = leaf_count(size).unwrap_or(0);
        return (freshness == Some(&AnchorFreshness::Size(size)) && covered >= n)
            .then_some(())
            .ok_or_else(stale);
    }
    let asked = asked.as_str().and_then(parse_utc).ok_or_else(stale)?;
    let at = profile_time(&at);
    (freshness == Some(&AnchorFreshness::Time(at.clone()))
        && parse_utc(&at).is_some_and(|at| at >= asked))
    .then_some(())
    .ok_or_else(stale)
}

#[cfg(test)]
mod tests {
    use super::*;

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
            let out = verify_record(
                sent.as_bytes(),
                &serde_json::from_str(reply).unwrap(),
                &key(&policy["responder_keys"][0]),
                Some(&key(&policy["log_keys"][0]["kid"])),
            );
            let want = if id == "valid-exchange" {
                "artifact"
            } else {
                "not_evidence"
            };
            assert_eq!(out["state"], want, "{id}: {out}");
        }
    }
}
