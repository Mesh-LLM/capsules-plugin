//! The plain `record` answer's artifact: the record's `capsule_id` preimage,
//! the bytes whose SHA-256 is its id, so the profile's inclusion check covers
//! the artifact itself (interop profile §6.2.1 step 5). The producer's
//! signature over the record goes beside the envelope, unsigned, as witness
//! receipts do: a material kind the profile does not register would turn the
//! whole inclusion check `NOT_CHECKED` (step 3).

use evidence_request::envelope::{self, Envelope};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// The unsigned top-level member of a reply holding `{signature, key_id}`,
/// the record's producer envelope.
pub const PRODUCER_ENVELOPE: &str = "producer_envelope";

/// What a requester found of the producer's signature over the record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProducerSignature {
    /// It verifies over the record's `capsule_id`, under this key. Whose key
    /// that is, the answer does not say.
    Verified { key_id: String },
    /// It names a key this node cannot resolve, so it was not checked.
    Unresolved,
    /// The answer carries none.
    Missing,
}

impl ProducerSignature {
    pub fn token(&self) -> &'static str {
        match self {
            Self::Verified { .. } => "verified",
            Self::Unresolved => "unresolved",
            Self::Missing => "missing",
        }
    }
}

/// `signed`, a `record` answer whose artifact is the record's ledger line,
/// signed again over the line's preimage, and the producer envelope to send
/// beside it. A line that is no record of this format stays as it is.
pub(super) fn answer(
    profile: &str,
    request: &[u8],
    signed: Envelope,
    signing_key: &ed25519_dalek::SigningKey,
) -> Result<(Envelope, Option<Value>), String> {
    let Some((preimage, producer)) = split(&signed.artifact) else {
        return Ok((signed, None));
    };
    let parts = envelope::EnvelopeParts {
        subject: signed.subject.clone(),
        derivation: signed.derivation.clone(),
        anchor: signed.anchor.clone(),
        artifact: preimage,
        verification: signed
            .verification
            .iter()
            .zip(&signed.verification_content)
            .map(|(v, o)| (v.kind.clone(), o.clone()))
            .collect(),
        issued_at: signed.issued_at.clone(),
    };
    let signed = envelope::sign_with_profile(profile, request, parts, signing_key)
        .map_err(|e| e.to_string())?;
    Ok((signed, producer))
}

/// A ledger line's `capsule_id` preimage and its producer envelope, when the
/// preimage hashes to the id the line states.
fn split(line: &[u8]) -> Option<(Vec<u8>, Option<Value>)> {
    let id = crate::evidence_log::record_digest(line)?;
    let mut record = crate::producer::jcs::decode_record(line).ok()?;
    let members = record.as_object_mut()?;
    members.remove("capsule_id");
    let signature = members.remove("signature");
    let key_id = members.remove("key_id");
    let preimage = evidence_request::jcs::to_string(&record).ok()?.into_bytes();
    if signature.is_some() != key_id.is_some() {
        // Half an envelope is not sent, so the requester reads "missing".
        tracing::warn!(
            capsule_id = %id,
            "a ledger line holds only one of `signature` and `key_id`; neither is sent"
        );
    }
    let producer = signature
        .zip(key_id)
        .map(|(signature, key_id)| json!({"signature": signature, "key_id": key_id}));
    (hex::encode(Sha256::digest(&preimage)) == id).then_some((preimage, producer))
}

/// The producer's signature over the record `digest`, whose answer carries
/// `artifact` (the preimage, or an earlier responder's whole line) and
/// `beside` ([`PRODUCER_ENVELOPE`]). A signature that does not verify is an
/// error. An ML-DSA one is checked under the keys of `ml_dsa` (raw public
/// keys), the one its `kid` names.
pub(super) fn check(
    artifact: &[u8],
    digest: &str,
    beside: Option<&Value>,
    ml_dsa: &[Vec<u8>],
) -> Result<ProducerSignature, String> {
    let mut record = crate::producer::jcs::decode_record(artifact)
        .map_err(|e| format!("the artifact is no record: {e}"))?;
    let Some(members) = record.as_object_mut() else {
        return Err("the artifact is no record".into());
    };
    members.insert("capsule_id".into(), json!(digest));
    if let Some(beside) = beside {
        for name in ["signature", "key_id"] {
            let value = beside
                .get(name)
                .ok_or_else(|| format!("the producer envelope has no {name}"))?;
            members.insert(name.into(), value.clone());
        }
    }
    if !members.contains_key("signature") {
        return Ok(ProducerSignature::Missing);
    }
    use capsule_evidence_lib::cose::{self, EnvelopeCheckError};
    let candidates: Vec<_> = ml_dsa.iter().filter_map(|k| cose::ml_dsa_key(k)).collect();
    match cose::verify_producer_envelope_with_keys(&record, &candidates) {
        Ok(verified) => Ok(ProducerSignature::Verified {
            key_id: verified.key_id,
        }),
        Err(EnvelopeCheckError::Unresolved(_)) => Ok(ProducerSignature::Unresolved),
        Err(EnvelopeCheckError::Invalid(why)) => {
            Err(format!("the producer's signature does not verify: {why}"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn half_a_producer_envelope_is_logged_and_not_sent() {
        let body = json!({"a": 1});
        let preimage = evidence_request::jcs::to_string(&body).unwrap();
        let id = hex::encode(Sha256::digest(preimage.as_bytes()));
        for (signature, key_id) in [(true, false), (false, true), (true, true), (false, false)] {
            let mut record = body.clone();
            record["capsule_id"] = json!(id);
            if signature {
                record["signature"] = json!("00");
            }
            if key_id {
                record["key_id"] = json!("11");
            }
            let line = record.to_string();
            let mut got = None;
            let log = crate::commitment::tests::logged(|| got = split(line.as_bytes()));
            let (artifact, producer) = got.expect("the line is its own record");
            assert_eq!(artifact, preimage.as_bytes());
            assert_eq!(producer.is_some(), signature && key_id);
            assert_eq!(
                log.matches("holds only one of").count(),
                usize::from(signature != key_id),
                "{signature} {key_id}: {log}"
            );
        }
    }
}
