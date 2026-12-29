//! Whether the operator's own passkey signed a standing payment intent
//! (Mesh-LLM/capsules-plugin#450; agent-action-capsule `person-signature/0`).
//! Nothing in the running plugin calls this yet: it enrols no passkey and no
//! page says a signature was checked.

use evidencebook_deal::v1::{self, Record};
use person_capsule::person_signature::{
    verify_person_signatures, ExcludedKey, PublicKey, Report, VerifierInputs,
};

/// The operator's passkeys and the relying party they were all enrolled with
/// (PS §6.1). The caller keeps these; none is read from a signature.
pub struct Enrolment {
    pub person_keys: Vec<PublicKey>,
    pub relying_party_id: String,
    pub allowed_origins: Vec<String>,
}

/// The person-signature report over `intent`'s record digest.
///
/// `record_signers` are the Ed25519 keys that signed the intent record or its
/// envelope, as the node knows them: a signature by one of them never counts
/// as the operator's, even if it was enrolled. It must not be empty. User
/// verification is required, and no cross-origin ceremony counts.
pub fn check_standing_intent(
    person_signatures_json: Option<&[u8]>,
    intent: &Record,
    enrolment: &Enrolment,
    record_signers: &[[u8; 32]],
) -> anyhow::Result<Report> {
    anyhow::ensure!(
        intent.block.record_type == v1::TYPE_INTENT,
        "not an intent record"
    );
    anyhow::ensure!(
        !record_signers.is_empty(),
        "the keys that signed the record are not named"
    );
    let inputs = VerifierInputs {
        target_record_digest: v1::record_digest(intent)?,
        person_keys: enrolment.person_keys.clone(),
        excluded_keys: record_signers
            .iter()
            .map(|key| ExcludedKey::Ed25519(*key))
            .collect(),
        relying_party_id: enrolment.relying_party_id.clone(),
        allowed_origins: enrolment.allowed_origins.clone(),
        allowed_top_origins: Vec::new(),
        user_verification_required: true,
    };
    Ok(verify_person_signatures(person_signatures_json, &inputs)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
    use ed25519_dalek::{Signer, SigningKey};
    use person_capsule::person_signature::Status;
    use sha2::{Digest, Sha256};

    const RP: &str = "localhost";
    const ORIGIN: &str = "http://localhost:3131";
    /// The DER SubjectPublicKeyInfo of an Ed25519 key, up to the key.
    const SPKI: [u8; 12] = [
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];

    fn intent(words: char) -> Record {
        crate::deal_v1::standing_intent("2026-12-01T00:00:00Z", words.to_string().repeat(64))
    }

    fn spki(key: &SigningKey) -> Vec<u8> {
        [&SPKI[..], key.verifying_key().as_bytes()].concat()
    }

    fn enrolment(key: &SigningKey) -> Enrolment {
        Enrolment {
            person_keys: vec![PublicKey {
                alg: -8,
                spki: spki(key),
            }],
            relying_party_id: RP.into(),
            allowed_origins: vec![ORIGIN.into()],
        }
    }

    /// The `person_signatures` array a passkey's assertion over `record` gives.
    fn signed(key: &SigningKey, record: &Record, flags: u8) -> Vec<u8> {
        signed_from(key, record, flags, false)
    }

    fn signed_from(key: &SigningKey, record: &Record, flags: u8, cross_origin: bool) -> Vec<u8> {
        let digest = v1::record_digest(record).unwrap();
        let challenge = B64.encode(format!("person-signature/0:{digest}"));
        let client = serde_json::to_vec(&serde_json::json!({
            "type": "webauthn.get", "challenge": challenge, "origin": ORIGIN, "crossOrigin": cross_origin,
        }))
        .unwrap();
        let mut auth = Sha256::digest(RP.as_bytes()).to_vec();
        auth.push(flags);
        auth.extend([0, 0, 0, 1]);
        let message = [auth.clone(), Sha256::digest(&client).to_vec()].concat();
        serde_json::to_vec(&serde_json::json!([{
            "person_signature_version": "person-signature/0",
            "record_digest": digest,
            "key_type": "webauthn",
            "key": {"alg": -8, "spki": B64.encode(spki(key))},
            "proof": {
                "authenticator_data": B64.encode(&auth),
                "client_data_json": B64.encode(&client),
                "signature": B64.encode(key.sign(&message).to_bytes()),
            },
        }]))
        .unwrap()
    }

    /// User present and user verified.
    const UP_UV: u8 = 0x05;

    #[test]
    fn the_operators_passkey_over_this_intent_passes_and_nothing_else_does() {
        let operator = SigningKey::from_bytes(&[1; 32]);
        let node = SigningKey::from_bytes(&[2; 32]);
        let signers = [node.verifying_key().to_bytes()];
        let record = intent('a');
        let check = |signatures: Option<&[u8]>, record: &Record| {
            check_standing_intent(signatures, record, &enrolment(&operator), &signers)
                .unwrap()
                .status
        };

        let good = signed(&operator, &record, UP_UV);
        assert_eq!(check(Some(&good), &record), Status::Pass);
        assert_eq!(check(None, &record), Status::NotPresent);
        assert_eq!(check(Some(&good), &intent('b')), Status::NotPresent);
        let unverified = signed(&operator, &record, 0x01);
        assert_eq!(check(Some(&unverified), &record), Status::Fail);
        let stranger = signed(&SigningKey::from_bytes(&[3; 32]), &record, UP_UV);
        assert_ne!(check(Some(&stranger), &record), Status::Pass);
    }

    #[test]
    fn another_relying_party_another_origin_or_a_cross_origin_ceremony_does_not_pass() {
        let operator = SigningKey::from_bytes(&[1; 32]);
        let signers = [SigningKey::from_bytes(&[2; 32]).verifying_key().to_bytes()];
        let record = intent('a');
        let check = |signatures: &[u8], enrolled: &Enrolment| {
            check_standing_intent(Some(signatures), &record, enrolled, &signers)
                .unwrap()
                .status
        };
        let good = signed(&operator, &record, UP_UV);
        let mut other_party = enrolment(&operator);
        other_party.relying_party_id = "example.org".into();
        assert_ne!(check(&good, &other_party), Status::Pass);
        let mut other_origin = enrolment(&operator);
        other_origin.allowed_origins = vec!["http://localhost:9".into()];
        assert_ne!(check(&good, &other_origin), Status::Pass);
        let cross = signed_from(&operator, &record, UP_UV, true);
        assert_ne!(check(&cross, &enrolment(&operator)), Status::Pass);
    }

    #[test]
    fn a_record_that_is_not_an_intent_is_refused() {
        let operator = SigningKey::from_bytes(&[1; 32]);
        let mut record = intent('a');
        record.block.record_type = "not-an-intent".into();
        let signers = [[2; 32]];
        assert!(check_standing_intent(None, &record, &enrolment(&operator), &signers).is_err());
    }

    #[test]
    fn a_record_signer_enrolled_as_the_operator_does_not_pass() {
        let node = SigningKey::from_bytes(&[2; 32]);
        let record = intent('a');
        let by_node = signed(&node, &record, UP_UV);
        let report = check_standing_intent(
            Some(&by_node),
            &record,
            &enrolment(&node),
            &[node.verifying_key().to_bytes()],
        )
        .unwrap();
        assert_eq!(report.status, Status::Fail);
        assert!(check_standing_intent(Some(&by_node), &record, &enrolment(&node), &[]).is_err());
    }
}
