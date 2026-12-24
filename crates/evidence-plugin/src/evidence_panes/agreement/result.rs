// SPDX-License-Identifier: BSD-3-Clause

//! The rows' requirement results as one Evidence Result v0 document
//! (capsules-plugin#732): three claims for each row judged under a session,
//! read from the row's `agreement` object. No verdict is decided here; this
//! adds each claim's sufficiency, the records it cites and, for a cited
//! record under this node's latest checkpoint, the digest of its inclusion
//! proof. A claim every record of which has such a proof, under a checkpoint
//! with a witness receipt that verifies, is graded `witnessed` and names the
//! receipt. The proof, checkpoint and receipt octets travel beside the
//! Result, never in it (spec section 5).

use std::collections::BTreeMap;
use std::path::Path;

use base64::Engine as _;
use evidence_result::document::{
    Aggregate, Buckets, Claim, ClaimBody, Coverage, DigestRef, DisclosedStatus, Extensions, Grade,
    Presentation, ProofKind, ProofRef, ResultDocument, ResultVersion, Sufficiency, Tier, Verdict,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::{EVALUATION_FAILED, SERVED_HALF_NOT_HELD, SERVED_SIGNATURE_DID_NOT_VERIFY};
use crate::agreement::CONTRACT_REF;

/// Spec section 4.4's token for a needed record set aside for its signature.
const BAD_SIGNATURE_REASON: &str = "capsule_signature_did_not_verify";
/// The extension member (section 8a) saying what `reason` has no token for.
const NOTE: &str = "x-capsules-note";

/// The inclusion proofs of the cited records under one checkpoint, and that
/// checkpoint's verified witness receipts.
#[derive(Default)]
pub(super) struct Proofs {
    /// The checkpoint's digest and COSE statement.
    checkpoint: Option<(String, Vec<u8>)>,
    /// Cited record id to its `cll-inclusion-proof` item.
    items: BTreeMap<String, Vec<u8>>,
    /// The receipts over `checkpoint` that verify.
    receipts: Vec<Vec<u8>>,
}

/// The receipts on the checkpoint line `line` that verify under the key
/// configured for, or pinned to, their witness.
fn verified_receipts(
    line: Value,
    configured: &[String],
    keys: &BTreeMap<String, String>,
    ledger_dir: &Path,
) -> Vec<Vec<u8>> {
    let mut lines = [line];
    crate::witness_status::annotate(&mut lines, configured, keys, ledger_dir);
    lines[0]["witnesses"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|w| w["checked"] == json!(true))
        .filter_map(|w| w["receipt_b64"].as_str())
        .filter_map(|b| base64::engine::general_purpose::STANDARD.decode(b).ok())
        .collect()
}

impl Proofs {
    /// The proofs of `records` under the latest checkpoint of the ledger at
    /// `ledger_dir`, signed by `node_key_id`. A record the ledger does not
    /// hold under that checkpoint has none.
    pub(super) fn of(ledger_dir: &Path, node_key_id: &str, records: &[String]) -> Proofs {
        let found = crate::evidence_log::with_index(ledger_dir, node_key_id, |index| {
            let mut proofs = Proofs::default();
            let (Some(latest), Ok(view)) = (index.chain.last(), index.view()) else {
                return proofs;
            };
            let size = latest.record.mmr_size;
            let Ok(leaves) = cll::mmr::leaf_count(size) else {
                return proofs;
            };
            proofs.checkpoint = Some((latest.anchor_digest(), latest.statement.clone()));
            // This checkpoint's own line: another can share its size and root.
            if let Ok(mut line) = serde_json::to_value(&latest.record) {
                line["checkpoint_cose"] = json!(hex::encode(&latest.statement));
                let (configured, _) = crate::checkpoint_cadence::active_witness_urls();
                let keys = crate::checkpoint_cadence::active_witness_keys();
                proofs.receipts = verified_receipts(line, &configured, &keys, ledger_dir);
            }
            for record in records {
                let Some(leaf) = index.leaf_index_of(record).filter(|leaf| *leaf < leaves) else {
                    continue;
                };
                if let Ok(item) = crate::evidence_artifact::inclusion(&view, leaf, size) {
                    proofs.items.insert(record.clone(), item);
                }
            }
            proofs
        });
        found.unwrap_or_else(|error| {
            tracing::warn!(%error, "evidence result carries no proofs: the ledger is not readable");
            Proofs::default()
        })
    }

    fn digest_of(&self, record: &str) -> Option<String> {
        self.items
            .get(record)
            .map(|item| hex::encode(Sha256::digest(item)))
    }

    /// The grade of a claim citing `evidence`, and the refs of the proofs it
    /// names. `witnessed` only when a receipt verifies and every cited record
    /// is under the witnessed checkpoint, so never above its weakest record.
    fn grade(&self, evidence: &[DigestRef]) -> (Grade, Vec<ProofRef>) {
        let mut refs: Vec<ProofRef> = evidence
            .iter()
            .filter_map(|e| self.digest_of(&e.digest))
            .map(|digest| ProofRef::sha256(ProofKind::InclusionProof, digest))
            .collect();
        if self.receipts.is_empty() || refs.len() != evidence.len() {
            return (Grade::SelfAttested, refs);
        }
        refs.extend(
            self.receipts
                .iter()
                .map(|r| ProofRef::sha256(ProofKind::Receipt, hex::encode(Sha256::digest(r)))),
        );
        (Grade::Witnessed, refs)
    }

    /// The companion of a Result whose claims cite `cited`: the octets its
    /// `proofs` digests name, and the records that have none.
    fn companion(&self, cited: &[String]) -> Value {
        let (with, without): (Vec<&String>, Vec<&String>) =
            cited.iter().partition(|r| self.items.contains_key(*r));
        json!({
            "checkpoint": self.checkpoint.as_ref().map(|(digest, statement)| {
                json!({"digest": digest, "statement": hex::encode(statement)})
            }),
            "proofs": with.iter().map(|record| json!({
                "record": record,
                "digest": self.digest_of(record),
                "proof": self.items.get(*record).map(hex::encode),
            })).collect::<Vec<_>>(),
            "without_proof": without,
            "receipts": self.receipts.iter().map(|receipt| json!({
                "digest": hex::encode(Sha256::digest(receipt)),
                "receipt": hex::encode(receipt),
            })).collect::<Vec<_>>(),
        })
    }
}

/// The records the claims of `rows` cite, each once, in order.
pub(super) fn cited_records(rows: &[(String, Value)]) -> Vec<String> {
    let cited: std::collections::BTreeSet<String> = rows
        .iter()
        .flat_map(|(id, agreement)| claims(id, agreement))
        .flat_map(|claim| claim.evidence.into_iter().map(|e| e.digest))
        .collect();
    cited.into_iter().collect()
}

/// The Result over every judged row of `rows` (each `(exchange record id,
/// agreement)`) and its proofs' companion, or `None` when no row is judged. A
/// document the gate refuses is logged and not served.
pub(super) fn document(
    rows: &[(String, Value)],
    generated_at: String,
    proofs: &Proofs,
) -> Option<(Value, Value)> {
    let mut claims: Vec<Claim> = rows
        .iter()
        .flat_map(|(id, agreement)| claims(id, agreement))
        .collect();
    for claim in &mut claims {
        (claim.grade, claim.proofs) = proofs.grade(&claim.evidence);
    }
    if claims.is_empty() {
        return None;
    }
    let ids = |verdict: Verdict| {
        claims
            .iter()
            .filter(|c| c.verdict == verdict)
            .map(|c| c.id.clone())
            .collect()
    };
    let aggregate = Aggregate {
        coverage: Coverage {
            evaluated_population: claims.len() as u64,
            ..Coverage::default()
        },
        buckets: Buckets {
            met: ids(Verdict::Met),
            not_met: ids(Verdict::NotMet),
            not_evaluable: ids(Verdict::NotEvaluable),
            out_of_scope: None,
        },
        coverage_declaration: None,
    };
    let document = ResultDocument {
        result_version: ResultVersion::V0,
        generated_at,
        applicability_as_of: None,
        claims,
        aggregate,
        view: None,
        coverage_report: None,
        dataset: None,
        extensions: Extensions::default(),
    }
    .to_value();
    match evidence_result::validate(&document, &[]) {
        Ok(_) => Some((document, proofs.companion(&cited_records(rows)))),
        Err(error) => {
            tracing::warn!(%error, "evidence result not served");
            None
        }
    }
}

/// One row's claims: none unless its requirements were judged.
fn claims(record: &str, agreement: &Value) -> Vec<Claim> {
    let (Some(requirements), Some(session)) = (
        agreement["requirements"].as_array(),
        agreement["acceptance_digest"].as_str(),
    ) else {
        return Vec::new();
    };
    requirements
        .iter()
        .filter_map(|requirement| claim(record, session, agreement, requirement))
        .collect()
}

fn claim(record: &str, session: &str, agreement: &Value, requirement: &Value) -> Option<Claim> {
    let id = requirement["id"].as_str()?;
    let result = requirement["result"].as_str()?;
    let served_held = agreement["finding_not_evaluated"] != json!(SERVED_HALF_NOT_HELD);
    let judged = match result {
        "met" => Verdict::Met,
        "not_met" => Verdict::NotMet,
        _ => Verdict::NotEvaluable,
    };
    let mut reason = None;
    let mut note = None;
    let sufficiency = if judged != Verdict::NotEvaluable {
        if id == "R-served" && judged == Verdict::NotMet {
            note = Some("the served half is held; whether it verifies is what is judged");
        }
        Sufficiency::Satisfied
    } else if id == "R-prior" {
        if agreement["finding"] == json!("not_accepted") {
            Sufficiency::Gap
        } else {
            if agreement["finding_not_evaluated"] == json!(EVALUATION_FAILED) {
                note = Some("evaluation failed");
            } else if !served_held {
                note = Some("served half not held");
            }
            Sufficiency::Insufficient
        }
    } else if requirement["not_compared"] == json!("weights_digest") {
        note = Some("only a weights digest is stated, which cannot be compared with the session's model names");
        Sufficiency::Insufficient
    } else if !served_held {
        note = Some("served half not found");
        Sufficiency::Gap
    } else {
        if agreement[SERVED_SIGNATURE_DID_NOT_VERIFY] == json!(true) {
            reason = Some(BAD_SIGNATURE_REASON.to_string());
        } else {
            note = Some("served half did not verify");
        }
        Sufficiency::Insufficient
    };
    let mut cited = match &requirement["evidence"] {
        Value::Array(many) => many.iter().filter_map(Value::as_str).collect(),
        one => one.as_str().into_iter().collect::<Vec<_>>(),
    };
    // Every record the verdict is recomputed from: the ordering also reads the
    // served half, and the model is held against the agreement's policy.
    match id {
        "R-prior" => cited.extend(agreement["requirements"][1]["evidence"].as_str()),
        "R-model-stated" if !cited.is_empty() => cited.push(session),
        _ => {}
    }
    cited.dedup();
    // A claim with no record of its own cites the session's agreement record:
    // the obligation the search was for.
    if cited.is_empty() || sufficiency == Sufficiency::Gap {
        cited = vec![session];
    }
    // A served half that was not found also cites this node's own half,
    // which shows the exchange the search was about.
    if sufficiency == Sufficiency::Gap && id != "R-prior" {
        cited.insert(0, record);
    }
    let evidence: Vec<DigestRef> = cited.into_iter().map(DigestRef::sha256).collect();
    let status = match sufficiency {
        Sufficiency::Satisfied => DisclosedStatus::Satisfied,
        Sufficiency::Gap => DisclosedStatus::NotFound,
        Sufficiency::Insufficient => DisclosedStatus::Insufficient,
        Sufficiency::Unknown => DisclosedStatus::Unknown,
    };
    let mut extensions = Extensions::default();
    if let Some(note) = note {
        // The name begins `x-`, so the insert cannot be refused.
        let _ = extensions.insert(NOTE, json!(note));
    }
    Some(Claim {
        id: format!("{record}:{id}"),
        body: ClaimBody::Requirement,
        contract_ref: CONTRACT_REF.to_string(),
        requirement_ref: id.to_string(),
        tier: Tier::Recomputed,
        // Raised to `witnessed` by `Proofs::grade` when the proofs allow it.
        grade: Grade::SelfAttested,
        sufficiency,
        verdict: judged,
        presentation: Presentation::Disclosure {
            status,
            evidence: evidence.clone(),
        },
        evidence,
        proofs: Vec::new(),
        out_of_scope_allowed: false,
        applies_from: None,
        reason,
        subject_bundle: None,
        extensions,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest(c: char) -> String {
        std::iter::repeat_n(c, 64).collect()
    }

    use crate::witness_status::fixture;

    /// A directory with the fixture witness's key pinned.
    fn pinned() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("witness-keys.json"), fixture::keys_json()).unwrap();
        dir
    }

    fn receipts_of(line: Value, dir: &Path) -> Vec<Vec<u8>> {
        verified_receipts(line, &[], &BTreeMap::new(), dir)
    }

    #[test]
    fn a_receipt_counts_only_over_its_own_checkpoint_and_only_when_it_verifies() {
        let dir = pinned();
        assert_eq!(receipts_of(fixture::held_line(), dir.path()).len(), 1);
        // Another checkpoint: a different root, or the same size and root at
        // an earlier time.
        for (field, value) in [("root", "bb"), ("timestamp", "2026-10-03T00:00:00Z")] {
            let mut other = fixture::held_line();
            other[field] = json!(value);
            assert!(receipts_of(other, dir.path()).is_empty(), "{field}");
        }
        let mut forged = fixture::held_line();
        forged["witnesses"][0]["receipt_b64"] = json!("AAAA");
        assert!(receipts_of(forged, dir.path()).is_empty());
        // No key for the witness: held, never counted.
        let unpinned = tempfile::tempdir().unwrap();
        assert!(receipts_of(fixture::held_line(), unpinned.path()).is_empty());
    }

    #[test]
    fn a_scrapi_receipt_counts_with_the_lines_own_statement() {
        let url = "scrapi+https://ts.example";
        let service = ed25519_dalek::SigningKey::from_bytes(&[31; 32]);
        let node =
            ed25519_dalek::SigningKey::from_bytes(&crate::evidence_request_parity::NODE_KEY_SEED);
        let mut line = crate::evidence_request_parity::corpus_checkpoints(
            &crate::evidence_request_parity::corpus_ledger(),
            &node,
        )[0]
        .line();
        let statement = hex::decode(line["checkpoint_cose"].as_str().unwrap()).unwrap();
        let entry: [u8; 32] = Sha256::digest(&statement).into();
        line["witnesses"] = json!([{
            "ts_url": url, "entry_hash": hex::encode(entry),
            "receipt_b64": crate::evidence_answer::tests::mint_receipt(&entry, &service),
            "leaf_index": 0, "tree_size": 1,
        }]);
        let keys = BTreeMap::from([(
            url.to_string(),
            hex::encode(service.verifying_key().to_bytes()),
        )]);
        let dir = tempfile::tempdir().unwrap();
        let held = verified_receipts(line.clone(), &[url.to_string()], &keys, dir.path());
        assert_eq!(held.len(), 1);
        line.as_object_mut().unwrap().remove("checkpoint_cose");
        assert!(verified_receipts(line, &[url.to_string()], &keys, dir.path()).is_empty());
    }

    /// Through `Proofs::of` on a ledger whose latest checkpoint, or only an
    /// earlier one, carries a receipt that verifies.
    #[test]
    fn only_the_latest_checkpoints_receipt_grades_a_proven_record_witnessed() {
        let service = ed25519_dalek::SigningKey::from_bytes(&[31; 32]);
        let node =
            ed25519_dalek::SigningKey::from_bytes(&crate::evidence_request_parity::NODE_KEY_SEED);
        let node_key_id = hex::encode(node.verifying_key().to_bytes());
        let url = "scrapi+https://ts.example";
        for (witnessed, grade) in [(1, "witnessed"), (0, "self-attested")] {
            let dir = tempfile::tempdir().unwrap();
            crate::evidence_request_parity::corpus_ledger_dir(dir.path(), &node);
            let path = dir.path().join(crate::evidence_log::CHECKPOINTS_FILE);
            let mut lines: Vec<Value> = std::fs::read_to_string(&path)
                .unwrap()
                .lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect();
            assert_eq!(lines.len(), 2);
            let line = &mut lines[witnessed];
            let statement = hex::decode(line["checkpoint_cose"].as_str().unwrap()).unwrap();
            let entry: [u8; 32] = Sha256::digest(statement).into();
            line["witnesses"] = json!([{
                "ts_url": url, "entry_hash": hex::encode(entry),
                "receipt_b64": crate::evidence_answer::tests::mint_receipt(&entry, &service),
                "leaf_index": 0, "tree_size": 1,
            }]);
            let text: String = lines.iter().map(|l| format!("{l}\n")).collect();
            std::fs::write(&path, text).unwrap();
            let pin = json!({crate::witness_status::normalize_url(url): {
                "pubkey_hex": hex::encode(service.verifying_key().to_bytes()),
                "key_id": "test", "pinned_at": "t",
            }});
            std::fs::write(dir.path().join("witness-keys.json"), pin.to_string()).unwrap();

            let record = crate::evidence_request_parity::corpus_ledger()[0]["capsule_id"]
                .as_str()
                .unwrap()
                .to_string();
            let proofs = Proofs::of(dir.path(), &node_key_id, std::slice::from_ref(&record));
            let (graded, refs) = proofs.grade(&[DigestRef::sha256(record)]);
            assert_eq!(serde_json::to_value(graded).unwrap(), json!(grade));
            assert_eq!(refs.len(), 1 + witnessed);
        }
    }

    #[test]
    fn a_claim_is_witnessed_only_when_every_record_it_cites_is_proven() {
        let proofs = Proofs {
            checkpoint: Some((digest('c'), b"statement".to_vec())),
            items: BTreeMap::from([(digest('b'), b"proof".to_vec())]),
            receipts: vec![b"receipt".to_vec()],
        };
        let agreement = row(json!("accepted_before_action"), None, ["met", "met", "met"]);
        let (document, companion) = document(
            &[(digest('e'), agreement)],
            "2026-10-04T00:00:00Z".into(),
            &proofs,
        )
        .unwrap();
        let claims = document["claims"].as_array().unwrap();
        let of = |id: &str| {
            claims
                .iter()
                .find(|c| c["requirement_ref"] == json!(id))
                .unwrap()
        };
        // R-served cites the served half alone, which has a proof.
        assert_eq!(of("R-served")["grade"], json!("witnessed"));
        let receipt = companion["receipts"][0]["receipt"].as_str().unwrap();
        let named = hex::encode(Sha256::digest(hex::decode(receipt).unwrap()));
        assert!(of("R-served")["proofs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["kind"] == json!("receipt") && p.to_string().contains(&named)));
        // R-model-stated also cites the agreement, which this log does not hold.
        assert_eq!(of("R-model-stated")["grade"], json!("self-attested"));
        assert!(!of("R-model-stated")["proofs"]
            .to_string()
            .contains("receipt"));
    }

    /// A row's `agreement` as `coverage` writes it.
    fn row(finding: Value, not_evaluated: Option<&str>, results: [&str; 3]) -> Value {
        let served = (not_evaluated != Some(SERVED_HALF_NOT_HELD)).then(|| digest('b'));
        let mut agreement = json!({
            "acceptance_digest": digest('a'),
            "finding": finding,
            "requirements": [
                {"id": "R-prior", "result": results[0], "evidence": []},
                {"id": "R-served", "result": results[1], "evidence": served},
                {"id": "R-model-stated", "result": results[2], "evidence": served},
            ],
        });
        if let Some(why) = not_evaluated {
            agreement["finding_not_evaluated"] = json!(why);
        }
        agreement
    }

    fn built(agreement: Value) -> Value {
        document(
            &[(digest('c'), agreement)],
            "2026-12-23T00:00:00Z".into(),
            &Proofs::default(),
        )
        .expect("a judged row makes a Result the gate accepts")
        .0
    }

    #[test]
    fn a_proven_record_is_named_by_its_proofs_digest() {
        let rows = [(
            digest('c'),
            row(json!("accepted_before_action"), None, ["met"; 3]),
        )];
        let proofs = Proofs {
            checkpoint: Some((digest('d'), vec![1, 2])),
            items: [(digest('b'), vec![3, 4])].into(),
            receipts: Vec::new(),
        };
        let (result, companion) = document(&rows, "2026-12-23T00:00:00Z".into(), &proofs).unwrap();
        let named = hex::encode(Sha256::digest([3, 4]));
        assert_eq!(result["claims"][0]["proofs"][0]["kind"], "inclusion_proof");
        assert_eq!(result["claims"][0]["proofs"][0]["digest"], named);
        // Proven without a receipt: not witnessed.
        assert_eq!(result["claims"][1]["grade"], "self-attested");
        assert_eq!(result["claims"][1]["proofs"].as_array().unwrap().len(), 1);
        // The agreement record has no proof here, so the third claim names
        // only the served half's.
        assert_eq!(result["claims"][2]["proofs"].as_array().unwrap().len(), 1);
        assert_eq!(companion["checkpoint"]["statement"], "0102");
        assert_eq!(companion["proofs"][0]["digest"], named);
        assert_eq!(companion["proofs"][0]["proof"], "0304");
        assert_eq!(companion["without_proof"], json!([digest('a')]));
    }

    fn sufficiencies(result: &Value) -> Vec<&str> {
        result["claims"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["sufficiency"].as_str().unwrap())
            .collect()
    }

    #[test]
    fn a_judged_row_is_three_satisfied_claims() {
        let result = built(row(
            json!("accepted_before_action"),
            None,
            ["met", "met", "not_met"],
        ));
        assert_eq!(sufficiencies(&result), ["SATISFIED"; 3]);
        assert_eq!(result["claims"][2]["verdict"], "not_met");
        assert_eq!(result["aggregate"]["coverage"]["evaluated_population"], 3);
        let cited = |claim: usize| -> Vec<&str> {
            result["claims"][claim]["evidence"]
                .as_array()
                .unwrap()
                .iter()
                .map(|e| e["digest"].as_str().unwrap())
                .collect()
        };
        assert_eq!(cited(0), [digest('b')]);
        assert_eq!(cited(1), [digest('b')]);
        assert_eq!(cited(2), [digest('b'), digest('a')]);
    }

    #[test]
    fn a_missing_record_is_a_gap_that_cites_the_agreement_and_the_own_half() {
        let result = built(row(
            Value::Null,
            Some(SERVED_HALF_NOT_HELD),
            ["not_evaluable"; 3],
        ));
        assert_eq!(sufficiencies(&result), ["INSUFFICIENT", "GAP", "GAP"]);
        // The row's own half (the test row's id), then the agreement record.
        let cited: Vec<&str> = result["claims"][1]["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["digest"].as_str().unwrap())
            .collect();
        let own = result["claims"][1]["id"].as_str().unwrap();
        let own = own.split(':').next().unwrap();
        assert_eq!(cited, [own, digest('a').as_str()]);
        assert_eq!(result["claims"][1][NOTE], "served half not found");

        let result = built(row(
            json!("not_accepted"),
            None,
            ["not_evaluable", "met", "met"],
        ));
        assert_eq!(result["claims"][0]["sufficiency"], "GAP");
        assert_eq!(result["claims"][0]["evidence"][0]["digest"], digest('a'));
    }

    #[test]
    fn a_digest_that_cannot_be_compared_is_insufficient_and_has_no_reason() {
        let mut agreement = row(
            json!("accepted_before_action"),
            None,
            ["met", "met", "not_evaluable"],
        );
        agreement["requirements"][2]["not_compared"] = json!("weights_digest");
        let result = built(agreement);
        let claim = &result["claims"][2];
        assert_eq!(claim["sufficiency"], "INSUFFICIENT");
        assert_eq!(claim["verdict"], "not_evaluable");
        assert!(claim[NOTE].as_str().unwrap().contains("weights digest"));
        assert_eq!(claim["reason"], Value::Null);
    }

    #[test]
    fn an_unverified_half_names_a_bad_signature_only_when_that_is_the_cause() {
        let mut agreement = row(
            json!("accepted_not_cited"),
            None,
            ["not_evaluable", "not_met", "not_evaluable"],
        );
        let result = built(agreement.clone());
        assert_eq!(
            sufficiencies(&result),
            ["INSUFFICIENT", "SATISFIED", "INSUFFICIENT"]
        );
        assert!(result["claims"][2].get("reason").is_none());
        agreement[SERVED_SIGNATURE_DID_NOT_VERIFY] = json!(true);
        assert_eq!(
            built(agreement)["claims"][2]["reason"],
            BAD_SIGNATURE_REASON
        );
    }

    /// A verifier holding only the companion checks every proof: the
    /// statement verifies and states the size and peaks, and each item's path
    /// climbs from the record's id to them. A record the ledger does not hold
    /// is listed without a proof.
    #[test]
    fn every_proof_verifies_from_the_companion_alone() {
        use cll::mmr::{pos_to_leaf_index, root_from_peaks, InclusionProof};

        let dir = tempfile::tempdir().unwrap();
        let key = ed25519_dalek::SigningKey::from_bytes(&[0x5e; 32]);
        crate::evidence_request_parity::corpus_ledger_dir(dir.path(), &key);
        let key_id = hex::encode(key.verifying_key().to_bytes());
        let mut records: Vec<String> = crate::evidence_request_parity::corpus_ledger()
            .iter()
            .map(|r| r["capsule_id"].as_str().unwrap().to_string())
            .collect();
        records.push(digest('a'));
        let companion = Proofs::of(dir.path(), &key_id, &records).companion(&records);

        let statement =
            hex::decode(companion["checkpoint"]["statement"].as_str().unwrap()).unwrap();
        assert_eq!(
            companion["checkpoint"]["digest"],
            hex::encode(Sha256::digest(&statement))
        );
        let verified = cll::checkpoint::verify_checkpoint_cose_offline(&statement);
        assert!(verified.ok, "{:?}", verified.errors);
        let checkpoint = verified.decoded.unwrap();
        let peaks = &checkpoint.new_peak_hashes;
        let proofs = companion["proofs"].as_array().unwrap();
        assert!(!proofs.is_empty(), "{companion:#}");
        for proven in proofs {
            let item = hex::decode(proven["proof"].as_str().unwrap()).unwrap();
            assert_eq!(proven["digest"], hex::encode(Sha256::digest(&item)));
            let (index, path): (u64, Vec<ciborium::Value>) =
                ciborium::from_reader(item.as_slice()).unwrap();
            let leaf = pos_to_leaf_index(index).unwrap();
            let k = cll::mmr::peaks(checkpoint.mmr_size)
                .unwrap()
                .iter()
                .position(|&peak| peak >= index)
                .unwrap();
            let hex_of = |hashes: &[cll::mmr::Hash]| hashes.iter().map(hex::encode).collect();
            let proof = InclusionProof {
                v: 1,
                kind: "inclusion".into(),
                size: checkpoint.mmr_size,
                leaf_index: leaf,
                witness: path
                    .iter()
                    .map(|h| hex::encode(h.as_bytes().unwrap()))
                    .collect(),
                peaks_left: hex_of(&peaks[..k]),
                peaks_right: hex_of(&peaks[k + 1..]),
            };
            let entry: [u8; 32] = hex::decode(proven["record"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
            assert!(cll::mmr::verify_inclusion(
                &root_from_peaks(peaks),
                checkpoint.mmr_size,
                leaf,
                &entry,
                &proof
            ));
        }
        let without = companion["without_proof"].as_array().unwrap();
        assert!(without.contains(&json!(digest('a'))));
        assert_eq!(proofs.len() + without.len(), records.len());
    }

    /// The proofs are under the latest checkpoint: a record only it covers
    /// is proven, and one past it is listed without a proof.
    #[test]
    fn the_latest_checkpoint_decides_which_records_are_proven() {
        let dir = tempfile::tempdir().unwrap();
        let key = ed25519_dalek::SigningKey::from_bytes(&[0x5e; 32]);
        crate::evidence_request_parity::corpus_ledger_dir(dir.path(), &key);
        let ledger = crate::evidence_request_parity::corpus_ledger();
        let cuts = crate::evidence_request_parity::checkpoints_cut_at(
            &ledger,
            &key,
            &[
                (2, "2026-09-28T00:00:00Z"),
                (ledger.len() - 1, "2026-09-28T12:00:00Z"),
            ],
        );
        let lines: String = cuts.iter().map(|c| format!("{}\n", c.line())).collect();
        std::fs::write(
            dir.path().join(crate::evidence_log::CHECKPOINTS_FILE),
            lines,
        )
        .unwrap();

        let record = |i: usize| ledger[i]["capsule_id"].as_str().unwrap().to_string();
        let records = [record(3), record(ledger.len() - 1)];
        let key_id = hex::encode(key.verifying_key().to_bytes());
        let companion = Proofs::of(dir.path(), &key_id, &records).companion(&records);
        assert_eq!(companion["checkpoint"]["digest"], cuts[1].anchor());
        assert_eq!(companion["proofs"].as_array().unwrap().len(), 1);
        assert_eq!(companion["proofs"][0]["record"], records[0]);
        assert_eq!(companion["without_proof"], json!([records[1]]));
    }

    #[test]
    fn rows_not_judged_make_no_result() {
        let unjudged = json!({"coverage": "no_agreement"});
        assert_eq!(
            document(
                &[(digest('c'), unjudged)],
                "2026-12-23T00:00:00Z".into(),
                &Proofs::default()
            ),
            None
        );
    }
}
