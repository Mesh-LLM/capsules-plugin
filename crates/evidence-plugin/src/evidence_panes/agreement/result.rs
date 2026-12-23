// SPDX-License-Identifier: BSD-3-Clause

//! The rows' requirement results as one Evidence Result v0 document
//! (capsules-plugin#732): three claims for each row judged under a session,
//! read from the row's `agreement` object. No verdict is decided here; this
//! adds each claim's sufficiency and the records it cites.

use evidence_result::document::{
    Aggregate, Buckets, Claim, ClaimBody, Coverage, DigestRef, DisclosedStatus, Extensions, Grade,
    Presentation, ResultDocument, ResultVersion, Sufficiency, Tier, Verdict,
};
use serde_json::{json, Value};

use super::{EVALUATION_FAILED, SERVED_HALF_NOT_HELD, SERVED_SIGNATURE_DID_NOT_VERIFY};
use crate::agreement::CONTRACT_REF;

/// Spec section 4.4's token for a needed record set aside for its signature.
const BAD_SIGNATURE_REASON: &str = "capsule_signature_did_not_verify";
/// The extension member (section 8a) saying what `reason` has no token for.
const NOTE: &str = "x-capsules-note";

/// The Result over every judged row of `rows` (each `(exchange record id,
/// agreement)`), or `None` when none is judged. A document the gate refuses
/// is logged and not served.
pub(super) fn document(rows: &[(String, Value)], generated_at: String) -> Option<Value> {
    let claims: Vec<Claim> = rows
        .iter()
        .flat_map(|(id, agreement)| claims(id, agreement))
        .collect();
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
        Ok(_) => Some(document),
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
        // No witness receipt is among what a claim cites.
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
        document(&[(digest('c'), agreement)], "2026-12-23T00:00:00Z".into())
            .expect("a judged row makes a Result the gate accepts")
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
    fn a_missing_record_is_a_gap_that_cites_the_agreement() {
        let result = built(row(
            Value::Null,
            Some(SERVED_HALF_NOT_HELD),
            ["not_evaluable"; 3],
        ));
        assert_eq!(sufficiencies(&result), ["INSUFFICIENT", "GAP", "GAP"]);
        assert_eq!(result["claims"][1]["evidence"][0]["digest"], digest('a'));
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

    #[test]
    fn rows_not_judged_make_no_result() {
        let unjudged = json!({"coverage": "no_agreement"});
        assert_eq!(
            document(&[(digest('c'), unjudged)], "2026-12-23T00:00:00Z".into()),
            None
        );
    }
}
