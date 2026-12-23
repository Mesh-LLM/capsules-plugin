//! A referee's signed verdict, on the chains it concerns.
//!
//! The referee holds each verdict it issues beside its ledger
//! (`issued-adjudications.jsonl`); a node the verdict concerns holds the ones
//! delivered to it (`received-adjudications.jsonl`, `crate::referee::hold`).
//! Neither file is a chain: each node's chain carries its own
//! `adjudication_issued` / `adjudication_received` record citing the verdict.
//!
//! Delivery is a courier's push over the record-push stream
//! (`deliver_adjudication`); when the receiver refuses it, the courier seals
//! an `adjudication_ack_refused` record, so its own chain shows the decline.
use std::sync::Arc;

use mesh_llm_plugin::{PluginContext, PluginError, PluginResult};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::capsule_evidence::CapsuleState;

/// The member of a record-push body that marks a delivered verdict.
pub const DELIVERY_MARKER: &str = "adjudication_delivery";
pub const DELIVER_OPERATION: &str = "deliver_adjudication";

pub fn is_delivery_body(body: &Value) -> bool {
    body.get(DELIVERY_MARKER).is_some()
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct DeliverAdjudicationArgs {
    /// The node the verdict goes to.
    pub peer_id: String,
    /// The referee's signed verdict record, as it issued it.
    pub verdict_capsule: Value,
}

/// The `deliver_adjudication` tool: push a referee's signed verdict to a node
/// it concerns, as its courier. The receiver's answer comes back unchanged.
/// A refusal is sealed on this node's own chain (`adjudication_ack_refused`)
/// before the answer is returned.
pub async fn deliver(
    args: DeliverAdjudicationArgs,
    context: &mut PluginContext<'_>,
    capsules: Arc<CapsuleState>,
    self_id: Option<String>,
) -> PluginResult<Value> {
    let Some(self_id) = self_id else {
        return Err(PluginError::invalid_request(
            "this node does not know its own peer id yet, so it cannot name itself as the courier",
        ));
    };
    push_verdict(
        context,
        &capsules,
        &args.peer_id,
        &self_id,
        &args.verdict_capsule,
    )
    .await
    .map_err(|error| PluginError::internal(error.to_string()))
}

/// Push `verdict_capsule` to `peer_id` as its courier (`self_id`) and return
/// the receiver's answer; a refusal is sealed on this node's chain first
/// (`adjudication_ack_refused`).
pub(crate) async fn push_verdict(
    context: &mut PluginContext<'_>,
    capsules: &CapsuleState,
    peer_id: &str,
    self_id: &str,
    verdict_capsule: &Value,
) -> anyhow::Result<Value> {
    let verdict_id = verdict_capsule
        .get("capsule_id")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty())
        .ok_or_else(|| anyhow::anyhow!("verdict_capsule has no capsule_id"))?
        .to_string();
    let body = json!({ DELIVERY_MARKER: 1, "verdict_capsule": verdict_capsule });
    let reply =
        crate::record_push_bridge::send_push(context, peer_id, self_id, &body, None).await?;
    if let Some(reason) = reply.get("reason").and_then(Value::as_str) {
        let digest = hex::encode(Sha256::digest(reply.to_string().as_bytes()));
        let refused = crate::producer::capsule::RefusedDelivery {
            verdict_capsule_id: &verdict_id,
            refused_by: peer_id,
            reason,
            refusal_digest: &digest,
            refusal_key_id: reply.get("key_id").and_then(Value::as_str),
            refused_at: &crate::producer::timestamp::utc_now_iso8601(),
        };
        capsules.emit_adjudication_ack_refused(&refused)?;
    }
    Ok(reply)
}

/// The held verdict files beside the ledger, as an earlier run may have
/// left them.
pub const ISSUED_ADJUDICATIONS_FILENAME: &str = "issued-adjudications.jsonl";
pub const RECEIVED_ADJUDICATIONS_FILENAME: &str = "received-adjudications.jsonl";

fn held_verdict(ledger_dir: &std::path::Path, verdict_capsule_id: &str) -> Option<Value> {
    for file in [
        ISSUED_ADJUDICATIONS_FILENAME,
        RECEIVED_ADJUDICATIONS_FILENAME,
    ] {
        let Ok(text) = std::fs::read_to_string(ledger_dir.join(file)) else {
            continue;
        };
        for line in text.lines() {
            let Ok(held) = serde_json::from_str::<Value>(line) else {
                continue;
            };
            if held.get("verdict_capsule_id").and_then(Value::as_str) == Some(verdict_capsule_id) {
                if let Some(capsule) = held.get("verdict_capsule") {
                    return Some(capsule.clone());
                }
            }
        }
    }
    None
}

/// Give each row's `not_comparable` verdict the reason its referee sealed
/// (`not_comparable_because`, #724), read from the verdict record held here:
/// the block this node seals about a delivered verdict does not repeat it.
/// The row's `verdict_capsule_id` comes from this node's chain, so a held
/// record is believed only when its content still has that id: a verdict
/// record not held, altered, or sealing no reason adds nothing.
pub fn attach_reasons(pane: &mut Value, ledger_dir: &std::path::Path) {
    let reasons = held_reasons(ledger_dir);
    let rows = pane.get_mut("rows").and_then(Value::as_array_mut);
    for row in rows.into_iter().flatten() {
        for member in ["adjudication", "adjudication_issued"] {
            let Some(shown) = row.get_mut(member).and_then(Value::as_object_mut) else {
                continue;
            };
            if shown.get("verdict").and_then(Value::as_str) != Some("not_comparable") {
                continue;
            }
            let because = shown
                .get("verdict_capsule_id")
                .and_then(Value::as_str)
                .and_then(|id| reasons.get(id));
            if let Some(because) = because {
                shown.insert("not_comparable_because".into(), json!(because));
            }
        }
    }
}

/// The sealed `not_comparable_because` of each held verdict record whose
/// content has the id it states, by that id, read once for a whole page.
fn held_reasons(ledger_dir: &std::path::Path) -> std::collections::HashMap<String, String> {
    let mut reasons = std::collections::HashMap::new();
    for file in [
        ISSUED_ADJUDICATIONS_FILENAME,
        RECEIVED_ADJUDICATIONS_FILENAME,
    ] {
        let Ok(text) = std::fs::read_to_string(ledger_dir.join(file)) else {
            continue;
        };
        for line in text.lines() {
            let Ok(held) = serde_json::from_str::<Value>(line) else {
                continue;
            };
            let capsule = &held["verdict_capsule"];
            let (Some(id), Some(because)) = (
                capsule["capsule_id"].as_str(),
                capsule
                    .pointer(
                        "/model_attestation/compute_attestation/adjudication/not_comparable_because",
                    )
                    .and_then(Value::as_str),
            ) else {
                continue;
            };
            if crate::referee::half::record_checks(capsule) {
                reasons.insert(id.to_string(), because.to_string());
            }
        }
    }
    reasons
}

/// `issued` / `received` when this node's chain records the verdict.
fn recorded_as(ledger_dir: &std::path::Path, verdict_capsule_id: &str) -> Option<&'static str> {
    let text = crate::chain_store::chain_string(ledger_dir);
    for line in text.lines() {
        let Ok(record) = crate::producer::jcs::decode_record(line.as_bytes()) else {
            continue;
        };
        let Some(attestation) = record.pointer("/model_attestation/compute_attestation") else {
            continue;
        };
        for (block, kind) in [
            (
                crate::producer::capsule::ADJUDICATION_ISSUED_BLOCK,
                "issued",
            ),
            (
                crate::producer::capsule::ADJUDICATION_RECEIVED_BLOCK,
                "received",
            ),
        ] {
            if attestation
                .pointer(&format!("/{block}/verdict_capsule_id"))
                .and_then(Value::as_str)
                == Some(verdict_capsule_id)
            {
                return Some(kind);
            }
        }
    }
    None
}

/// `http/ledger/verdict?capsule_id=`: one held verdict. `verify_ok` is true
/// only when it verifies as signed, with its announced key, by the referee
/// it names (`crate::referee::hold::verdict_facts`). The signature's own
/// check (`signed_by_key_id` / `signature_error`) and how this node's chain
/// records it (`recorded_as`) are reported beside it. `null` capsule when
/// none is held.
pub fn verdict_json(ledger_dir: &std::path::Path, verdict_capsule_id: &str) -> Value {
    let peer_keys = crate::peer_keys::registry();
    verdict_json_with(ledger_dir, verdict_capsule_id, peer_keys.as_deref())
}

fn verdict_json_with(
    ledger_dir: &std::path::Path,
    verdict_capsule_id: &str,
    peer_keys: Option<&str>,
) -> Value {
    let Some(capsule) = held_verdict(ledger_dir, verdict_capsule_id) else {
        return json!({ "capsule": null, "signed_by_key_id": null, "verify_ok": false });
    };
    let candidates: Vec<_> = crate::peer_keys::ml_dsa_keys_in(peer_keys)
        .iter()
        .filter_map(|k| crate::producer::cose::ml_dsa_key(k))
        .collect();
    let signature =
        crate::producer::cose::verify_producer_envelope_with_keys(&capsule, &candidates)
            .map(|verified| verified.key_id)
            .map_err(|e| e.to_string());
    let recorded = recorded_as(ledger_dir, verdict_capsule_id);
    let referee = capsule
        .pointer("/model_attestation/compute_attestation/adjudication/referee_node_id")
        .cloned()
        .unwrap_or(Value::Null);
    let verified = crate::referee::hold::verdict_facts(&capsule, peer_keys).is_some();
    json!({
        "signed_by_key_id": signature.as_ref().ok(),
        "verify_ok": verified,
        "signature_error": signature.as_ref().err(),
        // Only from a record whose content still has the id asked for.
        "not_comparable_because": held_reasons(ledger_dir).get(verdict_capsule_id),
        "recorded_as": recorded,
        "referee_node_id": referee,
        "capsule": capsule,
    })
}

// ---------------------------------------------------------------------
// A receipt audit, delivered to the node it is about (#613)
// ---------------------------------------------------------------------

/// The member of a record-push body that marks a delivered receipt audit.
/// The body is `{"receipt_audit_delivery": 1, "audit_capsule": <the
/// requesting node's sealed `receipt_audit` record>, "exchange_capsule":
/// <that node's sealed record of the exchange it audited>}`.
pub const AUDIT_DELIVERY_MARKER: &str = "receipt_audit_delivery";
pub const AUDIT_DELIVERY_VERSION: u64 = 1;
/// The receipt audits held beside the ledger, as the verdicts are
/// ([`RECEIVED_ADJUDICATIONS_FILENAME`]): never part of `capsules.jsonl`, the
/// bridge seals the `receipt_audit_received` record that cites each.
pub const RECEIVED_AUDITS_FILENAME: &str = "received-receipt-audits.jsonl";

pub const REASON_AUDIT_UNVERIFIED: &str = "audit_unverified";
pub const REASON_AUDIT_NOT_A_RESULT: &str = "audit_not_a_result";
pub const REASON_AUDIT_NOT_ABOUT_THIS_NODE: &str = "not_about_this_node";
pub const REASON_AUDIT_REQUEST_MALFORMED: &str = "request_malformed";

pub fn is_audit_delivery_body(body: &Value) -> bool {
    body.get(AUDIT_DELIVERY_MARKER).is_some()
}

/// Hold a receipt audit delivered over record-push by `sender`, the node that
/// ran it (ISH §5.4, SH-17). `Ok(reply)` when it is held (or already was),
/// `Err(reason)` for the caller to refuse with. What this checks, in order:
///
/// 1. the body is exactly the marker and the two records;
/// 2. both records verify, and both are signed by the key `sender` announced:
///    the audit is the requesting node's own, and so is the exchange record it
///    cites (`exchange_capsule_id`);
/// 3. the audit's status is `passed` or `failed` (any other status is not a
///    result and is never held) and it states its attempt;
/// 4. the audit names this node as its target and `sender` is not this node;
/// 5. the exchange record is of an exchange this node served: it shares a
///    correlation id with a record of this node's own that names this node
///    as its server.
///
/// A repeat delivery of the same audit is answered from what is held. A later
/// record of an attempt already held is held too: which one counts is decided
/// when counting, by this node's log order (SH-17).
pub fn hold_delivered_audit(
    node: &crate::referee::hold::Node<'_>,
    body: &Value,
    sender: &str,
    now: &str,
) -> std::io::Result<Result<Value, &'static str>> {
    use crate::referee::half::{record_checks, served_by, signer_in};
    let exact = body.as_object().is_some_and(|o| {
        o.len() == 3 && o.contains_key("audit_capsule") && o.contains_key("exchange_capsule")
    });
    if body.get(AUDIT_DELIVERY_MARKER).and_then(Value::as_u64) != Some(AUDIT_DELIVERY_VERSION)
        || !exact
    {
        return Ok(Err(REASON_AUDIT_REQUEST_MALFORMED));
    }
    let (audit, exchange) = (&body["audit_capsule"], &body["exchange_capsule"]);
    let text = |v: &Value, key: &str| -> Option<String> {
        v.get(key)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    let (Some(audit_id), Some(exchange_id)) =
        (text(audit, "capsule_id"), text(exchange, "capsule_id"))
    else {
        return Ok(Err(REASON_AUDIT_REQUEST_MALFORMED));
    };
    let member = audit
        .pointer("/model_attestation/compute_attestation/x-mesh-poc-v1/receipt_audit")
        .and_then(Value::as_object);
    let Some(member) = member else {
        return Ok(Err(REASON_AUDIT_REQUEST_MALFORMED));
    };
    let signed_by_sender = |record: &Value| {
        signer_in(record, node.peer_keys).is_some_and(|signed| {
            crate::peer_keys::gives_key(node.peer_keys, sender, &signed)
                && record.get("key_id").and_then(Value::as_str) == Some(signed.as_str())
        })
    };
    if !record_checks(audit)
        || !record_checks(exchange)
        || !signed_by_sender(audit)
        || !signed_by_sender(exchange)
        || crate::producer::capsule::audited_exchange(audit) != Some(exchange_id.as_str())
    {
        return Ok(Err(REASON_AUDIT_UNVERIFIED));
    }
    let status = member
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let attempt = member
        .get("attempt_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    if !matches!(status, "passed" | "failed") {
        return Ok(Err(REASON_AUDIT_NOT_A_RESULT));
    }
    let Some(attempt) = attempt else {
        return Ok(Err(REASON_AUDIT_REQUEST_MALFORMED));
    };
    let self_id = crate::peer_keys::peer_id_for_key_in(node.peer_keys, node.own_key_id);
    if self_id.is_none()
        || self_id.as_deref() == Some(sender)
        || crate::producer::capsule::audit_target(audit) != self_id.as_deref()
    {
        return Ok(Err(REASON_AUDIT_NOT_ABOUT_THIS_NODE));
    }
    let held = crate::record_push_receive::json_lines(node.ledger_dir, RECEIVED_AUDITS_FILENAME)
        .unwrap_or_default();
    if let Some(row) = held
        .iter()
        .find(|row| row.get("audit_capsule_id").and_then(Value::as_str) == Some(&audit_id))
    {
        return Ok(Ok(audit_reply(row)));
    }
    // The exchange is the one the requester's record and this node's served
    // record both name by a nonce or an exchange id (never `unknown`). The
    // digest binding alone names two requests with the same prompt and answer
    // alike, so it counts only for a served record that carries no nonce or
    // exchange id of its own (a host-served half). A failed exchange is not
    // one this node served (ISH §5.4 item 1).
    let ids_of = |record: &Value| -> (Vec<String>, Vec<String>) {
        crate::evidence_log::record_correlation_ids(record)
            .into_iter()
            .filter(|id| id != "unknown")
            .partition(|id| id.starts_with("exchange-digests:"))
    };
    let (our_bindings, our_ids) = ids_of(exchange);
    // The requester's own record of a failed exchange is not one this node
    // served either.
    let candidates: Vec<Value> = crate::evidence_panes::read_capsule_records(node.ledger_dir)
        .into_iter()
        .filter(|record| {
            served_by(record) == self_id.as_deref()
                && requesting_party(record) == Some(sender)
                && !crate::evidence_panes::is_failed(record)
        })
        .collect();
    // An id both records name wins over the digest binding, wherever the
    // record sits in the log; the binding pairs only a served record that
    // carries no id of its own.
    let by_id = candidates
        .iter()
        .find(|record| ids_of(record).1.iter().any(|id| our_ids.contains(id)));
    let by_binding = || {
        candidates.iter().find(|record| {
            let (bindings, ids) = ids_of(record);
            ids.is_empty() && bindings.iter().any(|id| our_bindings.contains(id))
        })
    };
    let served = if crate::evidence_panes::is_failed(exchange) {
        None
    } else {
        by_id.or_else(by_binding).cloned()
    };
    let Some(served) = served else {
        return Ok(Err(REASON_AUDIT_NOT_ABOUT_THIS_NODE));
    };
    let row = json!({
        "audit_capsule_id": audit_id,
        "status": status,
        "requesting_node_id": sender,
        "exchange_capsule_id": exchange_id,
        "attempt_id": attempt,
        "held_exchange_capsule_id": served.get("capsule_id").and_then(Value::as_str),
        "received_at": now,
        "audit_capsule": audit,
    });
    crate::record_push_receive::append(node.ledger_dir, RECEIVED_AUDITS_FILENAME, &row)?;
    Ok(Ok(audit_reply(&row)))
}

/// The node this node's own record says asked for the exchange
/// (`serving_provenance.requesting_party`, taken from the authenticated
/// connection). `unknown` names no one. A delivered audit counts only from
/// that node (ISH §5.4 item 1): another node that learned the exchange id
/// could otherwise sign its own "exchange record" and put a result on this
/// node's history.
fn requesting_party(record: &Value) -> Option<&str> {
    record
        .pointer("/model_attestation/compute_attestation/x-mesh-poc-v1/serving_provenance/requesting_party")
        .and_then(Value::as_str)
        .filter(|party| !party.is_empty() && *party != "unknown")
}

fn audit_reply(held: &Value) -> Value {
    let mut facts = held.as_object().cloned().unwrap_or_default();
    facts.remove("audit_capsule");
    json!({"status": "received", "receipt_audit": facts})
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Value {
        serde_json::from_str(include_str!("../tests/fixtures/referee-verdict.json")).unwrap()
    }

    #[test]
    fn a_verdict_the_reference_referee_signed_verifies_here() {
        let fx = fixture();
        let key = crate::producer::cose::verify_producer_envelope(&fx["verdict_capsule"])
            .expect("verifies");
        assert_eq!(json!(key), fx["referee_key_id"]);
    }

    fn held_dir(recorded: bool) -> (tempfile::TempDir, String) {
        let dir = tempfile::tempdir().unwrap();
        let capsule = fixture()["verdict_capsule"].clone();
        let id = capsule["capsule_id"].as_str().unwrap().to_string();
        let held = json!({ "verdict_capsule_id": id, "verdict_capsule": capsule });
        std::fs::write(
            dir.path().join(RECEIVED_ADJUDICATIONS_FILENAME),
            format!("{held}\n"),
        )
        .unwrap();
        if recorded {
            let record = json!({ "model_attestation": { "compute_attestation": {
                "adjudication_received": { "verdict_capsule_id": id } } } });
            std::fs::write(dir.path().join("capsules.jsonl"), format!("{record}\n")).unwrap();
        }
        (dir, id)
    }

    #[test]
    fn a_held_verdict_verifies_only_under_its_referees_announced_key() {
        let (dir, id) = held_dir(true);
        let out = verdict_json_with(dir.path(), &id, None);
        assert_eq!(
            out["verify_ok"],
            json!(false),
            "no announced key for its referee"
        );
        assert_eq!(out["recorded_as"], json!("received"));
        assert_eq!(out["signed_by_key_id"], fixture()["referee_key_id"]);

        // A verdict from the referee corpus, with the corpus's announced keys.
        let corpus = crate::record_push_parity::read_json(
            &crate::referee::parity::referee_dir().join("corpus/hold.json"),
        );
        let case = &corpus["cases"][0];
        let body: Value =
            serde_json::from_str(case["pushes"][0]["body"].as_str().unwrap()).unwrap();
        let capsule = body["verdict_capsule"].clone();
        let id = capsule["capsule_id"].as_str().unwrap().to_string();
        let dir = tempfile::tempdir().unwrap();
        let held = json!({ "verdict_capsule_id": id, "verdict_capsule": capsule });
        std::fs::write(
            dir.path().join(RECEIVED_ADJUDICATIONS_FILENAME),
            format!("{held}\n"),
        )
        .unwrap();
        let keys = case["node"]["peer_keys_env"].as_str();
        assert_eq!(
            verdict_json_with(dir.path(), &id, keys)["verify_ok"],
            json!(true)
        );
        assert_eq!(
            verdict_json_with(dir.path(), &id, Some("{}"))["verify_ok"],
            json!(false),
            "the same record, with its referee's key not announced"
        );
    }

    #[test]
    fn an_altered_held_verdict_does_not_verify() {
        let (dir, id) = held_dir(true);
        let path = dir.path().join(RECEIVED_ADJUDICATIONS_FILENAME);
        let altered = std::fs::read_to_string(&path)
            .unwrap()
            .replace("contradicted:", "contradicted:x");
        std::fs::write(&path, altered).unwrap();
        let out = verdict_json(dir.path(), &id);
        assert_eq!(out["verify_ok"], json!(false));
        assert!(out["signature_error"].is_string());
    }

    #[test]
    fn an_unknown_verdict_is_null_not_an_error() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            verdict_json(dir.path(), &"0".repeat(64))["capsule"],
            Value::Null
        );
    }

    /// A held verdict its referee signed with ML-DSA (the reference verdict,
    /// enveloped again; its `capsule_id` unchanged) verifies under the
    /// ML-DSA key listed for that referee, and under no other entry
    /// (Mesh-LLM/capsules-plugin#465).
    #[test]
    fn a_held_verdict_signed_with_ml_dsa_verifies_under_its_referees_listed_key() {
        let key = capsule_evidence_lib::mldsa::MlDsaSigningKey::from_seed(
            agent_action_capsule::cosekey::ALG_MLDSA65,
            &[13; 32],
        )
        .unwrap();
        let mut capsule = fixture()["verdict_capsule"].clone();
        let fields = capsule.as_object_mut().unwrap();
        fields.remove("signature");
        fields.remove("key_id");
        capsule_evidence_lib::capsule::attach_producer_envelope(&mut capsule, &key).unwrap();
        let referee = capsule
            .pointer("/model_attestation/compute_attestation/adjudication/referee_node_id")
            .and_then(Value::as_str)
            .unwrap()
            .to_string();
        let id = capsule["capsule_id"].as_str().unwrap().to_string();
        let dir = tempfile::tempdir().unwrap();
        let held = json!({ "verdict_capsule_id": id, "verdict_capsule": capsule });
        std::fs::write(
            dir.path().join(RECEIVED_ADJUDICATIONS_FILENAME),
            format!("{held}\n"),
        )
        .unwrap();
        let thumb = capsule_evidence_lib::cose::key_id(&key);
        let listed = json!({ referee.as_str(): hex::encode(key.public_key()) }).to_string();
        let out = verdict_json_with(dir.path(), &id, Some(&listed));
        assert_eq!(out["signed_by_key_id"], json!(thumb), "{out}");
        assert_eq!(out["verify_ok"], json!(true), "{out}");

        let elsewhere = json!({ "another-referee": hex::encode(key.public_key()) }).to_string();
        let out = verdict_json_with(dir.path(), &id, Some(&elsewhere));
        assert_eq!(out["verify_ok"], json!(false), "{out}");
        let out = verdict_json_with(dir.path(), &id, Some("{}"));
        assert_eq!(out["verify_ok"], json!(false), "{out}");
    }

    /// A `not_comparable` row carries the reason its held verdict record
    /// seals; a ruling of another kind, an unheld record, or a record altered
    /// since it was sealed, carries none.
    #[test]
    fn a_not_comparable_row_carries_the_sealed_reason() {
        let key = capsule_evidence_lib::mldsa::MlDsaSigningKey::from_seed(
            agent_action_capsule::cosekey::ALG_MLDSA65,
            &[13; 32],
        )
        .unwrap();
        let mut capsule = fixture()["verdict_capsule"].clone();
        let fields = capsule.as_object_mut().unwrap();
        fields.remove("signature");
        fields.remove("key_id");
        fields.remove("capsule_id");
        capsule["model_attestation"]["compute_attestation"]["adjudication"]
            ["not_comparable_because"] = json!("weights_differ");
        capsule["capsule_id"] =
            json!(capsule_evidence_lib::jcs::compute_capsule_id(&capsule).unwrap());
        capsule_evidence_lib::capsule::attach_producer_envelope(&mut capsule, &key).unwrap();
        let id = capsule["capsule_id"].as_str().unwrap().to_string();
        let dir = tempfile::tempdir().unwrap();
        let held_file = dir.path().join(ISSUED_ADJUDICATIONS_FILENAME);
        let hold = |capsule: &Value| {
            let held = json!({ "verdict_capsule_id": id, "verdict_capsule": capsule });
            std::fs::write(&held_file, format!("{held}\n")).unwrap();
        };
        hold(&capsule);
        let served =
            |id: &str| verdict_json_with(dir.path(), id, None)["not_comparable_because"].clone();
        assert_eq!(served(&id), json!("weights_differ"));
        let shown =
            |verdict: &str, id: &str| json!({ "verdict": verdict, "verdict_capsule_id": id });
        let rows = || {
            json!({ "rows": [
                { "adjudication": shown("not_comparable", &id),
                  "adjudication_issued": shown("not_comparable", &id) },
                { "adjudication": shown("corroborated", &id) },
                { "adjudication": shown("not_comparable", "unheld") },
            ] })
        };
        let reason = |pane: &Value, row: usize, member: &str| {
            pane["rows"][row][member]["not_comparable_because"].clone()
        };
        let mut pane = rows();
        attach_reasons(&mut pane, dir.path());
        assert_eq!(reason(&pane, 0, "adjudication"), json!("weights_differ"));
        assert_eq!(
            reason(&pane, 0, "adjudication_issued"),
            json!("weights_differ")
        );
        assert_eq!(reason(&pane, 1, "adjudication"), Value::Null);
        assert_eq!(reason(&pane, 2, "adjudication"), Value::Null);

        capsule["model_attestation"]["compute_attestation"]["adjudication"]
            ["not_comparable_because"] = json!("sampled");
        hold(&capsule);
        let mut pane = rows();
        attach_reasons(&mut pane, dir.path());
        assert_eq!(reason(&pane, 0, "adjudication"), Value::Null);
        assert_eq!(served(&id), Value::Null);
    }
}
