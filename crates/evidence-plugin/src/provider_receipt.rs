//! `GET provider-receipt-bundle`: the provider's own receipt for one paid
//! exchange, served or failed, as an Evidence Bundle that capsule-viewer renders
//! (Mesh-LLM/capsules-plugin#134; Steven's ruling on #146: each side keeps its
//! half, and the counterparty's receipt is what its half says: the model and
//! what was paid, never the inference content).
//!
//! It is not a deal. The provider's half is the records it already seals: the
//! exchange record it served (`x-mesh-poc-v1`, role `served`: the model, the
//! digests), or its record that the exchange failed (#399), and its `payee_observed` settlement legs (what it received). The
//! typed seller deal the profile asks of a seller needs an offer, an
//! acceptance and an authority this node does not make, so none is sealed.
//!
//! Which legs belong to which exchange is the node's own note
//! ([`PROVIDER_LINKS_FILE`], the payment hash, written before the leg is
//! sealed): a leg names no exchange itself. The bundle is owner-only and producer-selected, like the
//! payer's ([`crate::deal_receipt`]); it carries those records and no
//! payload, so the digests stay and no inference content or payer identity
//! beyond what the records name is in it.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use mesh_llm_plugin::{http, DeclarativePluginBuilder, PluginError};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{json, Map, Value};

use crate::checkpoint_cadence::CheckpointHandle;
use crate::deal_receipt::{selected_bundle, Error, Selection};
use crate::evidence_log::{self, LedgerIndex};

/// One `{"exchange_id", "payment_hash"}` line per payment this node received
/// and sealed a `payee_observed` leg for: the host's exchange id it was for.
pub const PROVIDER_LINKS_FILE: &str = "provider-links.jsonl";

/// Why no bundle is given.
#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The lookup found no payment record linked to that exchange. The node
    /// may still hold lifecycle records of one (no wallet amounts, or a terms
    /// leg not yet here), so the words claim only the lookup.
    NoPayment,
    /// The exchange record this node served is not in its ledger (or not
    /// the only one).
    NoExchange,
    /// No signed checkpoint covers the records yet.
    NotCheckpointed,
}

impl Refusal {
    pub(crate) fn why(&self) -> &'static str {
        match self {
            Refusal::NoPayment => "this node found no payment record linked to that exchange",
            Refusal::NoExchange => "this node holds no single served record for that exchange",
            Refusal::NotCheckpointed => "no signed checkpoint covers the records yet",
        }
    }
}

/// What building the bundle ran into.
#[derive(Debug)]
pub enum Failure {
    Refused(Refusal),
    Failed(String),
}

impl From<Error> for Failure {
    fn from(e: Error) -> Self {
        match e {
            // The shared builder refuses for one reason only: no checkpoint.
            Error::Refused(_) => Failure::Refused(Refusal::NotCheckpointed),
            Error::Failed(why) => Failure::Failed(why),
        }
    }
}

impl From<Refusal> for Failure {
    fn from(r: Refusal) -> Self {
        Failure::Refused(r)
    }
}

/// Note that the payment `payment_hash` was received for `exchange_id`. A
/// last line a crash cut short is ended first (the deal flow's append).
pub fn note_payment(
    ledger_dir: &Path,
    exchange_id: &str,
    payment_hash: &str,
) -> std::io::Result<()> {
    // One writer at a time: the append ends a torn last line first, which two
    // concurrent appends would mistake for each other's unfinished line.
    static WRITER: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _one = WRITER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    crate::deal_flow::append_line(
        &ledger_dir.join(PROVIDER_LINKS_FILE),
        &json!({"exchange_id": exchange_id, "payment_hash": payment_hash}),
    )
}

/// The legs for `exchange_id`: the `payee_observed` records whose payment
/// hash is one noted for it, in ledger order. Read from the capsules file
/// off the index lock, parsing only lines that name a noted hash.
fn legs_of(ledger_dir: &Path, exchange_id: &str) -> std::io::Result<Vec<String>> {
    let notes = match std::fs::read(ledger_dir.join(PROVIDER_LINKS_FILE)) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut hashes: Vec<String> = Vec::new();
    for line in notes.split(|b| *b == b'\n') {
        let Ok(v) = serde_json::from_slice::<Value>(line) else {
            continue;
        };
        if v.get("exchange_id").and_then(Value::as_str) != Some(exchange_id) {
            continue;
        }
        if let Some(hash) = v.get("payment_hash").and_then(Value::as_str) {
            if !hashes.iter().any(|h| h == hash) {
                hashes.push(hash.to_string());
            }
        }
    }
    if hashes.is_empty() {
        return Ok(Vec::new());
    }
    // The chain's lines (`chain_store::chain_text`, the stores or a flat
    // `capsules.jsonl`).
    let Some(chain) = crate::chain_store::chain_text(ledger_dir)? else {
        return Ok(Vec::new());
    };
    let mut legs = Vec::new();
    for line in chain.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
        let text = String::from_utf8_lossy(line);
        if !hashes.iter().any(|h| text.contains(h.as_str())) {
            continue;
        }
        let Ok(capsule) = crate::producer::jcs::decode_record(line) else {
            continue;
        };
        let leg = capsule.get("settlement");
        let paid = leg
            .and_then(|l| l.pointer("/payment_ref/value"))
            .and_then(Value::as_str);
        if leg.and_then(|l| l.get("leg")).and_then(Value::as_str) == Some("payee_observed")
            && paid.is_some_and(|p| hashes.iter().any(|h| h == p))
        {
            if let Some(id) = capsule.get("capsule_id").and_then(Value::as_str) {
                legs.push(id.to_string());
            }
        }
    }
    Ok(legs)
}

/// The single record of the host's `exchange_id` that is this node's own
/// half as its provider: a record with the mesh exchange block
/// (`x-mesh-poc-v1`) that names that id as its own and is labelled `served`,
/// or `failed` while the block keeps the provider's role (`served`, or none).
/// A failed exchange leaves a record on each side and each side holds its
/// half (Steven's u1578 E and F, evidencebook#205), so a provider paid for an
/// exchange that failed roots its bundle there (#399). The lifecycle and
/// settlement records the node seals for the same id are not it, nor is the
/// requester's failed half or the summary of failures not sealed one by one
/// (not one exchange).
fn exchange_record(index: &LedgerIndex, exchange_id: &str) -> Option<String> {
    let view = index.view().ok()?;
    let mut own = index.correlated(exchange_id).iter().filter_map(|&i| {
        let record = view.record_at(i)?;
        let capsule = crate::producer::jcs::decode_record(&record.body).ok()?;
        let poc = capsule.pointer("/model_attestation/compute_attestation/x-mesh-poc-v1")?;
        let named = poc
            .pointer("/serving_provenance/exchange_id")
            .and_then(Value::as_str);
        let provider_side = match crate::evidence_panes::label_role(&capsule) {
            "served" => true,
            "failed" => {
                matches!(
                    poc.get("role").and_then(Value::as_str),
                    None | Some("served")
                ) && poc.get("unsealed_failures").is_none()
            }
            _ => false,
        };
        (named == Some(exchange_id) && provider_side).then_some(record.digest)
    });
    let first = own.next()?;
    own.next().is_none().then_some(first)
}

/// The provider's receipt bundle for the host's `exchange_id`.
pub fn bundle(ledger_dir: &Path, node_key_id: &str, exchange_id: &str) -> Result<Value, Failure> {
    let unreadable =
        |e: std::io::Error| Failure::Failed(format!("the ledger is not readable: {e}"));
    let noted = legs_of(ledger_dir, exchange_id).map_err(unreadable)?;
    let built = evidence_log::with_index(ledger_dir, node_key_id, |index| {
        let legs: Vec<String> = noted
            .into_iter()
            .filter(|id| index.leaf_index_of(id).is_some())
            .collect();
        if legs.is_empty() {
            return Err(Refusal::NoPayment.into());
        }
        let exchange = exchange_record(index, exchange_id).ok_or(Refusal::NoExchange)?;
        let mut ids = vec![exchange.clone()];
        ids.extend(legs);
        let bundle = selected_bundle(
            index,
            node_key_id,
            Selection {
                root: &exchange,
                ids: &ids,
                disclosures: BTreeMap::new(),
                extensions: Map::new(),
            },
        )?;
        Ok::<_, Failure>((bundle, exchange))
    })
    .map_err(unreadable)?;
    built.map(|(mut bundle, exchange)| {
        crate::other_side::attach(
            &mut bundle,
            ledger_dir,
            &exchange,
            crate::other_side::Holder::Provider,
        );
        bundle
    })
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ProviderReceiptArgs {
    /// The host's exchange id (the Logs request's).
    pub exchange_id: Value,
}

/// `{"state": "bundle", "bundle": "<JSON text>"}` (`deal_receipt::bundle_answer`),
/// or `{"state": "refused", "why": ...}`.
pub fn answer(ledger_dir: &Path, node_key_id: &str, exchange_id: &Value) -> Result<Value, String> {
    let Some(id) = exchange_id
        .as_str()
        .filter(|s| !s.is_empty() && s.len() <= 256)
    else {
        return Err("exchange_id must be a non-empty string".into());
    };
    match bundle(ledger_dir, node_key_id, id) {
        Ok(bundle) => Ok(crate::deal_receipt::bundle_answer(&bundle)),
        Err(Failure::Refused(r)) => Ok(json!({"state": "refused", "why": r.why()})),
        Err(Failure::Failed(why)) => Err(why),
    }
}

/// `builder` with the `provider-receipt-bundle` route declared. A checkpoint
/// is cut first when none covers the records yet (this may write to the log
/// and contact witnesses).
pub fn with_route(
    builder: DeclarativePluginBuilder,
    capsules: Arc<crate::capsule_evidence::CapsuleState>,
    checkpoints: Option<CheckpointHandle>,
) -> DeclarativePluginBuilder {
    builder.http_item(
        http::get("/provider-receipt-bundle")
            .binding_id("evidence_provider_receipt_bundle")
            .description(
                "The provider's own receipt for one paid exchange, served or failed: the model \
                 and the payment it received, for the viewer to render. Cuts a signed checkpoint when none \
                 covers the records yet.",
            )
            .input::<ProviderReceiptArgs>()
            .handle(move |args, _context| {
                let capsules = capsules.clone();
                let checkpoints = checkpoints.clone();
                Box::pin(async move {
                    let ledger_dir = capsules.ledger_dir().to_path_buf();
                    let node_key_id = crate::commitment::key_id(capsules.signing_key());
                    let exchange = args.exchange_id;
                    // The ledger is read off the async threads.
                    let last = {
                        let (dir, key, id) =
                            (ledger_dir.clone(), node_key_id.clone(), exchange.clone());
                        tokio::task::spawn_blocking(move || last_record(&dir, &key, &id))
                            .await
                            .ok()
                            .flatten()
                    };
                    if let (Some(handle), Some(last)) = (checkpoints.as_ref(), last) {
                        let _ = handle.coverage_for(&last).await;
                    }
                    tokio::task::spawn_blocking(move || {
                        answer(&ledger_dir, &node_key_id, &exchange)
                    })
                    .await
                    .map_err(|error| {
                        PluginError::internal(format!(
                            "provider receipt task did not complete: {error}"
                        ))
                    })?
                    .map_err(PluginError::internal)
                })
            }),
    )
}

/// The last-sealed of the records the bundle would carry, which a covering
/// checkpoint must reach.
fn last_record(ledger_dir: &Path, node_key_id: &str, exchange: &Value) -> Option<String> {
    let exchange_id = exchange.as_str()?;
    let noted = legs_of(ledger_dir, exchange_id).ok()?;
    evidence_log::with_index(ledger_dir, node_key_id, |index| {
        let mut ids = noted;
        ids.extend(exchange_record(index, exchange_id));
        ids.into_iter()
            .filter_map(|id| Some((index.leaf_index_of(&id)?, id)))
            .max()
            .map(|(_, id)| id)
    })
    .ok()
    .flatten()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::capsule_evidence::CapsuleState;
    use crate::deal_receipt::tests::cut;
    use crate::settlement_legs::tests::{dirs, two_nodes, WALLET};

    pub(crate) const HOST_EXCHANGE: &str = "p-ex";

    /// A provider that served an exchange for the host id `p-ex` and received
    /// its two payments (the legs `two_nodes` seals on node b).
    pub(crate) fn provider(dir: &Path) -> (CapsuleState, String) {
        let (a, _) = (tempfile::tempdir().unwrap(), ());
        two_nodes(a.path(), dir, WALLET);
        let state = CapsuleState::open(dir, "provider-node").unwrap();
        let mut served = crate::capsule_evidence::tests::sample_exchange("payer-node");
        served.exchange_id = Some(HOST_EXCHANGE);
        let exchange = state.emit_for_exchange(&served).unwrap().capsule_id;
        (state, exchange)
    }

    fn key(state: &CapsuleState) -> String {
        crate::commitment::key_id(state.signing_key())
    }

    #[test]
    fn the_provider_gets_its_served_record_and_the_legs_it_noted_and_nothing_else() {
        let (_a, dir) = dirs();
        let (state, exchange) = provider(dir.path());
        // A later, unrelated record is not carried.
        state
            .emit_for_exchange(&crate::capsule_evidence::tests::sample_exchange(
                "someone-else",
            ))
            .unwrap();
        cut(&state);
        let bundle = bundle(state.ledger_dir(), &key(&state), HOST_EXCHANGE)
            .unwrap_or_else(|e| panic!("{e:?}"));
        let records = bundle["records"].as_array().unwrap();
        assert_eq!(records.len(), 3, "the served record and two legs");
        assert_eq!(bundle["root"], json!(exchange));
        let legs: Vec<&Value> = records
            .iter()
            .filter(|r| r.get("settlement").is_some())
            .collect();
        assert_eq!(legs.len(), 2);
        // What the provider received is in the legs, with its unit.
        assert!(legs
            .iter()
            .any(|l| l["settlement"]["received"]["value"] == json!("995")));
        // 1 msat is 1e-11 BTC: the unit is in the amount (assetCode, assetScale).
        assert!(legs.iter().all(|l| {
            l["settlement"]["received"]["assetCode"] == json!("BTC")
                && l["settlement"]["received"]["assetScale"] == json!(11)
        }));
        // No payload is disclosed: the digests stay, no inference content.
        assert!(bundle["disclosures"]
            .as_object()
            .is_none_or(|d| d.is_empty()));
        crate::deal_receipt::tests::assert_selection_only(&bundle);
        let text = serde_json::to_string(&bundle).unwrap();
        assert!(!text.contains("hello"), "no response text");
        assert!(!text.contains("\"content\":\"hi\""), "no prompt text");
        let checked = agent_action_capsule::bundle::verify_bundle_strict(
            &bundle,
            &agent_action_capsule::bundle::StrictOptions {
                require_signature: true,
                witness_directory: None,
                ..Default::default()
            },
        );
        let statuses: Vec<_> = checked
            .claims
            .iter()
            .map(|(name, c)| (*name, c.status.as_str()))
            .collect();
        assert!(statuses
            .iter()
            .all(|(n, s)| *s == "pass" || (*n == "interval_coverage" && *s == "withheld")));
        if let Some(out) = std::env::var_os("PROVIDER_RECEIPT_BUNDLE_OUT") {
            std::fs::write(out, serde_json::to_vec_pretty(&bundle).unwrap()).unwrap();
        }
    }

    /// caps-609 acceptance 5: a paid exchange served through another plugin's
    /// endpoint (an Ollama behind openai-endpoint) is sealed by the observe
    /// path, and the provider's receipt bundle finds that record as its
    /// served half, with the legs it noted.
    #[test]
    fn the_bundle_finds_the_record_of_an_exchange_served_by_another_plugin() {
        let (_a, dir) = dirs();
        let (a, ()) = (tempfile::tempdir().unwrap(), ());
        two_nodes(a.path(), dir.path(), WALLET);
        let state = CapsuleState::open(dir.path(), "provider-node").unwrap();
        let wire = format!(
            r#"{{"exchange_id":"{HOST_EXCHANGE}","dispatch_path":"raw_proxy","phase":"terminal","model":"llama3.2:3b","status":200,"served_by_plugin":"ollama","requested_by_node_id":"payer-node","usage":{{"prompt_tokens":5,"completion_tokens":7,"total_tokens":12}}}}"#
        );
        let envelope: crate::lifecycle_channel::OpenAiExchangeEnvelope =
            serde_json::from_str(&wire).unwrap();
        let sealed = crate::seal_observed_host_exchange(&state, None, &envelope).expect("sealed");
        cut(&state);
        let bundle = bundle(state.ledger_dir(), &key(&state), HOST_EXCHANGE)
            .unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!(bundle["root"], sealed["capsule_id"], "the served record");
        let records = bundle["records"].as_array().unwrap();
        assert_eq!(records.len(), 3, "the served record and two legs");
    }

    #[test]
    fn no_payment_no_served_record_and_no_checkpoint_are_refusals() {
        let (_a, dir) = dirs();
        let (state, _) = provider(dir.path());
        let ask = |id: &str| bundle(state.ledger_dir(), &key(&state), id);
        // Not yet checkpointed.
        assert!(matches!(
            ask(HOST_EXCHANGE),
            Err(Failure::Refused(Refusal::NotCheckpointed))
        ));
        cut(&state);
        assert!(ask(HOST_EXCHANGE).is_ok());
        assert!(matches!(
            ask("unknown"),
            Err(Failure::Refused(Refusal::NoPayment))
        ));
        // A payment noted for an exchange this node holds no served record for.
        note_payment(state.ledger_dir(), "orphan", &"a".repeat(64)).unwrap();
        assert!(matches!(
            ask("orphan"),
            Err(Failure::Refused(Refusal::NoPayment))
        ));
    }

    /// The provider's record that the host's exchange `exchange_id` failed,
    /// or, with `unsealed`, the summary of failures not sealed one by one.
    fn emit_failed(state: &CapsuleState, exchange_id: &str, unsealed: bool) -> String {
        emit_failed_on(
            state,
            exchange_id,
            unsealed,
            crate::lifecycle_channel::DispatchPath::RawProxy,
        )
    }

    /// The same on `path`: `RemoteMesh` is the requester's failed half (this
    /// node routed the exchange to a peer, role `requested`).
    fn emit_failed_on(
        state: &CapsuleState,
        exchange_id: &str,
        unsealed: bool,
        path: crate::lifecycle_channel::DispatchPath,
    ) -> String {
        use crate::capsule_evidence::{HostProvenance, ObservedHostExchange};
        use crate::producer::capsule::{FailedExchange, UnsealedFailures};
        state
            .emit_for_observed_host_exchange(&ObservedHostExchange {
                model: "m",
                exchange_id: Some(exchange_id),
                request_digest: None,
                response_digest: None,
                tool_calls_digest: None,
                reasoning_digest: None,
                usage: None,
                host_provenance: HostProvenance::default(),
                dispatch_path: path,
                nonce: None,
                peer_capsule_id: None,
                peer_capsule_id_provenance: None,
                twin_bracket_id: None,
                response_text_digest: None,
                failure: Some(FailedExchange {
                    price: Default::default(),
                    class: Some("upstream_error".into()),
                    unsealed: unsealed.then(|| UnsealedFailures {
                        count: 3,
                        window_start: "2026-11-27T00:00:00Z".into(),
                        window_s: 60,
                    }),
                }),
            })
            .unwrap()
            .capsule_id
    }

    /// A provider paid for an exchange that failed (the legs `two_nodes`
    /// seals on node b) and its record that it failed.
    fn failed_provider(dir: &Path) -> (CapsuleState, String) {
        let (a, _) = (tempfile::tempdir().unwrap(), ());
        two_nodes(a.path(), dir, WALLET);
        let state = CapsuleState::open(dir, "provider-node").unwrap();
        let failed = emit_failed(&state, HOST_EXCHANGE, false);
        (state, failed)
    }

    /// A failed exchange leaves a record on each side and each side holds its
    /// half (u1578 E and F, evidencebook#205): a provider paid for one gets a
    /// bundle rooted at its failed record, with the legs it noted (#399).
    #[test]
    fn a_paid_failed_exchange_roots_its_bundle_at_the_failed_record() {
        let (_a, dir) = dirs();
        let (state, failed) = failed_provider(dir.path());
        cut(&state);
        let bundle = bundle(state.ledger_dir(), &key(&state), HOST_EXCHANGE)
            .unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!(bundle["root"], json!(failed));
        let records = bundle["records"].as_array().unwrap();
        assert_eq!(records.len(), 3, "the failed record and two legs");
        let root = records
            .iter()
            .find(|r| r["capsule_id"] == json!(failed))
            .unwrap();
        // What the viewer's provider module reads to draw it as failed
        // (capsule-viewer#465): the provider's role, its serving provenance
        // and the failed effect.
        let poc = &root["model_attestation"]["compute_attestation"]["x-mesh-poc-v1"];
        assert_eq!(poc["role"], json!("served"));
        assert_eq!(poc["outcome"], json!("failed"));
        assert!(poc["serving_provenance"].is_object());
        assert!(poc.get("unsealed_failures").is_none());
        assert_eq!(root["effect"]["status"], json!("failed"));
        assert!(records
            .iter()
            .filter(|r| r["capsule_id"] != json!(failed))
            .all(|r| r["settlement"]["leg"] == json!("payee_observed")
                && r["settlement"]["status"] == json!("settled")));
        crate::deal_receipt::tests::assert_selection_only(&bundle);
        let checked = agent_action_capsule::bundle::verify_bundle_strict(
            &bundle,
            &agent_action_capsule::bundle::StrictOptions {
                require_signature: true,
                witness_directory: None,
                ..Default::default()
            },
        );
        for (name, claim) in &checked.claims {
            assert_ne!(
                claim.status.as_str(),
                "fail",
                "{name}: {:?}",
                claim.findings
            );
        }
        if let Some(out) = std::env::var_os("PROVIDER_FAILED_BUNDLE_OUT") {
            std::fs::write(out, serde_json::to_vec_pretty(&bundle).unwrap()).unwrap();
            return;
        }
        // The web UI tests read the committed copy (#427).
        let committed: Value = serde_json::from_str(
            &std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(
                "../../web-ui/src/features/capsules/lib/receipt-fixtures/mesh-provider-failed.bundle.json",
            ))
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            without_per_run_values(committed),
            without_per_run_values(bundle),
            "mesh-provider-failed.bundle.json is stale: rewrite it by running this test \
             with PROVIDER_FAILED_BUNDLE_OUT set to its path"
        );
    }

    /// `bundle` with what differs from run to run, or machine to machine,
    /// blanked: keys, times, hashes, signatures, the version, and what this
    /// host measured of its own binary. Record ids become their position, so
    /// which record names which is still compared, and so are every member's
    /// presence, the log positions and each proof's shape.
    fn without_per_run_values(mut bundle: Value) -> Value {
        fn blank(value: &mut Value, pointer: &str) {
            if let Some(member) = value.pointer_mut(pointer) {
                *member = json!("*");
            }
        }
        let mut names = Vec::new();
        for (i, record) in bundle["records"].as_array().unwrap().iter().enumerate() {
            let id = record["capsule_id"].as_str().unwrap().to_string();
            names.push((id, format!("record-{i}")));
        }
        // A parent the bundle does not carry.
        for (i, record) in bundle["records"].as_array().unwrap().iter().enumerate() {
            if let Some(parent) = record["chain"]["parent_capsule_id"].as_str() {
                if names.iter().all(|(id, _)| id != parent) {
                    names.push((parent.to_string(), format!("outside-parent-of-{i}")));
                }
            }
        }
        let name = |id: &str| {
            names
                .iter()
                .find(|(known, _)| known == id)
                .map_or_else(|| id.to_string(), |(_, name)| name.clone())
        };
        let rename = |value: &mut Value, pointer: &str| {
            if let Some(member) = value.pointer_mut(pointer) {
                if let Some(id) = member.as_str() {
                    *member = json!(name(id));
                }
            }
        };
        rename(&mut bundle, "/root");
        for record in bundle["records"].as_array_mut().unwrap() {
            rename(record, "/capsule_id");
            rename(record, "/chain/parent_capsule_id");
            for pointer in [
                "/key_id",
                "/signature",
                "/timestamp",
                "/developer",
                "/settlement/terms_ref",
                "/settlement/observed_at",
                "/model_attestation/compute_attestation/store_nonce",
                "/model_attestation/compute_attestation/x-mesh-poc-v1/evidence_refs/binary_attestation",
            ] {
                blank(record, pointer);
            }
            // Which members of the runtime block exist depends on the
            // platform; its name does not.
            if let Some(runtime) =
                record.pointer_mut("/model_attestation/compute_attestation/runtime")
            {
                *runtime = json!({"name": runtime["name"]});
            }
        }
        for pointer in [
            "/checkpoint/cose",
            "/checkpoint/key_id",
            "/checkpoint/root",
            "/checkpoint/timestamp",
            "/completeness_certificate/range_root",
            "/extensions/producer-key~1v1/public_key",
        ] {
            blank(&mut bundle, pointer);
        }
        let memberships = bundle["completeness_certificate"]["memberships"]
            .as_object_mut()
            .unwrap();
        *memberships = std::mem::take(memberships)
            .into_iter()
            .map(|(id, mut membership)| {
                for hashes in ["witness", "peaks_left", "peaks_right"] {
                    for hash in membership["inclusion_proof"][hashes]
                        .as_array_mut()
                        .unwrap()
                    {
                        *hash = json!("*");
                    }
                }
                (name(&id), membership)
            })
            .collect();
        bundle
    }

    /// A failed exchange with no payment noted has no receipt from this route;
    /// the summary of unsealed failures is not one exchange; the requester's
    /// failed half is not the provider's; and a served and a failed record
    /// under one id are not one exchange either.
    #[test]
    fn a_failed_record_without_a_payment_a_summary_a_requester_half_and_two_halves_are_refused() {
        let (_a, dir) = dirs();
        let (state, _) = failed_provider(dir.path());
        emit_failed(&state, "unpaid", false);
        cut(&state);
        let ask = |id: &str| bundle(state.ledger_dir(), &key(&state), id);
        assert!(matches!(
            ask("unpaid"),
            Err(Failure::Refused(Refusal::NoPayment))
        ));

        let (_b, summary_dir) = dirs();
        let (a, _) = (tempfile::tempdir().unwrap(), ());
        two_nodes(a.path(), summary_dir.path(), WALLET);
        let summary = CapsuleState::open(summary_dir.path(), "provider-node").unwrap();
        emit_failed(&summary, HOST_EXCHANGE, true);
        cut(&summary);
        assert!(matches!(
            bundle(summary.ledger_dir(), &key(&summary), HOST_EXCHANGE),
            Err(Failure::Refused(Refusal::NoExchange))
        ));

        // The requester's failed half is not the provider's, even with a
        // payment noted for its id.
        let (_d, asked_dir) = dirs();
        let (a, _) = (tempfile::tempdir().unwrap(), ());
        two_nodes(a.path(), asked_dir.path(), WALLET);
        let asked = CapsuleState::open(asked_dir.path(), "provider-node").unwrap();
        let requested = emit_failed_on(
            &asked,
            HOST_EXCHANGE,
            false,
            crate::lifecycle_channel::DispatchPath::RemoteMesh,
        );
        cut(&asked);
        assert!(matches!(
            bundle(asked.ledger_dir(), &key(&asked), HOST_EXCHANGE),
            Err(Failure::Refused(Refusal::NoExchange))
        ));
        // Beside the provider's own failed record it is passed over, not
        // counted as a second half.
        let provider_half = emit_failed(&asked, HOST_EXCHANGE, false);
        cut(&asked);
        let rooted = bundle(asked.ledger_dir(), &key(&asked), HOST_EXCHANGE)
            .unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!(rooted["root"], json!(provider_half));
        assert!(rooted["records"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["capsule_id"] != json!(requested)));

        let (_c, both_dir) = dirs();
        let (both, _) = provider(both_dir.path());
        emit_failed(&both, HOST_EXCHANGE, false);
        cut(&both);
        assert!(matches!(
            bundle(both.ledger_dir(), &key(&both), HOST_EXCHANGE),
            Err(Failure::Refused(Refusal::NoExchange))
        ));
    }

    #[test]
    fn the_route_answer_names_a_refusal_and_rejects_an_empty_id() {
        let (_a, dir) = dirs();
        let (state, _) = provider(dir.path());
        let answered = answer(state.ledger_dir(), &key(&state), &json!("unknown")).unwrap();
        assert_eq!(answered["state"], "refused");
        assert!(answer(state.ledger_dir(), &key(&state), &json!("")).is_err());
        assert!(answer(state.ledger_dir(), &key(&state), &json!(7)).is_err());
    }

    /// A note cut short by a crash does not swallow the next one, and a
    /// payment noted twice (a replay) is one leg.
    #[test]
    fn a_torn_note_and_a_replayed_note_cost_no_leg() {
        let (_a, dir) = dirs();
        let (state, _) = provider(dir.path());
        cut(&state);
        let before = bundle(state.ledger_dir(), &key(&state), HOST_EXCHANGE).unwrap();
        let notes = state.ledger_dir().join(PROVIDER_LINKS_FILE);
        // The file as a crash left it: the last line cut short.
        let mut raw = std::fs::read(&notes).unwrap();
        raw.extend_from_slice(br#"{"exchange_id":"p-ex","payment_ha"#);
        std::fs::write(&notes, raw).unwrap();
        let hash = std::fs::read_to_string(&notes)
            .unwrap()
            .lines()
            .next()
            .map(|l| serde_json::from_str::<Value>(l).unwrap()["payment_hash"].clone())
            .unwrap();
        note_payment(state.ledger_dir(), HOST_EXCHANGE, hash.as_str().unwrap()).unwrap();
        note_payment(state.ledger_dir(), "later", &"b".repeat(64)).unwrap();
        let after = bundle(state.ledger_dir(), &key(&state), HOST_EXCHANGE).unwrap();
        assert_eq!(after["records"], before["records"], "still the same legs");
        assert_eq!(
            legs_of(state.ledger_dir(), "later").unwrap(),
            Vec::<String>::new()
        );
        let lines: Vec<_> = std::fs::read_to_string(&notes)
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect();
        assert!(
            lines.iter().any(|l| l.contains("\"later\"")),
            "the line after the torn one is whole"
        );
    }

    /// Two records served under one exchange id are not one exchange: no
    /// receipt picks between them.
    #[test]
    fn two_served_records_for_one_exchange_id_are_refused() {
        let (_a, dir) = dirs();
        let (state, _) = provider(dir.path());
        let mut again = crate::capsule_evidence::tests::sample_exchange("payer-node");
        again.exchange_id = Some(HOST_EXCHANGE);
        state.emit_for_exchange(&again).unwrap();
        cut(&state);
        assert!(matches!(
            bundle(state.ledger_dir(), &key(&state), HOST_EXCHANGE),
            Err(Failure::Refused(Refusal::NoExchange))
        ));
    }

    /// Notes written from several threads at once are each whole lines.
    #[test]
    fn concurrent_notes_are_each_a_whole_line() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().to_path_buf();
        let workers: Vec<_> = (0..8)
            .map(|w| {
                let path = path.clone();
                std::thread::spawn(move || {
                    for i in 0..25 {
                        note_payment(&path, &format!("ex-{w}"), &format!("{w:02}{i:062}")).unwrap();
                    }
                })
            })
            .collect();
        for worker in workers {
            worker.join().unwrap();
        }
        let lines = std::fs::read_to_string(path.join(PROVIDER_LINKS_FILE)).unwrap();
        assert_eq!(lines.lines().count(), 200);
        assert!(lines
            .lines()
            .all(|l| serde_json::from_str::<Value>(l).is_ok()));
    }
}
