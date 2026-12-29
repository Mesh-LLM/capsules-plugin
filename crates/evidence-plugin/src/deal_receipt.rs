//! `GET deal-receipt-bundle`: the payer's receipt for one paid exchange, as
//! an Evidence Bundle that capsule-viewer renders (Mesh-LLM/capsules-plugin#96;
//! the plugin emits the bundle and draws nothing).
//!
//! The bundle carries this node's own `x-deal-v0` records for the exchange
//! (baseline, outcome, close, any later outcome and close after a close
//! `open`, and the in-log `deal_report` of each close), each proven in this
//! node's log by an inclusion proof against one signed checkpoint, with the
//! viewer's pointer `extensions["x-deal-v0"].sealed_report` naming the latest
//! report. Their payloads are disclosed, except an earlier report's, withheld
//! as PROFILE §1 has it for later bundles; nothing else of the ledger is
//! carried (not the exchange record, not any other record) but one: the
//! payer's own billed-usage and final-accounted settlement records for the
//! exchange, when sealed and a checkpoint covers them (below). The baseline's
//! intent stays closed: the nonce that opens it is never in the bundle, so
//! the receipt shows the commitment, not the words (Sherlock2, #96 design
//! thread). The selection is the producer's, so the strict verifier reads the
//! bundle INCOMPLETE by design: the log is not shown whole.
//!
//! **The billed-usage record** (Mesh-LLM/capsules-plugin#571; Sherlock's door
//! check on that issue). The seller's billed token counts are sealed in the
//! payer's own `billed_usage` settlement record (#569), and the receipt page
//! needs them, so that one record joins the bundle, named by
//! `extensions["x-mesh-settlement-v1"].billed_usage`. A carried Capsule shows
//! its whole `model_attestation`, so the record is carried only when it holds
//! exactly the usage and nothing else ([`settlement_eligible`]). The
//! bundle's holder newly learns, for that one exchange, the billed prompt,
//! completion and cached counts with their `provider_billed` label, the
//! record's `event_ref` and `terms_digest`, and the host's `exchange_id` (in
//! the block and inside `action_id`), which the deal records do not carry. With
//! no checkpoint covering the record yet the bundle is the one it was, with no
//! count, and gains the record when a checkpoint covers it. The count is the
//! latest bill's, as `capsules show` reads it, or none when that bill may not be
//! carried. Where the host
//! id names more than one exchange record of this node, no bill is carried.
//!
//! **The bill** (Mesh-LLM/capsules-plugin#681; Sherlock's what on that issue).
//! The billed-usage record's amount is 0 by the payment contract, so the
//! amount billed comes from the payer's own `final_accounted` record
//! (payer-asserted, its `amount_msat` is the payer's total for the exchange), named by
//! `extensions["x-mesh-settlement-v1"].final_accounted` under its own key list
//! ([`FINAL_BLOCK_KEYS`]: no payment hash, preimage, fee, credit, rate or
//! model). The holder newly learns the final billed amount in msat; both
//! records may also show `target_peer_id`, the peer this node routed to (the
//! payer's own statement, never a verified seller), and `attempt`. Each kind's
//! latest record decides, and each is carried once a checkpoint covers it.
//!
//! **The amount check** (action-state-group/actionstate#3959).
//! `extensions["x-mesh-settlement-v1"].amount_check` says whether this node's
//! own settlement check found each payment's amount equal to its invoice:
//! `{status, settlements, failed}`, with no amount, hash or method text.
//!
//! The route is the owner's own local API, like `history-page`; the share gate
//! does not apply. The owner may forward the file, but it carries the owner's
//! own report (audience `keep`), so it reads as the owner's copy, not the
//! counterparty's; a counterparty copy would come from a share path (#146).

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use agent_action_capsule::bundle::{
    BuildError, BuildOptions, InclusionProof, Interval, ProofSource, RangeProof, StoredRecord,
};
use cll::mmr::leaf_count;
use evidencebook_deal as deal;
use mesh_llm_plugin::{http, DeclarativePluginBuilder, PluginError};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{json, Map, Value};

use crate::checkpoint_cadence::CheckpointHandle;
use crate::evidence_log::{self, LedgerIndex, LogView};
use crate::settlement_adapter::{Kind, Observation, Side};

pub(crate) mod composition;

/// Why no bundle is given. Each is the node's own state, not an error.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// No deal of this node is linked to the exchange (a free exchange, an
    /// unknown id, or a deal this node did not seal).
    NoDeal,
    /// The deal is sealed but its report is not yet.
    NotReported,
    /// A deal capsule's payload is not in the journal.
    PayloadMissing(String),
    /// No signed checkpoint covers the deal's records yet.
    NotCheckpointed,
    /// An interval-complete bundle would cross a padding record. A padding
    /// record is not a Capsule; agent-action-capsule 0.7 carries it only as a
    /// `non_record_leaves` entry (Bundle -02, #339), and that emission stays
    /// off (`carry_non_record_leaves`) until capsulectl, the hosted verify
    /// page and evidencebook check it (Steven's ruling u532, on the Q3
    /// rollout gate), so the producer refuses such an interval.
    PaddingInInterval,
}

impl Refusal {
    pub(crate) fn why(&self) -> String {
        match self {
            Refusal::NoDeal => "this node holds no deal for that exchange".into(),
            Refusal::NotReported => "the deal has no report yet".into(),
            Refusal::PayloadMissing(id) => format!("the payload of deal record {id} is not kept"),
            Refusal::NotCheckpointed => "no signed checkpoint covers the deal yet".into(),
            Refusal::PaddingInInterval => "the ledger holds a padding record in the interval; \
                this plugin does not yet put padding in an Evidence Bundle (non_record_leaves, \
                Bundle -02), so the receipt waits until the verifiers can check it"
                .into(),
        }
    }
}

/// What building the bundle ran into.
#[derive(Debug)]
pub enum Error {
    Refused(Refusal),
    Failed(String),
}

impl From<Refusal> for Error {
    fn from(r: Refusal) -> Self {
        Error::Refused(r)
    }
}

/// The deal capsules of `exchange_capsule_id`, in log order, with the payload
/// disclosed for each and the latest report's id.
struct Deal {
    ids: Vec<String>,
    payloads: BTreeMap<String, Value>,
    report: String,
}

/// The journal's payloads for `ids`, read after the index lock is released.
fn read_deal(ledger_dir: &Path, ids: Vec<String>) -> Result<Deal, Error> {
    // By bytes, like the deal flow reads it: a torn last line is skipped.
    let journal = match std::fs::read(ledger_dir.join(crate::deal_flow::PAYLOADS_FILE)) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => {
            return Err(Error::Failed(format!(
                "the deal journal is not readable: {e}"
            )))
        }
    };
    let mut payloads = BTreeMap::new();
    let mut reports = Vec::new();
    for line in journal.split(|b| *b == b'\n') {
        let Ok(v) = serde_json::from_slice::<Value>(line) else {
            continue;
        };
        let Some(id) = v.get("capsule_id").and_then(Value::as_str) else {
            continue;
        };
        if !ids.iter().any(|i| i == id) {
            continue;
        }
        if v.get("record_type").and_then(Value::as_str) == Some(deal::REPORT_TYPE) {
            reports.push(id.to_string());
        }
        if let Some(payload) = v.get("payload") {
            payloads
                .entry(id.to_string())
                .or_insert_with(|| payload.clone());
        }
    }
    // The latest in the log: the report of the latest close.
    let report = ids
        .iter()
        .rev()
        .find(|id| reports.contains(id))
        .cloned()
        .ok_or(Refusal::NotReported)?;
    if let Some(missing) = ids.iter().find(|id| !payloads.contains_key(*id)) {
        return Err(Refusal::PayloadMissing(missing.clone()).into());
    }
    // An earlier report is carried with its payload withheld: the bundle
    // discloses one copy's text, the latest.
    payloads.retain(|id, _| *id == report || !reports.contains(id));
    Ok(Deal {
        ids,
        payloads,
        report,
    })
}

/// The proofs and records of one consistent snapshot of this node's log, at
/// the checkpoint the bundle is proven against.
pub(crate) struct LogSource<'a> {
    index: &'a LedgerIndex,
    view: LogView<'a>,
    statement: Vec<u8>,
    size: u64,
}

impl<'a> LogSource<'a> {
    /// The log as `checkpoint`, one of `index`'s, states it.
    pub(crate) fn at(
        index: &'a LedgerIndex,
        checkpoint: &evidence_log::ChainCheckpoint,
    ) -> std::io::Result<Self> {
        Ok(LogSource {
            index,
            view: index.view()?,
            statement: checkpoint.statement.clone(),
            size: checkpoint.record.mmr_size,
        })
    }
}

fn failed(message: impl Into<String>) -> BuildError {
    BuildError::new(message)
}

impl ProofSource for LogSource<'_> {
    fn checkpoint(&self) -> Result<Vec<u8>, BuildError> {
        Ok(self.statement.clone())
    }

    fn leaves(&self) -> Result<Vec<[u8; 32]>, BuildError> {
        let covered = leaf_count(self.size).map_err(|e| failed(format!("checkpoint size: {e}")))?;
        self.index
            .leaves
            .iter()
            .take(covered as usize)
            .enumerate()
            .map(|(i, leaf)| {
                let bytes = hex::decode(&leaf.capsule_id)
                    .map_err(|_| failed(format!("leaf {} is not hex", i + 1)))?;
                <[u8; 32]>::try_from(bytes.as_slice())
                    .map_err(|_| failed(format!("leaf {} is not 32 bytes", i + 1)))
            })
            .collect()
    }

    fn record(&self, capsule_id: &str) -> Result<Option<StoredRecord>, BuildError> {
        let Some(leaf_index) = self.index.leaf_index_of(capsule_id) else {
            return Ok(None);
        };
        let Some(record) = self.view.record_at(leaf_index) else {
            return Err(failed(format!("record {capsule_id} is not readable")));
        };
        let line = crate::producer::jcs::decode_record(&record.body)
            .map_err(|e| failed(format!("record {capsule_id}: {e}")))?;
        // The inline envelope is the producer signature (hex of the COSE
        // octets); the bundle producer takes it as the separate member.
        let producer_envelope = line
            .get("signature")
            .and_then(Value::as_str)
            .map(hex::decode)
            .transpose()
            .map_err(|_| failed(format!("record {capsule_id}: the signature is not hex")))?
            .unwrap_or_default();
        Ok(Some(StoredRecord {
            capsule: record.body,
            producer_envelope,
        }))
    }

    fn inclusion_proof(&self, seq: u64) -> Result<InclusionProof, BuildError> {
        let leaf_index = seq
            .checked_sub(1)
            .ok_or_else(|| failed("seq 0 is not a leaf"))?;
        let proof = self
            .index
            .inclusion_proof(leaf_index, self.size)
            .map_err(|e| failed(format!("inclusion proof for seq {seq}: {e}")))?;
        Ok(InclusionProof {
            v: proof.v,
            kind: proof.kind,
            size: proof.size,
            leaf_index: proof.leaf_index,
            witness: proof.witness,
            peaks_left: proof.peaks_left,
            peaks_right: proof.peaks_right,
        })
    }

    fn range_proof(&self, first_seq: u64) -> Result<RangeProof, BuildError> {
        let tip = leaf_count(self.size).map_err(|e| failed(format!("checkpoint size: {e}")))?;
        if first_seq == 0 || first_seq > tip {
            return Err(failed(format!(
                "range proof from seq {first_seq}: outside 1..={tip}"
            )));
        }
        let proof = self
            .index
            .range_proof(first_seq - 1, tip - 1, self.size)
            .map_err(|e| failed(format!("range proof from seq {first_seq}: {e}")))?;
        Ok(RangeProof {
            from_seq: first_seq,
            to_seq: tip,
            size: proof.size,
            from_index: proof.from_index,
            to_index: proof.to_index,
            witness: proof.witness,
        })
    }
}

/// The records a receipt bundle carries, and what it adds.
pub(crate) struct Selection<'a> {
    /// The bundle's root: one of `ids`.
    pub root: &'a str,
    /// Every record carried; no citation is followed.
    pub ids: &'a [String],
    /// Members disclosed, by capsule id.
    pub disclosures: BTreeMap<String, Map<String, Value>>,
    pub extensions: Map<String, Value>,
}

/// The bundle of `selection` and nothing else of the log, proven against the
/// earliest checkpoint of this node's log that reaches every record: the
/// same bundle for the same selection every time, and no count of what was
/// sealed after. (A deal receipt's selection gains its billed-usage record when a
/// checkpoint covers it.)
pub(crate) fn selected_bundle(
    index: &LedgerIndex,
    node_key_id: &str,
    selection: Selection<'_>,
) -> Result<Value, Error> {
    built(index, node_key_id, selection, None)
}

/// The bundle of `selection` and every other record of the log from the
/// earliest of its records to the checkpoint, with a range proof
/// (interval-complete). Private: only [`composition`], the owner's own keep
/// file, shows the log whole. Every bundle that may go to a peer is
/// [`selected_bundle`]'s (Sherlock2, #199).
fn interval_bundle(
    index: &LedgerIndex,
    node_key_id: &str,
    selection: Selection<'_>,
) -> Result<Value, Error> {
    let first = selection
        .ids
        .iter()
        .filter_map(|id| index.leaf_index_of(id))
        .min()
        .ok_or(Refusal::NotCheckpointed)?;
    built(index, node_key_id, selection, Some(first + 1))
}

/// [`selected_bundle`], or with `interval_from` (a seq) the interval from
/// there to the checkpoint.
fn built(
    index: &LedgerIndex,
    node_key_id: &str,
    selection: Selection<'_>,
    interval_from: Option<u64>,
) -> Result<Value, Error> {
    let unreadable = |e: std::io::Error| Error::Failed(format!("the ledger is not readable: {e}"));
    let covering = index
        .chain
        .iter()
        .find(|c| {
            leaf_count(c.record.mmr_size).is_ok_and(|covered| {
                selection
                    .ids
                    .iter()
                    .all(|id| index.leaf_index_of(id).is_some_and(|i| i < covered))
            })
        })
        .ok_or(Refusal::NotCheckpointed)?;
    let source = LogSource::at(index, covering).map_err(unreadable)?;
    if let Some(first) = interval_from {
        let covered = leaf_count(covering.record.mmr_size).map_or(0, |n| n as usize);
        let from = usize::try_from(first - 1).unwrap_or(usize::MAX);
        if index
            .leaves
            .iter()
            .take(covered)
            .skip(from)
            .any(|leaf| leaf.padding)
        {
            return Err(Refusal::PaddingInInterval.into());
        }
    }
    let interval = interval_from.map_or(Interval::ProducerSelected, Interval::From);
    let mut options = BuildOptions::new(selection.root.to_string(), interval);
    // The records named are the whole selection: no citation is followed.
    // At depth 0 a cited counterparty record needs no `completeness.missing`
    // entry; a depth above 0 must list it there, and carrying it by default
    // would be a disclosure decision (#524).
    options.closure_depth = 0;
    options.include = selection.ids.to_vec();
    options.disclosures = selection.disclosures;
    options.extensions = selection.extensions;
    let ed25519 = hex::decode(node_key_id)
        .ok()
        .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok());
    index
        .build_bundle(&source, &options, ed25519)
        .map_err(|e| Error::Failed(format!("the bundle was not built: {e}")))
}

/// The deal `exchange_capsule_id`'s records belong to, from this node's
/// journal: what the terminal calls the receipt it wrote.
pub fn deal_id(ledger_dir: &Path, exchange_capsule_id: &str) -> Option<String> {
    let journal = std::fs::read(ledger_dir.join(crate::deal_flow::PAYLOADS_FILE)).ok()?;
    let links = std::fs::read(ledger_dir.join(crate::evidence_log::DEAL_LINKS_FILE)).ok()?;
    let linked: std::collections::BTreeSet<String> = links
        .split(|b| *b == b'\n')
        .filter_map(crate::evidence_log::parse_deal_link)
        .filter(|(_, exchange)| exchange == exchange_capsule_id)
        .map(|(capsule, _)| capsule)
        .collect();
    journal
        .split(|b| *b == b'\n')
        .filter_map(|line| serde_json::from_slice::<Value>(line).ok())
        .find_map(|v| {
            let deal = v.get("deal_id")?.as_str()?;
            linked
                .contains(v.get("capsule_id")?.as_str()?)
                .then(|| deal.to_string())
        })
}

/// The amount invoiced when `exchange_capsule_id`'s deal was agreed, or why
/// this node does not state it.
#[derive(Debug, PartialEq, Eq)]
pub enum Invoiced {
    /// The deal's signed records hold it ([`agreed_terms`]).
    Signed { msat: u64, record_sealed_at: String },
    /// Agreed, and no signed report links the request to it yet.
    NotYet,
    /// The unsigned journal does not hold what a signed record of the deal
    /// commits to.
    FileDiffers,
    /// A record of the deal cannot be checked, and why.
    Unreadable(&'static str),
}

impl Invoiced {
    /// The fault to warn of, where there is one.
    pub fn warning(&self) -> Option<String> {
        match self {
            Invoiced::FileDiffers => Some(
                "This node's own unsigned file does not match its signed record, so that file \
                 was changed or is damaged."
                    .to_string(),
            ),
            Invoiced::Unreadable(why) => Some(format!(
                "This node cannot check its signed record of this deal: {why}."
            )),
            Invoiced::Signed { .. } | Invoiced::NotYet => None,
        }
    }
}

/// [`invoiced_when_agreed`] for the node at `data_dir`; where its key cannot
/// be read, a request with a deal says so.
pub fn invoiced_on(
    data_dir: &Path,
    ledger_dir: &Path,
    exchange_capsule_id: &str,
) -> Option<Invoiced> {
    match read_node_key_id(data_dir) {
        Ok(key_id) => invoiced_when_agreed(ledger_dir, &key_id, exchange_capsule_id),
        Err(_) => deal_id(ledger_dir, exchange_capsule_id)
            .map(|_| Invoiced::Unreadable("this node's key cannot be read")),
    }
}

/// [`Invoiced`] for one asked exchange; `None` where its deal has no amount.
/// Never the sum of later invoices or of payments.
pub fn invoiced_when_agreed(
    ledger_dir: &Path,
    node_key_id: &str,
    exchange_capsule_id: &str,
) -> Option<Invoiced> {
    let signed = agreed_terms(ledger_dir, node_key_id, &[exchange_capsule_id])
        .remove(exchange_capsule_id)
        .and_then(|t| Some((t.msat, t.record_sealed_at?)));
    if let Some((msat, record_sealed_at)) = signed {
        return Some(Invoiced::Signed {
            msat,
            record_sealed_at,
        });
    }
    // Why not: each deal record the links file gives this exchange is checked
    // against the journal. The log's records are read under the index lock,
    // the signatures and digests checked after.
    let records: std::io::Result<Vec<Option<Vec<u8>>>> =
        evidence_log::with_index(ledger_dir, node_key_id, |index| {
            let view = index.view()?;
            Ok::<_, std::io::Error>(
                index
                    .deal_capsules_of(exchange_capsule_id)
                    .into_iter()
                    .map(|id| Some(view.record_at(index.leaf_index_of(id)?)?.body))
                    .collect(),
            )
        })
        .and_then(|read| read);
    let Ok(records) = records else {
        return Some(Invoiced::Unreadable(LOG_UNREADABLE));
    };
    // No deal record, so nothing to account for, whatever else is unreadable.
    if records.is_empty() {
        return None;
    }
    let journal = match std::fs::read(ledger_dir.join(crate::deal_flow::PAYLOADS_FILE)) {
        Ok(journal) => journal,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(_) => return Some(Invoiced::Unreadable("the file beside it cannot be read")),
    };
    let lines: Vec<Value> = journal
        .split(|b| *b == b'\n')
        .filter_map(|line| serde_json::from_slice(line).ok())
        .collect();
    let (mut priced, mut reported) = (false, false);
    for body in records {
        let record = body
            .ok_or(LOG_UNREADABLE)
            .and_then(|b| checked_record(ledger_dir, &b));
        let record = match record {
            Ok(record) => record,
            Err(why) => return Some(Invoiced::Unreadable(why)),
        };
        let Some(line) = lines.iter().find(|line| {
            line["capsule_id"] == record["capsule_id"] && commits_to(&record, &line["payload"])
        }) else {
            return Some(Invoiced::FileDiffers);
        };
        // Read from the signed payload, not the line's unsigned `record_type`.
        let terms = &line["payload"]["body"]["terms"];
        priced |= terms["currency"] == "BTC" && terms["price_minor"].is_u64();
        reported |= line["payload"]["report"].is_object();
    }
    // A report is signed and still joins nothing: the file was changed.
    priced.then_some(if reported {
        Invoiced::FileDiffers
    } else {
        Invoiced::NotYet
    })
}

/// The record `body` holds, if its id is its content's and a key of this node
/// (the current one, or one a rotation archived) signed that id.
fn checked_record(ledger_dir: &Path, body: &[u8]) -> Result<Value, &'static str> {
    let record = crate::producer::jcs::decode_record(body).map_err(|_| LOG_UNREADABLE)?;
    evidence_log::record_digest(body).ok_or("its contents do not match its id")?;
    let verified = crate::producer::cose::verify_producer_envelope_with_keys(
        &record,
        &crate::chain_store::ml_dsa_candidates!(ledger_dir),
    )
    .map_err(|_| "its signature does not check")?;
    // An ML-DSA envelope verifies only under one of this node's own keys, the
    // candidates above; an Ed25519 one names its key.
    let ours = || {
        crate::chain_store::keys_beside(ledger_dir)
            .iter()
            .any(|k| crate::commitment::key_id(k) == verified.key_id)
    };
    if verified.alg == ED25519_ALG && !ours() {
        return Err("it was not signed by this node's key");
    }
    Ok(record)
}

const LOG_UNREADABLE: &str = "it cannot be read from the log";

/// COSE algorithm EdDSA.
const ED25519_ALG: i64 = -8;

/// What a deal's signed records state about its payment.
pub struct AgreedTerms {
    pub msat: u64,
    /// `recourse.refundable`, only where the baseline states it.
    pub refundable: Option<bool>,
    /// When the baseline says it was sealed (`x-deal-v0.at`).
    pub record_sealed_at: Option<String>,
}

/// [`AgreedTerms`] of each of these exchanges' deals, by exchange capsule id,
/// in one pass over the journal. The join is the deal's signed report, which
/// names both the exchange and the baseline, and each payload is read only if
/// its record holds its digest and is signed by this node: the journal and the
/// deal links file are plain files. A deal with no report sealed yet states nothing here.
pub fn agreed_terms(
    ledger_dir: &Path,
    node_key_id: &str,
    exchange_capsule_ids: &[&str],
) -> BTreeMap<String, AgreedTerms> {
    let mut terms = BTreeMap::new();
    if exchange_capsule_ids.is_empty() {
        return terms;
    }
    let Ok(journal) = std::fs::read(ledger_dir.join(crate::deal_flow::PAYLOADS_FILE)) else {
        return terms;
    };
    let wanted: std::collections::BTreeSet<&str> = exchange_capsule_ids.iter().copied().collect();
    // Parsed before the index lock is taken: the journal grows with every deal.
    let mut baselines: BTreeMap<String, Value> = BTreeMap::new();
    let mut reports: Vec<Value> = Vec::new();
    for mut line in journal
        .split(|b| *b == b'\n')
        .filter_map(|line| serde_json::from_slice::<Value>(line).ok())
    {
        if line["record_type"] == deal::TYPE_BASELINE {
            if let Some(id) = line["capsule_id"].as_str().map(str::to_string) {
                baselines.insert(id, line["payload"].take());
            }
        } else if line["record_type"] == deal::REPORT_TYPE {
            reports.push(line);
        }
    }
    let asked: Vec<(&str, &str, &str, &Value, &Value)> = reports
        .iter()
        .filter_map(|line| {
            let report = &line["payload"]["report"];
            let exchange = report.pointer("/did/0/steps/0")?.as_str()?;
            let id = report["asked_step"].as_str()?;
            Some((
                exchange,
                line["capsule_id"].as_str()?,
                id,
                &line["payload"],
                baselines.get(id)?,
            ))
        })
        .filter(|(exchange, ..)| wanted.contains(exchange))
        .collect();
    // Only the record bodies are read under the index lock; other answers wait
    // on it, so the digests are compared after.
    let Ok(Ok(bodies)) = evidence_log::with_index(ledger_dir, node_key_id, |index| {
        let view = index.view()?;
        let body = |id: &str| Some(view.record_at(index.leaf_index_of(id)?)?.body);
        Ok::<_, std::io::Error>(
            asked
                .iter()
                .map(|(_, report_id, baseline_id, ..)| Some((body(report_id)?, body(baseline_id)?)))
                .collect::<Vec<_>>(),
        )
    }) else {
        return terms;
    };
    for ((exchange, _, _, report, baseline), held) in asked.into_iter().zip(bodies) {
        let Some((report_record, baseline_record)) = held else {
            continue;
        };
        if terms.contains_key(exchange) {
            continue;
        }
        let holds = |record: &[u8], payload: &Value| {
            checked_record(ledger_dir, record).is_ok_and(|r| commits_to(&r, payload))
        };
        if !holds(&report_record, report) || !holds(&baseline_record, baseline) {
            continue;
        }
        let body = &baseline["body"];
        if body["terms"]["currency"] != "BTC" {
            continue;
        }
        let Some(msat) = body["terms"]["price_minor"].as_u64() else {
            continue;
        };
        terms.insert(
            exchange.to_string(),
            AgreedTerms {
                msat,
                refundable: body["recourse"]["refundable"].as_bool(),
                record_sealed_at: baseline["x-deal-v0"]["at"].as_str().map(str::to_string),
            },
        );
    }
    terms
}

/// Whether `record` holds the digest of `payload`.
fn commits_to(record: &Value, payload: &Value) -> bool {
    let held = record
        .pointer("/model_attestation/compute_attestation/agent_input_digest")
        .and_then(Value::as_str);
    crate::capsule_evidence::digest_json(payload).is_ok_and(|d| held == Some(d.as_str()))
}

/// Puts on each asked row's payer book what its signed deal states: the amount
/// agreed (`agreed_msat`) and, where stated, `refundable`.
pub fn attach_agreed_terms(pane: &mut Value, ledger_dir: &Path) {
    fn asked(row: &Value) -> Option<&str> {
        (row["role_tag"] == "ASKED" && row["settlement"]["final_accounted_msat"].is_u64())
            .then(|| row["mine"]["capsule_id"].as_str())
            .flatten()
    }
    let Some(rows) = pane.get_mut("rows").and_then(Value::as_array_mut) else {
        return;
    };
    let ids: Vec<&str> = rows.iter().filter_map(asked).collect();
    if ids.is_empty() {
        return;
    }
    let Some(key_id) = ledger_dir
        .parent()
        .and_then(|data_dir| read_node_key_id(data_dir).ok())
    else {
        return;
    };
    let mut terms = agreed_terms(ledger_dir, &key_id, &ids);
    for row in rows {
        let Some(found) = asked(row).and_then(|id| terms.remove(id)) else {
            continue;
        };
        row["settlement"]["agreed_msat"] = json!(found.msat);
        if let Some(refundable) = found.refundable {
            row["settlement"]["refundable"] = json!(refundable);
        }
    }
}

/// The receipt bundle for `exchange_capsule_id`, over the log at `ledger_dir`.
pub fn bundle(
    ledger_dir: &Path,
    node_key_id: &str,
    exchange_capsule_id: &str,
) -> Result<Value, Error> {
    let linked = |index: &LedgerIndex| -> Vec<String> {
        index
            .deal_capsules_of(exchange_capsule_id)
            .into_iter()
            .map(str::to_string)
            .collect()
    };
    let unreadable = |e: std::io::Error| Error::Failed(format!("the ledger is not readable: {e}"));
    let ids = evidence_log::with_index(ledger_dir, node_key_id, linked).map_err(unreadable)?;
    if ids.is_empty() {
        return Err(Refusal::NoDeal.into());
    }
    // The journal is read with the index lock released: it grows with every
    // deal capsule and other answers wait on that lock.
    let deal = read_deal(ledger_dir, ids)?;
    let built = evidence_log::with_index(ledger_dir, node_key_id, |index| {
        if linked(index) != deal.ids {
            return Err(Error::Failed(DEAL_CHANGED.into()));
        }
        // The payloads are disclosed; nothing else (the intent's opening is
        // not in them, and its nonce is kept only in the node's journal).
        let disclosures: BTreeMap<String, Map<String, Value>> = deal
            .payloads
            .iter()
            .map(|(id, payload)| {
                let mut members = Map::new();
                members.insert("agent_input".into(), payload.clone());
                (id.clone(), members)
            })
            .collect();
        let (billed, accounted, amounts) = settlement_records(index, exchange_capsule_id);
        let build = |billed: Option<&str>, accounted: Option<&str>| {
            let mut ids = deal.ids.clone();
            let mut extensions = Map::new();
            extensions.insert(
                deal::PROFILE.into(),
                json!({ deal::REPORT_POINTER: deal.report }),
            );
            let mut settlement = Map::new();
            for (pointer, id) in [
                (BILLED_USAGE_POINTER, billed),
                (FINAL_ACCOUNTED_POINTER, accounted),
            ] {
                if let Some(id) = id {
                    ids.push(id.to_string());
                    settlement.insert(pointer.into(), json!(id));
                }
            }
            if let Some(amounts) = &amounts {
                settlement.insert(AMOUNT_CHECK_POINTER.into(), amounts.clone());
            }
            if !settlement.is_empty() {
                extensions.insert(BILLED_USAGE_EXTENSION.into(), Value::Object(settlement));
            }
            selected_bundle(
                index,
                node_key_id,
                Selection {
                    root: &deal.report,
                    ids: &ids,
                    disclosures: disclosures.clone(),
                    extensions,
                },
            )
        };
        // A sealed record that no checkpoint covers yet stays out, and the
        // receipt that was readable keeps what is covered: every candidate
        // set, fullest first, until one is covered.
        let mut sets = vec![(billed.as_deref(), accounted.as_deref())];
        if billed.is_some() && accounted.is_some() {
            sets.push((billed.as_deref(), None));
        }
        if accounted.is_some() && billed.is_some() {
            sets.push((None, accounted.as_deref()));
        }
        if billed.is_some() || accounted.is_some() {
            sets.push((None, None));
        }
        for (b, a) in sets {
            match build(b, a) {
                Err(Error::Refused(Refusal::NotCheckpointed)) if b.is_some() || a.is_some() => {}
                built => return built,
            }
        }
        unreachable!("the empty set is always tried last when any other was")
    })
    .map_err(unreadable)?;
    // Read with the index lock released, like the journal.
    built.map(|mut bundle| {
        crate::other_side::attach(
            &mut bundle,
            ledger_dir,
            exchange_capsule_id,
            crate::other_side::Holder::Payer,
        );
        bundle
    })
}

/// Where a receipt bundle names the payer's billed-usage record, so a reader
/// takes the one record and scans nothing.
pub const BILLED_USAGE_EXTENSION: &str = "x-mesh-settlement-v1";
pub const BILLED_USAGE_POINTER: &str = "billed_usage";
/// Where the same extension names the payer's own `final_accounted` record,
/// whose `amount_msat` is the bill (the billed-usage record's amount is 0 by
/// the payment contract; Mesh-LLM/capsules-plugin#681).
pub const FINAL_ACCOUNTED_POINTER: &str = "final_accounted";
/// Where the same extension states this node's own check of its payments'
/// amounts against their invoices ([`amount_check`];
/// action-state-group/actionstate#3959). It is unsigned bundle content.
pub const AMOUNT_CHECK_POINTER: &str = "amount_check";

/// Which of the payer's two settlement records a carried record is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Carried {
    BilledUsage,
    FinalAccounted,
}

impl Carried {
    fn phase(self) -> &'static str {
        match self {
            Carried::BilledUsage => "billed_usage",
            Carried::FinalAccounted => "final_accounted",
        }
    }
}

/// The members a carried billed-usage settlement block may hold (the keys
/// `seal_settlement_record` writes for a `billed_usage` observation; the
/// optional `cached_tokens` is the only one that may be absent).
const BILLED_BLOCK_KEYS: [&str; 15] = [
    "v",
    "observed_by",
    "channel",
    "exchange_id",
    "event_ref",
    "terms_digest",
    "phase",
    "source",
    "amount_msat",
    "prompt_tokens",
    "completion_tokens",
    "cached_tokens",
    "usage_source",
    "target_peer_id",
    "attempt",
];

/// The members a carried `final_accounted` settlement block may hold: the
/// bill and where the payer routed, never a payment hash, preimage, fee,
/// credit, rate or model (Sherlock's what on #681).
const FINAL_BLOCK_KEYS: [&str; 11] = [
    "v",
    "observed_by",
    "channel",
    "exchange_id",
    "event_ref",
    "terms_digest",
    "phase",
    "source",
    "amount_msat",
    "target_peer_id",
    "attempt",
];

/// The top-level members a carried billed-usage Capsule may hold: what
/// `seal_local_record` writes for a record with no references.
const BILLED_CAPSULE_KEYS: [&str; 17] = [
    "capsule_id",
    "spec_version",
    "format_version",
    "canonicalization_id",
    "action_id",
    "action_type",
    "operator",
    "developer",
    "timestamp",
    "domain",
    "provenance",
    "model_attestation",
    "assurance",
    "disposition",
    "signature",
    "key_id",
    "chain",
];

/// Whether `record` is a settlement record of the `kind` that may be carried
/// in a receipt bundle for the exchange the host calls `host_id`: a carried
/// Capsule shows its whole `model_attestation`, so the record is carried only
/// when it holds exactly what a receipt needs (for billed usage the seller's
/// billed counts, their label and a zero amount; for the final accounting the
/// payer's total as `amount_msat`; either may add the payer's `target_peer_id`
/// and `attempt`) and nothing else: no payment hash,
/// preimage, fee, rate, model or discount, no other attestation block and no
/// reference. Anything else is not carried, and the receipt shows no count.
fn settlement_eligible(record: &Value, host_id: &str, kind: Carried) -> bool {
    let Some(object) = record.as_object() else {
        return false;
    };
    if object
        .keys()
        .any(|k| !BILLED_CAPSULE_KEYS.contains(&k.as_str()))
        || object
            .get("references")
            .is_some_and(|r| !r.is_null() && r != &json!([]))
    {
        return false;
    }
    // The attestation holds the settlement block and the record's store nonce,
    // and no other block.
    let only_block = record
        .pointer("/model_attestation/compute_attestation")
        .and_then(Value::as_object)
        .is_some_and(|c| {
            c.keys().all(|k| {
                k == crate::producer::capsule::SETTLEMENT_EXTENSION_KEY || k == "store_nonce"
            })
        })
        && record
            .get("model_attestation")
            .and_then(Value::as_object)
            .is_some_and(|m| {
                m.keys()
                    .all(|k| ["model_id", "provider", "compute_attestation"].contains(&k.as_str()))
            });
    let Some(block) = record
        .pointer(crate::producer::capsule::SETTLEMENT_BLOCK_POINTER)
        .and_then(Value::as_object)
    else {
        return false;
    };
    let text = |key: &str| block.get(key).and_then(Value::as_str);
    let count = |key: &str| block.get(key).is_some_and(Value::is_u64);
    let text_if_present = |key: &str| {
        block
            .get(key)
            .is_none_or(|v| v.as_str().is_some_and(|t| !t.is_empty() && t.len() <= 128))
    };
    let digest = |key: &str| {
        text(key).is_some_and(|d| {
            d.len() == 64 && d.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })
    };
    // The record's other members hold only what `seal_settlement_record`
    // writes: fixed values, and a chain link of the two members it has.
    let fixed = |pointer: &str, want: Value| record.pointer(pointer) == Some(&want);
    let nonce = record.pointer("/model_attestation/compute_attestation/store_nonce");
    only_block
        && fixed(
            "/model_attestation/model_id",
            json!("n/a-settlement-observation"),
        )
        && fixed("/model_attestation/provider", json!("mesh-llm"))
        && nonce.is_some_and(|n| {
            n.as_str().is_some_and(|n| {
                n.len() == 64 && n.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            })
        })
        && fixed("/assurance/attestation_mode", json!("self_attested"))
        && fixed("/assurance/effect_mode", json!("not_applicable"))
        && record["assurance"].as_object().is_some_and(|a| {
            a.len() == 3
                && a.get("ledger_mode")
                    .is_some_and(|m| m == "chained" || m == "standalone")
        })
        && record["disposition"]
            == json!({"decision": "accept", "approver": "policy", "human_disposed": false, "verdict_class": "executed"})
        && record.get("chain").is_none_or(|c| {
            c.as_object().is_some_and(|c| {
                c.len() == 2
                    && c.get("relation") == Some(&json!("follows"))
                    && c.get("parent_capsule_id")
                        .and_then(Value::as_str)
                        .is_some_and(|p| {
                            p.len() == 64
                                && p.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                        })
            })
        })
        && block.keys().all(|k| match kind {
            Carried::BilledUsage => BILLED_BLOCK_KEYS.contains(&k.as_str()),
            Carried::FinalAccounted => FINAL_BLOCK_KEYS.contains(&k.as_str()),
        })
        && block.get("v") == Some(&json!(1))
        && text("observed_by") == Some("payer")
        && text("channel") == Some(crate::producer::capsule::SETTLEMENT_CHANNEL)
        && text("exchange_id") == Some(host_id)
        && text("phase") == Some(kind.phase())
        && digest("event_ref")
        && digest("terms_digest")
        // The payer's own routing statement, not a verified seller.
        && text_if_present("target_peer_id")
        && (!block.contains_key("attempt") || count("attempt"))
        && match kind {
            Carried::BilledUsage => {
                text("source") == Some("provider_asserted")
                    && text("usage_source")
                        == Some(crate::producer::capsule::USAGE_SOURCE_PROVIDER_BILLED)
                    && block.get("amount_msat") == Some(&json!(0))
                    && count("prompt_tokens")
                    && count("completion_tokens")
                    && (!block.contains_key("cached_tokens") || count("cached_tokens"))
            }
            Carried::FinalAccounted => {
                text("source") == Some("payer_asserted") && count("amount_msat")
            }
        }
}

/// The latest payer-observed `billed_usage` and `final_accounted` settlement
/// records this node sealed for the exchange record `exchange_capsule_id`,
/// matched by the host exchange id the exchange record names (the id a
/// settlement record states, never the capsule id). A side is `None` when no
/// eligible record exists. With them, the [`amount_check`] of the payer's
/// observations of the exchange. All three are `None` when the exchange names
/// no host id or when another record of this node binds the same id (the bill
/// could belong to either). The index also correlates nonces, so each candidate's
/// own `exchange_id` is read back.
fn settlement_records(
    index: &LedgerIndex,
    exchange_capsule_id: &str,
) -> (Option<String>, Option<String>, Option<Value>) {
    let view = index.view().ok();
    let Some(view) = view else {
        return (None, None, None);
    };
    let read = |leaf: u64| {
        view.record_at(leaf)
            .and_then(|r| crate::producer::jcs::decode_record(&r.body).ok())
    };
    let Some(exchange) = index.leaf_index_of(exchange_capsule_id).and_then(read) else {
        return (None, None, None);
    };
    let Some(host_id) = crate::evidence_panes::record_exchange_id(&exchange).map(str::to_string)
    else {
        return (None, None, None);
    };
    let mut payer: Vec<Observation> = Vec::new();
    // The latest payer-observed record of a phase states the count or the bill
    // (the rule of `payer_book`); when that one may not be carried, no earlier
    // one stands in for it, or the receipt would show a number `capsules show`
    // does not.
    let mut billed: Option<(String, bool)> = None;
    let mut accounted: Option<(String, bool)> = None;
    for &leaf in index.correlated(&host_id) {
        let Some(record) = read(leaf) else { continue };
        let Some(id) = record.get("capsule_id").and_then(Value::as_str) else {
            continue;
        };
        if let Some(block) = record.pointer(crate::producer::capsule::SETTLEMENT_BLOCK_POINTER) {
            let payer_of_this = block.get("exchange_id").and_then(Value::as_str)
                == Some(host_id.as_str())
                && block.get("observed_by").and_then(Value::as_str) != Some("provider");
            let phase = block.get("phase").and_then(Value::as_str);
            payer.extend(
                Observation::from_lifecycle_record(&record)
                    .filter(|o| o.side == Side::Payer && o.exchange_id == host_id),
            );
            if payer_of_this
                && phase == Some("billed_usage")
                && block.get("prompt_tokens").is_some_and(Value::is_u64)
                && block.get("completion_tokens").is_some_and(Value::is_u64)
                && block.get("usage_source").is_some_and(Value::is_string)
            {
                let ok = settlement_eligible(&record, &host_id, Carried::BilledUsage);
                billed = Some((id.to_string(), ok));
            } else if payer_of_this
                && phase == Some("final_accounted")
                && block.get("amount_msat").is_some_and(Value::is_u64)
            {
                let ok = settlement_eligible(&record, &host_id, Carried::FinalAccounted);
                accounted = Some((id.to_string(), ok));
            }
        } else if id != exchange_capsule_id
            && crate::evidence_panes::record_exchange_id(&record) == Some(host_id.as_str())
        {
            return (None, None, None);
        }
    }
    let carried = |latest: Option<(String, bool)>| latest.and_then(|(id, ok)| ok.then_some(id));
    (
        carried(billed),
        carried(accounted),
        amount_check(&host_id, &payer),
    )
}

/// The settlement check's `amount` result over the payer's terminal
/// settlements of one exchange, counted by payment (one payment hash; a
/// settlement without one counts once per record). A payment fails when any
/// observation of it fails, in whatever order they were sealed. `FAIL` when a
/// payment fails, else `PASS` when every one passes, else `NOT_PRESENT`;
/// `None` with no terminal settlement. No amount, hash or method text.
fn amount_check(host_id: &str, payer: &[Observation]) -> Option<Value> {
    let checked: Vec<&Observation> = payer
        .iter()
        .filter(|o| o.kind != Kind::Settlement || o.terminal)
        .collect();
    let report = crate::settlement_adapter::check_exchange(host_id, &checked);
    let rows = report["books"][0]["settlements"].as_array()?;
    // Per payment: (any observation failed, every observation passed).
    let mut payments: BTreeMap<(&str, usize), (bool, bool)> = BTreeMap::new();
    for (row, settlement) in rows.iter().enumerate() {
        let key = match settlement["payment_hash"].as_str() {
            Some(hash) => (hash, 0),
            None => ("", row + 1),
        };
        let status = settlement["checks"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|c| c["detail"]["check"] == "amount")
            .and_then(|c| c["status"].as_str());
        let payment = payments.entry(key).or_insert((false, true));
        payment.0 |= status == Some("FAIL");
        payment.1 &= status == Some("PASS");
    }
    let failed = payments.values().filter(|p| p.0).count();
    let status = if failed > 0 {
        "FAIL"
    } else if payments.values().all(|p| p.1) {
        "PASS"
    } else {
        "NOT_PRESENT"
    };
    (!payments.is_empty())
        .then(|| json!({"status": status, "settlements": payments.len(), "failed": failed}))
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ReceiptArgs {
    /// The exchange record's capsule id: 64 lowercase hex.
    pub capsule_id: Value,
}

/// A receipt route's answer for a bundle: `bundle` is the bundle's JSON text,
/// the exact bytes the node serves, so a page that embeds it hands a verifier
/// those bytes unchanged (Mesh-LLM/capsules-plugin#96). Shared by the three
/// receipt routes.
pub(crate) fn bundle_answer(bundle: &Value) -> Value {
    json!({"state": "bundle", "bundle": bundle.to_string()})
}

/// The route's answer: `{"state": "bundle", "bundle": "<JSON text>"}`, or
/// `{"state": "refused", "why": ...}` for a node state that has no bundle.
pub fn answer(ledger_dir: &Path, node_key_id: &str, capsule_id: &Value) -> Result<Value, String> {
    let Some(id) = capsule_id
        .as_str()
        .filter(|s| evidence_request::registry::is_digest(s))
    else {
        return Err("capsule_id must be 64 lowercase hex".into());
    };
    match bundle(ledger_dir, node_key_id, id) {
        Ok(bundle) => Ok(bundle_answer(&bundle)),
        Err(Error::Refused(r)) => Ok(json!({"state": "refused", "why": r.why()})),
        Err(Error::Failed(why)) => Err(why),
    }
}

/// `builder` with the `deal-receipt-bundle` route declared. A deal whose
/// records no checkpoint covers yet gets one cut first, as a pushed half does.
pub fn with_route(
    builder: DeclarativePluginBuilder,
    capsules: Arc<crate::capsule_evidence::CapsuleState>,
    checkpoints: Option<CheckpointHandle>,
) -> DeclarativePluginBuilder {
    builder.http_item(
        http::get("/deal-receipt-bundle")
            .binding_id("evidence_deal_receipt_bundle")
            .description(
                "The receipt bundle for the payer's deal of one paid exchange, for the \
                 viewer to render. Cuts a signed checkpoint when none covers the deal yet.",
            )
            .input::<ReceiptArgs>()
            .handle(move |args, _context| {
                let capsules = capsules.clone();
                let checkpoints = checkpoints.clone();
                Box::pin(async move {
                    let ledger_dir = capsules.ledger_dir().to_path_buf();
                    let node_key_id = crate::commitment::key_id(capsules.signing_key());
                    let exchange = args.capsule_id;
                    let last = {
                        let (dir, key, id) =
                            (ledger_dir.clone(), node_key_id.clone(), exchange.clone());
                        tokio::task::spawn_blocking(move || last_deal_capsule(&dir, &key, &id))
                            .await
                            .ok()
                            .flatten()
                    };
                    if let (Some(handle), Some(last)) = (checkpoints.as_ref(), last) {
                        // A cut that fails leaves the answer to say there is no
                        // covering checkpoint.
                        let _ = handle.coverage_for(&last).await;
                    }
                    tokio::task::spawn_blocking(move || {
                        answer(&ledger_dir, &node_key_id, &exchange)
                    })
                    .await
                    .map_err(|error| {
                        PluginError::internal(format!(
                            "deal receipt task did not complete: {error}"
                        ))
                    })?
                    .map_err(PluginError::internal)
                })
            }),
    )
}

/// What a bundle build says when the deal's records moved while it was read;
/// `receipt_lines` retries on exactly this.
const DEAL_CHANGED: &str = "the deal changed while it was read; ask again";

/// One line of `capsules deal-receipts`: a deal this node holds, either with
/// its receipt bundle (JSON text, as the route serves it) or held back by the
/// share policy. The shape the report builder reads (evidencebook#764):
/// `{"exchange_capsule_id", "receipt"}`, `{"exchange_capsule_id", "held": true}`
/// or, for a deal with no report (it had not closed), `{"exchange_capsule_id",
/// "not_closed": true}`, whatever `hold` says: nothing is read for it.
///
/// `exchanges` maps the exchange capsule ids on the page's chain to their
/// timestamps, so a receipt of a deal outside it is never built. With `hold`
/// set no payload is read and no bundle is built: every deal with a report is
/// `held`
/// (`hold` is why), and `diagnostics` says so. A deal whose payload the
/// journal lacks or that kept changing while it was read is left out and says
/// so on `diagnostics`.
///
/// A sealed deal that gets no bundle for another reason (its payload not kept,
/// records that kept changing) is a `{"exchange_capsule_id", "refused": why}`
/// line (evidencebook#2481): the report builder refuses the page and names it,
/// instead of reading the exchange as one with no deal.
///
/// A deal that has a report but no covering checkpoint *yet* and is on or
/// before `through` (a `YYYY-MM-DD`; none means every deal) fails the call and
/// is named: the next checkpoint clears it, and a page built without it would
/// read "Receipt not carried with this page", which capsule-viewer#351 locked
/// to mean the page was built wrong (Sherlock2, #337). A deal after `through`
/// is not on the report's page and is left out. A deal that has no report
/// (not closed: waiting for one could block every later report) is a
/// `not_closed` line. Any other failure to read the ledger or
/// build the bundle fails the call too, so a report is never sealed silently
/// missing a deal's receipt. A receipt is never built by cutting a
/// checkpoint: the route does that, this reads what exists.
pub(crate) fn receipt_lines(
    ledger_dir: &Path,
    node_key_id: &str,
    exchanges: &std::collections::HashMap<String, String>,
    through: Option<&str>,
    hold: Option<&str>,
    diagnostics: &mut dyn std::io::Write,
) -> std::io::Result<Vec<Value>> {
    let held: Vec<(String, bool)> = evidence_log::with_index(ledger_dir, node_key_id, |index| {
        index
            .deal_exchanges()
            .into_iter()
            // A deal after `through` is not on the report's page.
            .filter(|id| {
                exchanges.get(*id).is_some_and(|at| {
                    through.is_none_or(|through| at.get(..10).unwrap_or("") <= through)
                })
            })
            .map(|id| (id.to_string(), index.deal_has_report(id)))
            .collect()
    })?;
    let mut lines = Vec::new();
    let mut not_ready = Vec::new();
    for (exchange, closed) in held {
        if !closed {
            // No report: the deal had not closed when this was read, so there
            // is no receipt to carry and none to hold back. The page says so
            // (capsule-viewer#358; evidencebook#786), not "held by policy".
            lines.push(json!({"exchange_capsule_id": exchange, "not_closed": true}));
            continue;
        }
        if let Some(why) = hold {
            // Said once per deal, so a held receipt is never taken for a
            // missing one.
            writeln!(
                diagnostics,
                "deal-receipts: exchange {exchange}: held: {why}"
            )?;
            lines.push(json!({"exchange_capsule_id": exchange, "held": true}));
            continue;
        }
        let mut built = bundle(ledger_dir, node_key_id, &exchange);
        if matches!(&built, Err(Error::Failed(why)) if why == DEAL_CHANGED) {
            built = bundle(ledger_dir, node_key_id, &exchange);
        }
        match built {
            Ok(bundle) => lines.push(json!({
                "exchange_capsule_id": exchange,
                "receipt": bundle.to_string(),
            })),
            Err(Error::Refused(Refusal::PayloadMissing(id))) => {
                writeln!(
                    diagnostics,
                    "deal-receipts: exchange {exchange}: the payload of deal record {id} is not kept; no receipt"
                )?;
                lines.push(refused(
                    &exchange,
                    &format!("the payload of deal record {id} is not kept"),
                ));
            }
            Err(Error::Refused(Refusal::NotCheckpointed)) => not_ready.push(exchange),
            Err(Error::Refused(other)) => {
                writeln!(
                    diagnostics,
                    "deal-receipts: exchange {exchange}: {}; no receipt",
                    other.why()
                )?;
                lines.push(refused(&exchange, &other.why()));
            }
            // The deal kept moving under a running node: left out, said so.
            Err(Error::Failed(why)) if why == DEAL_CHANGED => {
                writeln!(
                    diagnostics,
                    "deal-receipts: exchange {exchange}: {why}; no receipt"
                )?;
                lines.push(refused(&exchange, &why));
            }
            // The ledger could not be read or the bundle not built: never seal
            // a report that is silently missing this deal's receipt.
            Err(Error::Failed(why)) => {
                return Err(std::io::Error::other(format!("exchange {exchange}: {why}")));
            }
        }
    }
    if !not_ready.is_empty() {
        return Err(std::io::Error::other(format!(
            "the receipt of {} is not ready: no signed checkpoint covers the deal yet; run again after the next one",
            not_ready.join(", ")
        )));
    }
    Ok(lines)
}

fn refused(exchange: &str, why: &str) -> Value {
    json!({"exchange_capsule_id": exchange, "refused": why})
}

/// The exchanges that already have a deal line.
fn with_a_line(deals: &[Value]) -> std::collections::HashSet<String> {
    deals
        .iter()
        .filter_map(|line| line["exchange_capsule_id"].as_str().map(str::to_string))
        .collect()
}

/// What the command prints: without `--unsealed`, only the lines a reader from
/// before evidencebook#2481 takes, since it refuses the whole file otherwise.
fn printed(mut deals: Vec<Value>, undealt: Vec<Value>, unsealed: bool) -> Vec<Value> {
    if unsealed {
        deals.extend(undealt);
    } else {
        deals.retain(|line| line.get("refused").is_none());
    }
    deals
}

/// The first plugin version that seals a deal for every exchange it pays for
/// (#472 and #550): a paid exchange without one before it is expected, from it
/// on is a fault.
const SEALS_EVERY_PAID_DEAL: (u64, u64, u64) = (0, 1, 27);

/// One `{"exchange_capsule_id", "no_deal": true}` line per exchange record of
/// `chain` that this node sealed no deal for (`dealt` are the ones it did), in
/// chain order, up to `through` (evidencebook#2481). No receipt can exist for
/// it, and `reason` says why where the records show it: `served` (this node
/// served the request), `no_invoice`, or `paid` (every invoice this node
/// received is settled by its wallet's report in the same amount), which
/// reads `missed` when the record was sealed by a version that seals every
/// such deal. A missed one is also named on `diagnostics`.
pub(crate) fn no_deal_lines(
    chain: &[Value],
    dealt: &std::collections::HashSet<String>,
    through: Option<&str>,
    diagnostics: &mut dyn std::io::Write,
) -> std::io::Result<Vec<Value>> {
    // What a record is, as the report's evaluator classifies it: an
    // observation, else a settlement leg, else an exchange record.
    let block = |record: &Value, name: &str| {
        record["model_attestation"]["compute_attestation"]
            .get(name)
            .filter(|b| b.is_object())
            .cloned()
    };
    // Neither an exchange nor an observation after `through` is the report's.
    let later = |record: &Value| {
        let day = record["timestamp"].as_str().unwrap_or("");
        through.is_some_and(|through| day.get(..10).unwrap_or("") > through)
    };
    let mut observations: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    for record in chain.iter().filter(|record| !later(record)) {
        if let Some(seen) = block(record, "x-mesh-settlement-v1") {
            if let Some(exchange) = seen["exchange_id"].as_str() {
                observations
                    .entry(exchange.to_string())
                    .or_default()
                    .push(seen);
            }
        }
    }
    let mut lines = Vec::new();
    for record in chain {
        if record["settlement"].is_object() || block(record, "x-mesh-settlement-v1").is_some() {
            continue;
        }
        let Some(exchange) = block(record, "x-mesh-poc-v1") else {
            continue;
        };
        let Some(id) = record["capsule_id"].as_str() else {
            continue;
        };
        if dealt.contains(id) || later(record) {
            continue;
        }
        let seen = exchange["serving_provenance"]["exchange_id"]
            .as_str()
            .and_then(|x| observations.get(x))
            .map_or(&[][..], Vec::as_slice);
        let reason = match exchange["role"].as_str() {
            Some("served") => Some("served"),
            Some("requested") => {
                let payer: Vec<&Value> = seen
                    .iter()
                    .filter(|o| o["observed_by"] == "payer")
                    .collect();
                if !payer.iter().any(|o| is_invoice(o)) {
                    Some("no_invoice")
                } else if !paid_as_agreed(&payer) {
                    None
                } else {
                    match sealed_by(record) {
                        Some(version) if version >= SEALS_EVERY_PAID_DEAL => Some("missed"),
                        Some(_) => Some("paid"),
                        None => None,
                    }
                }
            }
            _ => None,
        };
        if reason == Some("missed") {
            writeln!(
                diagnostics,
                "deal-receipts: exchange {id}: paid, and no deal was sealed for it; this version should have sealed one"
            )?;
        }
        let mut line = json!({"exchange_capsule_id": id, "no_deal": true});
        if let Some(reason) = reason {
            line["reason"] = json!(reason);
        }
        lines.push(line);
    }
    Ok(lines)
}

fn is_invoice(observation: &Value) -> bool {
    observation["phase"]
        .as_str()
        .is_some_and(|p| p.ends_with("_invoice_issued"))
}

/// Whether the report's `paid_as_agreed` rule would read these payer
/// observations as met: every invoice settled by a wallet-reported settlement
/// joined to it (by payment hash, else by segment), every amount present and
/// each settlement equal to its invoice.
fn paid_as_agreed(observations: &[&Value]) -> bool {
    let settlements: Vec<&&Value> = observations
        .iter()
        .filter(|o| {
            o["source"] == "wallet_reported"
                && o["phase"]
                    .as_str()
                    .is_some_and(|p| p.ends_with("_settlement_observed"))
        })
        .collect();
    let hash = |o: &Value| {
        o["payment_hash"]
            .as_str()
            .filter(|h| !h.is_empty())
            .map(str::to_string)
    };
    let mut invoices = observations.iter().filter(|o| is_invoice(o)).peekable();
    invoices.peek().is_some()
        && invoices.all(|invoice| {
            let mut joined = settlements
                .iter()
                .filter(|s| match (hash(invoice), hash(s)) {
                    (Some(a), Some(b)) => a == b,
                    _ => invoice["segment"] == s["segment"],
                })
                .peekable();
            let amount = invoice["amount_msat"].as_u64();
            joined.peek().is_some()
                && amount.is_some()
                && joined.all(|s| s["amount_msat"].as_u64() == amount)
        })
}

/// The plugin version that sealed the record, from its `developer` member
/// (`capsule-emit-mesh/<major>.<minor>.<patch>`).
fn sealed_by(record: &Value) -> Option<(u64, u64, u64)> {
    let version = record["developer"]
        .as_str()?
        .strip_prefix("capsule-emit-mesh/")?;
    let (release, suffix) = match version.split_once(['-', '+']) {
        Some((release, suffix)) => (release, Some(suffix)),
        None => (version, None),
    };
    let tag = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+');
    if suffix.is_some_and(|s| s.is_empty() || !s.chars().all(tag)) {
        return None;
    }
    match release
        .split('.')
        .map(|n| n.parse::<u64>().ok())
        .collect::<Vec<_>>()[..]
    {
        [Some(major), Some(minor), Some(patch)] => Some((major, minor, patch)),
        _ => None,
    }
}

/// The node's own key id, read from `<data_dir>/keys/node-key.pem` without
/// creating anything: a wrong `--data-dir` is an error, never a new key.
pub(crate) fn read_node_key_id(data_dir: &Path) -> Result<String, String> {
    let path = data_dir.join("keys").join("node-key.pem");
    let pem = std::fs::read_to_string(&path)
        .map_err(|e| format!("the node's key is not readable at {}: {e}", path.display()))?;
    let key = crate::producer::keys::load_signing_key_pem(&pem).map_err(|e| {
        format!(
            "the node's key at {} is not an Ed25519 PKCS#8 key: {e}",
            path.display()
        )
    })?;
    // The `key_id` form the ledger index and every checkpoint carry (the raw
    // public key in hex), not capsule-evidence's short fingerprint.
    Ok(crate::commitment::key_id(&key))
}

/// What `capsules deal-receipts --help` says (Sherlock2's condition, ops
/// a2eadf09: the help names its job, and that the owner's own copy is not
/// gated). There is no flag that carries a receipt against the setting.
const HELP: &str = "Feeds the settlement report (scripts/settlement-report.sh --with-receipts): \
prints one JSON line per deal on the chain snapshot FILE (with --through \
YYYY-MM-DD, only deals on or before that day), either its receipt \
bundle, {\"held\": true}, or {\"not_closed\": true} for a deal with no report \
yet (nothing to carry or hold back, whatever the setting). With --unsealed it \
also prints {\"refused\": why} for a deal the node gives no receipt for, and one \
{\"no_deal\": true} line per exchange on the chain with no sealed deal, so no \
receipt can exist, with a \"reason\" (served, no_invoice, paid or missed) where \
the records show one; only a capsulectl and evidencebook from evidencebook#2481 on \
read those lines. A paid exchange that should have a deal and has none is named \
on stderr either way. A receipt is carried only when this node's \
share_settlement_receipts setting is on (and share_record_at_completion is not \
off); otherwise every deal with a report is held and each says why on stderr. There is no \
flag to override that. A deal on the page whose \
receipt is not ready yet (no signed checkpoint covers it) fails the command \
and is named; run again later. It reads without the node's lock.\n\n\
A receipt also carries the token counts the seller billed for the exchange, with its host id. \
Your own copy of a receipt is not affected by the setting: the node's local \
deal-receipt-bundle route has no share gate.";

/// `capsules deal-receipts --chain FILE [--data-dir DIR]`: write one
/// [`receipt_lines`] line per deal, then one [`no_deal_lines`] line per
/// exchange without a deal, whose exchange capsule is on the chain
/// snapshot `FILE` (the `capsules chain-lines` output the settlement report
/// reads), to stdout. Reads the ledger without the node's writer lock, so it
/// runs beside a running node. Whether receipts may be carried is this
/// process's own `share_settlement_receipts` (the node's console or
/// environment), the one resolver the node uses. Exit 0 on success, 2 for a
/// usage error, 1 when the ledger or key cannot be read.
pub fn cli(args: &[String]) -> i32 {
    const USAGE: &str =
        "usage: capsules deal-receipts --chain FILE [--data-dir DIR] [--through YYYY-MM-DD] [--unsealed]";
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("{USAGE}\n\n{HELP}");
        return 0;
    }
    let (mut chain, mut data_dir, mut through) = (None, None, None::<String>);
    let unsealed = args.iter().any(|a| a == "--unsealed");
    let mut rest = args.iter().filter(|a| *a != "--unsealed");
    while let Some(arg) = rest.next() {
        match (arg.as_str(), rest.next()) {
            ("--chain", Some(v)) if !v.is_empty() => chain = Some(std::path::PathBuf::from(v)),
            ("--data-dir", Some(v)) if !v.is_empty() => {
                data_dir = Some(std::path::PathBuf::from(v))
            }
            ("--through", Some(v)) if v.len() == 10 => through = Some(v.clone()),
            _ => {
                eprintln!("deal-receipts: {USAGE}");
                return 2;
            }
        }
    }
    let Some(chain) = chain else {
        eprintln!("deal-receipts: {USAGE}");
        return 2;
    };
    let records: Vec<Value> = match std::fs::read_to_string(&chain) {
        Ok(text) => text
            .lines()
            .filter_map(|l| crate::producer::jcs::decode_record(l.as_bytes()).ok())
            .collect(),
        Err(e) => {
            eprintln!("deal-receipts: {}: {e}", chain.display());
            return 1;
        }
    };
    let exchanges: std::collections::HashMap<String, String> = records
        .iter()
        .filter_map(|v| {
            let id = v.get("capsule_id").and_then(Value::as_str)?;
            let at = v.get("timestamp").and_then(Value::as_str).unwrap_or("");
            Some((id.to_string(), at.to_string()))
        })
        .collect();
    let data_dir = match data_dir.map_or_else(crate::data_dir::data_dir, Ok) {
        Ok(dir) => dir,
        Err(e) => {
            eprintln!("deal-receipts: {e:#}");
            return 1;
        }
    };
    let key_id = match read_node_key_id(&data_dir) {
        Ok(id) => id,
        Err(why) => {
            eprintln!("deal-receipts: {why}");
            return 1;
        }
    };
    let hold = crate::share_policy::settlement_receipts_hold_reason();
    let lines = match receipt_lines(
        &data_dir.join("ledger"),
        &key_id,
        &exchanges,
        through.as_deref(),
        hold,
        &mut std::io::stderr(),
    ) {
        Ok(lines) => lines,
        Err(e) => {
            eprintln!("deal-receipts: {e}");
            return 1;
        }
    };
    // Excluded by the lines just written, not by a second read of the ledger: a
    // deal sealed in between would otherwise give its exchange two lines,
    // which the reader refuses.
    let undealt = match no_deal_lines(
        &records,
        &with_a_line(&lines),
        through.as_deref(),
        &mut std::io::stderr(),
    ) {
        Ok(undealt) => undealt,
        Err(e) => {
            eprintln!("deal-receipts: {e}");
            return 1;
        }
    };
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    for line in printed(lines, undealt, unsealed) {
        if writeln!(out, "{line}").is_err() {
            return 1;
        }
    }
    i32::from(out.flush().is_err())
}

/// The last deal capsule of the exchange, which a covering checkpoint must reach.
fn last_deal_capsule(ledger_dir: &Path, node_key_id: &str, exchange: &Value) -> Option<String> {
    let exchange = exchange.as_str()?;
    evidence_log::with_index(ledger_dir, node_key_id, |index| {
        index
            .deal_capsules_of(exchange)
            .last()
            .map(|id| id.to_string())
    })
    .ok()
    .flatten()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::capsule_evidence::CapsuleState;
    use crate::deal_flow::SealedExchange;

    const EXCHANGE_ID: &str = "exchange-1";
    pub(crate) const PEER: &str = "peer-node-with-a-distinct-name";

    fn hex64(c: char) -> String {
        c.to_string().repeat(64)
    }

    pub(crate) fn exchange_capsule() -> String {
        hex64('e')
    }

    /// Seal the payer's deal for `exchange`, delivered or not yet.
    pub(crate) fn seal_deal(state: &CapsuleState, exchange: &str, delivered: bool) {
        let request = hex64('d');
        let deals = state.deals();
        deals.on_invoice(state, EXCHANGE_ID, &hex64('a'), 1000, 1_790_000_000);
        deals.on_exchange(
            state,
            EXCHANGE_ID,
            &SealedExchange {
                capsule_id: exchange,
                peer: PEER,
                request_digest: &request,
                model: "model-x",
            },
            1_790_000_001,
        );
        if delivered {
            finish(state);
        }
    }

    fn finish(state: &CapsuleState) {
        let deals = state.deals();
        deals.on_paid(state, EXCHANGE_ID, &hex64('b'), 1000, 1_790_000_030);
        deals.on_delivered(state, EXCHANGE_ID, &hex64('c'), 1_790_000_040);
    }

    /// A node that has sealed a paid exchange's deal.
    pub(crate) fn node(delivered: bool) -> (tempfile::TempDir, CapsuleState) {
        let dir = tempfile::tempdir().unwrap();
        let state = CapsuleState::open(dir.path(), "deal-receipt-test").unwrap();
        seal_deal(&state, &exchange_capsule(), delivered);
        (dir, state)
    }

    /// A checkpoint of the node's own key over everything sealed so far.
    pub(crate) fn cut(state: &CapsuleState) {
        let ledger = state.ledger_dir().to_path_buf();
        let (mut checkpoints, _) = crate::chain_store::test_load(&ledger, "test-log").unwrap();
        let last = crate::chain_store::read_chain_string(&ledger)
            .unwrap()
            .lines()
            .last()
            .map(|l| serde_json::from_str::<Value>(l).unwrap()["capsule_id"].to_string())
            .unwrap();
        let last = last.trim_matches('"').to_string();
        checkpoints
            .checkpoint_covering(
                &last,
                state.signing_key(),
                &crate::checkpoint_cadence::anchor_for(),
            )
            .unwrap();
    }

    /// A sealed record holding `serde_json`'s private number marker is a
    /// record to the panes and to the bundle builder, as it is to the
    /// producer that sealed it (#518).
    #[test]
    fn a_private_marker_record_is_listed_and_bundled() {
        let dir = tempfile::tempdir().unwrap();
        let state = CapsuleState::open(dir.path(), "node").unwrap();
        let odd = crate::producer::jcs::decode_record(br#"{"$serde_json::private::Number":"x"}"#)
            .unwrap();
        let marked = state
            .emit_admission_decision(Map::from_iter([("odd".to_string(), odd)]))
            .unwrap()
            .capsule_id;
        // `cut` reads the last line with a plain decoder.
        state
            .emit_for_exchange(&crate::capsule_evidence::tests::sample_exchange("node-a"))
            .unwrap();
        cut(&state);
        assert!(
            crate::evidence_panes::read_capsule_records(state.ledger_dir())
                .iter()
                .any(|r| r["capsule_id"] == json!(marked))
        );
        assert!(crate::chain_store::holds_record(
            state.ledger_dir(),
            &marked
        ));
        let key = crate::commitment::key_id(state.signing_key());
        let ids = [marked.clone()];
        let bundle = evidence_log::with_index(state.ledger_dir(), &key, |index| {
            selected_bundle(
                index,
                &key,
                Selection {
                    root: &marked,
                    ids: &ids,
                    disclosures: Default::default(),
                    extensions: Default::default(),
                },
            )
        })
        .unwrap()
        .unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!(bundle["records"][0]["capsule_id"], json!(marked));
        // To the flat files an earlier release reads, and back onto a shelf.
        drop(state);
        let lock = crate::data_dir::lock(dir.path()).unwrap();
        crate::flat_export::export(dir.path()).unwrap();
        drop(lock);
        let state = CapsuleState::open(dir.path(), "node").unwrap();
        assert!(crate::chain_store::is_store_layout(state.ledger_dir()));
        assert!(crate::chain_store::holds_record(
            state.ledger_dir(),
            &marked
        ));
    }

    /// A bundle that may leave the owner's hands, or go to a peer, carries
    /// only its selection: no range proof (the log is not shown whole) and no
    /// composition. Only [`composition`] builds an interval-complete
    /// bundle (Sherlock2, #199).
    pub(crate) fn assert_selection_only(bundle: &Value) {
        assert_eq!(bundle["completeness"]["selection"], "producer-selected");
        assert!(bundle["completeness_certificate"]
            .get("range_proof")
            .is_none());
        assert!(bundle["completeness_certificate"]
            .get("first_seq")
            .is_none());
        assert!(bundle["extensions"]
            .get(composition::COMPOSED_KIND)
            .is_none());
    }

    fn built(state: &CapsuleState) -> Result<Value, Error> {
        bundle(
            state.ledger_dir(),
            &crate::commitment::key_id(state.signing_key()),
            &exchange_capsule(),
        )
    }

    const HELD: Option<&str> = Some("share_settlement_receipts is off");
    /// The exchange capsule's timestamp on the chain snapshot.
    const AT: &str = "2026-11-01T10:00:00Z";

    fn lines_for(
        state: &CapsuleState,
        on_chain: &[String],
        hold: Option<&str>,
    ) -> (Vec<Value>, String) {
        let exchanges = on_chain
            .iter()
            .map(|id| (id.clone(), AT.to_string()))
            .collect();
        let mut diagnostics = Vec::new();
        let lines = receipt_lines(
            state.ledger_dir(),
            &crate::commitment::key_id(state.signing_key()),
            &exchanges,
            None,
            hold,
            &mut diagnostics,
        )
        .unwrap();
        (lines, String::from_utf8(diagnostics).unwrap())
    }

    /// The command's own key read, not the tests' shortcut: the id it takes
    /// from `<data dir>/keys/node-key.pem` must be the one the ledger index and
    /// the checkpoints carry, or no deal ever has a covering checkpoint.
    #[test]
    fn the_key_read_from_the_data_dir_gives_a_receipt_on_a_real_node() {
        let (dir, state) = node(true);
        cut(&state);
        let key_id = read_node_key_id(dir.path()).unwrap();
        assert_eq!(key_id, crate::commitment::key_id(state.signing_key()));
        let exchanges = [(exchange_capsule(), AT.to_string())].into_iter().collect();
        let lines = receipt_lines(
            &dir.path().join("ledger"),
            &key_id,
            &exchanges,
            None,
            None,
            &mut Vec::new(),
        )
        .unwrap();
        assert_eq!(lines.len(), 1);
        assert!(lines[0].get("receipt").is_some(), "{lines:?}");
        // No key there: refused, and nothing is created.
        let empty = tempfile::tempdir().unwrap();
        assert!(read_node_key_id(empty.path()).is_err());
        assert!(!empty.path().join("keys").exists());
    }

    #[test]
    fn a_receipt_line_carries_the_bundle_the_route_serves() {
        let (_dir, state) = node(true);
        cut(&state);
        let (lines, diagnostics) = lines_for(&state, &[exchange_capsule()], None);
        assert_eq!(diagnostics, "");
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["exchange_capsule_id"], json!(exchange_capsule()));
        assert!(lines[0].get("held").is_none());
        let key = crate::commitment::key_id(state.signing_key());
        let served = answer(state.ledger_dir(), &key, &json!(exchange_capsule())).unwrap();
        assert_eq!(lines[0]["receipt"], served["bundle"]);
    }

    /// Held by policy: no bundle is built, so none is read, and the line
    /// says only that the deal exists. No checkpoint covers the deal here,
    /// which would make a bundle refuse: held does not depend on it.
    #[test]
    fn a_policy_held_deal_is_a_held_line_and_no_bundle_is_built() {
        let (_dir, state) = node(true);
        let (lines, diagnostics) = lines_for(&state, &[exchange_capsule()], HELD);
        assert_eq!(
            diagnostics,
            format!(
                "deal-receipts: exchange {}: held: share_settlement_receipts is off\n",
                exchange_capsule()
            ),
            "a held deal says why"
        );
        assert_eq!(
            lines,
            vec![json!({"exchange_capsule_id": exchange_capsule(), "held": true})]
        );
        // The payload journal is not even needed.
        std::fs::remove_file(state.ledger_dir().join(crate::deal_flow::PAYLOADS_FILE)).ok();
        let (again, _) = lines_for(&state, &[exchange_capsule()], HELD);
        assert_eq!(again, lines);
    }

    /// The page must never read "Receipt not carried with this page" (locked in
    /// capsule-viewer#351 to mean "built wrong") for a deal that is only not
    /// checkpointed yet, so such a deal on the page fails the call and is named; a deal after the report's day, or off the chain, is not asked about.
    #[test]
    fn a_deal_on_the_page_with_no_receipt_yet_fails_the_call_and_is_named() {
        let key = |state: &CapsuleState| crate::commitment::key_id(state.signing_key());
        let ask = |state: &CapsuleState, id: &str, through: Option<&str>, hold| {
            let exchanges = [(id.to_string(), AT.to_string())].into_iter().collect();
            receipt_lines(
                state.ledger_dir(),
                &key(state),
                &exchanges,
                through,
                hold,
                &mut Vec::new(),
            )
        };
        // Sealed and delivered, but no checkpoint covers it yet.
        let (_dir, state) = node(true);
        for through in [None, Some("2026-11-01"), Some("2026-12-31")] {
            let why = ask(&state, &exchange_capsule(), through, None)
                .unwrap_err()
                .to_string();
            assert!(
                why.contains(&exchange_capsule()) && why.contains("not ready"),
                "{why}"
            );
        }
        // After the report's day, it is not on the page.
        assert!(ask(&state, &exchange_capsule(), Some("2026-10-31"), None)
            .unwrap()
            .is_empty());
        // Checkpointed, it has a receipt: still no line the day before it,
        // held or not.
        cut(&state);
        for hold in [None, HELD] {
            assert!(ask(&state, &exchange_capsule(), Some("2026-10-31"), hold)
                .unwrap()
                .is_empty());
            let on_the_day = ask(&state, &exchange_capsule(), Some("2026-11-01"), hold).unwrap();
            assert_eq!(on_the_day.len(), 1, "{on_the_day:?}");
        }
        // A deal that has not closed has no report and may never get one, so it
        // must not block every later report: it is a `not_closed` entry (the
        // page says "No receipt: this deal had not closed", capsule-viewer#358),
        // never `held` (which says the owner chose to hold it back), whatever
        // the setting, and with nothing read.
        let (_dir2, open) = node(false);
        cut(&open);
        for hold in [None, HELD] {
            let (lines, said) = lines_for(&open, &[exchange_capsule()], hold);
            assert_eq!(
                lines,
                vec![json!({"exchange_capsule_id": exchange_capsule(), "not_closed": true})]
            );
            assert_eq!(said, "");
        }
        // The index's answer, pinned directly: a linked capsule that never
        // leaves the node is the report, and only the report is one.
        let key_id = key(&open);
        let closed = |state: &CapsuleState| {
            evidence_log::with_index(state.ledger_dir(), &key(state), |index| {
                index.deal_has_report(&exchange_capsule())
            })
            .unwrap()
        };
        assert!(!closed(&open));
        assert!(closed(&state), "{key_id}");
        // After the report's day an open deal is not on the page: no line.
        let exchanges = [(exchange_capsule(), AT.to_string())].into_iter().collect();
        let later = receipt_lines(
            open.ledger_dir(),
            &key(&open),
            &exchanges,
            Some("2026-10-31"),
            None,
            &mut Vec::new(),
        )
        .unwrap();
        assert!(later.is_empty(), "{later:?}");
        // Off the chain snapshot: never read, held or not.
        cut(&state);
        assert!(ask(&state, &hex64('9'), None, None).unwrap().is_empty());
        assert!(ask(&state, &hex64('9'), None, HELD).unwrap().is_empty());
        // Once checkpointed, the receipt is carried.
        assert_eq!(
            ask(&state, &exchange_capsule(), None, None).unwrap().len(),
            1
        );
    }

    #[test]
    fn an_unreadable_ledger_fails_the_call_instead_of_leaving_the_deal_out() {
        let (_dir, state) = node(true);
        cut(&state);
        // A journal that cannot be read (a directory where the file is).
        let journal = state.ledger_dir().join(crate::deal_flow::PAYLOADS_FILE);
        std::fs::remove_file(&journal).unwrap();
        std::fs::create_dir(&journal).unwrap();
        let exchanges = [(exchange_capsule(), AT.to_string())].into_iter().collect();
        let result = receipt_lines(
            state.ledger_dir(),
            &crate::commitment::key_id(state.signing_key()),
            &exchanges,
            None,
            None,
            &mut Vec::new(),
        );
        let why = result.unwrap_err().to_string();
        assert!(why.contains("not readable"), "{why}");
    }

    #[test]
    fn a_missing_deal_payload_is_a_refused_line_and_says_so() {
        let (_dir, state) = node(true);
        cut(&state);
        // Drop one deal record that is not a report from the payload journal.
        let journal = state.ledger_dir().join(crate::deal_flow::PAYLOADS_FILE);
        let text = std::fs::read_to_string(&journal).unwrap();
        let first = text
            .lines()
            .position(|l| !l.contains(&format!("\"{}\"", deal::REPORT_TYPE)))
            .unwrap();
        let kept: Vec<&str> = text
            .lines()
            .enumerate()
            .filter_map(|(i, l)| (i != first).then_some(l))
            .collect();
        assert!(
            kept.len() < text.lines().count(),
            "a baseline line was dropped"
        );
        std::fs::write(&journal, kept.join("\n") + "\n").unwrap();
        let (lines, diagnostics) = lines_for(&state, &[exchange_capsule()], None);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(lines[0]["exchange_capsule_id"], exchange_capsule());
        assert!(
            lines[0]["refused"]
                .as_str()
                .unwrap()
                .contains("is not kept"),
            "{lines:?}"
        );
        assert!(
            diagnostics.contains("not kept; no receipt"),
            "{diagnostics}"
        );
    }

    /// A node that seals with ML-DSA-65 (Mesh-LLM/capsules-plugin#465): its
    /// receipt bundle declares no producer key, and its deal records' signatures
    /// pass only under its ML-DSA key; an Ed25519 node's bundle still declares
    /// its key.
    #[test]
    fn an_ml_dsa_nodes_receipt_bundle_declares_no_producer_key_and_checks_under_its_key() {
        let dir = tempfile::tempdir().unwrap();
        let state = CapsuleState::open_as(
            dir.path(),
            "deal-receipt-test",
            crate::capsule_evidence::RecordAlgorithm::MlDsa65,
        )
        .unwrap();
        seal_deal(&state, &exchange_capsule(), true);
        cut(&state);
        let bundle = built(&state).unwrap_or_else(|e| panic!("{e:?}"));
        assert!(bundle.pointer("/extensions/producer-key~1v1").is_none());
        let key = crate::chain_store::node_ml_dsa_key(&dir.path().join("keys"))
            .unwrap()
            .unwrap();
        let signatures = |keys: &[agent_action_capsule::cosekey::Key]| {
            agent_action_capsule::bundle::verify_bundle_strict_with_keys(
                &bundle,
                &agent_action_capsule::bundle::StrictOptions {
                    require_signature: true,
                    witness_directory: None,
                    ..Default::default()
                },
                keys,
            )
            .claim("signatures")
            .unwrap()
            .status
            .clone()
        };
        let listed = [crate::peer_keys::aac_ml_dsa_key(key.public_key()).unwrap()];
        assert_eq!(signatures(&listed), "pass");
        assert_eq!(signatures(&[]), "fail");

        let (_dir, ed25519) = node(true);
        cut(&ed25519);
        let bundle = built(&ed25519).unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!(
            bundle["extensions"]["producer-key/v1"]["public_key"],
            json!(crate::commitment::key_id(ed25519.signing_key()))
        );

        // A node back on Ed25519 keeps its ML-DSA seed; a bundle whose
        // records are all Ed25519 still declares its key.
        let back = tempfile::tempdir().unwrap();
        drop(
            CapsuleState::open_as(
                back.path(),
                "deal-receipt-test",
                crate::capsule_evidence::RecordAlgorithm::MlDsa65,
            )
            .unwrap(),
        );
        let state = CapsuleState::open_as(
            back.path(),
            "deal-receipt-test",
            crate::capsule_evidence::RecordAlgorithm::Ed25519,
        )
        .unwrap();
        assert!(crate::chain_store::ml_dsa_key_on_disk(state.ledger_dir()).is_some());
        seal_deal(&state, &exchange_capsule(), true);
        cut(&state);
        let bundle = built(&state).unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!(
            bundle["extensions"]["producer-key/v1"]["public_key"],
            json!(crate::commitment::key_id(state.signing_key()))
        );
    }

    #[test]
    fn a_paid_exchange_gives_a_bundle_of_exactly_its_four_deal_records() {
        let (_dir, state) = node(true);
        // Another record sealed after the deal: it must not be carried.
        state
            .emit_for_exchange(&crate::capsule_evidence::tests::sample_exchange("node-a"))
            .unwrap();
        cut(&state);
        let bundle = built(&state).unwrap_or_else(|e| panic!("{e:?}"));
        assert_selection_only(&bundle);

        let deal_ids: Vec<String> = evidence_log::with_index(
            state.ledger_dir(),
            &crate::commitment::key_id(state.signing_key()),
            |index| {
                index
                    .deal_capsules_of(&exchange_capsule())
                    .into_iter()
                    .map(str::to_string)
                    .collect()
            },
        )
        .unwrap();
        assert_eq!(deal_ids.len(), 4);
        let carried: Vec<&str> = bundle["records"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["capsule_id"].as_str().unwrap())
            .collect();
        let mut want: Vec<&str> = deal_ids.iter().map(String::as_str).collect();
        let mut got = carried.clone();
        want.sort_unstable();
        got.sort_unstable();
        assert_eq!(got, want, "the deal's records and no others");
        // The baseline carries the invoiced amount to the payer's copy.
        let stated: Vec<&Value> = carried
            .iter()
            .map(|id| &bundle["disclosures"][*id]["agent_input"]["body"]["terms"])
            .filter(|terms| !terms.is_null())
            .collect();
        assert_eq!(stated.len(), 1);
        assert_eq!(stated[0]["price_minor"], 1000);
        assert_eq!(stated[0]["currency"], "BTC");

        let report = bundle["extensions"]["x-deal-v0"]["sealed_report"]
            .as_str()
            .unwrap();
        assert!(carried.contains(&report));
        let report_payload = &bundle["disclosures"][report]["agent_input"];
        assert_eq!(report_payload["type"], "deal_report");
        // deal-view's opening-step rule for a keep report: `asked_step` names
        // a disclosed record whose block says `baseline`.
        let asked = report_payload["report"]["asked_step"].as_str().unwrap();
        assert!(carried.contains(&asked));
        assert_eq!(
            bundle["disclosures"][asked]["agent_input"]["x-deal-v0"]["record_type"],
            "baseline"
        );

        // Every claim passes but the interval: the bundle is producer-selected,
        // so what the log holds besides these records is not shown.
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
        assert_eq!(
            statuses,
            [
                ("records", "pass"),
                ("signatures", "pass"),
                ("graph_closure", "pass"),
                ("checkpoint", "pass"),
                ("interval_coverage", "withheld"),
                ("per_record_membership", "pass"),
                ("disclosures", "pass"),
            ]
        );
        // For capsulectl verify and the viewer by hand (see the PR).
        if let Some(out) = std::env::var_os("DEAL_RECEIPT_BUNDLE_OUT") {
            std::fs::write(out, serde_json::to_vec_pretty(&bundle).unwrap()).unwrap();
        }
    }

    /// Sherlock2's acceptance add: the owner's file closes the intent. No
    /// nonce of the baseline's commitment, no opening, no raw peer id.
    #[test]
    fn the_bundle_carries_no_intent_opening_and_no_raw_peer() {
        let (_dir, state) = node(true);
        cut(&state);
        let bundle = built(&state).unwrap_or_else(|e| panic!("{e:?}"));
        let text = serde_json::to_string(&bundle).unwrap();
        let journal =
            std::fs::read_to_string(state.ledger_dir().join(crate::deal_flow::PAYLOADS_FILE))
                .unwrap();
        let nonce = journal
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .find_map(|l| l.get("nonce").and_then(Value::as_str).map(str::to_string))
            .expect("the baseline's nonce is kept in the journal");
        assert!(!text.contains(&nonce), "the intent's nonce is not carried");
        assert!(!text.contains(PEER), "the raw peer id is not carried");
        // Decided, not accidental: the report says which model was asked
        // (Sherlock2, #145), so the owner's file names it.
        assert!(text.contains("model-x"), "the report names the model");
        assert!(
            !text.contains(&hex64('d')),
            "the request digest (the intent's text) is not carried"
        );
        // The report cites the exchange record by id (its `did` lines do);
        // the record itself is not carried.
        assert!(bundle["records"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["capsule_id"] != json!(exchange_capsule())));
    }

    #[test]
    fn a_deal_without_a_report_a_free_exchange_and_an_unknown_one_get_a_refusal() {
        let (_dir, state) = node(false);
        cut(&state);
        assert!(matches!(
            built(&state),
            Err(Error::Refused(Refusal::NotReported))
        ));
        let unknown = bundle(
            state.ledger_dir(),
            &crate::commitment::key_id(state.signing_key()),
            &hex64('9'),
        );
        assert!(matches!(unknown, Err(Error::Refused(Refusal::NoDeal))));
    }

    #[test]
    fn a_deal_no_checkpoint_covers_yet_gets_a_refusal() {
        let (_dir, state) = node(true);
        assert!(matches!(
            built(&state),
            Err(Error::Refused(Refusal::NotCheckpointed))
        ));
        cut(&state);
        assert!(built(&state).is_ok());
    }

    #[test]
    fn the_route_answer_names_a_refusal_and_rejects_a_malformed_id() {
        let (_dir, state) = node(true);
        let key = crate::commitment::key_id(state.signing_key());
        let answered = answer(state.ledger_dir(), &key, &json!(exchange_capsule())).unwrap();
        assert_eq!(answered["state"], "refused");
        assert!(answer(state.ledger_dir(), &key, &json!("NOT-HEX")).is_err());
        cut(&state);
        let answered = answer(state.ledger_dir(), &key, &json!(exchange_capsule())).unwrap();
        assert_eq!(answered["state"], "bundle");
        // The bundle is served as its JSON text, and that text is the bundle.
        let text = answered["bundle"].as_str().unwrap();
        let served: Value = serde_json::from_str(text).unwrap();
        assert_eq!(
            served,
            bundle(state.ledger_dir(), &key, &exchange_capsule()).unwrap()
        );
        assert_eq!(text, served.to_string());
    }

    /// The deal links to a real exchange record on the ledger, and the bundle
    /// carries that record neither as a record nor as a disclosure.
    #[test]
    fn a_real_exchange_record_is_not_carried() {
        let dir = tempfile::tempdir().unwrap();
        let state = CapsuleState::open(dir.path(), "deal-receipt-test").unwrap();
        let exchange = state
            .emit_for_exchange(&crate::capsule_evidence::tests::sample_exchange("node-a"))
            .unwrap()
            .capsule_id;
        seal_deal(&state, &exchange, true);
        cut(&state);
        let bundle = bundle(
            state.ledger_dir(),
            &crate::commitment::key_id(state.signing_key()),
            &exchange,
        )
        .unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!(bundle["records"].as_array().unwrap().len(), 4);
        assert!(bundle["records"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["capsule_id"] != json!(exchange)));
        assert!(bundle["disclosures"].get(&exchange).is_none());
    }

    /// The terminal names the deal of the receipt it wrote.
    #[test]
    fn the_deal_of_an_exchange_record_is_named() {
        let (_dir, state) = node(true);
        let id = deal_id(state.ledger_dir(), &exchange_capsule()).expect("a deal");
        assert!(!id.is_empty());
        assert_eq!(deal_id(state.ledger_dir(), &hex64('9')), None);
    }

    /// A deal closed `open` that settles later: the receipt names the latest
    /// report, discloses its text, and carries the earlier report withheld.
    #[test]
    fn a_late_settlement_gives_the_latest_report_and_withholds_the_earlier() {
        let (_dir, state) = node(false);
        state.deals().tick(&state, 1_790_000_000 + 15 * 60);
        let first = built_after_cut(&state);
        let first_report = first["extensions"]["x-deal-v0"]["sealed_report"].clone();

        let deals = state.deals();
        deals.on_paid(&state, EXCHANGE_ID, &hex64('b'), 1000, 1_790_001_000);
        deals.on_delivered(&state, EXCHANGE_ID, &hex64('c'), 1_790_001_010);
        let bundle = built_after_cut(&state);
        let report = bundle["extensions"]["x-deal-v0"]["sealed_report"]
            .as_str()
            .unwrap();
        assert_ne!(json!(report), first_report);
        let records = bundle["records"].as_array().unwrap();
        assert_eq!(records.len(), 10, "every deal record, both rounds");
        assert_eq!(
            records.last().unwrap()["capsule_id"],
            json!(report),
            "the latest report is the last record"
        );
        let text = &bundle["disclosures"][report]["agent_input"]["report"];
        assert_eq!(text["lifecycle"]["state"], "closed");
        // Earlier reports are carried, their text withheld.
        let first_report = first_report.as_str().unwrap();
        assert!(records.iter().any(|r| r["capsule_id"] == first_report));
        assert!(bundle["disclosures"].get(first_report).is_none());
        let reports = bundle["disclosures"]
            .as_object()
            .unwrap()
            .values()
            .filter(|d| d["agent_input"]["type"] == "deal_report")
            .count();
        assert_eq!(reports, 1);
        let checked = agent_action_capsule::bundle::verify_bundle_strict(
            &bundle,
            &agent_action_capsule::bundle::StrictOptions {
                require_signature: true,
                witness_directory: None,
                ..Default::default()
            },
        );
        let failed: Vec<_> = checked
            .claims
            .iter()
            .filter(|(name, c)| *name != "interval_coverage" && c.status.as_str() != "pass")
            .map(|(name, c)| (*name, c.status.as_str()))
            .collect();
        assert!(failed.is_empty(), "{failed:?}");
    }

    fn built_after_cut(state: &CapsuleState) -> Value {
        cut(state);
        built(state).unwrap_or_else(|e| panic!("{e:?}"))
    }

    /// A checkpoint that stops short of the report does not cover the deal;
    /// once one does, a later checkpoint changes nothing in the bundle.
    #[test]
    fn the_earliest_covering_checkpoint_is_used() {
        let (_dir, state) = node(false);
        cut(&state);
        finish(&state);
        assert!(matches!(
            built(&state),
            Err(Error::Refused(Refusal::NotCheckpointed))
        ));
        cut(&state);
        let first = built(&state).unwrap_or_else(|e| panic!("{e:?}"));
        state
            .emit_for_exchange(&crate::capsule_evidence::tests::sample_exchange("node-b"))
            .unwrap();
        cut(&state);
        assert_eq!(built(&state).unwrap_or_else(|e| panic!("{e:?}")), first);
    }

    fn billed_obs(
        exchange_id: &'static str,
        prompt: u64,
        completion: u64,
    ) -> crate::producer::capsule::SettlementObservation<'static> {
        crate::producer::capsule::SettlementObservation {
            exchange_id,
            event_ref: "0f".repeat(32).leak(),
            terms_digest: "1e".repeat(32).leak(),
            phase: "billed_usage",
            source: "provider_asserted",
            settlement: None,
            segment: None,
            payment_hash: None,
            amount_msat: 0,
            observed_by: "payer",
            tokens: None,
            prompt_tokens: Some(prompt),
            completion_tokens: Some(completion),
            cached_tokens: None,
            credited_msat: None,
            fee_msat: None,
            preimage: None,
            model: None,
            input_msat_per_million: None,
            output_msat_per_million: None,
            cache_discount_percent: None,
            target_peer_id: None,
            attempt: None,
            ticket_id: None,
            settled_at_ms: None,
        }
    }

    /// The sealed record of a payer's billed token counts for the exchange the
    /// host calls `host_id`.
    fn seal_bill(
        state: &CapsuleState,
        host_id: &'static str,
        event: u8,
        prompt: u64,
        completion: u64,
    ) -> Value {
        let mut ev = billed_obs(host_id, prompt, completion);
        ev.event_ref = format!("{event:02x}").repeat(32).leak();
        state.emit_settlement_record(&ev).unwrap().unwrap().capsule
    }

    /// A node whose paid exchange is a real sealed exchange record (host id
    /// `e-1`), with its deal sealed.
    fn real_node() -> (tempfile::TempDir, CapsuleState, String) {
        let dir = tempfile::tempdir().unwrap();
        let state = CapsuleState::open(dir.path(), "deal-receipt-test").unwrap();
        let exchange = state
            .emit_for_exchange(&crate::capsule_evidence::tests::sample_exchange("node-a"))
            .unwrap()
            .capsule_id;
        seal_deal(&state, &exchange, true);
        (dir, state, exchange)
    }

    fn built_for(state: &CapsuleState, exchange: &str) -> Result<Value, Error> {
        bundle(
            state.ledger_dir(),
            &crate::commitment::key_id(state.signing_key()),
            exchange,
        )
    }

    fn billed_pointer(bundle: &Value) -> Option<&str> {
        bundle["extensions"][BILLED_USAGE_EXTENSION][BILLED_USAGE_POINTER].as_str()
    }

    fn final_pointer(bundle: &Value) -> Option<&str> {
        bundle["extensions"][BILLED_USAGE_EXTENSION][FINAL_ACCOUNTED_POINTER].as_str()
    }

    /// The payer's `final_accounted` observation, as the payment plugin sends
    /// it: payer-asserted, the bill as the amount, where the payer routed.
    fn final_obs(
        exchange_id: &'static str,
        amount_msat: u64,
    ) -> crate::producer::capsule::SettlementObservation<'static> {
        let mut ev = billed_obs(exchange_id, 0, 0);
        ev.phase = "final_accounted";
        ev.source = "payer_asserted";
        ev.amount_msat = amount_msat;
        ev.prompt_tokens = None;
        ev.completion_tokens = None;
        ev.target_peer_id = Some("peer-seller");
        ev.attempt = Some(1);
        ev
    }

    fn seal_final(state: &CapsuleState, host_id: &'static str, event: u8, amount: u64) -> Value {
        let mut ev = final_obs(host_id, amount);
        ev.event_ref = format!("{event:02x}").repeat(32).leak();
        state.emit_settlement_record(&ev).unwrap().unwrap().capsule
    }

    fn carried<'a>(bundle: &'a Value, id: &str) -> Option<&'a Value> {
        bundle["records"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["capsule_id"] == id)
    }

    /// A receipt readable before the bill stays readable: with no bill, and
    /// with a bill no checkpoint covers yet, the bundle is the one it was; once
    /// a checkpoint covers the bill, the bundle carries the record and names
    /// it, and a later checkpoint changes nothing.
    #[test]
    fn the_bill_joins_the_receipt_only_once_a_checkpoint_covers_it() {
        let (_dir, state, exchange) = real_node();
        cut(&state);
        let before = built_for(&state, &exchange).unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!(billed_pointer(&before), None);
        assert_eq!(before["records"].as_array().unwrap().len(), 4);

        let sealed = seal_bill(&state, "e-1", 1, 12, 0);
        let bill = sealed["capsule_id"].as_str().unwrap().to_string();
        assert_eq!(
            built_for(&state, &exchange).unwrap_or_else(|e| panic!("{e:?}")),
            before,
            "sealed but uncovered: the receipt it was"
        );

        cut(&state);
        let after = built_for(&state, &exchange).unwrap_or_else(|e| panic!("{e:?}"));
        assert_selection_only(&after);
        assert_eq!(billed_pointer(&after), Some(bill.as_str()));
        let record = carried(&after, &bill).expect("the bill is carried");
        let block = &record["model_attestation"]["compute_attestation"]["x-mesh-settlement-v1"];
        assert_eq!(block["prompt_tokens"], 12);
        assert_eq!(block["completion_tokens"], 0, "a stated zero is carried");
        assert_eq!(block["usage_source"], "provider_billed");
        assert_eq!(after["records"].as_array().unwrap().len(), 5);
        let checked = agent_action_capsule::bundle::verify_bundle_strict(
            &after,
            &agent_action_capsule::bundle::StrictOptions {
                require_signature: true,
                witness_directory: None,
                ..Default::default()
            },
        );
        let failed: Vec<_> = checked
            .claims
            .iter()
            .filter(|(name, c)| *name != "interval_coverage" && c.status.as_str() != "pass")
            .map(|(name, c)| (*name, c.status.as_str()))
            .collect();
        assert!(failed.is_empty(), "{failed:?}");

        let mut later = crate::capsule_evidence::tests::sample_exchange("node-b");
        later.exchange_id = Some("e-2");
        later.client_nonce = Some("nonce-2");
        state.emit_for_exchange(&later).unwrap();
        cut(&state);
        assert_eq!(built_for(&state, &exchange).unwrap(), after, "stable after");
        // For the viewer's fixture (see the PR).
        if let Some(out) = std::env::var_os("DEAL_RECEIPT_BILLED_BUNDLE_OUT") {
            std::fs::write(out, serde_json::to_vec_pretty(&after).unwrap()).unwrap();
        }
    }

    /// The latest bill is the one carried, as `capsules show` reads it.
    #[test]
    fn the_latest_bill_is_the_one_carried() {
        let (_dir, state, exchange) = real_node();
        seal_bill(&state, "e-1", 1, 1, 1);
        let latest = seal_bill(&state, "e-1", 2, 3, 4)["capsule_id"]
            .as_str()
            .unwrap()
            .to_string();
        cut(&state);
        let bundle = built_for(&state, &exchange).unwrap();
        assert_eq!(billed_pointer(&bundle), Some(latest.as_str()));
        assert_eq!(bundle["records"].as_array().unwrap().len(), 5);
    }

    /// A bill of another exchange, one this node saw as the provider, and one
    /// stating an amount or another member, are never carried.
    #[test]
    fn a_bill_that_is_not_this_exchanges_or_not_plain_is_not_carried() {
        let (_dir, state, exchange) = real_node();
        seal_bill(&state, "another-exchange", 1, 5, 5);
        let mut provider = billed_obs("e-1", 5, 5);
        provider.observed_by = "provider";
        provider.event_ref = "02".repeat(32).leak();
        state.emit_settlement_record(&provider).unwrap();
        let mut priced = billed_obs("e-1", 5, 5);
        priced.amount_msat = 7;
        priced.event_ref = "03".repeat(32).leak();
        state.emit_settlement_record(&priced).unwrap();
        let mut modelled = billed_obs("e-1", 5, 5);
        modelled.model = Some("model-x");
        modelled.event_ref = "04".repeat(32).leak();
        state.emit_settlement_record(&modelled).unwrap();
        cut(&state);
        let bundle = built_for(&state, &exchange).unwrap();
        assert_eq!(billed_pointer(&bundle), None);
        assert_eq!(bundle["records"].as_array().unwrap().len(), 4);
    }

    /// A host id that a second exchange record of this node binds names no
    /// one exchange: no bill is carried for it.
    #[test]
    fn a_host_id_two_exchange_records_bind_carries_no_bill() {
        let (_dir, state, exchange) = real_node();
        let mut twin = crate::capsule_evidence::tests::sample_exchange("node-b");
        twin.client_nonce = Some("nonce-2");
        state.emit_for_exchange(&twin).unwrap();
        seal_bill(&state, "e-1", 1, 5, 5);
        cut(&state);
        let bundle = built_for(&state, &exchange).unwrap();
        assert_eq!(billed_pointer(&bundle), None);
    }

    /// The allowlist covers the whole Capsule: any other attestation block,
    /// any reference, any other top-level member or any other member of the
    /// block ends the record's eligibility.
    #[test]
    fn the_allowlist_covers_the_whole_capsule() {
        let dir = tempfile::tempdir().unwrap();
        let state = CapsuleState::open(dir.path(), "probe").unwrap();
        let plain = seal_bill(&state, "e-1", 1, 12, 0);
        assert!(settlement_eligible(&plain, "e-1", Carried::BilledUsage));
        assert!(!settlement_eligible(&plain, "e-2", Carried::BilledUsage));
        let mutate = |f: &dyn Fn(&mut Value)| {
            let mut record = plain.clone();
            f(&mut record);
            settlement_eligible(&record, "e-1", Carried::BilledUsage)
        };
        let attestation = "/model_attestation/compute_attestation";
        assert!(!mutate(&|r| {
            r.pointer_mut(attestation).unwrap()["x-mesh-poc-v1"] = json!({});
        }));
        assert!(!mutate(&|r| {
            r["references"] = json!([{"capsule_id": "a".repeat(64), "relation": "cites"}]);
        }));
        assert!(!mutate(&|r| r["agent_input"] = json!({"x": 1})));
        assert!(!mutate(&|r| r["model_attestation"]["extra"] = json!(1)));
        assert!(!mutate(&|r| {
            r.pointer_mut(attestation).unwrap()["x-mesh-settlement-v1"]["payment_hash"] =
                json!("ab".repeat(32));
        }));
        assert!(!mutate(&|r| {
            r.pointer_mut(attestation).unwrap()["x-mesh-settlement-v1"]["source"] =
                json!("payer_asserted");
        }));
        assert!(!mutate(&|r| r["assurance"]["extra"] = json!(1)));
        assert!(!mutate(&|r| r["disposition"]["note"] = json!("x")));
        assert!(!mutate(
            &|r| r["model_attestation"]["provider"] = json!("someone")
        ));
        for nonce in [json!("free text"), json!({"x": 1}), json!(["x"]), json!(7)] {
            assert!(!mutate(&|r| {
                r.pointer_mut(attestation).unwrap()["store_nonce"] = nonce.clone();
            }));
        }
        assert!(!mutate(&|r| {
            r.pointer_mut(attestation).unwrap()["x-mesh-settlement-v1"]["terms_digest"] =
                json!("not a digest");
        }));
        assert!(!mutate(&|r| {
            r.pointer_mut(attestation).unwrap()["x-mesh-settlement-v1"]["event_ref"] =
                json!("not a digest");
        }));
        assert!(!mutate(
            &|r| r["chain"] = json!({"relation": "follows", "note": "x",
            "parent_capsule_id": "a".repeat(64)})
        ));
    }

    /// The settlement report's receipts are this same bundle: with the
    /// setting on they carry the bill, with it off no bundle is built.
    #[test]
    fn the_report_path_carries_the_bill_only_when_receipts_may_be_shared() {
        let (_dir, state, exchange) = real_node();
        let bill = seal_bill(&state, "e-1", 1, 12, 3)["capsule_id"]
            .as_str()
            .unwrap()
            .to_string();
        let fin = seal_final(&state, "e-1", 2, 17)["capsule_id"]
            .as_str()
            .unwrap()
            .to_string();
        cut(&state);
        let (shared, _) = lines_for(&state, std::slice::from_ref(&exchange), None);
        let receipt: Value = serde_json::from_str(shared[0]["receipt"].as_str().unwrap()).unwrap();
        assert_eq!(billed_pointer(&receipt), Some(bill.as_str()));
        assert_eq!(final_pointer(&receipt), Some(fin.as_str()));
        let (held, why) = lines_for(&state, std::slice::from_ref(&exchange), HELD);
        assert_eq!(held[0]["held"], true);
        assert!(held[0].get("receipt").is_none());
        assert!(why.contains("held"));
    }

    /// When the latest bill may not be carried, an earlier plain one does not
    /// stand in for it: the receipt would show a number `capsules show` does not.
    #[test]
    fn an_earlier_bill_does_not_stand_in_for_a_latest_one_that_cannot_be_carried() {
        let (_dir, state, exchange) = real_node();
        seal_bill(&state, "e-1", 1, 1, 1);
        let mut modelled = billed_obs("e-1", 3, 4);
        modelled.model = Some("model-x");
        modelled.event_ref = "02".repeat(32).leak();
        state.emit_settlement_record(&modelled).unwrap();
        cut(&state);
        assert_eq!(billed_pointer(&built_for(&state, &exchange).unwrap()), None);
    }

    /// The index also correlates nonces: another exchange whose client nonce
    /// is this host id neither hides nor borrows this exchange's bill.
    #[test]
    fn a_nonce_equal_to_the_host_id_changes_nothing() {
        let (_dir, state, exchange) = real_node();
        let mut other = crate::capsule_evidence::tests::sample_exchange("node-b");
        other.exchange_id = Some("e-2");
        other.client_nonce = Some("e-1");
        state.emit_for_exchange(&other).unwrap();
        let bill = seal_bill(&state, "e-1", 1, 5, 6)["capsule_id"]
            .as_str()
            .unwrap()
            .to_string();
        seal_bill(&state, "e-2", 2, 9, 9);
        cut(&state);
        let bundle = built_for(&state, &exchange).unwrap();
        assert_eq!(billed_pointer(&bundle), Some(bill.as_str()));
    }

    /// The bill: the payer's `final_accounted` record rides in the receipt
    /// next to the billed-usage record, with the amount and the payer's own
    /// routing statement, and the bundle still verifies strictly. The billed
    /// record's amount stays 0 (#681).
    #[test]
    fn the_final_bill_is_carried_next_to_the_billed_usage() {
        let (_dir, state, exchange) = real_node();
        let mut real = billed_obs("e-1", 35, 2);
        real.target_peer_id = Some("peer-seller");
        real.attempt = Some(1);
        let billed = state
            .emit_settlement_record(&real)
            .unwrap()
            .unwrap()
            .capsule;
        let billed_id = billed["capsule_id"].as_str().unwrap().to_string();
        let fin = seal_final(&state, "e-1", 2, 17)["capsule_id"]
            .as_str()
            .unwrap()
            .to_string();
        cut(&state);
        let bundle = built_for(&state, &exchange).unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!(billed_pointer(&bundle), Some(billed_id.as_str()));
        assert_eq!(final_pointer(&bundle), Some(fin.as_str()));
        let block = |id: &str| {
            carried(&bundle, id).unwrap()["model_attestation"]["compute_attestation"]
                ["x-mesh-settlement-v1"]
                .clone()
        };
        assert_eq!(block(&fin)["amount_msat"], 17);
        assert_eq!(block(&fin)["target_peer_id"], "peer-seller");
        assert_eq!(block(&billed_id)["amount_msat"], 0);
        assert_eq!(block(&billed_id)["prompt_tokens"], 35);
        let checked = agent_action_capsule::bundle::verify_bundle_strict(
            &bundle,
            &agent_action_capsule::bundle::StrictOptions {
                require_signature: true,
                witness_directory: None,
                ..Default::default()
            },
        );
        let failed: Vec<_> = checked
            .claims
            .iter()
            .filter(|(name, c)| *name != "interval_coverage" && c.status.as_str() != "pass")
            .map(|(name, c)| (*name, c.status.as_str()))
            .collect();
        assert!(failed.is_empty(), "{failed:?}");
    }

    /// Each record is carried once a checkpoint covers it, whichever is
    /// covered first: the receipt that was readable keeps what is covered.
    #[test]
    fn each_bill_record_is_carried_once_covered_in_either_order() {
        let (_dir, state, exchange) = real_node();
        let fin = seal_final(&state, "e-1", 1, 17)["capsule_id"]
            .as_str()
            .unwrap()
            .to_string();
        cut(&state);
        let billed = seal_bill(&state, "e-1", 2, 35, 2)["capsule_id"]
            .as_str()
            .unwrap()
            .to_string();
        let final_first = built_for(&state, &exchange).unwrap();
        assert_eq!(final_pointer(&final_first), Some(fin.as_str()));
        assert_eq!(billed_pointer(&final_first), None);
        cut(&state);
        let both = built_for(&state, &exchange).unwrap();
        assert_eq!(billed_pointer(&both), Some(billed.as_str()));
        assert_eq!(final_pointer(&both), Some(fin.as_str()));

        let (_dir, state, exchange) = real_node();
        let billed = seal_bill(&state, "e-1", 1, 35, 2)["capsule_id"]
            .as_str()
            .unwrap()
            .to_string();
        cut(&state);
        seal_final(&state, "e-1", 2, 17);
        let billed_first = built_for(&state, &exchange).unwrap();
        assert_eq!(billed_pointer(&billed_first), Some(billed.as_str()));
        assert_eq!(final_pointer(&billed_first), None);
    }

    /// The latest `final_accounted` decides, as for the billed usage: when it
    /// may not be carried, no earlier bill stands in for it. A bill that is
    /// not the payer's own, another exchange's, or holds a payment hash,
    /// preimage, fee or credit is never carried.
    #[test]
    fn a_final_bill_that_is_not_plain_is_not_carried_and_no_earlier_one_stands_in() {
        let (_dir, state, exchange) = real_node();
        let mine = seal_final(&state, "e-1", 1, 17)["capsule_id"]
            .as_str()
            .unwrap()
            .to_string();
        seal_final(&state, "another-exchange", 2, 9);
        let mut provider = final_obs("e-1", 5);
        provider.observed_by = "provider";
        provider.event_ref = "03".repeat(32).leak();
        state.emit_settlement_record(&provider).unwrap();
        cut(&state);
        let bundle = built_for(&state, &exchange).unwrap();
        assert_eq!(
            final_pointer(&bundle),
            Some(mine.as_str()),
            "the payer's own is carried"
        );

        type Tweak = fn(&mut crate::producer::capsule::SettlementObservation<'static>);
        let tweaks: [Tweak; 6] = [
            |e| e.payment_hash = Some("ab".repeat(32).leak()),
            |e| e.preimage = Some("cd".repeat(32).leak()),
            |e| e.fee_msat = Some(1),
            |e| e.credited_msat = Some(9),
            |e| e.model = Some("model-x"),
            |e| e.source = "provider_asserted",
        ];
        for (n, tweak) in tweaks.into_iter().enumerate() {
            let (_dir, state, exchange) = real_node();
            let earlier = seal_final(&state, "e-1", 1, 17)["capsule_id"]
                .as_str()
                .unwrap()
                .to_string();
            let mut later = final_obs("e-1", 18);
            tweak(&mut later);
            later.event_ref = format!("{:02x}", 0x20 + n).repeat(32).leak();
            let later_id = state
                .emit_settlement_record(&later)
                .unwrap()
                .unwrap()
                .capsule["capsule_id"]
                .as_str()
                .unwrap()
                .to_string();
            cut(&state);
            let bundle = built_for(&state, &exchange).unwrap();
            assert_eq!(final_pointer(&bundle), None, "case {n}");
            assert!(
                carried(&bundle, &earlier).is_none(),
                "case {n}: no stand-in"
            );
            assert!(
                carried(&bundle, &later_id).is_none(),
                "case {n}: not carried"
            );
        }
    }

    /// The final bill allowlist covers the whole Capsule like the billed
    /// usage's, with its own block key list.
    #[test]
    fn the_final_bill_allowlist_covers_the_whole_capsule() {
        let dir = tempfile::tempdir().unwrap();
        let state = CapsuleState::open(dir.path(), "probe").unwrap();
        let plain = seal_final(&state, "e-1", 1, 17);
        let eligible = |r: &Value, id: &str| settlement_eligible(r, id, Carried::FinalAccounted);
        assert!(eligible(&plain, "e-1"));
        assert!(!eligible(&plain, "e-2"));
        assert!(!settlement_eligible(&plain, "e-1", Carried::BilledUsage));
        let attestation = "/model_attestation/compute_attestation/x-mesh-settlement-v1";
        for key in [
            "payment_hash",
            "preimage",
            "fee_msat",
            "credited_msat",
            "model",
            "tokens",
        ] {
            let mut record = plain.clone();
            record.pointer_mut(attestation).unwrap()[key] = json!("x");
            assert!(!eligible(&record, "e-1"), "{key}");
        }
        for (key, bad) in [
            ("amount_msat", json!("17")),
            ("target_peer_id", json!(7)),
            ("attempt", json!("1")),
        ] {
            let mut record = plain.clone();
            record.pointer_mut(attestation).unwrap()[key] = bad;
            assert!(!eligible(&record, "e-1"), "{key}");
        }
        let mut record = plain.clone();
        record["references"] = json!([{"capsule_id": "a".repeat(64), "relation": "cites"}]);
        assert!(!eligible(&record, "e-1"));
    }

    /// A payer's invoice or wallet-reported settlement of `amount` under the
    /// payment `hash`.
    fn paid_obs(
        phase: &'static str,
        event: u8,
        hash: Option<&'static str>,
        amount: u64,
    ) -> crate::producer::capsule::SettlementObservation<'static> {
        let mut ev = billed_obs("e-1", 0, 0);
        ev.event_ref = format!("{event:02x}").repeat(32).leak();
        ev.phase = phase;
        ev.source = if phase.ends_with("_invoice_issued") {
            "provider_asserted"
        } else {
            ev.settlement = Some("terminal");
            "wallet_reported"
        };
        ev.segment = Some(0);
        ev.payment_hash = hash;
        ev.amount_msat = amount;
        ev.prompt_tokens = None;
        ev.completion_tokens = None;
        ev
    }

    const INVOICE: &str = "input_invoice_issued";
    const PAID: &str = "input_settlement_observed";

    /// [`amount_check`] over `seen`, as `(phase, hash, amount)`.
    fn amounts(events: &[(&'static str, Option<&'static str>, u64)]) -> Option<Value> {
        let observations: Vec<Observation> = events
            .iter()
            .map(|&(phase, hash, amount)| {
                let source = if phase == PAID {
                    "wallet_reported"
                } else {
                    "seller_stated"
                };
                let mut record = seen("e-1", phase, source, "", json!(amount));
                let block =
                    &mut record["model_attestation"]["compute_attestation"]["x-mesh-settlement-v1"];
                block["payment_hash"] = json!(hash);
                block["settlement"] = json!("terminal");
                Observation::from_lifecycle_record(&record).unwrap()
            })
            .collect();
        amount_check("e-1", &observations)
    }

    #[test]
    fn the_amount_check_counts_payments_and_one_bad_observation_fails_its_payment() {
        let said = |status: &str, settlements: u64, failed: u64| {
            Some(json!({"status": status, "settlements": settlements, "failed": failed}))
        };
        let invoice = (INVOICE, Some("a"), 10);
        let paid = |amount| (PAID, Some("a"), amount);
        assert_eq!(amounts(&[invoice, paid(10)]), said("PASS", 1, 0));
        assert_eq!(amounts(&[invoice, paid(11)]), said("FAIL", 1, 1));
        assert_eq!(amounts(&[paid(10)]), said("NOT_PRESENT", 1, 0));
        assert_eq!(amounts(&[invoice]), None, "no settlement");
        let second = [(INVOICE, Some("b"), 5), (PAID, Some("b"), 6)];
        assert_eq!(
            amounts(&[invoice, paid(10), second[0], second[1]]),
            said("FAIL", 2, 1)
        );
        // One payment seen twice, disagreeing: it fails in either order.
        assert_eq!(amounts(&[invoice, paid(10), paid(11)]), said("FAIL", 1, 1));
        assert_eq!(amounts(&[invoice, paid(11), paid(10)]), said("FAIL", 1, 1));
        // Without a payment hash, each record is its own payment.
        let hashless = (PAID, None, 10);
        assert_eq!(amounts(&[invoice, hashless, hashless]), said("PASS", 2, 0));
    }

    /// The bundle states the node's own amount check, and none where the
    /// host's exchange id names more than one exchange record of this node.
    #[test]
    fn a_receipt_states_the_amount_check_of_its_own_exchange() {
        let (_dir, state, exchange) = real_node();
        // The provider's observations are not this receipt's to state.
        for (phase, event) in [(INVOICE, 3), (PAID, 4)] {
            let mut theirs = paid_obs(phase, event, Some("p"), 10);
            theirs.observed_by = "provider";
            state.emit_settlement_record(&theirs).unwrap().unwrap();
        }
        cut(&state);
        let bundle = built_for(&state, &exchange).unwrap_or_else(|e| panic!("{e:?}"));
        assert!(bundle["extensions"][BILLED_USAGE_EXTENSION][AMOUNT_CHECK_POINTER].is_null());
        for ev in [
            paid_obs(INVOICE, 1, Some("h"), 10),
            paid_obs(PAID, 2, Some("h"), 11),
        ] {
            state.emit_settlement_record(&ev).unwrap().unwrap();
        }
        cut(&state);
        let stated = |bundle: &Value| {
            bundle["extensions"][BILLED_USAGE_EXTENSION][AMOUNT_CHECK_POINTER].clone()
        };
        let bundle = built_for(&state, &exchange).unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!(
            stated(&bundle),
            json!({"status": "FAIL", "settlements": 1, "failed": 1})
        );
        state
            .emit_for_exchange(&crate::capsule_evidence::tests::sample_exchange("node-a"))
            .unwrap();
        cut(&state);
        let bundle = built_for(&state, &exchange).unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!(stated(&bundle), Value::Null);
    }

    fn exchange_record(id: &str, role: &str, version: &str, at: &str) -> Value {
        json!({"capsule_id": id, "timestamp": at, "developer": format!("capsule-emit-mesh/{version}"),
            "model_attestation": {"compute_attestation": {"x-mesh-poc-v1": {
                "role": role, "serving_provenance": {"exchange_id": id}}}}})
    }

    fn seen(exchange: &str, phase: &str, source: &str, hash: &str, amount: Value) -> Value {
        json!({"capsule_id": format!("obs-{exchange}-{phase}"), "timestamp": AT,
            "model_attestation": {"compute_attestation": {"x-mesh-settlement-v1": {
                "exchange_id": exchange, "observed_by": "payer", "phase": phase,
                "source": source, "payment_hash": hash, "segment": 0, "amount_msat": amount}}}})
    }

    fn invoice(x: &str) -> Value {
        seen(x, "input_invoice_issued", "seller_stated", "h", json!(10))
    }

    fn settlement(x: &str, source: &str, hash: &str, amount: Value) -> Value {
        seen(x, "input_settlement_observed", source, hash, amount)
    }

    fn reasons(chain: &[Value]) -> (Vec<(String, Option<String>)>, String) {
        let mut diagnostics = Vec::new();
        let lines = no_deal_lines(chain, &Default::default(), None, &mut diagnostics).unwrap();
        let reasons = lines
            .iter()
            .map(|l| {
                assert_eq!(l["no_deal"], true);
                (
                    l["exchange_capsule_id"].as_str().unwrap().to_string(),
                    l["reason"].as_str().map(str::to_string),
                )
            })
            .collect();
        (reasons, String::from_utf8(diagnostics).unwrap())
    }

    /// evidencebook#2481: each exchange without a deal says why, where the
    /// records show it.
    #[test]
    fn an_exchange_with_no_deal_gets_a_line_with_its_reason() {
        let paid = |x: &str, version: &str| {
            vec![
                exchange_record(x, "requested", version, AT),
                invoice(x),
                settlement(x, "wallet_reported", "h", json!(10)),
            ]
        };
        let mut chain = paid("old", "0.1.26");
        chain.extend(paid("new", "0.1.27"));
        chain.push(exchange_record("served", "served", "0.1.28", AT));
        chain.push(exchange_record("free", "requested", "0.1.28", AT));
        for (x, source, hash, amount) in [
            ("unmatched", "wallet_reported", "other", json!(10)),
            ("stated", "seller_stated", "h", json!(10)),
            ("partial", "wallet_reported", "h", json!(9)),
            ("no-amount", "wallet_reported", "h", Value::Null),
        ] {
            chain.push(exchange_record(x, "requested", "0.1.28", AT));
            chain.push(invoice(x));
            chain.push(settlement(x, source, hash, amount));
        }
        let (got, diagnostics) = reasons(&chain);
        let want = [
            ("old", Some("paid")),
            ("new", Some("missed")),
            ("served", Some("served")),
            ("free", Some("no_invoice")),
            ("unmatched", None),
            ("stated", None),
            ("partial", None),
            ("no-amount", None),
        ];
        assert_eq!(
            got,
            want.map(|(x, r)| (x.to_string(), r.map(str::to_string)))
        );
        assert!(diagnostics.contains("exchange new: paid, and no deal was sealed"));
        assert!(!diagnostics.contains("exchange old"));
    }

    #[test]
    fn a_dealt_or_later_exchange_and_other_records_get_no_no_deal_line() {
        let chain = [
            exchange_record("dealt", "requested", "0.1.28", AT),
            exchange_record("later", "requested", "0.1.28", "2999-01-01T00:00:00Z"),
            invoice("dealt"),
            json!({"capsule_id": "leg", "timestamp": AT, "settlement": {}}),
        ];
        let dealt = ["dealt".to_string()].into_iter().collect();
        let lines = no_deal_lines(&chain, &dealt, Some("2998-01-01"), &mut Vec::new()).unwrap();
        assert!(lines.is_empty(), "{lines:?}");
    }

    #[test]
    fn the_new_lines_are_printed_only_with_unsealed() {
        let deals = vec![
            json!({"exchange_capsule_id": "a", "held": true}),
            refused("b", "padding"),
        ];
        let undealt = vec![json!({"exchange_capsule_id": "c", "no_deal": true})];
        assert_eq!(
            printed(deals.clone(), undealt.clone(), false),
            deals[..1].to_vec()
        );
        assert_eq!(printed(deals.clone(), undealt.clone(), true).len(), 3);
    }

    /// The evaluator's rule: every invoice settled, by hash else by segment,
    /// every settlement joined to it in its amount.
    #[test]
    fn paid_needs_every_invoice_settled_in_full() {
        let paid_of = |records: &[Value]| {
            let mut chain = vec![exchange_record("x", "requested", "0.1.28", AT)];
            chain.extend_from_slice(records);
            reasons(&chain).0[0].1.clone()
        };
        let wallet = |hash: &str, amount| settlement("x", "wallet_reported", hash, json!(amount));
        let missed = Some("missed".to_string());
        let second = seen(
            "x",
            "output_invoice_issued",
            "seller_stated",
            "h2",
            json!(10),
        );
        assert_eq!(
            paid_of(&[invoice("x"), second.clone(), wallet("h", 10)]),
            None
        );
        assert_eq!(
            paid_of(&[invoice("x"), second, wallet("h", 10), wallet("h2", 10)]),
            missed
        );
        assert_eq!(
            paid_of(&[invoice("x"), wallet("h", 10), wallet("h", 9)]),
            None
        );
        // No hash on the settlement: the segment joins them.
        assert_eq!(paid_of(&[invoice("x"), wallet("", 10)]), missed);
        let mut other_segment = wallet("", 10);
        other_segment["model_attestation"]["compute_attestation"]["x-mesh-settlement-v1"]
            ["segment"] = json!(1);
        assert_eq!(paid_of(&[invoice("x"), other_segment]), None);
    }

    #[test]
    fn a_settlement_after_through_and_an_unreadable_version_do_not_count() {
        let mut late = settlement("x", "wallet_reported", "h", json!(10));
        late["timestamp"] = json!("2999-01-01T00:00:00Z");
        let chain = [
            exchange_record("x", "requested", "0.1.28", AT),
            invoice("x"),
            late,
        ];
        let lines = no_deal_lines(
            &chain,
            &Default::default(),
            Some("2998-01-01"),
            &mut Vec::new(),
        )
        .unwrap();
        assert_eq!(
            lines,
            [json!({"exchange_capsule_id": "x", "no_deal": true})]
        );
        for version in [
            "0.1",
            "0.1.27.invalid",
            "0.x.27",
            "",
            "0.1.27-",
            "0.1.27+",
            "0.1.27- x",
        ] {
            assert_eq!(
                sealed_by(&exchange_record("x", "requested", version, AT)),
                None,
                "{version}"
            );
        }
        assert_eq!(
            sealed_by(&exchange_record("x", "requested", "0.1.27-rc1", AT)),
            Some((0, 1, 27))
        );
    }

    /// An exchange gets one line: a deal line, whatever it says, or no_deal.
    #[test]
    fn an_exchange_with_a_deal_line_gets_no_no_deal_line() {
        let chain = [
            exchange_record("a", "requested", "0.1.28", AT),
            exchange_record("b", "requested", "0.1.28", AT),
        ];
        let deals = [refused("a", "padding")];
        let lines = no_deal_lines(&chain, &with_a_line(&deals), None, &mut Vec::new()).unwrap();
        assert_eq!(
            lines,
            [json!({"exchange_capsule_id": "b", "no_deal": true, "reason": "no_invoice"})]
        );
    }
}
