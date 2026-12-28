//! `doctor` and `join`: loop step 12 (THE_LOOP.md, "Join") for a Mesh node.
//!
//! **`doctor`** inspects this node and talks to nobody. It returns a list of
//! findings and nothing else: no score, rank or grade is computed from it.
//! The check names and states are evidencebook's (`Book.Doctor`,
//! action-state-group/evidencebook#133), so loop step 12 reads one
//! `doctor.json` shape for a Mesh node and for a capsulectl book. It seals
//! nothing and never forces a checkpoint.
//!
//! **`probe`** asks this node's own responder `checkpoints`, then
//! `history_card/2`, as a stranger, in process: the same
//! [`evidence_answer::answer`] call the `evidence-request/1` channel makes
//! for a request that names no requester, with the daily reporter's request
//! bytes. It verifies each answer under the key the node's signed commitment
//! advertises and checks that the node answers under the policy that
//! commitment signs. A probe over the mesh needs a second node and stays the
//! reporter's.
//!
//! **`join`** checks that this node is ready to join, idempotently, and
//! writes nothing but a controller binding it is given (`controller_binding`
//! in its arguments), which it stores as this node's own only after
//! checking that it binds this node's key and applies
//! (`controller_binding::store_held`): the key and the book exist from the first start, and the
//! cadence cuts checkpoints over new activity. It reports what is in place
//! (the key, the book, the first checkpoint, the commitment that
//! `commitment/1` serves) and what is not, with `doctor`'s findings, probe
//! included. Listing the node is the evidence network's, by pull request to
//! its commitment list. It never seals a record to get a checkpoint: a
//! made-up record would be a false entry in the node's own history. A fresh
//! node's join names the checkpoint missing, and a re-run after its first
//! exchange completes it.
//!
//! The quickstart ([`quickstart`]) is printed from the same constants, and
//! INSTALL.md carries it between markers a test holds it to.

use std::borrow::Cow;
use std::collections::BTreeMap;

use ed25519_dalek::VerifyingKey;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::commitment::{self, Policy, Signed, STRANGER_SAFE};
use crate::evidence_answer::{self, Outcome, Responder, MAX_ANSWER_CHECKPOINTS};
use evidencebook::doctor::{
    Answer, Ask, CheckpointFact, ControllerBinding, Facts, Finding as CrateFinding, Log,
    Outcome as Probed, Witness,
};
use evidencebook::respond::SharePolicy;

/// `POST /api/plugins/<plugin_id>/tools/doctor`.
pub const DOCTOR_OPERATION: &str = "doctor";

/// `POST /api/plugins/<plugin_id>/tools/join`.
pub const JOIN_OPERATION: &str = "join";

/// The issue that owns a `history_card/1` refused past
/// [`MAX_ANSWER_CHECKPOINTS`]; a finding that meets it names it.
const LONG_LOG_ISSUE: &str = "Mesh-LLM/capsules-plugin#76";

// Check names, states and the finding are evidencebook's, from the crate.
pub use evidencebook::doctor::{
    CHECKPOINT, CONTROLLER_BINDING, IDENTIFIED_VIEW, NOT_CHECKED, POLICY_IN_COMMITMENT,
    PROBE_CHECKPOINTS, PROBE_HISTORY_CARD, SELF_ATTESTED, SHARING, STATE_BOUND, STATE_MATCH,
    STATE_MISMATCH, STATE_MISSING, STATE_NOT_CHECKED, STATE_OFF, STATE_ON, STATE_PRESENT,
    STATE_SELF_ATTESTED, STATE_UNBOUND, STATE_UNWITNESSED, STRANGER_VIEW, UNSUPPORTED, WITNESS,
};

#[cfg(test)]
pub use evidencebook::doctor::STATE_WITNESSED;

/// The admission price rule, reported only when it is off.
pub const PRICE_RULE: &str = "price_rule";
pub const NOSTR_ANNOUNCE: &str = "nostr_announce";
/// The operator's own `[plugin.openai_exchange_grant]` lacks what the join of
/// the two sides' records needs (#655). Reported only then.
pub const EXCHANGE_GRANT: &str = "exchange_grant";
/// The Nostr mailbox read (`nostr_mailbox`): one finding per relay, `on` when
/// its last read worked.
pub const NOSTR_MAILBOX: &str = "nostr_mailbox";
pub const STATE_ACCEPTED: &str = "accepted";
pub const STATE_REJECTED: &str = "rejected";
pub const STATE_UNREACHABLE: &str = "unreachable";

/// One line of a doctor report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub check: &'static str,
    pub state: &'static str,
    pub detail: String,
    /// What shows the finding: an anchor, a policy digest or a binding digest.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub records: Vec<String>,
}

impl Finding {
    fn new(check: &'static str, state: &'static str, detail: impl Into<String>) -> Self {
        Self {
            check,
            state,
            detail: detail.into(),
            records: Vec::new(),
        }
    }

    fn with(mut self, record: impl Into<String>) -> Self {
        self.records.push(record.into());
        self
    }
}

/// A row of the crate's report as a row of this node's. The crate names its
/// checks with constants.
impl From<CrateFinding> for Finding {
    fn from(row: CrateFinding) -> Self {
        let check = match row.check {
            Cow::Borrowed(check) => check,
            Cow::Owned(check) => unreachable!("the crate made up a check: {check}"),
        };
        Self {
            check,
            state: row.state,
            detail: row.detail,
            records: row.records,
        }
    }
}

/// The two stranger requests, with the members the daily reporter sends
/// (evidence-network/loop `scripts/daily_report.py`).
pub fn probe_requests() -> [(&'static str, Vec<u8>); 2] {
    let ask = |extra: Value| {
        let mut request = json!({
            "coverage": {"min_freshness": 1},
            "profile": evidence_request::envelope::PROFILE,
        });
        for (k, v) in extra.as_object().expect("an object") {
            request[k] = v.clone();
        }
        serde_json::to_vec(&request).expect("a JSON value serializes")
    };
    [
        (
            PROBE_CHECKPOINTS,
            ask(json!({"subject": {"checkpoints": null}})),
        ),
        (
            PROBE_HISTORY_CARD,
            ask(json!({"subject": {"full_history": null}, "derivation": "history_card/2"})),
        ),
    ]
}

/// A stranger's ask for the first checkpoint: the `checkpoint_range` form
/// that stays answered past the size where the whole list no longer fits.
fn checkpoint_range_probe() -> Vec<u8> {
    serde_json::to_vec(&json!({
        "coverage": {"min_freshness": 1},
        "profile": evidence_request::envelope::PROFILE,
        "subject": {commitment::CHECKPOINT_RANGE: [0, 0]},
    }))
    .expect("a JSON value serializes")
}

/// What the ledger holds, read once.
struct Book {
    records: usize,
    leaves: usize,
    /// Every checkpoint's anchor digest, oldest first.
    anchors: Vec<String>,
    /// Leaves the latest checkpoint covers.
    covered: u64,
    /// The latest checkpoint's signing body, which names it among the
    /// lines of `checkpoints.jsonl`; a later one may have the same size.
    latest_signed: Option<String>,
}

fn read_book(responder: &Responder<'_>) -> Result<Book, String> {
    crate::evidence_log::with_index(
        responder.ledger_dir,
        &commitment::key_id(responder.signing_key),
        |index| Book {
            records: index.leaves.iter().filter(|l| !l.padding).count(),
            leaves: index.leaves.len(),
            anchors: index.chain.iter().map(|c| c.anchor_digest()).collect(),
            covered: index
                .chain
                .last()
                .and_then(|c| cll::mmr::leaf_count(c.record.mmr_size).ok())
                .unwrap_or(0),
            latest_signed: index.chain.last().map(|c| c.record.signing_body()),
        },
    )
    .map_err(|e| format!("the ledger could not be read: {e}"))
}

/// The witness state of this node's checkpoints: the configured witness
/// URLs and, per checkpoint (by its signing body, the fields a receipt is for), the witnesses whose receipt for
/// it checks (`witness_status`). Read apart from the book, so a checkpoint
/// cut in between is simply not in `held`.
#[derive(Clone, Debug, Default)]
pub struct Witnesses {
    pub configured: Vec<String>,
    pub held: BTreeMap<String, Vec<String>>,
    /// Per checkpoint signing body, a receipt held for it that does not
    /// count: whether it failed the check (else it could not be checked),
    /// and why.
    pub unpassed: BTreeMap<String, (bool, String)>,
}

impl Witnesses {
    /// Read from `<ledger>/checkpoints.jsonl`, with the witnesses and keys
    /// the cadence took at start.
    pub fn read(ledger_dir: &std::path::Path) -> Self {
        let (configured, _) = crate::checkpoint_cadence::active_witness_urls();
        let keys = crate::checkpoint_cadence::active_witness_keys();
        Self::read_with(ledger_dir, configured, &keys)
    }

    fn read_with(
        ledger_dir: &std::path::Path,
        configured: Vec<String>,
        keys: &BTreeMap<String, String>,
    ) -> Self {
        let mut lines: Vec<Value> = crate::chain_store::checkpoints_string(ledger_dir)
            .lines()
            .filter_map(|l| serde_json::from_str(l.trim()).ok())
            .collect();
        crate::witness_status::annotate(&mut lines, &configured, keys, ledger_dir);
        let held = lines
            .iter()
            .filter_map(|cp| {
                let signed = signing_body(cp)?;
                let urls: Vec<String> = cp
                    .get("witnesses")?
                    .as_array()?
                    .iter()
                    .filter(|r| r.get("checked") == Some(&json!(true)))
                    .filter_map(|r| r.get("ts_url").and_then(Value::as_str))
                    .map(crate::witness_status::display_url)
                    .collect();
                (!urls.is_empty()).then_some((signed, urls))
            })
            .collect();
        let mut unpassed: BTreeMap<String, (bool, String)> = BTreeMap::new();
        for cp in &lines {
            let Some(signed) = signing_body(cp) else {
                continue;
            };
            let receipts = cp.get("witnesses").and_then(Value::as_array);
            for receipt in receipts.into_iter().flatten() {
                let Some(kind) = receipt.get("check_kind").and_then(Value::as_str) else {
                    continue;
                };
                let failed = kind == "failed";
                if unpassed.get(&signed).is_none_or(|(f, _)| failed >= *f) {
                    let why = receipt["check"].as_str().unwrap_or_default();
                    unpassed.insert(signed.clone(), (failed, why.to_string()));
                }
            }
        }
        Self {
            configured,
            held,
            unpassed,
        }
    }
}

/// The signing body of a `checkpoints.jsonl` line: what a witness receipt
/// that checks was given for, whatever else the line carries.
pub(crate) fn signing_body(line: &Value) -> Option<String> {
    let mut line = line.clone();
    let object = line.as_object_mut()?;
    object.remove("checkpoint_cose");
    object.remove("witnesses");
    let record: cll::checkpoint::CheckpointRecord = serde_json::from_value(line).ok()?;
    Some(record.signing_body())
}

/// The commitment this node serves on `commitment/1`, as that channel
/// serves it (`commitment_bridge::own`, built once per checkpoint and
/// policy), or why it serves none.
pub type Served = Result<Signed, String>;

/// Why a log past [`MAX_ANSWER_CHECKPOINTS`] refuses `history_card/1`, when
/// this book is one; empty otherwise.
fn long_log_note(book: &Book) -> String {
    if book.anchors.len() as u64 > MAX_ANSWER_CHECKPOINTS {
        format!(
            " (this book has {} checkpoints, past {MAX_ANSWER_CHECKPOINTS}: {LONG_LOG_ISSUE})",
            book.anchors.len()
        )
    } else {
        String::new()
    }
}

/// Whether this node's own binding (`controller_binding::read_held`) binds
/// `key_id` and applies now: `bound`, with the binding digest, or `unbound`
/// with the reason. It never names the other key: that is the operator's,
/// often a Nostr identity used elsewhere, and a finding may be shown to
/// anyone the operator shows `doctor` to (CB §9.3).
fn controller_binding(
    binding: Option<&Value>,
    key_id: &str,
    now: &str,
) -> (Finding, ControllerBinding) {
    let Some(record) = binding else {
        return (
            Finding::new(
                CONTROLLER_BINDING,
                STATE_UNBOUND,
                format!(
                    "no controller binding record names this node's key {key_id}: the node holds \
                     none"
                ),
            ),
            ControllerBinding::Delivered(Vec::new()),
        );
    };
    let checked = evidence_request::time::parse_utc(now)
        .ok_or_else(|| format!("the time {now} does not parse"))
        .and_then(|at| crate::controller_binding::binds_own(record, key_id, at));
    match checked {
        Ok(applied) => {
            let row = Finding::new(
                CONTROLLER_BINDING,
                STATE_BOUND,
                format!(
                    "this node's key {key_id} is bound to its operator's key by the binding {}: \
                     both keys signed it, and it is inside its window",
                    applied.digest
                ),
            );
            (
                row.with(applied.digest.clone()),
                ControllerBinding::Verified {
                    digest: applied.digest,
                },
            )
        }
        Err(why) => (
            Finding::new(
                CONTROLLER_BINDING,
                STATE_UNBOUND,
                format!("the controller binding this node holds does not count: {why}"),
            ),
            ControllerBinding::Refused { why },
        ),
    }
}

/// The crate's view of this node's log: its latest checkpoint, the one the
/// crate reads, and what it covers. The rest is filled in by whoever asks it.
fn facts(key_id: &str, latest: Option<&String>, entries: u64, covered: u64) -> Facts {
    Facts {
        signer: key_id.to_string(),
        records: entries as usize,
        log: Log::Checkpointed(
            latest
                .map(|anchor| CheckpointFact {
                    anchor: anchor.clone(),
                    entries: covered,
                    tree_size: covered,
                })
                .into_iter()
                .collect(),
        ),
        witnesses: None,
        controller_binding: None,
        unchecked: None,
        policy: SharePolicy::default(),
        commitment: None,
        derivations: Vec::new(),
        recipient_derivations: 0,
        standard_history: false,
    }
}

/// The sharing switches the crate has, of this node's policy.
fn crate_policy(policy: &Policy) -> SharePolicy {
    let on = |on: bool, value: &str| if on { value } else { "off" }.to_string();
    SharePolicy {
        record_at_completion: on(policy.record_at_completion, "counterparty"),
        history_segments: policy.history_segments.to_string(),
        adjudications: on(policy.adjudications_delivered, "deliver_to_subjects"),
        witness: String::new(),
    }
}

/// Every finding, the probe's included when `probe` is set. `responder` is
/// what this node answers with now, under `policy`; `served` is the
/// commitment it serves; `binding` is this node's own controller binding.
pub fn findings(
    responder: &Responder<'_>,
    policy: &Policy,
    served: &Served,
    witnesses: &Witnesses,
    binding: Option<&Value>,
    probe: bool,
) -> Result<Vec<Finding>, String> {
    let book = read_book(responder)?;
    let key_id = commitment::key_id(responder.signing_key);
    let latest = book.anchors.last();
    let (bound, controller_binding) = controller_binding(binding, &key_id, responder.now);
    let commitment = policy_in_commitment(responder, served, &book);
    let mut out = evidencebook::doctor::findings(&Facts {
        controller_binding: Some(controller_binding),
        standard_history: policy.share_standard_history,
        policy: crate_policy(policy),
        ..facts(&key_id, latest, book.leaves as u64, book.covered)
    })
    .map_err(|e| format!("doctor: {e}"))?
    .into_iter()
    .map(Finding::from)
    .collect::<Vec<_>>();
    edit(
        &mut out,
        SELF_ATTESTED,
        if book.records == 0 {
            "the book has no records yet".to_string()
        } else {
            format!(
                "each of the {} records is sealed by this node's own key and by no other \
                 party; its content is this node's own statement of its half of an exchange",
                book.records
            )
        },
    );
    if let Some(row) = out.iter_mut().find(|f| f.check == CONTROLLER_BINDING) {
        *row = bound;
    }
    edit(
        &mut out,
        CHECKPOINT,
        match latest {
            None => "the book has no checkpoint, so a stranger's checkpoints and history_card/2 \
                     requests are refused; the cadence cuts the first one after this node's first \
                     exchange"
                .to_string(),
            Some(_) if (book.covered as usize) < book.leaves => format!(
                "the latest checkpoint covers {} of {} ledger entries; the rest are under no \
                 checkpoint yet",
                book.covered, book.leaves
            ),
            Some(_) => format!(
                "the latest checkpoint covers all {} ledger entries",
                book.leaves
            ),
        },
    );
    if let Some(row) = out.iter_mut().find(|f| f.check == WITNESS) {
        *row = witness(book.latest_signed.as_deref(), witnesses, book.anchors.len());
    }
    edit(
        &mut out,
        NOT_CHECKED,
        "answers this node received are kept apart from its book (the Evidence page lists them); \
         doctor does not inspect them"
            .into(),
    );
    edit(
        &mut out,
        UNSUPPORTED,
        format!(
            "full_history record bodies are refused to everyone; full_history is answered only \
             through a derivation; every derivation other than {} is refused \
             derivation_unsupported",
            commitment::DERIVATIONS
                .iter()
                .filter(|d| !matches!(**d, commitment::CHECKPOINTS | commitment::CHECKPOINT_RANGE))
                .copied()
                .collect::<Vec<_>>()
                .join(", ")
        ),
    );
    // What the policy names, which drops `history_card/1` once its full
    // answer no longer fits (the node still implements it).
    let stranger_safe = policy.stranger_answers().join(" and ");
    let on_off = |on: bool| if on { "on" } else { "off" };
    // Read once: the console can change a setting between two reads.
    let settlement_count = crate::evidence_answer::shares_settlement_count();
    let mut switches = [
        (
            crate::share_policy::RECORD_AT_COMPLETION_KEY,
            policy.record_at_completion_value(),
        ),
        (
            crate::share_policy::HISTORY_SEGMENTS_KEY,
            policy.history_segments,
        ),
        (
            crate::share_policy::ADJUDICATIONS_KEY,
            policy.adjudications_value(),
        ),
        (
            crate::share_policy::STANDARD_HISTORY_KEY,
            on_off(policy.share_standard_history),
        ),
        (
            crate::share_policy::EXCHANGE_CORROBORATION_KEY,
            on_off(policy.share_exchange_corroboration),
        ),
        (
            crate::share_policy::SETTLEMENT_COUNT_KEY,
            on_off(settlement_count),
        ),
    ]
    .map(|(key, value)| format!("{key}={value}"))
    .join(", ");
    if policy.history_segments_narrowed {
        switches.push_str(
            "; share_history_segments is set to peers, which is narrowed to counterparties: \
             only a counterparty is given records",
        );
    }
    let sharing_off = !policy.record_at_completion
        && policy.history_segments == "off"
        && !policy.adjudications_delivered
        && !policy.share_standard_history
        && !policy.share_exchange_corroboration
        && !settlement_count;
    let sharing = Finding::new(
        SHARING,
        if sharing_off { STATE_OFF } else { STATE_ON },
        switches,
    );
    if let Some(at) = out.iter().position(|f| f.check == SHARING) {
        out[at] = sharing;
        // This node's own rows sit between sharing and the commitment.
        let own = nostr_announce(policy)
            .into_iter()
            .chain(exchange_grant(&crate::settings::grant_view()));
        out.splice(at + 1..at + 1, own);
    }
    if let Some(row) = out.iter_mut().find(|f| f.check == POLICY_IN_COMMITMENT) {
        *row = commitment;
    }
    edit(
        &mut out,
        STRANGER_VIEW,
        if latest.is_none() {
            format!(
                "refusals only: {} are public, but there is no checkpoint to answer with",
                stranger_safe
            )
        } else {
            format!(
                "{stranger_safe} to anyone (commitments only, no record); anything else \
                 needs a signed request"
            )
        },
    );
    edit(
        &mut out,
        IDENTIFIED_VIEW,
        format!(
            "what a stranger receives; a node that signs its request also receives what \
             share_standard_history={}, share_exchange_corroboration={} and \
             share_settlement_count={} allow; {}",
            on_off(policy.share_standard_history),
            on_off(policy.share_exchange_corroboration),
            on_off(settlement_count),
            match policy.history_segments {
                "counterparties" => {
                    "record and exchange subjects are refused until a record names it as \
                     counterparty, and then it receives those records"
                }
                _ => "record and exchange subjects are refused (history_segments=off)",
            }
        ),
    );
    if probe {
        let advertised = served.as_ref().ok();
        for (check, request) in probe_requests() {
            // A node past the size where its full `checkpoints` answer fits
            // no longer names it, so the probe asks what the policy does name
            // for checkpoints, the bounded range (ER -03 §8.1.3).
            let (asked, request) = if check == PROBE_CHECKPOINTS && !policy.checkpoints {
                ("checkpoint_range", checkpoint_range_probe())
            } else if check == PROBE_CHECKPOINTS {
                ("checkpoints", request)
            } else {
                ("history_card/2", request)
            };
            out.push(probe_one(
                check, asked, &request, responder, &book, advertised,
            ));
        }
    }
    Ok(out)
}

/// Replace the detail of the crate's `check` row.
fn edit(out: &mut [Finding], check: &str, detail: String) {
    if let Some(row) = out.iter_mut().find(|f| f.check == check) {
        row.detail = detail;
    }
}

/// The crate's witness finding over the receipts that check: a receipt here
/// is matched to the latest checkpoint by its signing body, not its size.
fn witness(latest_signed: Option<&str>, witnesses: &Witnesses, checkpoints: usize) -> Finding {
    let held = latest_signed.and_then(|signed| witnesses.held.get(signed));
    let (urls, receipt) = match held {
        Some(held) => (held, true),
        None => (&witnesses.configured, false),
    };
    // The size only pairs these deliveries with this checkpoint.
    let latest = latest_signed.map(String::from);
    let size = checkpoints as u64;
    let deliveries = urls
        .iter()
        .map(|url| Witness {
            witness: url.clone(),
            tree_size: size,
            receipt,
        })
        .collect();
    let rows = evidencebook::doctor::findings(&Facts {
        witnesses: Some(deliveries),
        ..facts("", latest.as_ref(), size, size)
    });
    let mut row = rows
        .ok()
        .and_then(|rows| rows.into_iter().find(|f| f.check == WITNESS))
        .map(Finding::from)
        .expect("the default sharing policy is valid and findings holds witness");
    row.detail = match held {
        _ if latest_signed.is_none() => "there is no checkpoint to witness".to_string(),
        Some(held) => format!(
            "a receipt that checks is held for the latest checkpoint (checkpoint \
             {checkpoints}) from {}",
            held.join(", ")
        ),
        None if latest_signed.is_some_and(|s| witnesses.unpassed.contains_key(s)) => {
            let (failed, why) = &witnesses.unpassed[latest_signed.unwrap_or_default()];
            format!(
                "{} (checkpoint {checkpoints})",
                crate::witness_status::receipt_sentence(*failed, why)
            )
        }
        None if witnesses.configured.is_empty() => {
            "no witness is configured: no checkpoint is delivered to one".to_string()
        }
        None => format!(
            "no witness receipt is held for the latest checkpoint (checkpoint {checkpoints})"
        ),
    };
    row
}

/// One stranger request to this node's own responder, its answer verified
/// under the advertised key (this node's own when it serves no commitment)
/// and compared by the crate with what a stranger is answered: an artifact
/// anchored at the latest checkpoint of `book`, or one cut since. It records
/// nothing.
fn probe_one(
    check: &'static str,
    asked: &str,
    request: &[u8],
    responder: &Responder<'_>,
    book: &Book,
    advertised: Option<&Signed>,
) -> Finding {
    if book.anchors.is_empty() {
        // With no checkpoint, a refusal is what the stranger view
        // predicts, and the probe would check nothing.
        return Finding::new(
            check,
            STATE_NOT_CHECKED,
            format!("there is no checkpoint, so a stranger asking {asked} is refused and nothing is checked"),
        );
    }
    let ask = match asked {
        "history_card/2" => Ask::HistoryCard,
        "checkpoint_range" => Ask::CheckpointRange,
        _ => Ask::Checkpoints,
    };
    let key_id = match advertised {
        Some(signed) => signed.commitment["key_id"]
            .as_str()
            .unwrap_or_default()
            .to_string(),
        None => commitment::key_id(responder.signing_key),
    };
    let under = match advertised {
        Some(_) => "the advertised key",
        None => "this node's own key (it serves no commitment)",
    };
    // What this node says in place of the crate's generic detail.
    let mut own = None;
    let outcome = probe_outcome(request, responder, &key_id, advertised, &mut own);
    let facts = facts(
        &commitment::key_id(responder.signing_key),
        book.anchors.last(),
        book.leaves as u64,
        book.covered,
    );
    // The cadence may have cut a checkpoint since `book` was read, and the
    // answer may be anchored at it: read the chain again.
    let anchors = read_book(responder).map_or_else(|_| book.anchors.clone(), |now| now.anchors);
    let answered = outcome.clone();
    let mut found = Finding::from(
        evidencebook::doctor::probe(&facts, &[ask], |_| Answer {
            outcome: answered.clone(),
            anchors: anchors.clone(),
        })
        .remove(0),
    );
    // The crate decides the state; the words are this node's.
    match &outcome {
        Probed::Artifact { .. } if found.state == STATE_MATCH => {
            found.detail = format!(
                "a stranger asking {asked} gets an artifact that verifies under {under} {key_id} \
                 and is anchored at a checkpoint of this book, as the advertised policy answers a \
                 stranger"
            )
        }
        Probed::Artifact { anchor } if !anchors.contains(anchor) => {
            found.records.clear();
            found.detail = format!(
                "the {asked} artifact verifies but is anchored at {anchor}, no checkpoint of \
                 this book"
            )
        }
        Probed::Refusal { reason, .. } => {
            let note = if reason == "policy_declined" {
                long_log_note(book)
            } else {
                String::new()
            };
            found.detail = format!(
                "a stranger asking {asked} is refused {reason}, though the policy answers it to \
                 anyone{note}"
            )
        }
        Probed::Unanswered { why } => {
            found.detail = format!("the responder did not answer {asked}: {why}")
        }
        Probed::Unverified { why } => {
            found.detail = format!("the {asked} answer does not verify under {under}: {why}")
        }
        _ => {}
    }
    if let Some(detail) = own {
        found.detail = detail;
    }
    found
}

/// Ask `request` of this node's responder and verify what comes back.
fn probe_outcome(
    request: &[u8],
    responder: &Responder<'_>,
    key_id: &str,
    advertised: Option<&Signed>,
    own: &mut Option<String>,
) -> Probed {
    let wire = match evidence_answer::answer(request, responder) {
        Outcome::Answered { wire, .. } | Outcome::Refused { wire, .. } => wire,
        Outcome::Unanswerable(why) => return Probed::Unanswered { why },
    };
    let key = hex::decode(key_id)
        .ok()
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
        .and_then(|b| VerifyingKey::from_bytes(&b).ok());
    let Some(key) = key else {
        let why = "the commitment's key_id is not an Ed25519 key".to_string();
        *own = Some(why.clone());
        return Probed::Unverified { why };
    };
    if let Some(signed) = advertised {
        let policy_digest = signed.commitment["lcap"]["policy_digest"].as_str();
        if responder.policy_digest != policy_digest {
            let why = format!(
                "this node answers under policy {}, not the {} its commitment advertises",
                responder.policy_digest.unwrap_or("(none)"),
                policy_digest.unwrap_or("(none)")
            );
            *own = Some(why.clone());
            return Probed::Unverified { why };
        }
    }
    let verified = evidence_answer::verify_response(request, &wire, &key, &BTreeMap::new());
    let text = |name: &str| verified[name].as_str().unwrap_or_default().to_string();
    match verified["state"].as_str() {
        Some("artifact") => Probed::Artifact {
            anchor: text("anchor"),
        },
        Some("refusal") => Probed::Refusal {
            reason: text("reason"),
            conforming: true,
        },
        _ => Probed::Unverified { why: text("why") },
    }
}

/// Whether the commitment served carries the policy this node answers
/// under, and verifies.
fn policy_in_commitment(responder: &Responder<'_>, served: &Served, book: &Book) -> Finding {
    let missing = |detail: String| Finding::new(POLICY_IN_COMMITMENT, STATE_MISSING, detail);
    let signed = match served {
        Ok(signed) => signed,
        // Nothing served is not a failed check: there is no commitment to
        // judge, so the finding is not checked, not missing.
        Err(why) => {
            return Finding::new(
                POLICY_IN_COMMITMENT,
                STATE_NOT_CHECKED,
                format!("no commitment is served: {why}{}", long_log_note(book)),
            )
        }
    };
    let problems = commitment::verify(signed);
    if !problems.is_empty() {
        return missing(format!(
            "the commitment served on commitment/1 does not verify: {}",
            problems.join("; ")
        ));
    }
    let digest = signed.commitment["lcap"]["policy_digest"].as_str();
    if digest != responder.policy_digest {
        return missing(format!(
            "the commitment served on commitment/1 advertises policy {}, but this node answers \
             under {}",
            digest.unwrap_or("(none)"),
            responder.policy_digest.unwrap_or("(none)")
        ));
    }

    Finding::new(
        POLICY_IN_COMMITMENT,
        STATE_PRESENT,
        "the commitment this node serves on commitment/1 verifies and its lcap.policy_digest is \
             the digest of the policy it answers under",
    )
    .with(digest.unwrap_or_default())
}

/// What `join` found: done (in place) and pending (not yet), each a line,
/// with doctor's findings and the commitment it serves.
pub fn join_report(
    responder: &Responder<'_>,
    policy: &Policy,
    served: &Served,
    witnesses: &Witnesses,
    binding: Option<&Value>,
) -> Result<Value, String> {
    let findings = findings(responder, policy, served, witnesses, binding, true)?;
    let state = |check: &str| {
        findings
            .iter()
            .find(|f| f.check == check)
            .map(|f| f.state)
            .unwrap_or_default()
    };
    let key_id = commitment::key_id(responder.signing_key);
    let mut done = vec![
        format!("the node key {key_id} exists"),
        format!("the book exists at {}", responder.ledger_dir.display()),
    ];
    let mut pending = Vec::new();
    if state(CHECKPOINT) == STATE_PRESENT {
        done.push("the book has a checkpoint".into());
    } else {
        pending.push(
            "the first checkpoint: the cadence cuts it after this node's first exchange; run \
             join again then"
                .into(),
        );
    }
    let commitment = findings
        .iter()
        .find(|f| f.check == POLICY_IN_COMMITMENT)
        .expect("findings always holds policy_in_commitment");
    if state(CONTROLLER_BINDING) == STATE_BOUND {
        done.push("the node key is bound to its operator's key".into());
    }
    if commitment.state == STATE_PRESENT {
        done.push("the commitment served on commitment/1 verifies".into());
    } else {
        pending.push(format!("the commitment: {}", commitment.detail));
    }
    for check in [PROBE_CHECKPOINTS, PROBE_HISTORY_CARD] {
        if state(check) != STATE_MATCH {
            pending.push(format!("{check}: {}", state(check)));
        }
    }
    let named = |check: &str, wanted: &[&str]| -> Vec<Value> {
        findings
            .iter()
            .filter(|f| f.check == check && wanted.contains(&f.state))
            .map(|f| json!({"check": f.check, "state": f.state, "detail": f.detail}))
            .collect()
    };
    Ok(json!({
        "joined": pending.is_empty(),
        "done": done,
        "pending": pending,
        "self_attested": named(SELF_ATTESTED, &[STATE_SELF_ATTESTED]),
        "unwitnessed": named(WITNESS, &[STATE_UNWITNESSED]),
        "unchecked": findings.iter().filter(|f| f.state == STATE_NOT_CHECKED)
            .map(|f| json!({"check": f.check, "detail": f.detail})).collect::<Vec<_>>(),
        "unbound": named(CONTROLLER_BINDING, &[STATE_UNBOUND]),
        "not_shared": named(SHARING, &[STATE_OFF]),
        "commitment": served.as_ref().ok().map(Signed::to_wire),
        "findings": findings,
    }))
}

// ---------------------------------------------------------------------
// The operations
// ---------------------------------------------------------------------

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct DoctorArgs {
    /// Also ask this node's own responder checkpoints, then history_card/2,
    /// as a stranger, in process, and check both answers.
    #[serde(default)]
    pub probe: bool,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct JoinArgs {
    /// A controller binding record (controller-binding/0) that binds this
    /// node's key to its operator's, signed by both. Stored as this node's
    /// own binding when it binds this node's key and applies now; refused
    /// otherwise, and the binding already held is kept.
    #[serde(default)]
    pub controller_binding: Option<Value>,
    /// The operator's Nostr public key (BIP-340, 64 lowercase hex) to bind
    /// this node's key to. `join` signs the node's half and returns, under
    /// `controller_binding_ceremony.event`, the Nostr event the operator
    /// signs with their own signer and never publishes to a relay (CB §9.3);
    /// nothing is stored as bound until then.
    #[serde(default)]
    pub controller: Option<String>,
    /// That event, signed (NIP-01: `pubkey`, `created_at`, `kind`, `tags`,
    /// `content`, `sig`). Completes the pending binding and stores it, as
    /// `controller_binding` does.
    #[serde(default)]
    pub controller_event: Option<Value>,
}

impl JoinArgs {
    /// At most one of `controller_binding`, `controller` and
    /// `controller_event`, checked before anything is written: one call that
    /// stored one binding and then refused another would read as refused.
    fn one_binding_operation(&self) -> Result<(), String> {
        let given = usize::from(self.controller_binding.is_some())
            + usize::from(self.controller.is_some())
            + usize::from(self.controller_event.is_some());
        if given > 1 {
            return Err("give one of controller_binding, controller and controller_event".into());
        }
        Ok(())
    }
}

/// Where the commitment was last published, one finding per relay
/// (`nostr_announce`): `off` when the switch is off, and why nothing is
/// published when it is on and cannot be.
fn nostr_announce(policy: &Policy) -> Vec<Finding> {
    use crate::nostr_announce as n;
    if !policy.advertise_evidence_requests {
        return vec![Finding::new(
            NOSTR_ANNOUNCE,
            STATE_OFF,
            "advertise_evidence_requests is off: nothing is published to any Nostr relay",
        )];
    }
    let mut out = vec![Finding::new(NOSTR_ANNOUNCE, STATE_ON, n::MAILBOX_READ)];
    if let Some(note) = n::key_note() {
        out.push(Finding::new(NOSTR_ANNOUNCE, STATE_MISMATCH, note));
    }
    if let Some(why) = n::blocked() {
        out.push(Finding::new(
            NOSTR_ANNOUNCE,
            STATE_MISSING,
            format!("the commitment is not being published: {why}"),
        ));
    }
    for (url, s) in n::status() {
        let state = match s.state {
            "accepted" => STATE_ACCEPTED,
            "rejected" => STATE_REJECTED,
            _ => STATE_UNREACHABLE,
        };
        out.push(
            Finding::new(
                NOSTR_ANNOUNCE,
                state,
                format!(
                    "{url} at {}{}",
                    s.at,
                    if s.detail.is_empty() {
                        String::new()
                    } else {
                        format!(": {}", s.detail)
                    }
                ),
            )
            .with(s.digest),
        );
    }
    for (url, r) in crate::nostr_mailbox::status() {
        let state = if r.state == "read" {
            STATE_ON
        } else {
            STATE_UNREACHABLE
        };
        out.push(Finding::new(
            NOSTR_MAILBOX,
            state,
            format!(
                "{url} at {}: {} request(s) answered since start{}",
                r.at,
                r.answered,
                if r.detail.is_empty() {
                    String::new()
                } else {
                    format!("; {}", r.detail)
                }
            ),
        ));
    }
    if out.len() == 1 {
        out.push(Finding::new(
            NOSTR_ANNOUNCE,
            STATE_NOT_CHECKED,
            "on, but nothing has been published yet (the first publish follows the first commitment, within a minute)",
        ));
    }
    out
}

/// A finding when the operator's own grant, which replaces the one the
/// install carries, lacks part of what the join of the two sides' records
/// needs, each part with what it costs. mesh-llm 0.81.0 no longer puts the
/// client nonce on the envelope: the nonce comes from the request header at
/// `request_received`, the twin bracket from its own header, and an automatic
/// re-pick (a new exchange id) takes both over at `backend_selected`. Without
/// the nonce every half is sealed with none and corroboration answers
/// `not_joinable` (#655). Nothing is reported for the install's own grant. When
/// the grant cannot be told (`GrantView::Unknown`: on macOS and Windows the
/// plugin cannot read the host's command line, so without `MESH_LLM_CONFIG`
/// every default install starts there) the finding says so and names the
/// variable (#657): the plugin then answers admission as it did before the
/// install carried a grant, the host drops a refusal the install's grant does
/// not allow, and three in a row pause the plugin's callbacks for 30 seconds.
pub fn exchange_grant(view: &crate::settings::GrantView) -> Option<Finding> {
    let grant = match view {
        crate::settings::GrantView::Explicit(grant) => grant,
        crate::settings::GrantView::Unknown => {
            return Some(Finding::new(
                EXCHANGE_GRANT,
                STATE_NOT_CHECKED,
                "the plugin cannot tell which exchange grant it runs under. On macOS and Windows it \
                 cannot read the host's command line, so set MESH_LLM_CONFIG to the node's \
                 config file (the file mesh-llm serve --config names, else \
                 ~/.mesh-llm/config.toml); without it, some records can miss the nonce (INSTALL.md).",
            ));
        }
        crate::settings::GrantView::Package => return None,
    };
    let mut lacks: Vec<String> = Vec::new();
    for endpoint in ["chat_completions", "completions", "responses"] {
        if !grant.endpoints.iter().any(|e| e == endpoint) {
            lacks.push(format!(
                "the endpoint {endpoint} (its requests carry no client nonce and no twin bracket)"
            ));
        }
    }
    if !grant.phases.iter().any(|p| p == "request_received") {
        lacks.push(
            "the phase request_received (no request carries a client nonce or a twin bracket)"
                .to_string(),
        );
    }
    if !grant.phases.iter().any(|p| p == "backend_selected") {
        lacks.push(format!(
            "the phase backend_selected (a request the host picks a new model for loses its \
             nonce{})",
            if grant.admission {
                "; admission is never asked, so no peer is refused"
            } else {
                ""
            }
        ));
    }
    if !grant.lists_header(crate::exchange_ctx::NONCE_HEADER) {
        lacks.push(format!(
            "the header {} (no record carries a client nonce)",
            crate::exchange_ctx::NONCE_HEADER
        ));
    }
    if !grant.lists_header(crate::exchange_ctx::TWIN_HEADER) {
        lacks.push(format!(
            "the header {} (no twin bracket id)",
            crate::exchange_ctx::TWIN_HEADER
        ));
    }
    if lacks.is_empty() {
        return None;
    }
    Some(Finding::new(
        EXCHANGE_GRANT,
        STATE_MISMATCH,
        format!(
            "your [plugin.openai_exchange_grant] replaces the install's grant and lacks {}; \
             what is lost is named in each part; a node that loses its client nonce \
             answers corroboration not_joinable. Add them (INSTALL.md), or remove your grant to use the install's, which does not \
             enforce admission. {}",
            lacks.join("; "),
            if grant.admission && grant.phases.iter().any(|p| p == "backend_selected") {
                "Admission stays on under your grant."
            } else {
                "Admission is off under your grant, so no peer is refused."
            }
        ),
    ))
}

/// The price rule is off because this host sends no prices
/// (Mesh-LLM/capsules-plugin#392): `doctor`'s first finding, from the same
/// description as `admission_price` (`price::loaded_description`). `None` when
/// the host sends prices.
fn price_rule_finding(described: &Value) -> Option<Finding> {
    if described["host_sends_prices"].as_bool() != Some(false) {
        return None;
    }
    let then = if described["state"] == "unreadable_or_not_loaded" {
        "The price profile could not be read, so every mesh peer gets NO until you fix it and restart mesh-llm."
    } else if described["operator_profile"].as_bool() == Some(true) {
        "With a price profile of your own set, every mesh peer gets NO."
    } else {
        "A rate cap here stops no payment."
    };
    Some(Finding::new(
        PRICE_RULE,
        STATE_NOT_CHECKED,
        format!(
            "inactive: this mesh-llm sends no prices, so this rule cannot check the current price. {then} A payer's \
             price ceiling is set in pay-lightning."
        ),
    ))
}

/// `doctor`'s findings with the price rule first when it is off.
fn price_rule_first(mut findings: Vec<Finding>, described: &Value) -> Vec<Finding> {
    if let Some(price) = price_rule_finding(described) {
        findings.insert(0, price);
    }
    findings
}

/// The check name of [`paid_deals`].
const PAID_DEALS: &str = "paid_deals";

/// How many of this node's paid exchanges have no deal, and why, read from
/// the sealed records (so it says the same after a restart). Free exchanges
/// and the ones this node served are not counted.
pub(crate) fn paid_deals(ledger_dir: &std::path::Path, key_id: &str) -> Finding {
    let not_checked = |why: String| Finding::new(PAID_DEALS, STATE_NOT_CHECKED, why);
    // A count over part of the ledger would be a claim about all of it.
    let records: Vec<Value> = match crate::chain_store::whole_chain_lines(ledger_dir) {
        Ok(lines) => match lines
            .iter()
            .map(|l| crate::producer::jcs::decode_record(l))
            .collect()
        {
            Ok(records) => records,
            Err(_) => return not_checked("a ledger line does not read".into()),
        },
        Err(e) => return not_checked(format!("the ledger is not readable: {e}")),
    };
    let dealt = match dealt_exchanges(ledger_dir, key_id) {
        Ok(dealt) => dealt,
        Err(why) => return not_checked(format!("the deals are not readable: {why}")),
    };
    let undealt =
        match crate::deal_receipt::no_deal_lines(&records, &dealt, None, &mut std::io::sink()) {
            Ok(undealt) => undealt,
            Err(e) => return not_checked(format!("the deals are not readable: {e}")),
        };
    paid_deals_finding(&undealt, &crate::deal_flow::misses(ledger_dir))
}

/// The exchange capsule ids with a deal, from the index: no receipt is built,
/// so a deal no checkpoint covers yet stops nothing.
pub(crate) fn dealt_exchanges(
    ledger_dir: &std::path::Path,
    key_id: &str,
) -> Result<std::collections::HashSet<String>, String> {
    crate::evidence_log::with_index(ledger_dir, key_id, |index| {
        // Fails when the index stopped at a line it could not fold.
        index.latest_policy()?;
        Ok(index
            .deal_exchanges()
            .into_iter()
            .map(str::to_string)
            .collect())
    })
    .map_err(|e| e.to_string())?
}

/// [`paid_deals`] over the no-deal lines and the kept reasons.
fn paid_deals_finding(
    undealt: &[Value],
    misses: &std::collections::HashMap<String, String>,
) -> Finding {
    let (mut older, mut no_model, mut unknown) = (0, 0, Vec::new());
    for line in undealt {
        let Some(id) = line["exchange_capsule_id"].as_str() else {
            continue;
        };
        match line["reason"].as_str() {
            Some("paid") => older += 1,
            Some("missed")
                if misses
                    .get(id)
                    .is_some_and(|r| r == crate::deal_flow::MISS_NO_MODEL) =>
            {
                no_model += 1
            }
            Some("missed") => unknown.push(id.to_string()),
            _ => {}
        }
    }
    let total = older + no_model + unknown.len();
    if total == 0 {
        return Finding::new(
            PAID_DEALS,
            STATE_PRESENT,
            "every paid exchange has its deal",
        );
    }
    let why: Vec<String> = [
        (no_model, "nothing named the one model used"),
        (unknown.len(), "no reason was kept"),
        (older, "sealed before 0.1.27, which did not seal every one"),
    ]
    .iter()
    .filter(|(n, _)| *n > 0)
    .map(|(n, why)| format!("{n}: {why}"))
    .collect();
    let detail = format!("paid exchanges with no deal: {total} ({})", why.join("; "));
    // Only an older version's are expected.
    let state = if total == older {
        STATE_PRESENT
    } else {
        STATE_MISSING
    };
    unknown
        .into_iter()
        .fold(Finding::new(PAID_DEALS, state, detail), Finding::with)
}

/// `doctor`: `{"findings": [...]}`.
pub async fn handle_doctor(
    args: DoctorArgs,
    capsules: std::sync::Arc<crate::capsule_evidence::CapsuleState>,
    node_id: Option<String>,
) -> mesh_llm_plugin::PluginResult<Value> {
    blocking(move || {
        let now = evidence_answer::now_utc();
        let witnesses = Witnesses::read(capsules.ledger_dir());
        let served = crate::commitment_bridge::own(&capsules, node_id.as_deref());
        let binding = held(&capsules);
        commitment::with_responder(&capsules, &now, node_id.as_deref(), |responder, policy| {
            findings(
                responder,
                policy,
                &served,
                &witnesses,
                binding.as_ref(),
                args.probe,
            )
            .map(|mut f| {
                let key_id = commitment::key_id(responder.signing_key);
                f.push(paid_deals(responder.ledger_dir, &key_id));
                // Admission's price rule (#105): the pack, its digest, the
                // operator's profile digest and values.
                let price = crate::admission::price::loaded_description();
                json!({
                    "findings": price_rule_first(f, &price),
                    "admission_price": price,
                })
            })
        })
    })
    .await
}

/// `join`: what is in place and what is not (see the module doc).
pub async fn handle_join(
    args: JoinArgs,
    capsules: std::sync::Arc<crate::capsule_evidence::CapsuleState>,
    node_id: Option<String>,
) -> mesh_llm_plugin::PluginResult<Value> {
    blocking(move || {
        args.one_binding_operation()?;
        let now = evidence_answer::now_utc();
        let data_dir = capsules
            .ledger_dir()
            .parent()
            .ok_or("the ledger has no data directory to keep a binding in")?;
        let at = evidence_request::time::parse_utc(&now)
            .ok_or_else(|| format!("the time {now} does not parse"))?;
        let own = commitment::key_id(capsules.signing_key());
        if let Some(record) = &args.controller_binding {
            crate::controller_binding::store_held(data_dir, record, &own, at)
                .map_err(|why| format!("the controller binding is refused: {why}"))?;
        }
        if let Some(event) = &args.controller_event {
            crate::controller_binding::finish(data_dir, event, &own, at)
                .map_err(|why| format!("the controller binding is refused: {why}"))?;
        }
        let ceremony = match &args.controller {
            Some(controller) => Some(
                crate::controller_binding::begin(
                    data_dir,
                    capsules.signing_key(),
                    controller,
                    &now,
                )
                .map_err(|why| format!("the controller binding is refused: {why}"))?,
            ),
            None => None,
        };
        let witnesses = Witnesses::read(capsules.ledger_dir());
        let served = crate::commitment_bridge::own(&capsules, node_id.as_deref());
        let binding = held(&capsules);
        let mut report = commitment::with_responder(
            &capsules,
            &now,
            node_id.as_deref(),
            |responder, policy| {
                join_report(responder, policy, &served, &witnesses, binding.as_ref())
            },
        )?;
        if let Some(event) = ceremony {
            report["controller_binding_ceremony"] = json!({
                "event": event,
                "next": "sign this Nostr event with the operator's own signer (for example a \
                         NIP-07 extension) and do not publish it to any relay, then run join with \
                         controller_event set to the signed event",
            });
        }
        // The ledger is `<data dir>/ledger`; the join switch keeps its state
        // in the data directory.
        report["network"] = crate::network_join::status(data_dir, &own, node_id.as_deref());
        Ok(report)
    })
    .await
}

/// This node's own controller binding, from the data directory the ledger
/// is in (`<data dir>/ledger`).
fn held(capsules: &crate::capsule_evidence::CapsuleState) -> Option<Value> {
    crate::controller_binding::read_held(capsules.ledger_dir().parent()?)
}

async fn blocking(
    f: impl FnOnce() -> Result<Value, String> + Send + 'static,
) -> mesh_llm_plugin::PluginResult<Value> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| {
            mesh_llm_plugin::PluginError::internal(format!("doctor task did not complete: {e}"))
        })?
        .map_err(mesh_llm_plugin::PluginError::internal)
}

// ---------------------------------------------------------------------
// The quickstart
// ---------------------------------------------------------------------

/// The markers INSTALL.md carries the quickstart between.
#[cfg(test)]
pub const QUICKSTART_BEGIN: &str =
    "<!-- join-quickstart: generated by `capsules --print-join-quickstart`; do not edit -->";
#[cfg(test)]
pub const QUICKSTART_END: &str = "<!-- /join-quickstart -->";

/// The join quickstart, as Markdown: what `join` and `doctor` do and how to
/// run them, from the constants the tools use.
pub fn quickstart(plugin_id: &str) -> String {
    let tool = |op: &str| format!("$CONSOLE/api/plugins/{plugin_id}/tools/{op}");
    format!(
        "`CONSOLE` is your mesh-llm console, for example `http://127.0.0.1:3131`.\n\
         \n\
         1. **Get ready.** Nothing to set up by hand: the plugin creates its key and its book on\n\
         first start, and cuts its first checkpoint after the node's first exchange. `join`\n\
         checks all of it and lists what is in place and what is not:\n\
         \n\
         ```bash\n\
         curl -s -X POST -H 'content-type: application/json' -d '{{}}' {join}\n\
         ```\n\
         \n\
         `joined` is true once this node is ready to be listed: the book has a checkpoint, the\n\
         commitment it serves on `{channel}` verifies, and both stranger probes match. Before\n\
         the first exchange, `pending` names the missing checkpoint; run `join` again after it.\n\
         Running it again changes nothing.\n\
         \n\
         2. **Check.** `doctor` lists what is self-attested, unwitnessed, unchecked, unbound or\n\
         not shared, one finding per line, never a score. With `probe`, it also asks the\n\
         node's own responder `{cp}`, then `{hc}` (the two questions loop's daily\n\
reporter sends; a node past the size where the whole list fits is asked\n\
         `checkpoint_range` instead, since it no longer names `checkpoints`), as a stranger, in process (no\n\
         network), and checks that each answer verifies under the key the commitment\n\
         advertises (the node's own key when it serves no commitment yet) and that the node\n\
         answers under the policy the commitment signs:\n\
         \n\
         ```bash\n\
         curl -s -X POST -H 'content-type: application/json' -d '{{\"probe\": true}}' {doctor}\n\
         ```\n\
         \n\
         3. **Bind the node to you (optional).** Give `join` your Nostr public key (64 hex,\n\
         the key behind your npub). It signs the node's half and returns, under\n\
         `controller_binding_ceremony.event`, a Nostr event for you to sign with your own\n\
         signer; the node never sees your secret key:\n\
         \n\
         ```bash\n\
         curl -s -X POST -H 'content-type: application/json' -d '{{\"controller\": \"<your key>\"}}' {join}\n\
         ```\n\
         \n\
         Sign it, do not publish it: never send this event to a relay, which would link your\n\
         key to the node. Then pass the signed event back:\n\
         \n\
         ```bash\n\
         curl -s -X POST -H 'content-type: application/json' -d '{{\"controller_event\": <signed event>}}' {join}\n\
         ```\n\
         \n\
         `doctor` then reports `controller_binding: bound`, and the commitment names the\n\
         binding by its digest alone, never your key. Show the binding record only to the\n\
         parties that need it. The binding holds for a year: the plugin does not yet send or\n\
         read revocations (Controller Binding §5), so it holds until its `not_after` or until\n\
         you run the ceremony again.\n\
         \n\
         4. **Publish the commitment.** This returns the signed commitment and its policy; then\n\
         add it to the commitment list by pull request:\n\
         https://github.com/evidence-network/loop/blob/main/nodes/README.md\n\
         \n\
         ```bash\n\
         curl -s -X POST -H 'content-type: application/json' -d '{{}}' {commitment}\n\
         ```\n\
         \n\
         5. **Join the list.** In the console (Configuration, Plugins, capsules), turn on\n\
         \"{switch}\". The statement under the switch is what you agree to. The node then\n\
         signs one join with its plugin key, with no handle and no operator name, and sends\n\
         it to the network's reporter node; `join` shows under `network` whether the reporter\n\
         has it. While no reporter is named yet (`network.reporter` is null), nothing is sent.\n\
         To leave, turn the switch off.\n\
         \n\
         `join` and `doctor` seal nothing and contact nobody; `join` writes only a binding or a pending one.\n",
        switch = crate::share_policy::JOIN_NETWORK_LABEL,
        join = tool(JOIN_OPERATION),
        doctor = tool(DOCTOR_OPERATION),
        commitment = tool(crate::commitment_bridge::OWN_COMMITMENT_OPERATION),
        channel = crate::commitment_bridge::COMMITMENT_CHANNEL,
        cp = STRANGER_SAFE[0],
        hc = STRANGER_SAFE[2],
    )
}

#[cfg(test)]
mod tests;
