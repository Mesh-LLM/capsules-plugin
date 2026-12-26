//! This node's book of asks (loop step 7, Ask): the record that it asked a
//! peer for evidence, sealed before the request is sent; the record of the
//! answer or refusal that came back; and the record that nothing did, once
//! the waiting window closed.
//!
//! **The rules are evidencebook's** (`evidencebook::ask`, the Go book's
//! `Request`, `RecordResponse` and `RecordAbsence`): the record kinds
//! (`evidence_request`, `evidence_response`, `recorded_absence`), their
//! statements, [`evidencebook::ask::record_response`], which checks a reply
//! under the responder's pinned keys ([`Pinned`]; a reply it will not record
//! is sealed here as this node checked it, see [`record_response`]), and
//! [`evidencebook::ask::record_absence`], which refuses an absence while the
//! request is pending and once any outcome is recorded. This module is the [`Book`] the crate seals through: each
//! record is a local record of this node's ledger whose one block,
//! [`BLOCK`], holds the crate's entry and its commit time. The crate sees
//! the book as these records alone, in ledger order.
//!
//! **What the request record holds.** The request exactly as transmitted,
//! signed (`requester_auth`), so its JCS digest is the digest of the bytes
//! on the wire (`mesh_evidence_bridge::send_evidence_request` sends those
//! bytes). It names the peer asked (`audience`, `responder_ref`) in clear,
//! so none of these records ever leaves this node in an answer
//! (`evidence_log`'s `never_leaves`).
//!
//! **The window.** It closes at the later of the request's own `deadline`
//! and the crate's minimum
//! ([`evidencebook::ask::MINIMUM_ABSENCE_WINDOW_SECONDS`]) after the request
//! was recorded ([`window_closes`]), read from the record alone. Until then the request is pending and
//! nothing is recorded for it. A reply read inside the window is recorded
//! as a response; none by the close is recorded as an absence. The stream
//! is closed at the window's end, so a later reply is never read, and the
//! crate refuses a second outcome for a request: an absence is never
//! converted into an answer (ER "The Three-State Discipline").
//!
//! **A node that stopped inside a window** closes it when it starts again
//! ([`resume_asks`]): the request record is all it needs, plus the reply
//! intent line if a reply had been read ([`REPLY_INTENTS_FILENAME`]).
//!
//! **Where a reply is kept.** The reply's bytes, exactly as read, are kept
//! in [`REPLIES_DIR`] under the ledger directory, named by their SHA-256,
//! which the response record seals as `response_digest`; [`kept_reply`]
//! reads them back checked against it, for the owner's own composition.
//! They follow the ledger's lifecycle, and nothing serves them: like the
//! records of this book, they never leave this node in an answer.

use evidence_request::envelope::Binding;
use evidencebook::ask::{AskError, Book, Entry, OutcomeSeal, ResponderKeys, SealError, Sealed};
use evidencebook::record::{record_types, EpistemicType, Link, LinkType};
use evidencebook::store::{Record, RecordSource};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};

use crate::capsule_evidence::CapsuleState;

/// The block of a local record that holds one entry of this book.
pub const BLOCK: &str = "evidence_book_entry";

/// The held file, under the ledger directory, with one line per reply read
/// inside a window: the request it answers, the reply itself, and its
/// verification, written before the reply is kept or sealed so a crash
/// between the steps never leaves a reply no record can find.
pub const REPLY_INTENTS_FILENAME: &str = "ask-reply-intents.jsonl";

/// The directory, under the ledger directory, that keeps each reply's bytes
/// as read, in a file named by their digest.
pub const REPLIES_DIR: &str = "ask-replies";

/// Whether a ledger record is one of this book's.
pub fn is_ask_record(record: &Value) -> bool {
    entry_block(record).is_some()
}

pub(crate) fn entry_block(record: &Value) -> Option<&Map<String, Value>> {
    record
        .pointer("/model_attestation/compute_attestation")?
        .get(BLOCK)?
        .as_object()
}

/// The responder's keys as this node held them when it asked, never from a
/// reply: `signer` signs its refusals and envelopes, `checkpoint` the
/// checkpoints an artifact is anchored to (both Ed25519, 64 lowercase hex).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pinned {
    pub signer: String,
    pub checkpoint: String,
}

/// The book over this node's ledger, as the crate reads and seals it:
/// every record of this book, in ledger order, as `(record id, header)`.
struct AskBook<'a> {
    capsules: &'a CapsuleState,
    now: String,
    records: Entries,
    /// What [`seal_response`] found for the reply it is recording: the
    /// outcome, and the check added to the response statement.
    found: (&'static str, Value),
}

impl<'a> AskBook<'a> {
    /// Refused when the ledger cannot be read whole: a record not read could
    /// be the outcome of a request, so nothing is asked or recorded over it.
    fn open(capsules: &'a CapsuleState, now: &str) -> Result<Self, AskError> {
        Ok(Self {
            capsules,
            now: now.to_string(),
            records: read_own(capsules).map_err(AskError::Corrupt)?,
            found: ("", Value::Null),
        })
    }

    fn record(&self, leaf_index: usize) -> Option<Record> {
        let (id, header) = self.records.get(leaf_index)?;
        Some(Record {
            leaf_index: leaf_index as u64,
            digest: id.clone(),
            body: serde_json::to_vec(header).ok()?,
        })
    }

    fn header(&self, record_id: &str) -> Option<&Map<String, Value>> {
        self.records
            .iter()
            .find(|(id, _)| id == record_id)
            .map(|(_, header)| header)
    }

    /// Whether a response or an absence citing `request_record_id` is
    /// recorded: the crate's own test, which [`record_response`] applies
    /// before it seals as the Go book's `RecordResponse` does.
    fn outcome_recorded(&self, request_record_id: &str) -> bool {
        self.records.iter().any(|(_, header)| {
            matches!(
                header.get("record_type").and_then(Value::as_str),
                Some(record_types::RESPONSE | record_types::RECORDED_ABSENCE)
            ) && cites(header, request_record_id)
        })
    }
}

/// Every record of this book on the ledger at `ledger_dir`, in ledger
/// order, as `(record id, header)`.
pub(crate) fn entries(ledger_dir: &std::path::Path) -> Entries {
    crate::evidence_panes::read_capsule_records(ledger_dir)
        .iter()
        .filter_map(|record| {
            let id = record.get("capsule_id")?.as_str()?.to_string();
            Some((id, entry_block(record)?.clone()))
        })
        .collect()
}

/// Every ask entry on the ledger, each under its record id.
type Entries = Vec<(String, Map<String, Value>)>;

/// [`read_entries`] of this node's own ledger, which must still hold the
/// record this process sealed last: a chain that lost its tail reads as a
/// shorter, whole one otherwise.
fn read_own(capsules: &CapsuleState) -> Result<Entries, String> {
    // Read first, so a record sealed meanwhile is never looked for.
    let head = capsules.chain_head();
    read_entries(capsules.ledger_dir(), head.as_deref())
}

/// [`entries`], or why the ledger could not be read whole: a read error, a
/// lost entry, a line that does not parse, or no record `head`. A flat file's
/// torn last line is no record.
fn read_entries(ledger_dir: &Path, head: Option<&str>) -> Result<Entries, String> {
    let lines = crate::chain_store::whole_chain_lines(ledger_dir)
        .map_err(|e| format!("the ledger could not be read: {e}"))?;
    let mut entries = Vec::new();
    let mut held_head = head.is_none();
    for (position, line) in lines.iter().enumerate() {
        let record = crate::producer::jcs::decode_record(line)
            .map_err(|e| format!("line {} of the ledger does not parse: {e}", position + 1))?;
        // A line that is JSON but no record hides one as well.
        let malformed = || format!("line {} of the ledger is no record", position + 1);
        let id = record.get("capsule_id").and_then(Value::as_str);
        let Some(id) = id else {
            if crate::evidence_panes::is_padding_record(&record) {
                continue;
            }
            return Err(malformed());
        };
        held_head |= head == Some(id);
        match record
            .pointer("/model_attestation/compute_attestation")
            .and_then(|c| c.get(BLOCK))
        {
            Some(Value::Object(block)) => entries.push((id.to_string(), block.clone())),
            Some(_) => return Err(malformed()),
            None => {}
        }
    }
    if !held_head {
        return Err("the ledger no longer holds the last record this node sealed".into());
    }
    Ok(entries)
}

/// Whether the entry `header` cites `record_id`: how a response or an
/// absence names the request it is the outcome of.
pub(crate) fn cites(header: &Map<String, Value>, record_id: &str) -> bool {
    header
        .get("links")
        .and_then(Value::as_array)
        .is_some_and(|links| {
            links.iter().any(|l| {
                l.get("type").and_then(Value::as_str) == Some(LinkType::Cites.as_str())
                    && l.get("target").and_then(Value::as_str) == Some(record_id)
            })
        })
}

impl RecordSource for AskBook<'_> {
    fn record_by_digest(&self, digest: &str) -> Option<Record> {
        let leaf = self.records.iter().position(|(id, _)| id == digest)?;
        self.record(leaf)
    }
    fn record_at(&self, leaf_index: u64) -> Option<Record> {
        self.record(usize::try_from(leaf_index).ok()?)
    }
    fn correlation(&self, _id: &str) -> Vec<u64> {
        Vec::new()
    }
    fn citing(&self, _half_digest: &str) -> Vec<u64> {
        Vec::new()
    }
    fn header_of(&self, record: &Record) -> Option<Map<String, Value>> {
        serde_json::from_slice(&record.body).ok()
    }
}

impl Book for AskBook<'_> {
    fn len(&self) -> u64 {
        self.records.len() as u64
    }
    fn now(&self) -> String {
        self.now.clone()
    }
    fn seal(&mut self, entry: &Entry) -> Result<Sealed, SealError> {
        let header = header(entry, &self.now);
        let emitted = self
            .capsules
            .emit_ask_record(header.clone())
            .map_err(|e| SealError(e.to_string()))?;
        self.records.push((emitted.capsule_id.clone(), header));
        Ok(Sealed {
            record_id: emitted.capsule_id,
            committed_at: self.now.clone(),
        })
    }
    /// The reply's bytes are kept first ([`REPLIES_DIR`]), so a sealed
    /// digest always has its bytes. The statement gains `response_digest`,
    /// which names them, and `verification`, what this node's own check found:
    /// what composition and the page read. Where the crate's outcome is not
    /// this node's (a bundle reply it cannot read as an artifact), only the
    /// members this node stands behind are sealed, so a record never
    /// contradicts itself. Its `witness` is left out: the crate is given no
    /// witness directory, and `verification.witnessed` says what was checked.
    fn seal_with_original(&mut self, entry: &Entry, original: &[u8]) -> Result<Sealed, SealError> {
        let digest = hex::encode(Sha256::digest(original));
        keep_reply(self.capsules.ledger_dir(), &digest, original)
            .map_err(|e| SealError(format!("the reply's bytes could not be kept: {e}")))?;
        let (outcome, verification) = &self.found;
        let mut entry = entry.clone();
        if entry.statement["outcome"] != json!(outcome) {
            entry.statement = json!({
                "outcome": outcome,
                "request_digest": entry.statement["request_digest"],
            });
        }
        if let Some(statement) = entry.statement.as_object_mut() {
            statement.remove("witness");
        }
        entry.statement["response_digest"] = json!(digest);
        entry.statement["verification"] = verification.clone();
        self.seal(&entry)
    }
    /// Every handle reads one ledger, so the check that a request has no
    /// outcome and the seal of one are made under one lock, over the records
    /// as they are then: a reply and an absence, or two replies, never both
    /// land.
    fn seal_outcome(
        &mut self,
        request_record_id: &str,
        entry: &Entry,
        original: Option<&[u8]>,
    ) -> Result<OutcomeSeal, SealError> {
        static OUTCOMES: Mutex<()> = Mutex::new(());
        let _one = OUTCOMES.lock().unwrap_or_else(PoisonError::into_inner);
        self.records = read_own(self.capsules).map_err(SealError)?;
        if self.outcome_recorded(request_record_id) {
            return Ok(OutcomeSeal::AlreadyRecorded);
        }
        match original {
            Some(octets) => self.seal_with_original(entry, octets),
            None => self.seal(entry),
        }
        .map(OutcomeSeal::Sealed)
    }
    /// The checkpoint cadence cuts this ledger's checkpoints.
    fn checkpoint(&mut self) -> Result<(), SealError> {
        Ok(())
    }
}

/// The `evidence-interop/3` store's book over the same records: each call is
/// carried over to [`AskBook`]'s own, so both stores write one ledger.
mod v3 {
    use super::{AskBook, AskError, Entry, OutcomeSeal, ResponderKeys, SealError, Sealed};
    use evidencebook::ask::Book as _;
    use evidencebook::store::RecordSource as _;
    use evidencebook_v3 as new;
    use serde_json::{Map, Value};

    struct Over<'b, 'a>(&'b mut AskBook<'a>);

    fn entry(e: &new::ask::Entry) -> Result<Entry, new::ask::SealError> {
        let unread = |what: &str| new::ask::SealError(format!("unknown {what}"));
        Ok(Entry {
            record_type: e.record_type.clone(),
            epistemic_type: e
                .epistemic_type
                .as_str()
                .parse()
                .map_err(|_| unread("epistemic type"))?,
            links: e
                .links
                .iter()
                .map(|l| {
                    Ok(super::Link {
                        link_type: super::LinkType::ALL
                            .into_iter()
                            .find(|t| t.as_str() == l.link_type.as_str())
                            .ok_or_else(|| unread("link type"))?,
                        target: l.target.clone(),
                    })
                })
                .collect::<Result<_, new::ask::SealError>>()?,
            statement: e.statement.clone(),
        })
    }

    fn sealed(s: Sealed) -> new::ask::Sealed {
        new::ask::Sealed {
            record_id: s.record_id,
            committed_at: s.committed_at,
        }
    }

    fn failed(e: SealError) -> new::ask::SealError {
        new::ask::SealError(e.0)
    }

    fn record(r: evidencebook::store::Record) -> new::store::Record {
        new::store::Record {
            leaf_index: r.leaf_index,
            digest: r.digest,
            body: r.body,
        }
    }

    impl new::store::RecordSource for Over<'_, '_> {
        fn record_by_digest(&self, digest: &str) -> Option<new::store::Record> {
            self.0.record_by_digest(digest).map(record)
        }
        fn record_at(&self, leaf_index: u64) -> Option<new::store::Record> {
            self.0.record_at(leaf_index).map(record)
        }
        fn correlation(&self, _id: &str) -> Vec<u64> {
            Vec::new()
        }
        fn citing(&self, _half_digest: &str) -> Vec<u64> {
            Vec::new()
        }
        fn header_of(&self, record: &new::store::Record) -> Option<Map<String, Value>> {
            serde_json::from_slice(&record.body).ok()
        }
    }

    impl new::ask::Book for Over<'_, '_> {
        fn len(&self) -> u64 {
            self.0.len()
        }
        fn now(&self) -> String {
            self.0.now()
        }
        fn seal(&mut self, e: &new::ask::Entry) -> Result<new::ask::Sealed, new::ask::SealError> {
            self.0.seal(&entry(e)?).map(sealed).map_err(failed)
        }
        fn seal_with_original(
            &mut self,
            e: &new::ask::Entry,
            original: &[u8],
        ) -> Result<new::ask::Sealed, new::ask::SealError> {
            self.0
                .seal_with_original(&entry(e)?, original)
                .map(sealed)
                .map_err(failed)
        }
        fn seal_outcome(
            &mut self,
            request_record_id: &str,
            e: &new::ask::Entry,
            original: Option<&[u8]>,
        ) -> Result<new::ask::OutcomeSeal, new::ask::SealError> {
            let outcome = self
                .0
                .seal_outcome(request_record_id, &entry(e)?, original)
                .map_err(failed)?;
            Ok(match outcome {
                OutcomeSeal::Sealed(s) => new::ask::OutcomeSeal::Sealed(sealed(s)),
                OutcomeSeal::AlreadyRecorded => new::ask::OutcomeSeal::AlreadyRecorded,
                // 0.0.6 has no other outcome this book returns.
                other => {
                    return Err(new::ask::SealError(format!(
                        "the outcome was not sealed: {other:?}"
                    )))
                }
            })
        }
        fn checkpoint(&mut self) -> Result<(), new::ask::SealError> {
            self.0.checkpoint().map_err(failed)
        }
    }

    fn error(e: new::ask::AskError) -> AskError {
        use new::ask::AskError as New;
        match e {
            New::Invalid(why) => AskError::Invalid(why),
            New::NotFound(why) => AskError::NotFound(why),
            New::Corrupt(why) => AskError::Corrupt(why),
            New::Seal(why) => AskError::Seal(SealError(why.0)),
            other => AskError::Seal(SealError(other.to_string())),
        }
    }

    pub(super) fn request_sent(
        book: &mut AskBook<'_>,
        octets: &[u8],
        responder: &str,
        commitment: Option<Map<String, Value>>,
    ) -> Result<String, AskError> {
        new::ask::request_sent_with_commitment(&mut Over(book), octets, responder, commitment)
            .map(|sent| sent.record_id)
            .map_err(error)
    }

    pub(super) fn response(
        book: &mut AskBook<'_>,
        request_record_id: &str,
        reply: &[u8],
        keys: &ResponderKeys,
    ) -> Result<Sealed, AskError> {
        let keys = new::ask::ResponderKeys {
            signer: keys.signer.clone(),
            checkpoint: keys.checkpoint.clone(),
            ..Default::default()
        };
        new::ask::record_response(
            &mut Over(book),
            request_record_id,
            reply,
            evidence_request_v3::envelope::Binding::Json,
            &keys,
        )
        .map(|s| Sealed {
            record_id: s.record_id,
            committed_at: s.committed_at,
        })
        .map_err(error)
    }

    pub(super) fn absence(
        book: &mut AskBook<'_>,
        request_record_id: &str,
        window_closes: &str,
    ) -> Result<Sealed, AskError> {
        new::ask::record_absence(&mut Over(book), request_record_id, window_closes, "")
            .map(|s| Sealed {
                record_id: s.record_id,
                committed_at: s.committed_at,
            })
            .map_err(error)
    }
}

/// The header members the crate reads back (`record_type`, `links`,
/// `statement`, `committed_at`), plus the entry's epistemic type.
pub(crate) fn header(entry: &Entry, committed_at: &str) -> Map<String, Value> {
    let links: Vec<Value> = entry
        .links
        .iter()
        .map(|l| json!({"type": l.link_type.as_str(), "target": l.target}))
        .collect();
    let mut header = Map::new();
    header.insert("record_type".into(), json!(entry.record_type));
    header.insert(
        "epistemic_type".into(),
        json!(entry.epistemic_type.as_str()),
    );
    header.insert("links".into(), Value::Array(links));
    header.insert("statement".into(), entry.statement.clone());
    header.insert("committed_at".into(), json!(committed_at));
    header
}

/// Seal `statement` as a `disclosure_policy` record: the policy version this
/// node's commitment names from now on (`crate::policy_seal`). Like every
/// record of this book it never leaves the node.
pub fn record_policy(
    capsules: &CapsuleState,
    now: &str,
    statement: Value,
) -> Result<String, AskError> {
    let entry = Entry {
        record_type: crate::policy_seal::RECORD_TYPE.to_string(),
        epistemic_type: EpistemicType::ProducerClaim,
        links: Vec::new(),
        statement,
    };
    let emitted = capsules
        .emit_ask_record(header(&entry, now))
        .map_err(|e| AskError::Seal(SealError(e.to_string())))?;
    Ok(emitted.capsule_id)
}

/// Seal `statement` as a `disclosure` record: what an answer disclosed to a
/// principal. Like every record of this book it never leaves the node.
pub fn record_disclosure(
    capsules: &CapsuleState,
    now: &str,
    statement: Value,
) -> Result<String, AskError> {
    let entry = Entry {
        record_type: record_types::DISCLOSURE.to_string(),
        epistemic_type: EpistemicType::ProducerClaim,
        links: Vec::new(),
        statement,
    };
    let emitted = capsules
        .emit_ask_record(header(&entry, now))
        .map_err(|e| AskError::Seal(SealError(e.to_string())))?;
    Ok(emitted.capsule_id)
}

/// The record of having asked, and when its waiting window closes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Asked {
    pub record_id: String,
    /// RFC 3339 UTC.
    pub window_closes: String,
    /// This node's mesh id as the ask was sent, when the sender knew it:
    /// what a refusal is checked with ([`record_response`]).
    pub this_node: Option<String>,
}

/// Seal `request`, exactly as it will be transmitted to `responder`, as an
/// `evidence_request` record, through evidencebook's
/// [`evidencebook::ask::request_sent_with_commitment`]: the statement holds
/// `request` (its JCS, the bytes on the wire), `responder_ref`,
/// `composed_elsewhere` (this node composed the request, not the book) and
/// the `commitment` held for the responder, if any
/// (`crate::peer_commitments::pinned`), which a refusal is later checked
/// against. `now` is whole-second RFC 3339 UTC.
///
/// Refused, with nothing sealed, as the crate refuses: a request it would
/// not read as well formed (profile §6.1 steps 1 to 5), or one reusing a
/// nonce an earlier request in this book carried (a response to that one
/// could otherwise be replayed onto it); and, before the crate is asked, a
/// `deadline` that is not an RFC 3339 time, an empty `nonce` (which the
/// crate would read as none, so its reuse could not be seen), or a
/// commitment that is not a JSON object. A request the book could not later resolve is never
/// recorded, so every recorded request reaches an outcome.
pub fn record_request(
    capsules: &CapsuleState,
    request: &Value,
    responder: &str,
    commitment: Option<Value>,
    now: &str,
) -> Result<Asked, AskError> {
    // The crate reads an empty nonce as none and skips its reuse scan, so an
    // empty one would let two asks share a digest and an earlier reply
    // answer the later ask. A request carries a real nonce or none.
    if request.get("nonce").and_then(Value::as_str) == Some("") {
        return Err(AskError::Invalid(
            "the request's nonce is empty: send a fresh one, or none".into(),
        ));
    }
    // Also the Nostr path's guard: it records before it publishes.
    if let Some(why) = crate::evidence_artifact::v3::unsent(request) {
        return Err(AskError::Invalid(why));
    }
    let window_closes = window_closes(request.get("deadline").and_then(Value::as_str), now)
        .ok_or_else(|| {
            AskError::Invalid("the request's deadline is not an RFC 3339 time".into())
        })?;
    let commitment = match commitment {
        None => None,
        Some(Value::Object(held)) => Some(held),
        Some(_) => {
            return Err(AskError::Invalid(
                "the commitment held for the responder is not a JSON object".into(),
            ))
        }
    };
    let octets = evidence_request::jcs::to_string(request)
        .map_err(|e| AskError::Invalid(format!("request: {e}")))?;
    // The nonce-reuse scan reads the book and the seal appends to it: one turn,
    // so two asks with one nonce cannot both pass the scan (#535).
    let _turn = capsules.hold_appends();
    let mut book = AskBook::open(capsules, now)?;
    let record_id = if is_v3(request) {
        v3::request_sent(&mut book, octets.as_bytes(), responder, commitment)?
    } else {
        evidencebook::ask::request_sent_with_commitment(
            &mut book,
            octets.as_bytes(),
            responder,
            commitment,
        )?
        .record_id
    };
    Ok(Asked {
        record_id,
        window_closes,
        this_node: None,
    })
}

/// [`record_request`] off the async executor (#535): the ledger write runs
/// on the blocking pool and is awaited to completion, never abandoned, so the
/// ask is durably recorded before it is sent and a stalled disk does not stall
/// the executor. A write refused because the plugin is shutting down, or whose
/// task failed, is an error: the ask is not sent.
pub async fn record_request_blocking(
    capsules: std::sync::Arc<CapsuleState>,
    request: Value,
    responder: String,
    commitment: Option<Value>,
    now: String,
) -> Result<Asked, AskError> {
    crate::blocking_writes::global()
        .run(move || record_request(&capsules, &request, &responder, commitment, &now))
        .await
        .map_err(|refused| AskError::Invalid(refused.to_string()))?
}

/// When the waiting window of a request recorded at `committed_at` closes:
/// the later of its `deadline` and the crate's minimum after `committed_at`,
/// in whole seconds, rounded up. It depends on the record alone, so a node
/// that restarts reads the same close. `None` when a time does not parse.
pub fn window_closes(deadline: Option<&str>, committed_at: &str) -> Option<String> {
    let parse = |t: &str| chrono::DateTime::parse_from_rfc3339(t).ok();
    let after = parse(committed_at)?.to_utc()
        + chrono::Duration::seconds(evidencebook::ask::MINIMUM_ABSENCE_WINDOW_SECONDS);
    let ceil = |t: chrono::DateTime<chrono::Utc>| {
        let whole = t.timestamp() + i64::from(t.timestamp_subsec_nanos() > 0);
        chrono::DateTime::from_timestamp(whole, 0)
    };
    let mut closes = ceil(after)?;
    if let Some(deadline) = deadline {
        closes = closes.max(ceil(parse(deadline)?.to_utc())?);
    }
    Some(closes.format("%Y-%m-%dT%H:%M:%SZ").to_string())
}

/// The outcome a reply is recorded as: the request draft's `artifact` and
/// `refusal` when it verified (or was not checked, which `verification`
/// says), and the received-and-failed sub-states the Go book names when it
/// failed. Never an absence.
fn outcome(answer: &Value, verification: &Value) -> &'static str {
    let refusal_shaped = answer.get("reason").is_some() && answer.get("artifact").is_none();
    match verification.get("state").and_then(Value::as_str) {
        Some("artifact") => "artifact",
        Some("refusal") => "refusal",
        Some("not_evidence") if refusal_shaped => "refusal_nonconformant",
        Some("not_evidence") => "artifact_verification_failed",
        _ if refusal_shaped => "refusal",
        _ => "artifact",
    }
}

/// Seal the reply that came back inside the window for the request
/// recorded as `request_record_id` as an `evidence_response` record citing
/// it, through evidencebook's [`evidencebook::ask::record_response`] under
/// the `pinned` keys: its statement, plus the digest of the reply's bytes
/// (`response_digest`) and what checking it found, which for a signed
/// refusal includes its check against the commitment the request recorded
/// (`peer_commitments::policy_check`). Returns the record and that
/// verification. Refused once an outcome is recorded for the request, so a
/// reply never replaces an absence (or another reply).
///
/// The crate records nothing for a reply not signed under the pinned key for
/// this request, and needs a key to check one. Those replies are still sealed
/// here, as received and failed or as unchecked: the interop profile (v2 §1,
/// §6.3, P-21) says a reply that does not verify is never an absence, which
/// it would become if nothing were recorded
/// (action-state-group/capsule-evidence#1160).
#[allow(clippy::too_many_arguments)] // each is one fact of the reply as it was read
pub fn record_response(
    capsules: &CapsuleState,
    request_record_id: &str,
    request_digest: &str,
    reply: &[u8],
    verification: &Value,
    now: &str,
    this_node: Option<&str>,
    pinned: Option<&Pinned>,
) -> Result<(Sealed, Value), AskError> {
    serde_json::from_slice::<Value>(reply)
        .map_err(|e| AskError::Invalid(format!("the reply is not JSON: {e}")))?;
    // A signed refusal is checked once, here, from what this node holds as
    // the reply arrives, so a restart seals the same result.
    let statement = (verification["state"] == "refusal")
        .then(|| {
            // Unreadable here, the check is made at the seal, which refuses:
            // the reply is still made durable below.
            AskBook::open(capsules, now)
                .ok()?
                .header(request_record_id)
                .and_then(|h| h.get("statement"))
                .cloned()
        })
        .flatten();
    let verification = match &statement {
        Some(statement) => with_policy_check(capsules, statement, reply, verification, this_node),
        None => verification.clone(),
    };
    // The reply is made durable together with the request it answers, in one
    // line of a held file, before anything else: a crash after this line is
    // finished by [`resume_asks`], which seals the response from it.
    crate::record_push_receive::append(
        capsules.ledger_dir(),
        REPLY_INTENTS_FILENAME,
        &json!({
            "request_record_id": request_record_id,
            "request_digest": request_digest,
            "response_digest": hex::encode(Sha256::digest(reply)),
            "reply": String::from_utf8_lossy(reply),
            "verification": verification,
            "responder_keys": pinned.map(|k| [&k.signer, &k.checkpoint]),
            "this_node": this_node,
            "received_at": now,
        }),
    )
    .map_err(|e| SealError(format!("the reply could not be made durable: {e}")))?;
    seal_response(
        capsules,
        request_record_id,
        request_digest,
        reply,
        &verification,
        now,
        this_node,
        pinned,
    )
}

/// `verification`, with a signed refusal's check against the commitment the
/// request `statement` recorded added as `policy_check`. One already there
/// is kept, as `peer_commitments::reread_kept` reads it.
fn with_policy_check(
    capsules: &CapsuleState,
    statement: &Value,
    reply: &[u8],
    verification: &Value,
    this_node: Option<&str>,
) -> Value {
    let mut verification = verification.clone();
    if verification["state"] != "refusal" {
        return verification;
    }
    if verification.get("policy_check").is_some() {
        crate::peer_commitments::reread_kept(&mut verification, statement.get("commitment"));
        return verification;
    }
    let request = &statement["request"];
    verification["policy_check"] = crate::peer_commitments::policy_check(
        statement.get("commitment"),
        request,
        verification["reason"].as_str().unwrap_or_default(),
        crate::peer_commitments::evidence::gather(capsules, statement, reply, this_node),
        crate::peer_commitments::evidence::known_definitions(capsules.ledger_dir(), request),
        &hex::encode(Sha256::digest(reply)),
    );
    verification
}

/// [`record_response`] without the intent line: keep the reply's bytes and
/// seal the response. [`resume_asks`] finishes an intent through it.
#[allow(clippy::too_many_arguments)] // the facts an intent line holds
fn seal_response(
    capsules: &CapsuleState,
    request_record_id: &str,
    request_digest: &str,
    reply: &[u8],
    verification: &Value,
    now: &str,
    this_node: Option<&str>,
    pinned: Option<&Pinned>,
) -> Result<(Sealed, Value), AskError> {
    let answer: Value = serde_json::from_slice(reply)
        .map_err(|e| AskError::Invalid(format!("the reply is not JSON: {e}")))?;
    let mut book = AskBook::open(capsules, now)?;
    let Some(statement) = book
        .header(request_record_id)
        .filter(|h| h.get("record_type") == Some(&json!(record_types::REQUEST)))
        .and_then(|h| h.get("statement"))
        .cloned()
    else {
        return Err(AskError::NotFound(format!(
            "{request_record_id} is not a request this book recorded"
        )));
    };
    if book.outcome_recorded(request_record_id) {
        return Err(AskError::Invalid(format!(
            "an outcome is already recorded for request {request_digest}"
        )));
    }
    // A check already made is kept. One not made yet uses the id the request
    // was sent as, which an intent from an earlier version does not hold.
    let verification = with_policy_check(capsules, &statement, reply, verification, this_node);
    book.found = (outcome(&answer, &verification), verification.clone());
    // Only a reply this node itself checked under a key is the crate's to
    // record: not one read after that key was gone.
    let checked = matches!(
        verification["state"].as_str(),
        Some("artifact" | "refusal" | "not_evidence")
    );
    // The /3 book checks a /3 refusal by /3's rules only; one that verifies
    // by earlier rules is sealed below, as this node checked it.
    let earlier_rules = verification["why"] == crate::evidence_answer::EARLIER_RULES;
    if let Some(pinned) = pinned.filter(|_| checked && !earlier_rules) {
        let keys = ResponderKeys {
            signer: pinned.signer.clone(),
            checkpoint: pinned.checkpoint.clone(),
            ..Default::default()
        };
        let recorded = if is_v3(&statement["request"]) {
            v3::response(&mut book, request_record_id, reply, &keys)
        } else {
            evidencebook::ask::record_response(
                &mut book,
                request_record_id,
                reply,
                Binding::Json,
                &keys,
            )
        };
        match recorded {
            Ok(sealed) => return Ok((sealed, verification)),
            // A reply the crate will not record: sealed below.
            Err(AskError::Invalid(why)) => {
                tracing::info!(%why, request_record = request_record_id, "a reply is recorded as this node checked it");
            }
            Err(error) => return Err(error),
        }
    }
    let entry = Entry {
        record_type: record_types::RESPONSE.into(),
        epistemic_type: EpistemicType::ObservedEvent,
        links: vec![Link {
            link_type: LinkType::Cites,
            target: request_record_id.to_string(),
        }],
        statement: json!({
            "outcome": book.found.0,
            "request_digest": request_digest,
        }),
    };
    let OutcomeSeal::Sealed(sealed) = book.seal_outcome(request_record_id, &entry, Some(reply))?
    else {
        return Err(AskError::Invalid(format!(
            "an outcome is already recorded for request {request_digest}"
        )));
    };
    Ok((sealed, verification))
}

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Keep `reply` as `REPLIES_DIR/<digest>`, durably, before its digest is
/// sealed. Written to a temporary file of this call's own, then published
/// with a hard link, which never replaces a file already there, so replies
/// with identical bytes settled at once never expose a partial file (as
/// `agreement::Store::put`). The file is never removed: if the seal then
/// fails it is unreferenced, and another record may rely on the same bytes.
fn keep_reply(ledger_dir: &Path, digest: &str, reply: &[u8]) -> std::io::Result<()> {
    let dir = ledger_dir.join(REPLIES_DIR);
    std::fs::create_dir_all(&dir)?;
    let path = dir.join(digest);
    // Already kept (by another record, or a call still syncing): only the
    // directory sync below is left, so the link is durable either way.
    if !path.exists() {
        let tmp = dir.join(format!(
            ".{digest}.{}.{}.tmp",
            std::process::id(),
            TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let published = (|| {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp)?;
            file.write_all(reply)?;
            file.sync_all()?;
            match std::fs::hard_link(&tmp, &path) {
                Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => Err(e),
                _ => Ok(()),
            }
        })();
        let _ = std::fs::remove_file(&tmp);
        published?;
    }
    // The link itself is durable before the record that relies on it.
    sync_dir(&dir)
}

/// Flush a directory's entries to disk. Unix only: Windows cannot open a
/// directory through `File::open` (std passes no `FILE_FLAG_BACKUP_SEMANTICS`),
/// and NTFS journals directory metadata itself, so there is nothing to flush.
#[cfg(unix)]
pub(crate) fn sync_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::File::open(dir)?.sync_all()
}

#[cfg(not(unix))]
pub(crate) fn sync_dir(_dir: &Path) -> std::io::Result<()> {
    Ok(())
}

/// The reply recorded by the `evidence_response` record
/// `response_record_id` of this node's ledger, as its exact bytes, checked
/// against the `response_digest` the record sealed: what the owner's own
/// composition carries. Refused, naming the record, when it is no response
/// record here (`NotFound`), when it was sealed before replies were kept
/// and so has no digest (`Invalid`), or when the kept bytes are missing or
/// are not the ones sealed (`Corrupt`). For a caller holding only the
/// record id; the payer's composition (#196), which already holds the
/// record's header, calls [`kept_reply_of`].
#[cfg_attr(not(test), allow(dead_code))]
pub fn kept_reply(ledger_dir: &Path, response_record_id: &str) -> Result<Vec<u8>, AskError> {
    let header = crate::evidence_panes::read_capsule_records(ledger_dir)
        .into_iter()
        .filter(|record| {
            record.get("capsule_id").and_then(Value::as_str) == Some(response_record_id)
        })
        .find_map(|record| entry_block(&record).cloned())
        .filter(|h| h.get("record_type") == Some(&json!(record_types::RESPONSE)))
        .ok_or_else(|| {
            AskError::NotFound(format!(
                "{response_record_id} is not a response this book recorded"
            ))
        })?;
    kept_reply_of(ledger_dir, response_record_id, &header)
}

/// [`kept_reply`], for a response record whose entry `header` the caller
/// already read from the ledger (as [`entries`] gives it), so the ledger is
/// not read again.
pub(crate) fn kept_reply_of(
    ledger_dir: &Path,
    response_record_id: &str,
    header: &Map<String, Value>,
) -> Result<Vec<u8>, AskError> {
    if header.get("record_type") != Some(&json!(record_types::RESPONSE)) {
        return Err(AskError::NotFound(format!(
            "{response_record_id} is not a response this book recorded"
        )));
    }
    let Some(digest) = header
        .get("statement")
        .and_then(|s| s.get("response_digest"))
        .and_then(Value::as_str)
        .filter(|d| evidence_request::registry::is_digest(d))
    else {
        return Err(AskError::Invalid(format!(
            "response {response_record_id} was recorded before replies were kept: it seals no response_digest"
        )));
    };
    let bytes = std::fs::read(ledger_dir.join(REPLIES_DIR).join(digest)).map_err(|e| {
        AskError::Corrupt(format!(
            "the reply recorded by response {response_record_id} is not kept: {e}"
        ))
    })?;
    if hex::encode(Sha256::digest(&bytes)) != digest {
        return Err(AskError::Corrupt(format!(
            "the bytes kept for response {response_record_id} are not the reply it sealed"
        )));
    }
    Ok(bytes)
}

/// Seal `recorded_absence` for the request recorded as `request_record_id`,
/// its window having closed at `window_closes`: evidencebook's
/// `record_absence`, which refuses while the request is pending and once an
/// outcome is recorded.
pub fn record_absence(
    capsules: &CapsuleState,
    request_record_id: &str,
    window_closes: &str,
    now: &str,
) -> Result<Sealed, AskError> {
    let mut book = AskBook::open(capsules, now)?;
    absence(&mut book, request_record_id, window_closes)
}

/// `recorded_absence` through the store that sealed the request.
fn absence(
    book: &mut AskBook<'_>,
    request_record_id: &str,
    window_closes: &str,
) -> Result<Sealed, AskError> {
    let v3_ask = book
        .header(request_record_id)
        .and_then(|h| h.get("statement"))
        .is_some_and(|s| is_v3(&s["request"]));
    if v3_ask {
        v3::absence(book, request_record_id, window_closes)
    } else {
        evidencebook::ask::record_absence(book, request_record_id, window_closes, "")
    }
}

/// Whether `request` names `evidence-interop/3`, which only the newer store's
/// book of asks seals and checks.
fn is_v3(request: &Value) -> bool {
    request["profile"] == crate::evidence_artifact::v3::PROFILE_V3
}

/// At start, for every recorded request with no outcome: seal its
/// `recorded_absence` when its window has closed by `now`, and return the
/// rest, whose window is still open, for the caller to close
/// (`mesh_evidence_bridge::absence_when_window_closes`). The stream each
/// was sent on ended with the process that sent it, so no reply can arrive
/// for any of them. A request whose reply was read before the stop (it has a
/// line in [`REPLY_INTENTS_FILENAME`]) gets its response sealed from that
/// line first, never an absence. Returns how many were sealed, responses
/// and absences; one that cannot be is logged and left pending.
pub fn resume_asks(capsules: &CapsuleState, now: &str) -> (usize, Vec<Asked>) {
    let mut book = match AskBook::open(capsules, now) {
        Ok(book) => book,
        Err(error) => {
            tracing::warn!(%error, "no ask is closed this start");
            return (0, Vec::new());
        }
    };
    let Some(now_t) = chrono::DateTime::parse_from_rfc3339(now).ok() else {
        return (0, Vec::new());
    };
    let (overdue, open): (Vec<Asked>, Vec<Asked>) = book
        .records
        .iter()
        .filter(|(_, h)| h.get("record_type") == Some(&json!(record_types::REQUEST)))
        .filter(|(id, _)| !book.outcome_recorded(id))
        .filter_map(|(id, h)| {
            let committed_at = h.get("committed_at")?.as_str()?;
            let deadline = h
                .get("statement")
                .and_then(|s| s.pointer("/request/deadline"))
                .and_then(Value::as_str);
            Some(Asked {
                record_id: id.clone(),
                window_closes: window_closes(deadline, committed_at)?,
                this_node: None,
            })
        })
        .partition(|asked| {
            chrono::DateTime::parse_from_rfc3339(&asked.window_closes)
                .is_ok_and(|closes| closes <= now_t)
        });
    let mut sealed = 0;
    let (recovered, overdue, open) = finish_intents(capsules, &mut book, now, overdue, open);
    sealed += recovered;
    for asked in overdue {
        match absence(&mut book, &asked.record_id, &asked.window_closes) {
            Ok(_) => sealed += 1,
            Err(error) => {
                tracing::warn!(%error, request_record = %asked.record_id, "an overdue absence could not be sealed");
            }
        }
    }
    (sealed, open)
}

/// Seal the response of every pending request that has a reply intent, from
/// the intent's own bytes, and drop those requests from `overdue` and `open`
/// whether or not the seal succeeds: a request with a durable reply is never
/// given an absence, and one whose seal failed is retried at the next start.
/// An intent line whose reply does not match its digest is a damaged line
/// and counts as one that does not parse. When the intents cannot be read at
/// all, every request is held back (no absence, no scheduling): a reply may
/// be in the file. Returns how many were sealed.
fn finish_intents<'a>(
    capsules: &'a CapsuleState,
    book: &mut AskBook<'a>,
    now: &str,
    overdue: Vec<Asked>,
    open: Vec<Asked>,
) -> (usize, Vec<Asked>, Vec<Asked>) {
    let intents = match crate::record_push_receive::json_lines(
        capsules.ledger_dir(),
        REPLY_INTENTS_FILENAME,
    ) {
        Ok(intents) => intents,
        Err(error) => {
            tracing::warn!(%error, "the reply intents could not be read: no absence is sealed this start");
            return (0, Vec::new(), Vec::new());
        }
    };
    let mut recovered = 0;
    let mut done = std::collections::HashSet::new();
    for intent in &intents {
        let field = |k: &str| intent.get(k).and_then(Value::as_str);
        let (Some(request), Some(request_digest), Some(digest), Some(reply)) = (
            field("request_record_id"),
            field("request_digest"),
            field("response_digest"),
            field("reply"),
        ) else {
            continue;
        };
        let pending = overdue.iter().chain(&open).any(|a| a.record_id == request);
        if !pending || done.contains(request) {
            continue;
        }
        if hex::encode(Sha256::digest(reply.as_bytes())) != digest {
            tracing::warn!(
                request_record = request,
                "a reply intent does not match its digest: skipped"
            );
            continue;
        }
        let verification = intent.get("verification").cloned().unwrap_or(Value::Null);
        // An intent kept by an earlier version holds no keys.
        let pinned = intent
            .get("responder_keys")
            .and_then(|k| Some((k.get(0)?.as_str()?, k.get(1)?.as_str()?)))
            .map(|(signer, checkpoint)| Pinned {
                signer: signer.to_string(),
                checkpoint: checkpoint.to_string(),
            });
        // A durable reply is never given an absence, sealed or not.
        done.insert(request.to_string());
        match seal_response(
            capsules,
            request,
            request_digest,
            reply.as_bytes(),
            &verification,
            now,
            field("this_node"),
            pinned.as_ref(),
        ) {
            Ok(_) => recovered += 1,
            Err(error) => {
                tracing::warn!(%error, request_record = request, "a kept reply could not be recorded; retried at the next start");
            }
        }
    }
    *book = match AskBook::open(capsules, now) {
        Ok(book) => book,
        Err(error) => {
            tracing::warn!(%error, "no absence is sealed this start");
            return (recovered, Vec::new(), Vec::new());
        }
    };
    let keep = |list: Vec<Asked>| -> Vec<Asked> {
        list.into_iter()
            .filter(|a| !done.contains(&a.record_id))
            .collect()
    };
    (recovered, keep(overdue), keep(open))
}

#[cfg(test)]
mod tests;
