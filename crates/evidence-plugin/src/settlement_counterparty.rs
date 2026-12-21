//! The counterparty cross-check of the Lightning denominator
//! (Mesh-LLM/capsules-plugin#83): Lightning has no public ledger, so the
//! count of settlements a node discloses is checked against the other side's
//! book instead.
//!
//! **The other side's half.** `GET settlement-bundle?peer=<id>` gives this
//! node's own terminal settlement records (`payment.lifecycle.v1`, either
//! side) for exchanges with that one peer, as an Evidence Bundle proven
//! against one signed checkpoint, built by the same producer-selected builder
//! as the receipt bundles ([`crate::deal_receipt::selected_bundle`]). Only
//! terminal settlements are carried: no invoice, terms, accounting or
//! exchange record, and nothing about payments with anyone else. A
//! settlement belongs to the peer its exchange's record names
//! ([`settlements_with`]). The route is the owner's; the owner hands the file
//! to the counterparty, and it is never served to peers.
//!
//! **The check.** `settlement_check` given that bundle as
//! `counterparty_bundle` verifies it strictly (every record and the
//! checkpoint signed by one key, accepted for a peer through
//! [`crate::peer_keys::accepted_via`] and not this node's own; every record
//! proven under the checkpoint), takes this node's own settlements for
//! exchanges with those peers, and pairs payment hashes across the two books
//! with loop#183's rule (`steps/06-settle`, `crosscheck`): a hash pairs when
//! all its payer observations are in one book with one `amount_msat`, all its
//! provider observations are in the other with one
//! `credited_msat + fee_msat`, and the two amounts are equal. Every other hash
//! is unpaired, with its reason.
//!
//! Both books holding a hash and contradicting each other is `FAIL`. A hash
//! in one book only, a settlement with no hash, or one of this node's that
//! names no peer leaves the result `INCONCLUSIVE`. `public_ledger_count`
//! stays `NOT_CHECKED`; this result never stands in for it.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

use mesh_llm_plugin::{http, DeclarativePluginBuilder, PluginError};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{json, Map, Value};

use crate::checkpoint_cadence::CheckpointHandle;
use crate::deal_receipt::{selected_bundle, Error, Selection};
use crate::evidence_log::{self, LedgerIndex};
use crate::settlement_adapter::{Kind, Observation, Side, Status};

/// The method a `counterparty_count` result names.
pub const METHOD: &str = "payment_hash pairs across the two books by role and amount (loop#183)";

/// This node's terminal settlement records for exchanges with `peers`, in
/// log order.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Attributed {
    pub ids: Vec<String>,
    /// Terminal settlements whose exchange names no counterparty this node
    /// can read, or two, so they belong to no peer: never carried, and they
    /// keep a cross-check from passing.
    pub unattributed: u64,
}

/// A settlement names its exchange by the host's `exchange_id`; the
/// exchange's own record, correlated under the same id, names the peer
/// (`Leaf::counterparty`). A settlement for another peer's exchange is
/// neither carried nor counted, so a bundle never shows a counterparty this
/// node's payments with anyone else.
pub fn settlements_with(index: &LedgerIndex, peers: &[String]) -> std::io::Result<Attributed> {
    let view = index.view()?;
    let mut out = Attributed::default();
    for (i, leaf) in index.leaves.iter().enumerate() {
        if leaf.padding {
            continue;
        }
        let Some(record) = view.record_at(i as u64) else {
            continue;
        };
        let Ok(capsule) = crate::producer::jcs::decode_record(&record.body) else {
            continue;
        };
        let Some(observation) = Observation::from_lifecycle_record(&capsule)
            .filter(|o| o.kind == Kind::Settlement && o.terminal)
        else {
            continue;
        };
        // The index correlates nonces too, so each candidate's own
        // `exchange_id` is read back; an exchange naming two peers belongs to
        // neither.
        let mut named: BTreeSet<String> = BTreeSet::new();
        for &j in index.correlated(&observation.exchange_id) {
            let Some(peer) = index
                .leaves
                .get(usize::try_from(j).unwrap_or(usize::MAX))
                .and_then(|l| l.counterparty.clone())
            else {
                continue;
            };
            let binds = view
                .record_at(j)
                .and_then(|r| crate::producer::jcs::decode_record(&r.body).ok())
                .is_some_and(|exchange| {
                    crate::evidence_panes::record_exchange_id(&exchange)
                        == Some(observation.exchange_id.as_str())
                });
            if binds {
                named.insert(peer);
            }
        }
        match named.iter().next() {
            Some(peer) if named.len() == 1 => {
                if peers.iter().any(|want| want == peer) {
                    out.ids.push(record.digest);
                }
            }
            _ => out.unattributed += 1,
        }
    }
    Ok(out)
}

/// Why no bundle is given.
#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    NoSettlement,
    NotCheckpointed,
}

impl Refusal {
    fn why(&self) -> &'static str {
        match self {
            Refusal::NoSettlement => {
                "this node holds no terminal settlement record for an exchange with that peer"
            }
            Refusal::NotCheckpointed => "no signed checkpoint covers the records yet",
        }
    }
}

#[derive(Debug)]
pub enum Failure {
    Refused(Refusal),
    Failed(String),
}

impl From<Error> for Failure {
    fn from(e: Error) -> Self {
        match e {
            Error::Refused(_) => Failure::Refused(Refusal::NotCheckpointed),
            Error::Failed(why) => Failure::Failed(why),
        }
    }
}

fn unreadable(e: std::io::Error) -> Failure {
    Failure::Failed(format!("the ledger is not readable: {e}"))
}

/// The terminal settlements for exchanges with `peer`, chosen once so the
/// checkpoint cut for them and the bundle built over them are the same set.
pub fn select(ledger_dir: &Path, node_key_id: &str, peer: &str) -> Result<Attributed, Failure> {
    evidence_log::with_index(ledger_dir, node_key_id, |index| {
        settlements_with(index, &[peer.to_string()]).map_err(unreadable)
    })
    .map_err(unreadable)?
}

/// `ids` as a producer-selected bundle, proven against the earliest
/// checkpoint that reaches them all.
pub fn bundle(ledger_dir: &Path, node_key_id: &str, ids: &[String]) -> Result<Value, Failure> {
    let Some(root) = ids.last().cloned() else {
        return Err(Failure::Refused(Refusal::NoSettlement));
    };
    evidence_log::with_index(ledger_dir, node_key_id, |index| {
        Ok(selected_bundle(
            index,
            node_key_id,
            Selection {
                root: &root,
                ids,
                disclosures: BTreeMap::new(),
                extensions: Map::new(),
            },
        )?)
    })
    .map_err(unreadable)?
}

pub fn answer(ledger_dir: &Path, node_key_id: &str, ids: &[String]) -> Result<Value, String> {
    match bundle(ledger_dir, node_key_id, ids) {
        Ok(bundle) => Ok(json!({"state": "bundle", "bundle": bundle})),
        Err(Failure::Refused(r)) => Ok(json!({"state": "refused", "why": r.why()})),
        Err(Failure::Failed(why)) => Err(why),
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SettlementBundleArgs {
    /// The counterparty's peer id: only settlements for exchanges with it
    /// are carried.
    pub peer: Value,
}

pub fn with_route(
    builder: DeclarativePluginBuilder,
    capsules: Arc<crate::capsule_evidence::CapsuleState>,
    checkpoints: Option<CheckpointHandle>,
) -> DeclarativePluginBuilder {
    builder.http_item(
        http::get("/settlement-bundle")
            .binding_id("evidence_settlement_bundle")
            .description(
                "This node's own terminal Lightning settlement records for exchanges with one \
                 peer, proven against a signed checkpoint, for that peer's settlement_check to \
                 cross-check its count against. Owner-only; the owner hands it over. Cuts a \
                 signed checkpoint when none covers the records yet.",
            )
            .input::<SettlementBundleArgs>()
            .handle(move |args, _context| {
                let capsules = capsules.clone();
                let checkpoints = checkpoints.clone();
                Box::pin(async move {
                    let Some(peer) = args
                        .peer
                        .as_str()
                        .filter(|s| !s.is_empty() && s.len() <= 256)
                        .map(str::to_string)
                    else {
                        return Err(PluginError::invalid_params(
                            "peer must be a non-empty string",
                        ));
                    };
                    let ledger_dir = capsules.ledger_dir().to_path_buf();
                    let node_key_id = crate::commitment::key_id(capsules.signing_key());
                    let selected = {
                        let (dir, key) = (ledger_dir.clone(), node_key_id.clone());
                        tokio::task::spawn_blocking(move || select(&dir, &key, &peer))
                            .await
                            .map_err(|e| {
                                PluginError::internal(format!(
                                    "settlement bundle task did not complete: {e}"
                                ))
                            })?
                    };
                    let ids = match selected {
                        Ok(a) => a.ids,
                        Err(Failure::Refused(r)) => {
                            return Ok(json!({"state": "refused", "why": r.why()}))
                        }
                        Err(Failure::Failed(why)) => return Err(PluginError::internal(why)),
                    };
                    if let (Some(handle), Some(last)) = (checkpoints.as_ref(), ids.last()) {
                        let _ = handle.coverage_for(last).await;
                    }
                    tokio::task::spawn_blocking(move || answer(&ledger_dir, &node_key_id, &ids))
                        .await
                        .map_err(|error| {
                            PluginError::internal(format!(
                                "settlement bundle task did not complete: {error}"
                            ))
                        })?
                        .map_err(PluginError::internal)
                })
            }),
    )
}

/// The counterparty's settlement observations, once its bundle verified, and
/// the peers its key is accepted for.
pub struct Verified {
    pub key_id: String,
    pub peers: Vec<String>,
    pub observations: Vec<Observation>,
}

/// Verify a counterparty's `settlement-bundle`. `accept` returns the peers a
/// key is accepted for (`None`: not accepted, or this node's own). `ml_dsa`
/// are the ML-DSA public keys the registry names
/// ([`crate::peer_keys::ml_dsa_keys_in`]): an ML-DSA record verifies under
/// the one its `kid` names.
pub fn verify(
    bundle: &Value,
    ml_dsa: &[Vec<u8>],
    accept: impl Fn(&str) -> Option<Vec<String>>,
) -> Result<Verified, String> {
    use agent_action_capsule::bundle::{verify_bundle_strict_with_keys, StrictOptions};
    let candidates: Vec<_> = ml_dsa
        .iter()
        .filter_map(|k| crate::peer_keys::aac_ml_dsa_key(k))
        .collect();
    let result = verify_bundle_strict_with_keys(
        bundle,
        &StrictOptions {
            require_signature: true,
            witness_directory: None,
            ..Default::default()
        },
        &candidates,
    );
    if !result.ok() {
        return Err(format!("the bundle is {}", result.verdict()));
    }
    // Producer-selected, so interval coverage is withheld; each record must
    // still be signed and proven under the signed checkpoint.
    for claim in ["signatures", "checkpoint", "per_record_membership"] {
        let status = result.claim(claim).map(|c| c.status.as_str());
        if status != Some("pass") {
            return Err(format!(
                "the bundle's {claim} claim is {status:?}, not pass"
            ));
        }
    }
    let key_id = result
        .signed_checkpoint
        .as_ref()
        .map(|c| c.key_id.clone())
        .ok_or("the bundle's checkpoint is not authenticated")?;
    let records = bundle
        .get("records")
        .and_then(Value::as_array)
        .ok_or("the bundle carries no records")?;
    let peers = accept(&key_id).ok_or("the bundle's key is not accepted for any peer")?;
    // AAC holds each record's `key_id` to the checkpoint's. Checkpoints are
    // Ed25519, so a record signed with the node's ML-DSA key differs: it
    // passes only when its key is accepted for a peer the checkpoint key is
    // accepted for (the registry lists both keys under one peer).
    if result.signer_matches_checkpoint != Some(true) {
        let ml_dsa_ids: Vec<String> = ml_dsa
            .iter()
            .flat_map(|k| crate::peer_keys::entry_key_ids(&hex::encode(k)))
            .collect();
        let bound = |record: &Value| {
            let Some(record_key) = record.get("key_id").and_then(Value::as_str) else {
                return false;
            };
            record_key == key_id
                || (ml_dsa_ids.iter().any(|id| id == record_key)
                    && accept(record_key)
                        .is_some_and(|theirs| theirs.iter().any(|p| peers.contains(p))))
        };
        if !records.iter().all(bound) {
            return Err("a record is signed by a key not bound to the checkpoint's peer".into());
        }
    }
    let observations = records
        .iter()
        .filter_map(Observation::from_lifecycle_record)
        .filter(|o| o.kind == Kind::Settlement && o.terminal)
        .collect();
    Ok(Verified {
        key_id,
        peers,
        observations,
    })
}

/// Both books, ready to pair: the counterparty's verified one, and this
/// node's terminal settlements for exchanges with that counterparty.
pub struct Books {
    pub counterparty: Verified,
    pub own: Vec<Observation>,
    /// This node's terminal settlements it cannot attribute to any peer.
    pub own_unattributed: u64,
}

/// Verify `bundle` as the counterparty's, its key accepted the way every
/// peer key is ([`crate::peer_keys::accepted_via`]: never this node's own),
/// and gather this node's settlements for exchanges with the peers that key
/// is accepted for.
pub fn books(
    capsules: &crate::capsule_evidence::CapsuleState,
    configured: Option<&str>,
    announced: &BTreeMap<String, String>,
    bundle: &Value,
) -> Result<Books, String> {
    let own_key = hex::encode(capsules.signing_key().verifying_key().to_bytes());
    let registry = crate::peer_keys::merged(configured, announced);
    // This node's own ML-DSA key is never a counterparty's, as its own
    // Ed25519 key is not (`accepted_via`).
    let own_ml_dsa = crate::record_push_receive::own_ml_dsa_key_ids(capsules.ledger_dir());
    let ml_dsa: Vec<Vec<u8>> = crate::peer_keys::ml_dsa_keys_in(registry.as_deref())
        .into_iter()
        .filter(|k| {
            crate::peer_keys::entry_key_ids(&hex::encode(k))
                .iter()
                .all(|id| !own_ml_dsa.contains(id))
        })
        .collect();
    let counterparty = verify(bundle, &ml_dsa, |key| {
        if own_ml_dsa.iter().any(|own| own == key) {
            return None;
        }
        crate::peer_keys::accepted_via(configured, announced, key, &own_key, None, None)
            .map(|accepted| accepted.peers)
    })?;
    let node_key_id = crate::commitment::key_id(capsules.signing_key());
    let attributed = evidence_log::with_index(capsules.ledger_dir(), &node_key_id, |index| {
        settlements_with(index, &counterparty.peers)
    })
    .and_then(|r| r)
    .map_err(|e| format!("the ledger is not readable: {e}"))?;
    let mut own = Vec::new();
    for id in &attributed.ids {
        let entry = capsules
            .lookup(id)
            .map_err(|e| format!("the ledger could not be read: {e}"))?;
        if let Some(o) = entry.and_then(|e| Observation::from_lifecycle_record(&e.capsule)) {
            own.push(o);
        }
    }
    Ok(Books {
        counterparty,
        own,
        own_unattributed: attributed.unattributed,
    })
}

/// Which book an observation is from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Book {
    Own,
    Counterparty,
}

impl Book {
    fn wire(self) -> &'static str {
        match self {
            Book::Own => "this node",
            Book::Counterparty => "the counterparty",
        }
    }
}

/// One payment hash's verdict across the two books: paired, unpaired with
/// a reason, and whether the books contradict each other.
fn pair(seen: &[(Book, &Observation)]) -> Option<(String, bool)> {
    let books: BTreeSet<Book> = seen.iter().map(|(b, _)| *b).collect();
    if books.len() < 2 {
        let only = books.iter().next().map_or("", |b| b.wire());
        return Some((format!("recorded by {only} only"), false));
    }
    let mut payers: BTreeSet<(Book, u64)> = BTreeSet::new();
    let mut payees: BTreeSet<(Book, u64)> = BTreeSet::new();
    let mut payer_books: BTreeSet<Book> = BTreeSet::new();
    let mut payee_books: BTreeSet<Book> = BTreeSet::new();
    let mut incomplete = false;
    for (book, o) in seen {
        // Roles come from every observation; amounts only from complete ones.
        match o.side {
            Side::Payer => payer_books.insert(*book),
            Side::Provider => payee_books.insert(*book),
        };
        match o.side {
            Side::Payer => {
                payers.insert((*book, o.amount_msat));
            }
            Side::Provider => match o
                .credited_msat
                .zip(o.fee_msat)
                .and_then(|(c, f)| c.checked_add(f))
            {
                Some(sum) => {
                    payees.insert((*book, sum));
                }
                None => incomplete = true,
            },
        }
    }
    let payer_amounts: BTreeSet<u64> = payers.iter().map(|(_, a)| *a).collect();
    let payee_amounts: BTreeSet<u64> = payees.iter().map(|(_, a)| *a).collect();
    // A contradiction among the complete observations stands whatever an
    // incomplete one would have said.
    if payer_books.len() > 1
        || payee_books.len() > 1
        || (!payer_books.is_empty() && payer_books == payee_books)
    {
        return Some((
            "both books observed the same role: one book of each role is needed".into(),
            true,
        ));
    }
    if !payers.is_empty()
        && !payees.is_empty()
        && (payer_amounts.len() > 1 || payee_amounts.len() > 1 || payer_amounts != payee_amounts)
    {
        return Some((
            format!(
                "conflicting amounts: payer {payer_amounts:?}, provider credited plus fee {payee_amounts:?}"
            ),
            true,
        ));
    }
    if incomplete {
        return Some((
            "a provider observation has no wallet-reported credited_msat and fee_msat".into(),
            false,
        ));
    }
    None
}

/// Pair payment hashes across the two books (loop#183's rule). A settlement
/// with no payment hash cannot be paired, and a settlement of this node's
/// that names no peer cannot be scoped: either keeps the result from `PASS`.
pub fn cross_check(books: &Books) -> Value {
    let mut by_hash: BTreeMap<&str, Vec<(Book, &Observation)>> = BTreeMap::new();
    let mut hashless: BTreeMap<Book, u64> =
        BTreeMap::from([(Book::Own, 0), (Book::Counterparty, 0)]);
    let tagged = books
        .own
        .iter()
        .map(|o| (Book::Own, o))
        .chain(
            books
                .counterparty
                .observations
                .iter()
                .map(|o| (Book::Counterparty, o)),
        )
        .filter(|(_, o)| o.kind == Kind::Settlement && o.terminal);
    for (book, o) in tagged {
        match o.payment_hash.as_deref() {
            Some(h) => by_hash.entry(h).or_default().push((book, o)),
            None => *hashless.entry(book).or_default() += 1,
        }
    }
    let mut paired = 0u64;
    let mut unpaired = Vec::new();
    let mut conflicting = false;
    for (hash, seen) in &by_hash {
        match pair(seen) {
            None => paired += 1,
            Some((reason, conflict)) => {
                conflicting |= conflict;
                unpaired.push(json!({"payment_hash": hash, "reason": reason}));
            }
        }
    }
    let uncheckable = hashless.values().sum::<u64>() + books.own_unattributed;
    let status = if conflicting {
        Status::Fail
    } else if unpaired.is_empty() && uncheckable == 0 && paired > 0 {
        Status::Pass
    } else {
        Status::Inconclusive
    };
    json!({
        "status": status.wire(),
        "method": METHOD,
        "counterparty_key": books.counterparty.key_id,
        "counterparty_peers": books.counterparty.peers,
        "paired": paired,
        "unpaired": unpaired,
        "settlements_without_payment_hash": {
            "this_node": hashless[&Book::Own],
            "counterparty": hashless[&Book::Counterparty],
        },
        "settlements_unattributed": books.own_unattributed,
    })
}

/// The result when no counterparty bundle was given (`NOT_PRESENT`), or it
/// did not verify (`NOT_CHECKED`: the input is there, the pairing not run).
pub fn not_run(status: Status, reason: &str) -> Value {
    json!({"status": status.wire(), "reason": reason})
}

#[cfg(test)]
mod tests;

/// A counterparty's records signed with ML-DSA under its Ed25519 checkpoint
/// (Mesh-LLM/capsules-plugin#465): the plugin checks that pairing itself.
#[cfg(test)]
mod ml_dsa_tests {
    use super::*;
    use crate::capsule_evidence::CapsuleState;
    use capsule_evidence_lib::mldsa::MlDsaSigningKey;

    /// Node `b`'s bundle of its exchange record with `a`, the record then
    /// enveloped again under `key` (its `capsule_id`, so its membership,
    /// unchanged), and `b`'s Ed25519 key.
    fn bundle_under(key: &MlDsaSigningKey) -> (tempfile::TempDir, Value, String) {
        let dir = tempfile::tempdir().unwrap();
        let b = CapsuleState::open(dir.path(), "b").unwrap();
        let id = b
            .emit_for_exchange(&crate::capsule_evidence::tests::sample_exchange("a"))
            .unwrap()
            .capsule_id;
        crate::deal_receipt::tests::cut(&b);
        let ed = crate::commitment::key_id(b.signing_key());
        let mut body = bundle(b.ledger_dir(), &ed, &[id]).unwrap();
        for record in body["records"].as_array_mut().unwrap() {
            let fields = record.as_object_mut().unwrap();
            fields.remove("signature");
            fields.remove("key_id");
            capsule_evidence_lib::capsule::attach_producer_envelope(record, key).unwrap();
        }
        (dir, body, ed)
    }

    fn key() -> MlDsaSigningKey {
        MlDsaSigningKey::from_seed(agent_action_capsule::cosekey::ALG_MLDSA65, &[6u8; 32]).unwrap()
    }

    /// `verify` the way [`books`] calls it, for the operator's `configured`.
    fn verified(body: &Value, configured: &str) -> Result<Verified, String> {
        let registry = crate::peer_keys::merged(Some(configured), &BTreeMap::new());
        let ml_dsa = crate::peer_keys::ml_dsa_keys_in(registry.as_deref());
        verify(body, &ml_dsa, |k| {
            crate::peer_keys::accepted_via(Some(configured), &BTreeMap::new(), k, "00", None, None)
                .map(|a| a.peers)
        })
    }

    #[test]
    fn records_under_the_checkpoint_peers_ml_dsa_key_verify() {
        let key = key();
        let (_dir, body, ed) = bundle_under(&key);
        let configured = json!({"b": [ed, hex::encode(key.public_key())]}).to_string();
        let verified = verified(&body, &configured).unwrap();
        assert_eq!(verified.peers, ["b"]);
        assert_eq!(verified.key_id, ed);
    }

    /// One host-shaped `payment.lifecycle.v1` event, sealed on `state`
    /// (as `tests::seal` does).
    fn settled(state: &CapsuleState, exchange_id: &str, role: &str, wallet: Option<(u64, u64)>) {
        let mut event = json!({
            "exchange_id": exchange_id,
            "event_ref": "",
            "terms_digest": "7d".repeat(32),
            "role": role,
            "phase": "input_settlement_observed",
            "source": "wallet_reported",
            "settlement": "terminal",
            "segment": 0,
            "payment_hash": "aa".repeat(32),
            "amount_msat": 1000,
            "tokens": null,
        });
        if let Some((credited, fee)) = wallet {
            event["credited_msat"] = json!(credited);
            event["fee_msat"] = json!(fee);
        }
        event["event_ref"] = json!(crate::producer::jcs::json_digest(&event).unwrap());
        let checked =
            crate::settlement_channel::parse_and_check(&serde_json::to_vec(&event).unwrap())
                .unwrap();
        state
            .emit_settlement_record(&checked.observation())
            .unwrap();
    }

    /// Provider `b` sealing its own records with ML-DSA-65
    /// (`CAPSULES_RECORD_SIGNER`): payer `a` pairs b's settlement record with
    /// its own once b's ML-DSA public key is listed beside its Ed25519 one,
    /// and holds nothing of b's before.
    #[test]
    fn a_provider_that_seals_with_ml_dsa_is_paired_under_its_listed_keys() {
        use crate::capsule_evidence::RecordAlgorithm;
        let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let a = CapsuleState::open(da.path(), "a").unwrap();
        let b = CapsuleState::open_as(db.path(), "b", RecordAlgorithm::MlDsa65).unwrap();
        for (state, exchange_id, peer) in [(&a, "a-ex", "b"), (&b, "b-ex", "a")] {
            let mut served = crate::capsule_evidence::tests::sample_exchange(peer);
            served.exchange_id = Some(exchange_id);
            state.emit_for_exchange(&served).unwrap();
        }
        settled(&a, "a-ex", "payer", None);
        settled(&b, "b-ex", "provider", Some((995, 5)));
        crate::deal_receipt::tests::cut(&b);
        let ed = crate::commitment::key_id(b.signing_key());
        let ids = select(b.ledger_dir(), &ed, "a").unwrap().ids;
        let body = bundle(b.ledger_dir(), &ed, &ids).unwrap();
        let ml_dsa = crate::chain_store::node_ml_dsa_key(&db.path().join("keys"))
            .unwrap()
            .unwrap();

        let listed = json!({"b": [ed.clone(), hex::encode(ml_dsa.public_key())]}).to_string();
        let checked = verified(&body, &listed).unwrap();
        assert_eq!(checked.peers, ["b"]);
        assert!(
            !checked.observations.is_empty(),
            "b's settlement record is read"
        );
        let books = books(&a, Some(&listed), &BTreeMap::new(), &body).unwrap();
        let r = cross_check(&books);
        assert_eq!(r["status"], "PASS", "{r:#}");
        assert_eq!(r["paired"], 1);

        assert!(verified(&body, &json!({"b": ed}).to_string()).is_err());
    }

    #[test]
    fn an_ml_dsa_key_of_another_peer_is_not_bound_to_the_checkpoint() {
        let key = key();
        let (_dir, body, ed) = bundle_under(&key);
        let configured = json!({"b": ed, "c": hex::encode(key.public_key())}).to_string();
        let refused = verified(&body, &configured).err().unwrap();
        assert!(refused.contains("not bound"), "{refused}");
    }

    #[test]
    fn records_whose_ml_dsa_key_is_not_listed_are_refused() {
        let (_dir, body, ed) = bundle_under(&key());
        let configured = json!({"b": ed}).to_string();
        assert!(verified(&body, &configured).is_err());
    }

    /// Records under this node's own ML-DSA key never pass as a peer's,
    /// even when the operator lists that key for the peer: the receiving
    /// node `a` holds the key's seed file.
    #[test]
    fn this_nodes_own_ml_dsa_key_is_never_the_counterpartys() {
        let a_dir = tempfile::tempdir().unwrap();
        let keys = a_dir.path().join("keys");
        std::fs::create_dir_all(&keys).unwrap();
        std::fs::write(keys.join(crate::chain_store::ML_DSA_KEY_FILE), [21u8; 32]).unwrap();
        let own = MlDsaSigningKey::from_seed(agent_action_capsule::cosekey::ALG_MLDSA65, &[21; 32])
            .unwrap();
        let a = CapsuleState::open(a_dir.path(), "a").unwrap();
        let (_dir, body, ed) = bundle_under(&own);
        let configured = json!({"b": [ed, hex::encode(own.public_key())]}).to_string();
        let refused = books(&a, Some(&configured), &BTreeMap::new(), &body)
            .err()
            .expect("refused");
        assert!(!refused.is_empty());
        // The same records under a key of b's own are b's.
        let theirs = key();
        let (_dir, body, ed) = bundle_under(&theirs);
        let configured = json!({"b": [ed, hex::encode(theirs.public_key())]}).to_string();
        assert!(books(&a, Some(&configured), &BTreeMap::new(), &body).is_ok());
    }
}
