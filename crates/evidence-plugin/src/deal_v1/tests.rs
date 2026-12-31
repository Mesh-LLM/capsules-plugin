//! Two nodes, one paid exchange, in process: each node's chain, and its v1
//! journal and deal book on a second shelf, both under the data directory's
//! lock, the records carried between them by hand (no wire). The second shelf
//! is of the store line `actionstate-deal` takes; the two become one when a
//! release of it takes the plugin's.
//!
//! The rates, digests, tier and operator's words are fixture values. The
//! operator's signature over the intent is not here: the pinned crates have no
//! verifier for it.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use capsule_evidence_artifact::Store as _;
use evidencebook_deal::v1::{self, ActGate, ActGateInput, DealStatus, ReceiveProfile, Record};
use evidencebook_v3::shelf::{
    Cadence, CadenceConfig, ReceiveConfig, Shelf, ShelfBook, ShelfError, Time,
};

use super::*;
use crate::capsule_evidence::{CapsuleState, ExchangeRecord};
use crate::chain_store::ChainStores;

const NO_PROFILE_READ: &str = "read by the profile the stores were opened with";

/// A profile for the plugin's shelf that refuses every record, saying so.
struct NoProfile;

impl evidencebook_v3::shelf::ReceiveProfile for NoProfile {
    fn read(&self, _: &[u8]) -> Result<evidencebook_v3::shelf::ReceivedRecord, String> {
        Err(NO_PROFILE_READ.into())
    }
    fn admit(&self, _: &evidencebook_v3::shelf::ReceivedRecord) -> Result<bool, String> {
        unreachable!()
    }
    fn answered(&self, _: &evidencebook_v3::shelf::ReceivedRecord) -> Result<bool, String> {
        unreachable!()
    }
    fn proof_sender(&self, _: &str, _: &str) -> Result<Option<String>, String> {
        unreachable!()
    }
}

/// The data directory's lock, as the deal shelf asks for it.
struct Held(PathBuf);

impl evidencebook_v3::shelf::HeldLock for Held {
    fn held(&self) -> Result<(), String> {
        match crate::data_dir::holds_ledger(&self.0) {
            true => Ok(()),
            false => Err("the writer lock is not held".into()),
        }
    }
}

/// A node's shelf for its journal and deal books, in `<data dir>/deal`.
fn deal_shelf(
    data: &std::path::Path,
    key: &ed25519_dalek::SigningKey,
    profile: Arc<ReceiveProfile>,
) -> Shelf {
    let dir = data.join("deal");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("shelf.db");
    let conn = rusqlite::Connection::open(&path).unwrap();
    conn.execute_batch("PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL")
        .unwrap();
    let artifacts = Arc::new(
        capsule_evidence_artifact::sqlite::SqliteStore::new(
            conn,
            "deal",
            [key.verifying_key().to_bytes()],
        )
        .unwrap(),
    );
    artifacts.init().unwrap();
    Shelf::open_sqlite(evidencebook_v3::shelf::ShelfConfig {
        trusted_checkpoint_keys: Vec::new(),
        path,
        lock_path: None,
        held_lock: Some(Box::new(Held(data.join("ledger")))),
        lock_timeout: None,
        random: None,
        operator: "capsules".into(),
        developer: String::new(),
        signer: Arc::new(key.clone()),
        checkpoint_key: key.clone(),
        originals: artifacts,
        now: None,
        // The other side recomputes a deal book's checkpoint from the records
        // it receives, so that log holds no index record besides them.
        authenticated_indexes: Some(Arc::new(|log_id| {
            if log_id.starts_with(BOOK_LOG_PREFIX) {
                evidencebook_v3::shelf::Indexes::None
            } else {
                evidencebook_v3::shelf::Indexes::Defaults
            }
        })),
        correlation_members: Vec::new(),
        receive: ReceiveConfig {
            profile: Some(profile),
            ..Default::default()
        },
    })
    .unwrap()
}

const DEAL: &str = "deal-0123456789abcdef0123456789abcdef";
const CADENCE_LOG: &str = "capsules/x-deal-cadence";
const PACK: &str = "asg/inference/0.1.0";

fn digest_of(c: char) -> String {
    c.to_string().repeat(64)
}

fn now_at(plus_s: i64) -> String {
    (chrono::Utc::now() + chrono::Duration::seconds(plus_s))
        .format("%Y-%m-%dT%H:%M:%SZ")
        .to_string()
}

fn payload(r: &Record) -> Vec<u8> {
    v1::encode(&serde_json::to_vec(r).unwrap()).unwrap().0
}

struct Node {
    data: PathBuf,
    key: String,
    profile: Arc<ReceiveProfile>,
    status: Arc<DealStatus>,
    shelf: Shelf,
    cadence: Cadence,
    state: CapsuleState,
    stores: ChainStores,
    _lock: crate::data_dir::DataDirLock,
}

/// One record in a node's own book: its record id and book pair.
struct Sealed {
    record: Record,
    id: String,
    pair: Vec<u8>,
}

fn seal_chain(state: &CapsuleState, id: &str) {
    state
        .emit_for_exchange(&ExchangeRecord {
            model: "m",
            client_nonce: None,
            request_bytes: br#"{"model":"m","messages":[]}"#,
            response_bytes: format!(r#"{{"id":"{id}","choices":[]}}"#).as_bytes(),
            latency_ms: 1.0,
            exchange_id: None,
            requesting_party: Some("peer"),
            host_provenance: None,
        })
        .unwrap();
}

fn chain_len(data: &std::path::Path) -> usize {
    crate::chain_store::chain_lines(&data.join("ledger"))
        .unwrap()
        .len()
}

impl Node {
    fn open(root: &std::path::Path, name: &str) -> Self {
        let data = root.join(name);
        let ledger = data.join("ledger");
        let lock = crate::data_dir::lock(&data).unwrap();
        let keys = crate::service_history::load_or_create_key(&data.join("keys")).unwrap();
        let key = hex::encode(keys.verifying_key().to_bytes());
        let profile = Arc::new(ReceiveProfile::new());
        let signer = crate::chain_store::node_signing_keys(&data.join("keys"));
        let shelf = deal_shelf(&data, &signer[0], profile.clone());
        profile.set_shelf(&shelf);
        // The plugin's own shelf beside it, with the book facts its journal
        // needs, and the chain the running plugin writes on it.
        let stores = ChainStores::open(
            &ledger,
            &crate::owner_maintenance::default_log_id("capsules", &key),
            &signer,
        )
        .unwrap();
        stores
            .shelf()
            .unwrap()
            .cadence(evidencebook_v3::shelf::CadenceConfig {
                log_id: CADENCE_LOG.into(),
                interval: Default::default(),
                jitter: Default::default(),
                no_jitter: false,
                witness_ids: Vec::new(),
                witnesses: None,
                pad_bucket: 0,
                ended: Arc::new(|_| Ok(false)),
                status: None,
            })
            .unwrap()
            .migrate(evidencebook_v3::shelf::Time::now())
            .unwrap();
        let state = CapsuleState::open(&data, name).unwrap();
        seal_chain(&state, "before");

        // The journal needs a shelf of book facts.
        assert!(matches!(shelf.journal(), Err(ShelfError::Invalid(_))));
        let status = Arc::new(DealStatus::new(None));
        status.set_shelf(&shelf);
        let cadence = shelf
            .cadence(CadenceConfig {
                log_id: CADENCE_LOG.into(),
                interval: Default::default(),
                jitter: Default::default(),
                no_jitter: false,
                witness_ids: Vec::new(),
                witnesses: None,
                pad_bucket: 0,
                ended: Arc::new(|_| Ok(false)),
                status: Some(status.clone()),
            })
            .unwrap();
        cadence.migrate(Time::now()).unwrap();
        Node {
            data,
            key,
            profile,
            status,
            shelf,
            cadence,
            state,
            stores,
            _lock: lock,
        }
    }

    fn journal(&self, r: &Record) {
        let entry = v1::book_entry(r, "").unwrap();
        self.shelf.journal().unwrap().append(&entry).unwrap();
    }

    fn journal_records(&self) -> Vec<Record> {
        let journal = self.shelf.journal().unwrap();
        journal
            .records()
            .iter()
            // The journal keeps its index records; they carry no deal record.
            .filter(|r| r.header["record_type"] != "index_root")
            .map(|r| {
                let digest = r.header["payload_commitments"][0].as_str().unwrap();
                v1::decode(&journal.resolve_payload(&r.record_id, digest).unwrap()).unwrap()
            })
            .collect()
    }

    fn book(&self) -> ShelfBook {
        self.shelf
            .open(&format!("{BOOK_LOG_PREFIX}{DEAL}"))
            .unwrap()
    }

    fn seal(&self, record: Record, prev: Option<&Sealed>) -> Sealed {
        let entry = v1::book_entry(&record, prev.map_or("", |p| &p.id)).unwrap();
        let sealed = self
            .book()
            .append_at(record.block.seq.try_into().unwrap(), &entry)
            .unwrap();
        let pair = v1::book_pair(
            &sealed.header_bytes,
            &sealed.capsule,
            &sealed.envelope,
            &payload(&record),
        )
        .unwrap();
        Sealed {
            record,
            id: sealed.record_id,
            pair,
        }
    }

    fn receive(&self, record: &[u8]) {
        let got = self.shelf.receive(Some(record), None).unwrap();
        assert!(got.record.unwrap().stored);
    }

    /// Stamps, and hands `to` the proof that covers this node's agreement.
    fn prove_to(&self, to: &Node, agreement: &Sealed) {
        let tick = self.cadence.stamp(Time::now()).unwrap();
        assert_eq!(tick.before_stamp, None);
        let proof = self
            .cadence
            .stamp_proof(&agreement.id, 0, "counterparty")
            .unwrap();
        let got = to.shelf.receive(None, Some(&proof)).unwrap();
        assert!(got.proof.unwrap().accepted);
    }

    fn gate(&self, own: &[&Sealed], act: &Record, theirs: &Sealed) -> ActGate {
        self.profile
            .gate_act(&ActGateInput {
                own: own.iter().map(|s| s.record.clone()).collect(),
                act: act.clone(),
                counterpart_agreement: theirs.id.clone(),
                commitment_shelf_log: String::new(),
            })
            .unwrap()
    }
}

fn offer<'a>(to: &'a str, at: &'a str, agree_by: &'a str, pack: &'a str) -> Offer<'a> {
    Offer {
        deal_id: DEAL,
        at,
        agree_by,
        deliver_by: agree_by,
        statement_window_end: agree_by,
        to,
        model: "m",
        input_msat_per_million: 500,
        output_msat_per_million: 1500,
        pack_digest: pack,
    }
}

#[test]
fn one_paid_exchange_both_roles() {
    let root = tempfile::tempdir().unwrap();
    let payer = Node::open(root.path(), "payer");
    let provider = Node::open(root.path(), "provider");
    let (at, agree_by, pack) = (now_at(0), now_at(3600), digest_of('a'));

    // The offer, sent whole before dispatch.
    let offered = offer(&payer.key, &at, &agree_by, &pack);
    let propose = offered.record();
    let sent = provider
        .shelf
        .seal_sent(
            &v1::book_entry(&propose, "").unwrap(),
            &BTreeMap::new(),
            &format!("{DEAL}{}", v1::SENT_SUFFIX),
        )
        .unwrap();
    assert!(sent.error.is_none());
    let c = sent.capsule;
    payer.receive(&v1::pair(&c.capsule, &c.envelope, &c.payload).unwrap());

    // Each node's own GO, and the payer's intent and approval, in its journal.
    let rows = vec!["rate_cap".to_string()];
    let payer_admit = admit(&at, "unverified", rows.clone(), &pack);
    let provider_admit = admit(&at, "unverified", rows, &pack);
    let intent = standing_intent(&at, digest_of('b'));
    payer.journal(&payer_admit);
    provider.journal(&provider_admit);
    payer.journal(&intent);
    let max = RequestMax::new(None, None);
    let deposit = 4_000_000;
    let auth = authorize(DEAL, &at, &offered.terms(), max, Some(deposit), PACK).unwrap();
    for a in &auth {
        for r in [&a.check, &a.verdict, &a.approval] {
            payer.journal(r);
        }
    }

    // The requester agrees first; the provider's agreement names it.
    let payer_ag = payer.seal(
        Agreement {
            at: &at,
            offer: &propose,
            admit: &payer_admit,
            intent: Some(&intent),
            counterparty_key: &provider.key,
            checkpoint_key: &payer.key,
            shelf_log_id: CADENCE_LOG,
            seen: None,
        }
        .record()
        .unwrap(),
        None,
    );
    v1::check_agreement(&payer_ag.record, &propose, "").unwrap();
    provider.receive(&payer_ag.pair);
    let provider_ag = provider.seal(
        Agreement {
            at: &at,
            offer: &propose,
            admit: &provider_admit,
            intent: None,
            counterparty_key: &payer.key,
            checkpoint_key: &provider.key,
            shelf_log_id: CADENCE_LOG,
            seen: Some(&payer_ag.id),
        }
        .record()
        .unwrap(),
        None,
    );
    v1::check_agreement(&provider_ag.record, &propose, &payer_ag.id).unwrap();
    payer.receive(&provider_ag.pair);

    // No act before the other side's stamp covers its agreement.
    let pay = Act::PayerSettle {
        check: &auth[0].check,
    }
    .record(
        &payer_ag.record,
        &payer_ag.record,
        &at,
        Some(&provider_ag.id),
    )
    .unwrap();
    let perform = Act::Perform
        .record(
            &provider_ag.record,
            &provider_ag.record,
            &at,
            Some(&payer_ag.id),
        )
        .unwrap();
    for gate in [
        payer.gate(&[&payer_ag], &pay, &provider_ag),
        provider.gate(&[&provider_ag], &perform, &payer_ag),
    ] {
        assert!(gate.gated && !gate.allowed);
        assert_eq!(gate.reason, v1::GATE_NO_PROOF);
    }
    provider.prove_to(&payer, &provider_ag);
    payer.prove_to(&provider, &payer_ag);
    assert!(payer.gate(&[&payer_ag], &pay, &provider_ag).allowed);
    assert!(provider.gate(&[&provider_ag], &perform, &payer_ag).allowed);

    // The acts.
    let perform = provider.seal(perform, Some(&provider_ag));
    let payee = Act::PayeeSettle
        .record(
            &provider_ag.record,
            &perform.record,
            &at,
            Some(&payer_ag.id),
        )
        .unwrap();
    let ungated = provider.gate(&[&provider_ag], &payee, &payer_ag);
    assert!(!ungated.gated && ungated.allowed);
    let payee = provider.seal(payee, Some(&perform));
    let pay = payer.seal(pay, Some(&payer_ag));
    let got = Act::ResponseReceived
        .record(&payer_ag.record, &pay.record, &at, Some(&provider_ag.id))
        .unwrap();
    let got = payer.seal(got, Some(&pay));

    // Each invoice's maximum, read back from the payer's journal.
    let checked: Vec<(i64, String)> = payer
        .journal_records()
        .into_iter()
        .filter_map(|r| match r.body {
            v1::Body::Check(c) => Some((c.v0.authorized_max_minor?, c.v0.currency?)),
            _ => None,
        })
        .collect();
    let deposit = i64::try_from(deposit).unwrap();
    let total = i64::try_from(max.msat()).unwrap();
    assert_eq!(
        checked,
        [(deposit, "BTC".into()), (total - deposit, "BTC".into())]
    );
    assert_eq!(checked.iter().map(|c| c.0).sum::<i64>(), total);

    // Authorization, over what each node's shelf holds.
    let authorized =
        v1::check_authorizations(&payer.journal_records(), std::slice::from_ref(&pay.record))
            .unwrap();
    assert_eq!(authorized.len(), 1);
    assert!(!authorized[0].needs_person_signature);
    assert_eq!(authorized[0].intent, v1::record_digest(&intent).unwrap());
    assert_eq!(
        v1::check_authorizations(
            &provider.journal_records(),
            &[perform.record.clone(), payee.record.clone()],
        )
        .unwrap(),
        Vec::new(),
    );

    // A leg has nowhere to carry its amount (actionstate#857): when this
    // fails, the book can, and the legs must start carrying it.
    for leg in [&pay, &payee] {
        let pair: serde_json::Value = serde_json::from_slice(&leg.pair).unwrap();
        assert!(pair["record"].get(v1::SETTLEMENT_MEMBER).is_none());
    }

    // The halves: each keeps the other's, and its own report rests on it.
    for p in [&pay, &got] {
        provider.receive(&p.pair);
    }
    for p in [&perform, &payee] {
        payer.receive(&p.pair);
    }
    for (node, other, theirs) in [
        (&payer, &provider, &provider_ag),
        (&provider, &payer, &payer_ag),
    ] {
        let held = node.shelf.received_record_of(&theirs.id).unwrap();
        let half = v1::verify_book(&held.record).unwrap();
        assert_eq!(half.key_id, other.key);
        assert_eq!(
            half.record.agree().unwrap().offer.digest,
            v1::record_digest(&propose).unwrap()
        );
        node.cadence.stamp(Time::now()).unwrap();
        let report = node
            .status
            .report(
                node.book().id(),
                &v1::ReportCopy {
                    audience: evidencebook_deal::AUDIENCE_KEEP.into(),
                    nonce: v1::new_nonce(),
                    as_of: now_at(1),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(report.rests_on.counterparty_proof, v1::PROOF_HELD);
        assert_eq!(
            report.rests_on.counterparty.unwrap().log_id,
            held.received.log_id
        );
    }

    // Only the deal book goes without index records.
    for (book, indexed) in [
        (payer.book(), false),
        (payer.shelf.journal().unwrap(), true),
    ] {
        let has = book
            .records()
            .iter()
            .any(|r| r.header["record_type"] == "index_root");
        assert_eq!(has, indexed, "{}", book.id());
    }

    // The chain's writer and the plugin's shelf journal share one file and
    // one lock.
    let journal = payer.stores.shelf().unwrap().journal().unwrap();
    let before = chain_len(&payer.data);
    std::thread::scope(|scope| {
        scope.spawn(|| (0..20).for_each(|n| seal_chain(&payer.state, &format!("c{n}"))));
        for _ in 0..20 {
            journal
                .append(&evidencebook_v3::shelf::BookEntry::new(
                    "note",
                    evidencebook_v3::record::EpistemicType::ObservedEvent,
                ))
                .unwrap();
        }
    });
    assert_eq!(chain_len(&payer.data), before + 20);
    // A profile cannot be added to a shelf already open.
    assert!(ChainStores::open_receiving(
        &payer.data.join("ledger"),
        "unused",
        &[],
        evidencebook_v3::shelf::ReceiveConfig {
            profile: Some(Arc::new(NoProfile)),
            ..Default::default()
        },
    )
    .is_err());
    // On the plugin's shelf too, only the deal book goes without index records.
    let deal_book = payer
        .stores
        .shelf()
        .unwrap()
        .open(&format!("{BOOK_LOG_PREFIX}{DEAL}"))
        .unwrap();
    deal_book
        .append(&evidencebook_v3::shelf::BookEntry::new(
            "note",
            evidencebook_v3::record::EpistemicType::ObservedEvent,
        ))
        .unwrap();
    for (book, indexed) in [(deal_book, false), (journal, true)] {
        // A checkpoint is what commits a book's index roots.
        book.checkpoint().unwrap();
        let has = book
            .records()
            .iter()
            .any(|r| r.header["record_type"] == "index_root");
        assert_eq!(has, indexed, "{}", book.id());
    }

    // The chain stayed writable and readable beside the journal and the book,
    // and reopens as the running plugin opens it.
    for node in [payer, provider] {
        seal_chain(&node.state, "after");
        let (data, held) = (node.data.clone(), chain_len(&node.data));
        assert!(data.join("ledger/shelf.db.v1.bak").exists());
        drop(node);
        let state = CapsuleState::open(&data, "again").unwrap();
        seal_chain(&state, "reopened");
        assert_eq!(chain_len(&data), held + 1);
        drop(state);
        // A shelf that lost the chain's log among others is refused, never
        // started again as an empty chain.
        let shelf = rusqlite::Connection::open(data.join("ledger/shelf.db")).unwrap();
        for table in ["cll_meta", "cll_entries", "cll_nodes"] {
            shelf
                .execute(
                    &format!(
                        "DELETE FROM {table} WHERE log_id IN \
                         (SELECT log_id FROM shelf_logs WHERE kind = 'host')"
                    ),
                    [],
                )
                .unwrap();
        }
        drop(shelf);
        assert!(crate::chain_store::chain_lines(&data.join("ledger")).is_err());
        assert!(CapsuleState::open(&data, "lost").is_err());
    }
}

#[test]
fn authorizations_hold_the_maximum_and_one_act_each() {
    let max = |daily, chosen| RequestMax::new(daily, chosen).msat();
    assert_eq!(max(None, None), 15_000_000);
    assert_eq!(max(Some(2_000_000), None), 2_000_000);
    assert_eq!(max(Some(99_000_000), None), 15_000_000);
    assert_eq!(max(None, Some(100)), 100);
    assert_eq!(max(None, Some(40_000_000)), 15_000_000);
    assert_eq!(max(Some(2_000_000), Some(40_000_000)), 2_000_000);

    let (at, pack) = (now_at(0), digest_of('a'));
    let terms = offer("k", &at, &at, &pack).terms();
    let run = |deposit| {
        authorize(
            DEAL,
            &at,
            &terms,
            RequestMax::new(None, Some(100)),
            deposit,
            PACK,
        )
    };
    let maxima = |auth: Vec<Authorization>| -> Vec<i64> {
        auth.into_iter()
            .map(|a| match a.check.body {
                v1::Body::Check(c) => c.v0.authorized_max_minor.unwrap(),
                _ => unreachable!(),
            })
            .collect()
    };
    assert!(run(Some(101)).is_err());
    assert_eq!(maxima(run(None).unwrap()), [100]);
    assert_eq!(maxima(run(Some(100)).unwrap()), [100, 0]);
    let auth = run(Some(60)).unwrap();

    let agreement = Agreement {
        at: &at,
        offer: &offer("k", &at, &at, &pack).record(),
        admit: &admit(&at, "unverified", Vec::new(), &pack),
        intent: None,
        counterparty_key: "k",
        checkpoint_key: "k",
        shelf_log_id: CADENCE_LOG,
        seen: None,
    }
    .record()
    .unwrap();
    let pay = |check: &Record, prev: &Record| {
        Act::PayerSettle { check }
            .record(&agreement, prev, &at, None)
            .unwrap()
    };
    let first = pay(&auth[0].check, &agreement);
    let mut journal = vec![standing_intent(&at, digest_of('b'))];
    for a in auth {
        journal.extend([a.check, a.verdict, a.approval]);
    }
    let checks = [journal[1].clone(), journal[4].clone()];
    let second = pay(&checks[1], &first);
    let ok = v1::check_authorizations(&journal, &[first.clone(), second]).unwrap();
    assert!(ok.iter().all(|a| !a.needs_person_signature));
    // No checker is pinned: the record says so, and never that rules passed.
    for i in [2, 5] {
        let evidencebook_deal::v1::Body::Verdict(b) = &journal[i].body else {
            panic!("record {i} is a verdict");
        };
        let rules = b.v0.rules.as_ref().unwrap();
        assert_eq!(rules.status, "not_configured");
        assert!(rules.verdict.as_deref().unwrap_or_default().is_empty());
    }
    // One approval authorizes one act.
    let again = pay(&checks[0], &first);
    assert!(v1::check_authorizations(&journal, &[first.clone(), again]).is_err());
    // A verdict with no rules block would need the operator's signature on
    // every payment.
    let mut bare = journal[..4].to_vec();
    if let evidencebook_deal::v1::Body::Verdict(b) = &mut bare[2].body {
        b.v0.rules = None;
    }
    bare[3].block.refs.as_mut().unwrap()[0].digest = v1::record_digest(&bare[2]).unwrap();
    let got = v1::check_authorizations(&bare, std::slice::from_ref(&first)).unwrap();
    assert!(got[0].needs_person_signature && got[0].rules_not_recorded);
    // A payer leg with no check is not a record at all.
    let mut unchecked = first;
    if let v1::Body::Settle(b) = &mut unchecked.body {
        b.check = None;
    }
    assert!(v1::check(&serde_json::to_vec(&unchecked).unwrap()).is_err());
}

/// A receive profile the plugin's stores are opened with reads what is pushed.
#[test]
fn the_plugins_shelf_reads_with_the_profile_it_is_opened_with() {
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("node");
    let ledger = data.join("ledger");
    let _lock = crate::data_dir::lock(&data).unwrap();
    crate::service_history::load_or_create_key(&data.join("keys")).unwrap();
    let stores = ChainStores::open_receiving(
        &ledger,
        "capsules/x-test",
        &crate::chain_store::node_signing_keys(&data.join("keys")),
        evidencebook_v3::shelf::ReceiveConfig {
            profile: Some(Arc::new(NoProfile)),
            ..Default::default()
        },
    )
    .unwrap();
    let shelf = stores.shelf().unwrap();

    let refused = shelf.receive(Some(b"{}"), None);
    assert!(
        format!("{refused:?}").contains(NO_PROFILE_READ),
        "{refused:?}"
    );
}
