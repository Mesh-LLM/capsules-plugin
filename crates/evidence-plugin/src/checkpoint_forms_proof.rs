//! Step 1 of capsules-plugin#771: one `cll-02` log signed in both checkpoint
//! forms, draft -01 and current, each witnessed. The committed
//! `tests/fixtures/checkpoint-forms.json` is what the page's next verifier
//! reads (`checkpoint-forms.test.ts`); `UPDATE_CHECKPOINT_FORMS=1` rewrites it.
use crate::evidence_answer::{answer, tests::mint_receipt, verify_response, Outcome, Responder};
use crate::evidence_request_parity::{announced_keys, corpus_ledger, write_jsonl, NODE_KEY_SEED};
use crate::requester_auth::{Keys, ReplayCache};
use crate::witness_status::{check_scrapi_receipt, Check};
use cll::checkpoint::{cut_checkpoint, cut_checkpoint_legacy, verify_checkpoint_cose_offline};
use cll::mmr::NodeReader as _;
use cll::mmr::{add_leaf, leaf_hash, MemoryNodeStore};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const LOG_ID: &str = "corpus-node-log";

#[test]
fn a_cll_02_log_holds_both_checkpoint_forms() {
    let key = SigningKey::from_bytes(&NODE_KEY_SEED);
    let service = SigningKey::from_bytes(&[41; 32]);
    let service_hex = hex::encode(service.verifying_key().to_bytes());
    let ledger = corpus_ledger();
    let mut nodes = MemoryNodeStore::new();
    let (mut prev, mut older, mut current) = (0u64, Vec::new(), Vec::new());
    for (i, record) in ledger.iter().enumerate() {
        let id: [u8; 32] = hex::decode(record["capsule_id"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        add_leaf(&mut nodes, leaf_hash(&id)).unwrap();
        let lines = i + 1;
        if ![8, 16, 300].contains(&lines) {
            continue;
        }
        let size = nodes.size();
        let time = format!("2026-09-28T0{}:00:00Z", older.len());
        let old = cut_checkpoint_legacy(&nodes, size, prev, LOG_ID, &time, &key).unwrap();
        let old_statement = old.statement.unwrap();
        let mut record = old.record.clone();
        record.signature = cll::checkpoint::sign_checkpoint_digest(&record, &key);
        older.push((record.clone(), old_statement.clone()));
        // Before the upgrade (8 lines) only the older form is signed.
        if lines > 8 {
            let new = cut_checkpoint(&nodes, size, prev, LOG_ID, &time, &key).unwrap();
            let new_statement = new.statement.unwrap();
            assert_eq!(
                (new.record.mmr_size, &new.record.root),
                (old.record.mmr_size, &old.record.root)
            );
            assert_eq!(
                new.record.digest(),
                old.record.digest(),
                "one record, two statements"
            );
            assert_ne!(new_statement, old_statement);
            current.push((record.clone(), new_statement));
        }
        prev = size;
    }

    // Rust verifier: signature, and the consistency proof each statement
    // carries from the size before, the change of form included.
    let sizes = [15, 31, 596];
    for (form, rows) in [("older", &older[..]), ("current", &current[..])] {
        for (record, statement) in rows {
            let v = verify_checkpoint_cose_offline(statement);
            assert!(v.ok, "{form}@{}: {:?}", record.mmr_size, v.errors);
            let d = v.decoded.unwrap();
            let at = sizes.iter().position(|&s| s == d.mmr_size).unwrap();
            assert_eq!(d.prev_size, if at == 0 { 0 } else { sizes[at - 1] });
            assert_eq!(
                d.consistency_proof.is_some(),
                at > 0,
                "{form}@{}",
                d.mmr_size
            );
        }
    }
    // Both statements of a size state the one record, under this node's key.
    // A CLL witness is sent one signed statement, and its receipt's entry hash
    // is over that record's digest, which both state: the entry hash does not
    // say which form was sent (no CLL receipt is minted here).
    // Not covered: a SCRAPI witness run with `entries_continuity` refuses the
    // second form of a size it has already registered.
    let node_key = hex::encode(key.verifying_key().to_bytes());
    for ((record, old), (_, new)) in older[1..].iter().zip(&current) {
        assert_eq!(record.key_id, node_key);
        assert!(crate::evidence_log::states(old, record));
        assert!(crate::evidence_log::states(new, record));
    }

    // A SCRAPI receipt binds the statement bytes: each checks its own form only.
    let scrapi = |statement: &[u8]| {
        let entry: [u8; 32] = Sha256::digest(statement).into();
        (hex::encode(entry), mint_receipt(&entry, &service))
    };
    let mut rows = Vec::new();
    for ((record, old), (_, new)) in older[1..].iter().zip(&current) {
        use base64::Engine as _;
        let ((old_entry, old_receipt), (new_entry, new_receipt)) = (scrapi(old), scrapi(new));
        let check = |statement: &[u8], entry: &str, receipt: &str| {
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(receipt)
                .unwrap();
            check_scrapi_receipt(statement, entry, &bytes, Some(&service_hex))
        };
        assert_eq!(check(old, &old_entry, &old_receipt), Check::Checked);
        assert_eq!(check(new, &new_entry, &new_receipt), Check::Checked);
        assert!(matches!(
            check(new, &old_entry, &old_receipt),
            Check::Failed(_)
        ));
        assert!(matches!(
            check(old, &new_entry, &new_receipt),
            Check::Failed(_)
        ));
        // Even with the other statement's entry hash claimed for it.
        assert!(matches!(
            check(new, &new_entry, &old_receipt),
            Check::Failed(_)
        ));
        rows.push(json!({
            "size": record.mmr_size,
            "older": {"statement": hex::encode(old), "receipt_b64": old_receipt},
            "current": {"statement": hex::encode(new), "receipt_b64": new_receipt},
        }));
    }

    // A `/1` answer from a log holding the older statements and their receipts.
    let dir = tempfile::tempdir().unwrap();
    write_jsonl(&dir.path().join("capsules.jsonl"), &ledger);
    let lines: Vec<Value> = older
        .iter()
        .map(|(record, statement)| {
            let mut line = serde_json::to_value(record).unwrap();
            line["checkpoint_cose"] = json!(hex::encode(statement));
            let (entry, receipt) = scrapi(statement);
            line["witnesses"] = json!([{"ts_url": "scrapi+https://ts.example", "entry_hash": entry,
                "receipt_b64": receipt, "leaf_index": 0, "tree_size": 1}]);
            line
        })
        .collect();
    write_jsonl(&dir.path().join("checkpoints.jsonl"), &lines);
    crate::service_history::record_for_test(dir.path(), &key);
    let request: &[u8] = br#"{"subject":{"checkpoints":null},"coverage":{"min_freshness":1},"profile":"evidence-interop/1"}"#;
    let (announced, replay) = (announced_keys(), ReplayCache::default());
    let outcome = answer(
        request,
        &Responder {
            ledger_dir: dir.path(),
            signing_key: &key,
            now: "2026-09-29T00:00:00Z",
            history_segments: "counterparties",
            share_standard_history: true,
            share_exchange_corroboration: false,
            share_settlement_count: false,
            keys: Keys {
                announced: &announced,
                configured: None,
                own_key: None,
            },
            replay: &replay,
            node_id: Some(crate::evidence_request_parity::RESPONDER_NODE),
            policy_digest: None,
        },
    );
    let Outcome::Answered { wire, .. } = outcome else {
        panic!(
            "not answered: {:?}",
            outcome.wire_bytes().map(String::from_utf8)
        );
    };
    let keys = [("scrapi+https://ts.example".to_string(), service_hex.clone())]
        .into_iter()
        .collect();
    let v = verify_response(request, &wire, &key.verifying_key(), &keys);
    assert_eq!(v["state"], json!("artifact"), "{v}");
    assert_eq!(v["witnessed"], json!(3), "{v}");

    let first = &older[0];
    let fixture = json!({
        "node_key": hex::encode(key.verifying_key().to_bytes()),
        "witness_key": service_hex,
        "before_upgrade": {"size": first.0.mmr_size, "statement": hex::encode(&first.1)},
        "checkpoints": rows,
    });
    let text = serde_json::to_string_pretty(&fixture).unwrap() + "\n";
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/checkpoint-forms.json");
    if std::env::var_os("UPDATE_CHECKPOINT_FORMS").is_some() {
        std::fs::write(&path, &text).unwrap();
    }
    // Compared as JSON: a checkout may change the line ends.
    let committed: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(committed, fixture, "stale fixture");
}
