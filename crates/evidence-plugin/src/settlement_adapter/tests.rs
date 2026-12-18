//! The adapter over records sealed the way the plugin seals them: a
//! host-shaped event (the mock rail) goes through `parse_and_check` and
//! `seal_settlement_record`, and the adapter reads the sealed record.

use super::*;
use crate::producer::capsule::{seal_settlement_record, SETTLEMENT_BLOCK_POINTER};
use crate::settlement_channel::{parse_and_check, SettlementEventError};
use serde_json::json;

const EX: &str = "ex-paid-1";

fn hash(b: &str) -> String {
    b.repeat(32)
}

/// The event mesh-llm main's emitter serializes: every member, `null`s
/// present, `credited_msat`/`fee_msat` only when the wallet said.
fn host_event(
    role: &str,
    phase: &str,
    segment: Option<u32>,
    payment_hash: Option<&str>,
    amount: u64,
) -> Value {
    let source = match phase {
        "input_invoice_issued" | "output_invoice_issued" => "provider_asserted",
        "input_settlement_observed" | "output_settlement_observed" => "wallet_reported",
        "final_accounted" => "payer_asserted",
        _ => {
            if role == "payer" {
                "payer_asserted"
            } else {
                "provider_asserted"
            }
        }
    };
    json!({
        "exchange_id": EX,
        "event_ref": "",
        "terms_digest": "7d".repeat(32),
        "role": role,
        "phase": phase,
        "source": source,
        "settlement": (source == "wallet_reported").then_some("terminal"),
        "segment": segment,
        "payment_hash": payment_hash,
        "amount_msat": amount,
        "tokens": null,
    })
}

fn digest(mut event: Value) -> Value {
    event["event_ref"] = json!("");
    event["event_ref"] = json!(jcs::json_digest(&event).unwrap());
    event
}

/// Seal one host event as the plugin does, after the intake check.
fn seal(event: Value) -> Value {
    let event = digest(event);
    let checked = parse_and_check(&serde_json::to_vec(&event).unwrap()).unwrap();
    let key = crate::producer::keys::KeyPair::generate();
    seal_settlement_record(&checked.observation(), None, &key.signing_key).unwrap()
}

fn invoice(role: &str, segment: u32, h: &str, amount: u64) -> Value {
    let phase = if segment == 0 {
        "input_invoice_issued"
    } else {
        "output_invoice_issued"
    };
    seal(host_event(role, phase, Some(segment), Some(h), amount))
}

fn paid(role: &str, segment: u32, h: Option<&str>, amount: u64) -> Value {
    let phase = if segment == 0 {
        "input_settlement_observed"
    } else {
        "output_settlement_observed"
    };
    seal(host_event(role, phase, Some(segment), h, amount))
}

fn one(records: Vec<Value>) -> Value {
    let r = report(records, Some(EX), None);
    assert_eq!(r["exchanges"].as_array().unwrap().len(), 1, "{r:#}");
    r["exchanges"][0].clone()
}

/// The one side's book an exchange holds.
fn book(records: Vec<Value>) -> Value {
    let ex = one(records);
    let books = ex["books"].as_array().unwrap();
    assert_eq!(books.len(), 1, "{ex:#}");
    books[0].clone()
}

fn settled(book: &Value) -> &str {
    book["settled"]["status"].as_str().unwrap()
}

/// A settlement's check by name, as a `native_check` report.
fn chk<'a>(book: &'a Value, i: usize, name: &str) -> &'a str {
    let checks = book["settlements"][i]["checks"].as_array().unwrap();
    let c = checks
        .iter()
        .find(|c| c["detail"]["check"] == name)
        .unwrap_or_else(|| panic!("no {name} check: {book:#}"));
    assert_eq!(c["property"], "native_check");
    assert_eq!(c["detail"]["object"], "payment.lifecycle.v1");
    assert!(c["method"].as_str().is_some_and(|m| !m.is_empty()));
    c["status"].as_str().unwrap()
}

#[test]
fn a_payer_deposit_and_final_settle() {
    let b = book(vec![
        seal(host_event("payer", "terms_accepted", None, None, 5000)),
        invoice("payer", 0, &hash("aa"), 1000),
        paid("payer", 0, Some(&hash("aa")), 1000),
        invoice("payer", 1, &hash("bb"), 250_000),
        paid("payer", 1, Some(&hash("bb")), 250_000),
        seal(host_event("payer", "final_accounted", None, None, 251_000)),
    ]);
    assert_eq!(settled(&b), "PASS", "{b:#}");
    assert_eq!(b["side"], "payer");
    for i in 0..2 {
        assert_eq!(chk(&b, i, "object_held"), "PASS");
        assert_eq!(chk(&b, i, "invoice_join"), "PASS");
        assert_eq!(chk(&b, i, "amount"), "PASS");
        assert_eq!(chk(&b, i, "finality"), "PASS");
        assert_eq!(chk(&b, i, "preimage"), "NOT_PRESENT");
        assert_eq!(chk(&b, i, "payee_credit"), "NOT_CHECKED");
    }
    let finality = b["settlements"][0]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["detail"]["check"] == "finality")
        .unwrap();
    assert_eq!(finality["method"], FINALITY_METHOD);
    // One band for the exchange: deposit and final together.
    assert_eq!(b["band"], json!({"currency": "BTC", "decade": -6}));
    assert_eq!(b["invoices_without_settlement"], json!([]));
    assert_eq!(b["invoices"][0]["checks"][0]["status"], "PASS");
}

#[test]
fn a_provider_settlement_checks_what_the_wallet_credited() {
    let mut good = host_event(
        "provider",
        "input_settlement_observed",
        Some(0),
        Some(&hash("aa")),
        1000,
    );
    good["credited_msat"] = json!(995);
    good["fee_msat"] = json!(5);
    let b = book(vec![
        invoice("provider", 0, &hash("aa"), 1000),
        seal(good.clone()),
    ]);
    assert_eq!(settled(&b), "PASS", "{b:#}");
    assert_eq!(chk(&b, 0, "payee_credit"), "PASS");
    assert_eq!(b["side"], "provider");

    good["credited_msat"] = json!(990);
    let b = book(vec![invoice("provider", 0, &hash("aa"), 1000), seal(good)]);
    assert_eq!(chk(&b, 0, "payee_credit"), "FAIL");
    assert_eq!(settled(&b), "FAIL");

    // No wallet numbers: absent, and the exchange still settles.
    let bare = host_event(
        "provider",
        "input_settlement_observed",
        Some(0),
        Some(&hash("aa")),
        1000,
    );
    let b = book(vec![invoice("provider", 0, &hash("aa"), 1000), seal(bare)]);
    assert_eq!(chk(&b, 0, "payee_credit"), "NOT_PRESENT");
    assert_eq!(settled(&b), "PASS");
}

#[test]
fn a_settlement_under_another_hash_fails_the_join() {
    let b = book(vec![
        invoice("payer", 0, &hash("aa"), 1000),
        paid("payer", 0, Some(&hash("cc")), 1000),
    ]);
    assert_eq!(chk(&b, 0, "invoice_join"), "FAIL");
    assert_eq!(settled(&b), "FAIL");
}

#[test]
fn a_settled_amount_off_the_invoice_fails() {
    let b = book(vec![
        invoice("payer", 0, &hash("aa"), 1000),
        paid("payer", 0, Some(&hash("aa")), 999),
    ]);
    assert_eq!(chk(&b, 0, "amount"), "FAIL");
    assert_eq!(settled(&b), "FAIL");
}

/// No hash, no join: the settlement is compared by amount with its
/// segment's only invoice, but the exchange never reads settled.
#[test]
fn a_settlement_with_no_hash_joins_nothing() {
    let b = book(vec![
        invoice("payer", 0, &hash("aa"), 1000),
        paid("payer", 0, None, 1000),
    ]);
    assert_eq!(chk(&b, 0, "invoice_join"), "NOT_PRESENT");
    assert_eq!(chk(&b, 0, "amount"), "PASS");
    assert_eq!(settled(&b), "INCONCLUSIVE");
    assert_eq!(b["invoices_without_settlement"][0]["segment"], 0);
}

/// A retry under the same exchange id: two invoices on one segment.
#[test]
fn a_retried_segment_joins_by_hash() {
    // Only the second invoice was paid: the first stays unanswered.
    let b = book(vec![
        invoice("payer", 0, &hash("aa"), 1000),
        invoice("payer", 0, &hash("bb"), 1000),
        paid("payer", 0, Some(&hash("bb")), 1000),
    ]);
    assert_eq!(chk(&b, 0, "invoice_join"), "PASS", "{b:#}");
    assert_eq!(chk(&b, 0, "amount"), "PASS");
    assert_eq!(settled(&b), "INCONCLUSIVE");
    assert_eq!(
        b["invoices_without_settlement"],
        json!([{"segment": 0, "payment_hash": hash("aa")}])
    );

    // Both paid: both join, and the exchange settles.
    let b = book(vec![
        invoice("payer", 0, &hash("aa"), 1000),
        invoice("payer", 0, &hash("bb"), 2000),
        paid("payer", 0, Some(&hash("aa")), 1000),
        paid("payer", 0, Some(&hash("bb")), 2000),
    ]);
    assert_eq!(chk(&b, 0, "amount"), "PASS");
    assert_eq!(chk(&b, 1, "amount"), "PASS");
    assert_eq!(settled(&b), "PASS");
    assert_eq!(b["band"], json!({"currency": "BTC", "decade": -8}));

    // A hashless settlement cannot say which of two invoices it paid.
    let b = book(vec![
        invoice("payer", 0, &hash("aa"), 1000),
        invoice("payer", 0, &hash("bb"), 1000),
        paid("payer", 0, None, 1000),
    ]);
    assert_eq!(chk(&b, 0, "amount"), "NOT_PRESENT");
    assert_eq!(settled(&b), "INCONCLUSIVE");
    assert_eq!(
        b["invoices_without_settlement"].as_array().unwrap().len(),
        2
    );
}

#[test]
fn an_invoice_with_no_settlement_never_reads_unpaid() {
    let b = book(vec![
        invoice("payer", 0, &hash("aa"), 1000),
        paid("payer", 0, Some(&hash("aa")), 1000),
        invoice("payer", 1, &hash("bb"), 2000),
    ]);
    assert_eq!(settled(&b), "INCONCLUSIVE");
    assert_eq!(b["invoices_without_settlement"][0]["segment"], 1);

    let b = book(vec![invoice("payer", 0, &hash("aa"), 1000)]);
    assert_eq!(settled(&b), "INCONCLUSIVE");
    assert_eq!(b["settlements"], json!([]));
    assert_eq!(b["band"], Value::Null);
}

#[test]
fn a_settlement_with_no_invoice_held_has_nothing_to_join() {
    let b = book(vec![paid("payer", 0, Some(&hash("aa")), 1000)]);
    assert_eq!(chk(&b, 0, "invoice_join"), "NOT_PRESENT");
    assert_eq!(chk(&b, 0, "amount"), "NOT_PRESENT");
    assert_eq!(settled(&b), "INCONCLUSIVE");
}

#[test]
fn an_amountless_invoice_leaves_the_amount_absent() {
    let b = book(vec![
        invoice("payer", 0, &hash("aa"), 0),
        paid("payer", 0, Some(&hash("aa")), 1000),
    ]);
    assert_eq!(chk(&b, 0, "amount"), "NOT_PRESENT");
    assert_eq!(settled(&b), "PASS");
}

/// Each side's records form their own book; an invoice the provider saw
/// never answers for the payer's settlement.
#[test]
fn sides_are_never_joined() {
    let ex = one(vec![
        invoice("provider", 0, &hash("aa"), 1000),
        paid("payer", 0, Some(&hash("aa")), 1000),
    ]);
    let books = ex["books"].as_array().unwrap();
    assert_eq!(books.len(), 2);
    assert_eq!(books[0]["side"], "payer");
    assert_eq!(chk(&books[0], 0, "invoice_join"), "NOT_PRESENT");
    assert_eq!(books[1]["side"], "provider");
    assert_eq!(books[1]["settlements"], json!([]));
}

#[test]
fn a_record_whose_event_ref_does_not_recompute_is_inconclusive() {
    let mut record = paid("payer", 0, Some(&hash("aa")), 1000);
    record["model_attestation"]["compute_attestation"]["x-mesh-settlement-v1"]["amount_msat"] =
        json!(1001);
    let obs = Observation::from_lifecycle_record(&record).unwrap();
    assert_eq!(obs.held.status, Status::Inconclusive);
    let b = book(vec![invoice("payer", 0, &hash("aa"), 1001), record]);
    assert_eq!(chk(&b, 0, "object_held"), "INCONCLUSIVE");
    assert_eq!(settled(&b), "INCONCLUSIVE");
}

/// An invoice record that does not recompute is reported on the invoice and
/// keeps the exchange from reading settled.
#[test]
fn an_invoice_with_no_event_ref_is_reported_and_blocks_settled() {
    let mut record = invoice("payer", 0, &hash("aa"), 1000);
    record["model_attestation"]["compute_attestation"]["x-mesh-settlement-v1"]
        .as_object_mut()
        .unwrap()
        .remove("event_ref");
    let b = book(vec![record, paid("payer", 0, Some(&hash("aa")), 1000)]);
    assert_eq!(b["invoices"][0]["checks"][0]["status"], "NOT_PRESENT");
    assert_eq!(settled(&b), "INCONCLUSIVE");
}

/// A host from before `role` and `tokens` emitted neither; its records
/// still recompute.
#[test]
fn an_older_payer_only_host_event_recomputes() {
    let mut event = host_event(
        "payer",
        "input_settlement_observed",
        Some(0),
        Some(&hash("aa")),
        1000,
    );
    let obj = event.as_object_mut().unwrap();
    obj.remove("role");
    obj.remove("tokens");
    let obs = Observation::from_lifecycle_record(&seal(event)).unwrap();
    assert_eq!(obs.held.status, Status::Pass);
    assert_eq!(obs.side, Side::Payer);
}

/// The members a host adds to `terms_accepted`, with
/// `cache_discount_percent` only when the discount is not zero.
fn terms_event(role: &str, cache_discount_percent: Option<u8>) -> Value {
    let mut event = host_event(role, "terms_accepted", None, None, 500_000);
    event["model"] = json!("local-gguf/model-a");
    event["input_msat_per_million"] = json!(400_000);
    event["output_msat_per_million"] = json!(1_200_000);
    if let Some(percent) = cache_discount_percent {
        event["cache_discount_percent"] = json!(percent);
    }
    event
}

const TERMS_MEMBERS: [&str; 4] = [
    "model",
    "input_msat_per_million",
    "output_msat_per_million",
    "cache_discount_percent",
];

/// The price is on the record, and `event_ref` recomputes from the record
/// alone.
#[test]
fn terms_accepted_seals_the_price_and_recomputes() {
    for role in ["payer", "provider"] {
        for discount in [None, Some(50)] {
            let event = terms_event(role, discount);
            let record = seal(event.clone());
            let block = record.pointer(SETTLEMENT_BLOCK_POINTER).unwrap();
            for member in TERMS_MEMBERS {
                assert_eq!(block.get(member), event.get(member), "{role} {member}");
            }
            let obs = Observation::from_lifecycle_record(&record).unwrap();
            assert_eq!(obs.held.status, Status::Pass, "{role} {discount:?}");
        }
    }
}

/// The same over fixed host bytes whose `event_ref` was computed outside this
/// crate (Python: SHA-256 of the sorted, compact JSON).
#[test]
fn terms_accepted_recomputes_an_independent_digest_from_the_record() {
    const BODY: &[u8] = br#"{"exchange_id":"ex-paid-1","event_ref":"97dc67504622a4f364e3038e8253e63411bd5ecbd7102508b572fa9b5f67eb70","terms_digest":"7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d","role":"payer","phase":"terms_accepted","source":"payer_asserted","settlement":null,"segment":null,"payment_hash":null,"amount_msat":500000,"tokens":null,"model":"local-gguf/model-a","input_msat_per_million":400000,"output_msat_per_million":1200000,"cache_discount_percent":50}"#;
    let checked = parse_and_check(BODY).unwrap();
    let key = crate::producer::keys::KeyPair::generate();
    let record = seal_settlement_record(&checked.observation(), None, &key.signing_key).unwrap();
    let block = record.pointer(SETTLEMENT_BLOCK_POINTER).unwrap();
    assert_eq!(
        block["event_ref"],
        "97dc67504622a4f364e3038e8253e63411bd5ecbd7102508b572fa9b5f67eb70"
    );
    let obs = Observation::from_lifecycle_record(&record).unwrap();
    assert_eq!(obs.held.status, Status::Pass);
}

/// Records without the price members: an older host's, which still
/// recomputes, and one sealed before this plugin kept them, which still
/// parses and reads as not recomputing.
#[test]
fn a_terms_record_without_the_price_still_parses() {
    let old_host = seal(host_event("payer", "terms_accepted", None, None, 5000));
    let obs = Observation::from_lifecycle_record(&old_host).unwrap();
    assert_eq!(obs.held.status, Status::Pass);

    let mut dropped = seal(terms_event("payer", Some(50)));
    let block = dropped["model_attestation"]["compute_attestation"]["x-mesh-settlement-v1"]
        .as_object_mut()
        .unwrap();
    for member in TERMS_MEMBERS {
        block.remove(member);
    }
    let obs = Observation::from_lifecycle_record(&dropped).unwrap();
    assert_eq!(obs.amount_msat, 500_000);
    assert_eq!(obs.held.status, Status::Inconclusive);
}

/// A price member of the wrong type, `null` included, is refused, not
/// sealed.
#[test]
fn a_price_member_of_the_wrong_type_is_refused() {
    let nulls = TERMS_MEMBERS.map(|member| (member, Value::Null));
    for (member, value) in nulls
        .into_iter()
        .chain([("input_msat_per_million", json!("400000"))])
    {
        let mut event = terms_event("payer", Some(50));
        event[member] = value.clone();
        let body = serde_json::to_vec(&digest(event)).unwrap();
        assert!(
            matches!(parse_and_check(&body), Err(SettlementEventError::Shape(_))),
            "{member}: {value}"
        );
    }
}

#[test]
fn the_report_counts_distinct_settlements_and_never_checks_a_public_ledger() {
    let mut other = host_event(
        "payer",
        "input_settlement_observed",
        Some(0),
        Some(&hash("dd")),
        7,
    );
    other["exchange_id"] = json!("ex-other");
    let mut hashless = host_event("payer", "output_settlement_observed", Some(1), None, 9);
    hashless["exchange_id"] = json!("ex-other");
    let records = vec![
        json!({"capsule_id": "not-a-settlement"}),
        invoice("payer", 0, &hash("aa"), 1000),
        paid("payer", 0, Some(&hash("aa")), 1000),
        seal(other),
        seal(hashless),
    ];
    let all = report(records.clone(), None, None);
    assert_eq!(all["settlement_records"], 4);
    assert_eq!(all["settlement_records_unread"], 0);
    assert_eq!(all["disclosed_count"]["settlements"], 3);
    assert_eq!(
        all["disclosed_count"]["settlements_without_payment_hash"],
        1
    );
    assert_eq!(
        all["public_ledger_count"],
        json!({"status": "NOT_CHECKED", "reason": "no_public_ledger"})
    );
    assert_eq!(all["exchanges"].as_array().unwrap().len(), 2);
    assert_eq!(all["exchanges"][0]["exchange_id"], EX);
    assert!(all["exchanges"][0].get("result").is_none());

    let one = report(records, Some("ex-other"), None);
    assert_eq!(
        one["disclosed_count"]["settlements"], 3,
        "the count is the book's, not the filter's"
    );
    assert_eq!(one["exchanges"].as_array().unwrap().len(), 1);

    let none = report(Vec::<Value>::new(), Some("missing"), None);
    assert_eq!(none["exchanges"], json!([]));
    assert_eq!(none["disclosed_count"]["settlements"], 0);
}

/// The same payment observed twice (two records under one hash) is one
/// settlement, in the count and in the band.
#[test]
fn one_payment_is_counted_once() {
    let first = paid("payer", 0, Some(&hash("aa")), 1000);
    let mut again = host_event(
        "payer",
        "input_settlement_observed",
        Some(0),
        Some(&hash("aa")),
        1000,
    );
    again["fee_msat"] = json!(1);
    let records = vec![invoice("payer", 0, &hash("aa"), 1000), first, seal(again)];
    let r = report(records.clone(), None, None);
    assert_eq!(r["disclosed_count"]["settlements"], 1);
    assert_eq!(
        book(records)["band"],
        json!({"currency": "BTC", "decade": -8})
    );
}

/// A node that holds both sides of one payment counts it once; each side's
/// book still checks it on its own.
#[test]
fn both_sides_of_one_payment_count_once() {
    let records = vec![
        invoice("payer", 0, &hash("aa"), 1000),
        paid("payer", 0, Some(&hash("aa")), 1000),
        invoice("provider", 0, &hash("aa"), 1000),
        paid("provider", 0, Some(&hash("aa")), 1000),
    ];
    let r = report(records.clone(), None, None);
    assert_eq!(r["disclosed_count"]["settlements"], 1);
    let books = one(records)["books"].as_array().unwrap().clone();
    assert_eq!(books.len(), 2);
    for b in &books {
        assert_eq!(settled(b), "PASS", "{b:#}");
        assert_eq!(b["band"], json!({"currency": "BTC", "decade": -8}));
    }
}

/// A side whose settlements sum to zero has a band with no decade; a side
/// with no terminal settlement has no band at all.
#[test]
fn a_zero_settlement_has_a_band_with_no_decade() {
    let b = book(vec![
        invoice("payer", 0, &hash("aa"), 0),
        paid("payer", 0, Some(&hash("aa")), 0),
    ]);
    assert_eq!(b["band"], json!({"currency": "BTC", "decade": null}));
    let b = book(vec![invoice("payer", 0, &hash("aa"), 1000)]);
    assert_eq!(b["band"], Value::Null);
}

#[test]
fn an_unreadable_settlement_record_is_counted_not_dropped() {
    let mut record = invoice("payer", 0, &hash("aa"), 1000);
    record["model_attestation"]["compute_attestation"]["x-mesh-settlement-v1"]["observed_by"] =
        json!("someone");
    let r = report(vec![record], None, None);
    assert_eq!(r["settlement_records"], 1);
    assert_eq!(r["settlement_records_unread"], 1);
    assert_eq!(r["exchanges"], json!([]));
}

fn btc(decade: i64) -> Value {
    json!({"currency": "BTC", "decade": decade})
}

/// `decade` = floor(log10(msat / 10^11)): digits(msat) - 12.
#[test]
fn bands_are_signed_decades_of_the_amount_in_btc() {
    // Zero has no decade, but still a band in its currency.
    assert_eq!(band(0), json!({"currency": "BTC", "decade": null}));
    assert_eq!(band(1), btc(-11));
    assert_eq!(band(9), btc(-11));
    assert_eq!(band(10), btc(-10));
    assert_eq!(band(1000), btc(-8)); // 1 sat
    assert_eq!(band(250_000), btc(-6)); // 250 sats
    assert_eq!(band(99_999_999_999), btc(-1));
    assert_eq!(band(100_000_000_000), btc(0)); // 1 BTC
    assert_eq!(band(999_999_999_999), btc(0));
    assert_eq!(band(1_000_000_000_000), btc(1));
    // The largest amount a record can carry (JCS's 2^53-1), and u64::MAX.
    assert_eq!(band((1u64 << 53) - 1), btc(4));
    assert_eq!(band(u64::MAX), btc(8));
}

/// A settlement whose event carries the payment's preimage: the hash the
/// invoice commits to is checked, and finality rests on it, not the wallet.
fn paid_with_preimage(preimage: &[u8; 32], payment_hash: &str) -> Value {
    let mut event = host_event(
        "payer",
        "input_settlement_observed",
        Some(0),
        Some(payment_hash),
        1000,
    );
    event["preimage"] = json!(hex::encode(preimage));
    seal(event)
}

fn method<'a>(book: &'a Value, i: usize, name: &str) -> &'a str {
    book["settlements"][i]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["detail"]["check"] == name)
        .unwrap()["method"]
        .as_str()
        .unwrap()
}

#[test]
fn a_preimage_that_hashes_to_the_payment_hash_makes_finality_a_check() {
    use sha2::{Digest, Sha256};
    let preimage = [7u8; 32];
    let h = hex::encode(Sha256::digest(preimage));
    let b = book(vec![
        invoice("payer", 0, &h, 1000),
        paid_with_preimage(&preimage, &h),
    ]);
    assert_eq!(chk(&b, 0, "preimage"), "PASS", "{b:#}");
    assert_eq!(chk(&b, 0, "finality"), "PASS");
    assert_eq!(method(&b, 0, "finality"), PREIMAGE_FINALITY_METHOD);
    assert_eq!(
        chk(&b, 0, "object_held"),
        "PASS",
        "event_ref covers the preimage"
    );
    assert_eq!(settled(&b), "PASS");
}

#[test]
fn a_preimage_that_does_not_hash_to_the_payment_hash_fails_finality() {
    let h = hash("aa");
    let b = book(vec![
        invoice("payer", 0, &h, 1000),
        paid_with_preimage(&[7u8; 32], &h),
    ]);
    assert_eq!(chk(&b, 0, "preimage"), "FAIL", "{b:#}");
    assert_eq!(chk(&b, 0, "finality"), "FAIL");
    assert_eq!(settled(&b), "FAIL");
}

#[test]
fn a_settlement_without_a_preimage_keeps_the_wallets_word() {
    let b = book(vec![
        invoice("payer", 0, &hash("aa"), 1000),
        paid("payer", 0, Some(&hash("aa")), 1000),
    ]);
    assert_eq!(chk(&b, 0, "preimage"), "NOT_PRESENT");
    assert_eq!(method(&b, 0, "finality"), FINALITY_METHOD);
}

/// A digest-valid event from the payment lifecycle branch, which carries
/// `target_peer_id` and `attempt` that its `event_ref` covers, reads Pass
/// after parse, seal and recompute (#572). The first case is
/// ln-payments-plugin#49's own fixture, whose digest was computed outside this
/// crate; the second is a payer event built here.
#[test]
fn an_event_with_a_target_peer_and_an_attempt_recomputes_after_sealing() {
    let fixture = include_bytes!("../../tests/fixtures/billed_usage.json");
    let checked = parse_and_check(fixture).unwrap();
    let key = crate::producer::keys::KeyPair::generate();
    let record = seal_settlement_record(&checked.observation(), None, &key.signing_key).unwrap();
    let block = record.pointer(SETTLEMENT_BLOCK_POINTER).unwrap();
    assert_eq!(
        (block["target_peer_id"].as_str(), block["attempt"].as_u64()),
        (Some("seller"), Some(1))
    );
    assert_eq!(
        Observation::from_lifecycle_record(&record)
            .unwrap()
            .held
            .status,
        Status::Pass
    );

    let mut event = host_event("payer", "terms_accepted", None, None, 1000);
    event["target_peer_id"] = json!("peer-b");
    event["attempt"] = json!(2);
    let record = seal(event);
    assert_eq!(
        Observation::from_lifecycle_record(&record)
            .unwrap()
            .held
            .status,
        Status::Pass
    );
}
