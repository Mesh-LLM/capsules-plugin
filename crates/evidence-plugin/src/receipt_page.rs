//! The saved receipt page `capsules receipt` writes: the same self-contained
//! `.html` file the web view's "Save receipt page" saves
//! (`web-ui/src/features/capsules/lib/saved-pages.ts`, `receiptPage`).
//!
//! The page's shell and its inlined checker are built once, by web-ui, into
//! two committed templates (`receipt-page.template.html` for a receipt bundle,
//! `receipt-note-page.template.html` for a note saying why there is none);
//! this module only fills their three slots. Nothing here renders HTML of its
//! own, so the page cannot drift from the web view's. Drift is caught by tests
//! on both sides: web-ui regenerates the templates and fails when a committed
//! one is stale (`receipt-templates.test.ts`), and both sides run the golden
//! pages and the shared cases (`tests/fixtures/receipt-pages`, `receipt-cases.json`).
//!
//! `classify` mirrors the web view's `receiptSource` (`SaveReceiptPage.tsx`)
//! and `refusalView` (`receipt-view.ts`): which of the three pages a row and
//! the node's answer make.

use base64::Engine;
use serde_json::{json, Value};

const RECEIPT_TEMPLATE: &str = include_str!("receipt-page.template.html");
const NOTE_TEMPLATE: &str = include_str!("receipt-note-page.template.html");

/// Why a receipt page holds no record for an exchange whose record shows no
/// invoice and no wallet payment. It never says none was made. Word for word
/// the web view's `NO_PAID_DEAL_WHY`.
pub const NO_PAID_DEAL_WHY: &str = "this node's record of this request shows no payment";
/// Paid, but the row cannot name its deal (`UNNAMED_DEAL_WHY`).
pub const UNNAMED_DEAL_WHY: &str =
    "this request was paid, but this node cannot yet name the one payment record it belongs to";
/// Invoiced, and no wallet reported paid (`UNNAMED_INVOICE_WHY`).
pub const UNNAMED_INVOICE_WHY: &str =
    "this request was invoiced, but this node cannot yet name the one record it belongs to";
/// The provider route's refusal the web view rewrites when the wallet moved
/// (`NO_PAYMENT_NOTED_WHY`).
const NO_PAYMENT_NOTED_WHY: &str = "this node found no payment record linked to that exchange";
/// The refusals that mean there is no record at all (`NO_RECORD_REASONS`).
const NO_RECORD_REASONS: [&str; 2] = [
    "this node holds no deal for that exchange",
    "this node holds no single served record for that exchange",
];

/// What the node answered for the receipt a row asks for.
#[derive(Debug, PartialEq, Eq)]
pub enum Answer {
    /// The bundle's JSON text, as the node serves it.
    Bundle(String),
    /// The node's own refusal, in its words.
    Refused(String),
}

/// What the page holds.
#[derive(Debug, PartialEq, Eq)]
pub enum Source {
    Bundle(String),
    /// `kind` is `no_record` or `no_receipt_yet`.
    Note {
        kind: &'static str,
        why: String,
    },
}

/// A saved page: the file name the web view would give it, and its text.
#[derive(Debug)]
pub struct Page {
    pub file_name: String,
    pub html: String,
}

fn books(row: &Value) -> impl Iterator<Item = &Value> {
    ["settlement", "provider_settlement"]
        .into_iter()
        .filter_map(|key| row.get(key))
        .filter(|book| !book.is_null())
}

/// An invoice was issued on this row, on either side (`invoiced`).
fn invoiced(row: &Value) -> bool {
    books(row).any(|book| book["state"] != json!("terms_only"))
}

/// The wallet reported a payment on this row (`walletMoved`).
fn wallet_moved(row: &Value) -> bool {
    books(row).any(|book| {
        book["entries"].as_array().is_some_and(|entries| {
            entries.iter().any(|entry| {
                entry["source"] == json!("wallet_reported")
                    && entry["phase"]
                        .as_str()
                        .is_some_and(|phase| phase.ends_with("_settlement_observed"))
                    && entry["amount_msat"].is_number()
            })
        })
    })
}

/// `receiptSource`: `answer` is `None` when the row names no record (the node
/// is not asked).
pub fn classify(row: &Value, answer: Option<Answer>) -> Source {
    let note = |kind, why: &str| Source::Note {
        kind,
        why: why.to_string(),
    };
    let Some(answer) = answer else {
        // A wallet payment can have no invoice record (no payment hash): the
        // row then reads terms only, and is not one that shows no payment.
        if !invoiced(row) && !wallet_moved(row) {
            return note("no_record", NO_PAID_DEAL_WHY);
        }
        return note(
            "no_receipt_yet",
            if wallet_moved(row) {
                UNNAMED_DEAL_WHY
            } else {
                UNNAMED_INVOICE_WHY
            },
        );
    };
    match answer {
        Answer::Bundle(text) => Source::Bundle(text),
        // The wallet reported the payment this route says no record of: say
        // the deal's receipt is not named here, never that nothing was received.
        Answer::Refused(why) if wallet_moved(row) && why == NO_PAYMENT_NOTED_WHY => {
            note("no_receipt_yet", UNNAMED_DEAL_WHY)
        }
        Answer::Refused(why) => Source::Note {
            kind: if NO_RECORD_REASONS.contains(&why.as_str()) {
                "no_record"
            } else {
                "no_receipt_yet"
            },
            why,
        },
    }
}

fn escape_html(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// `formatUtcTimestamp`: "Oct 29, 2026, 18:00 UTC".
fn format_utc(saved_at: &str) -> String {
    use chrono::{Datelike, Timelike};
    match chrono::DateTime::parse_from_rfc3339(saved_at) {
        Ok(at) => {
            let at = at.with_timezone(&chrono::Utc);
            const MONTHS: [&str; 12] = [
                "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
            ];
            format!(
                "{} {}, {}, {:02}:{:02} UTC",
                MONTHS[at.month0() as usize],
                at.day(),
                at.year(),
                at.hour(),
                at.minute()
            )
        }
        Err(_) => saved_at.to_string(),
    }
}

/// The exchange ids this node knows for a row: its own record's, then those
/// of the payment books joined to it.
fn exchange_ids(row: &Value) -> Vec<&str> {
    let own = row.pointer(
        "/mine/record/model_attestation/compute_attestation/x-mesh-poc-v1/serving_provenance/exchange_id",
    );
    let booked = ["settlement", "provider_settlement"]
        .iter()
        .filter_map(|book| row[book]["exchange_ids"].as_array())
        .flatten();
    let mut ids: Vec<&str> = Vec::new();
    for id in own.into_iter().chain(booked).filter_map(Value::as_str) {
        // "unknown" is what a record carries when it has no exchange id.
        if !id.is_empty() && id != "unknown" && !ids.contains(&id) {
            ids.push(id);
        }
    }
    ids
}

/// How a receipt page names its request, as the web view's `requestName`
/// does (#819): the id `capsules receipt` prints it by, never called an
/// exchange, then the exchange ids this node knows.
pub fn request_name(row: &Value) -> String {
    let alias = row["local_alias"]
        .as_str()
        .or(row["exchange_key"].as_str())
        .unwrap_or("");
    let name = match (
        row["subject_id"].as_str().filter(|id| !id.is_empty()),
        alias.strip_prefix("digest:"),
    ) {
        (Some(id), _) => format!("request {id}"),
        // A bare digest only: one with a position or record id is this node's own name.
        (None, Some(digest)) if !digest.is_empty() && !digest.contains(['#', '@']) => {
            format!("the request with digest {digest}")
        }
        _ => format!("the request this node calls {alias}"),
    };
    match exchange_ids(row).as_slice() {
        [] => name,
        [id] => format!("{name} (exchange {id})"),
        ids => format!("{name} (exchanges {})", ids.join(", ")),
    }
}

/// The command that finds this request again, for a page that knows no
/// exchange id: `capsules receipt` with the value the page shows. `None` where
/// that value would not select this row: a bare digest (shown without its
/// prefix) and a shared id that is not the row's key (a reused nonce).
pub fn find_again(row: &Value) -> Option<String> {
    if !exchange_ids(row).is_empty() {
        return None;
    }
    let key = row["exchange_key"].as_str().unwrap_or("");
    let alias = row["local_alias"].as_str().unwrap_or(key);
    let shown = match row["subject_id"].as_str().filter(|id| !id.is_empty()) {
        Some(id) => (id == key).then_some(id),
        None => {
            let bare = alias
                .strip_prefix("digest:")
                .is_some_and(|d| !d.is_empty() && !d.contains(['#', '@']));
            (!bare && !alias.is_empty()).then_some(alias)
        }
    };
    shown.map(|id| format!("capsules receipt {id}"))
}

/// The page for `source`, named and worded as the web view's `receiptPage`
/// does: `exchange_key` names the file, `request` ([`request_name`]) names it
/// on the page, `again` ([`find_again`]) says how to find it. `saved_at` is an RFC 3339 UTC time such as `2026-10-29T18:00:00Z`.
pub fn page(
    source: &Source,
    exchange_key: &str,
    request: &str,
    again: Option<&str>,
    saved_at: &str,
) -> Page {
    // JavaScript's `replace(/[^A-Za-z0-9_-]/g, '-').slice(0, 64)` works on
    // UTF-16 code units: a character outside the BMP is two dashes.
    let key: String = exchange_key
        .chars()
        .flat_map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                vec![c]
            } else {
                vec!['-'; c.len_utf16()]
            }
        })
        .take(64)
        .collect();
    let stamp: String = saved_at
        .chars()
        .filter(|c| c.is_ascii_digit() || *c == 'T' || *c == 'Z')
        .take(15)
        .collect();
    let name = format!("mesh-receipt-{key}-{stamp}");
    let saved = format_utc(saved_at);
    let (template, intro, bundle) = match source {
        Source::Bundle(text) => (
            RECEIPT_TEMPLATE,
            format!("This node\u{2019}s own receipt for {request}. Saved {saved}."),
            text.clone(),
        ),
        // A page with no receipt never calls itself one (#813).
        Source::Note { kind, why } => (
            NOTE_TEMPLATE,
            format!("Saved from this node for {request}, {saved}."),
            format!(
                "{}\n",
                json!({"source": "dashboard", "case": kind, "why": why})
            ),
        ),
    };
    let encoded = base64::engine::general_purpose::STANDARD.encode(bundle.as_bytes());
    // One pass over the template, so a slot's value is never searched for slots.
    let mut html = String::with_capacity(template.len() + encoded.len() + 512);
    let mut rest = template;
    while let Some(at) = rest.find("{{") {
        html.push_str(&rest[..at]);
        rest = &rest[at..];
        let (value, len) = if rest.starts_with("{{INTRO}}") {
            (escape_html(&intro), "{{INTRO}}".len())
        } else if rest.starts_with("{{AGAIN}}") {
            (again_html(again), "{{AGAIN}}".len())
        } else if rest.starts_with("{{JSON_NAME}}") {
            (escape_html(&format!("{name}.json")), "{{JSON_NAME}}".len())
        } else if rest.starts_with("{{BUNDLE_BASE64}}") {
            (encoded.clone(), "{{BUNDLE_BASE64}}".len())
        } else {
            ("{{".to_string(), 2)
        };
        html.push_str(&value);
        rest = &rest[len..];
    }
    html.push_str(rest);
    Page {
        file_name: format!("{name}.html"),
        html,
    }
}

/// The web view's `againHtml`: the sentence that says how to find the request
/// again, the command on its own line; nothing when there is no command.
fn again_html(command: Option<&str>) -> String {
    command.map_or_else(String::new, |command| {
        format!(
            "\n<p class=\"muted\">To find it again on this node, run:<br><code>{}</code></p>",
            escape_html(command)
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::path::PathBuf;

    fn crate_file(path: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(path)
    }

    fn read(path: &str) -> String {
        std::fs::read_to_string(crate_file(path)).unwrap_or_else(|e| panic!("{path}: {e}"))
    }

    const KEY: &str = "ex-1";
    const REQUEST: &str = "request 5371a06b";
    const SAVED: &str = "2026-10-29T18:00:00Z";
    const BUNDLE: &str =
        "../../web-ui/src/features/capsules/lib/receipt-fixtures/mesh-payer-deal.bundle.json";

    #[test]
    fn a_page_names_its_request_by_what_the_command_prints() {
        let record = |id: &str| {
            json!({"capsule_id": "c", "record": {"model_attestation": {"compute_attestation":
            {"x-mesh-poc-v1": {"serving_provenance": {"exchange_id": id}}}}}})
        };
        for (row, name, again) in [
            (
                json!({"exchange_key": "digest:aa#2@cap", "subject_id": "5371a06b",
                    "local_alias": "digest:aa#2@cap", "mine": record("ex-1")}),
                "request 5371a06b (exchange ex-1)",
                None,
            ),
            (
                json!({"exchange_key": "digest:aa", "mine": record("ex-1"),
                    "settlement": {"exchange_ids": ["ex-1", "ex-2"]}}),
                "the request with digest aa (exchanges ex-1, ex-2)",
                None,
            ),
            (
                json!({"exchange_key": "digest:aa", "mine": record("unknown")}),
                "the request with digest aa",
                None,
            ),
            (
                json!({"exchange_key": "digest:aa@cap", "subject_id": "5371a06b"}),
                "request 5371a06b",
                None,
            ),
            (
                json!({"exchange_key": "host-ex-7", "provider_settlement": {"exchange_ids": ["ex-9"]}}),
                "the request this node calls host-ex-7 (exchange ex-9)",
                None,
            ),
            (
                json!({"exchange_key": "5371a06b", "subject_id": "5371a06b"}),
                "request 5371a06b",
                Some("capsules receipt 5371a06b"),
            ),
            (
                json!({"exchange_key": "digest:aa@cap", "mine": record("unknown")}),
                "the request this node calls digest:aa@cap",
                Some("capsules receipt digest:aa@cap"),
            ),
        ] {
            assert_eq!(request_name(&row), name);
            assert_eq!(find_again(&row).as_deref(), again, "{name}");
        }
    }

    #[test]
    fn the_command_sits_on_its_own_line_and_is_escaped() {
        let source = Source::Bundle("{}".into());
        let again = Some("capsules receipt <x>");
        let html = page(&source, KEY, REQUEST, again, SAVED).html;
        assert!(html.contains("run:<br><code>capsules receipt &lt;x&gt;</code></p>"));
        assert!(!page(&source, KEY, REQUEST, None, SAVED)
            .html
            .contains("To find it again"));
    }

    #[test]
    fn the_receipt_page_is_the_web_views_page_for_the_same_bundle() {
        let page = page(&Source::Bundle(read(BUNDLE)), KEY, REQUEST, None, SAVED);
        assert_eq!(page.file_name, "mesh-receipt-ex-1-20261029T180000.html");
        let digest = format!("{:x}\n", Sha256::digest(page.html.as_bytes()));
        assert_eq!(
            digest,
            read("tests/fixtures/receipt-pages/receipt.golden.sha256")
        );
    }

    #[test]
    fn the_note_pages_are_the_web_views_pages_byte_for_byte() {
        let no_record = Source::Note {
            kind: "no_record",
            why: NO_PAID_DEAL_WHY.into(),
        };
        let yet = Source::Note {
            kind: "no_receipt_yet",
            why: "the deal has no report yet <b>&\"".into(),
        };
        assert_eq!(
            page(&no_record, KEY, REQUEST, None, SAVED).html,
            read("tests/fixtures/receipt-pages/no_record.golden.html")
        );
        assert_eq!(
            page(&yet, KEY, REQUEST, None, SAVED).html,
            read("tests/fixtures/receipt-pages/no_receipt_yet.golden.html")
        );
    }

    #[test]
    fn the_file_name_is_the_web_views_by_utf16_unit() {
        let name =
            |key: &str| page(&Source::Bundle("{}".into()), key, REQUEST, None, SAVED).file_name;
        assert_eq!(
            name("ex-\u{1F600}-12"),
            "mesh-receipt-ex----12-20261029T180000.html"
        );
        assert_eq!(
            name(&"a".repeat(70)),
            format!("mesh-receipt-{}-20261029T180000.html", "a".repeat(64))
        );
    }

    #[test]
    fn the_page_carries_the_bundle_bytes_unchanged() {
        let text = "{\"a\":1}\n\u{e9}";
        let html = page(&Source::Bundle(text.into()), KEY, REQUEST, None, SAVED).html;
        let b64 = html
            .split("data-encoding=\"base64\">")
            .nth(1)
            .and_then(|r| r.split("</script>").next())
            .unwrap();
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .unwrap();
        assert_eq!(bytes, text.as_bytes());
    }

    #[test]
    fn what_the_node_or_the_row_says_is_escaped_and_never_read_as_a_slot() {
        let html = page(
            &Source::Bundle("{}".into()),
            "k",
            "a\"<b>{{INTRO}}&",
            None,
            SAVED,
        )
        .html;
        assert!(html.contains(
            "receipt for a&quot;&lt;b&gt;{{INTRO}}&amp;. Saved Oct 29, 2026, 18:00 UTC."
        ));
        assert!(!html.contains("{{JSON_NAME}}") && !html.contains("{{BUNDLE_BASE64}}"));
        assert!(!html.contains("for a\"<b>"));
        // The file name keeps only what the web view keeps.
        assert_eq!(
            page(
                &Source::Bundle("{}".into()),
                "digest:aa/b",
                REQUEST,
                None,
                SAVED
            )
            .file_name,
            "mesh-receipt-digest-aa-b-20261029T180000.html"
        );
    }

    /// The same file the web-ui test runs through "Save receipt page".
    #[test]
    fn the_shared_cases_classify_as_the_web_view_does() {
        let cases: Vec<Value> =
            serde_json::from_str(&read("tests/fixtures/receipt-cases.json")).unwrap();
        assert!(cases.len() >= 15);
        for case in cases {
            let name = case["name"].as_str().unwrap();
            let row = &case["row"];
            let answer = match case["answer"]["state"].as_str() {
                Some("bundle") => Some(Answer::Bundle("{\"served\":\"bytes\"}\n".into())),
                Some("refused") => Some(Answer::Refused(
                    case["answer"]["why"].as_str().unwrap().into(),
                )),
                _ => None,
            };
            let got = classify(row, answer);
            let expect = &case["expect"];
            match (expect["kind"].as_str().unwrap(), got) {
                ("bundle", Source::Bundle(text)) => {
                    assert_eq!(text, "{\"served\":\"bytes\"}\n", "{name}")
                }
                (
                    kind,
                    Source::Note {
                        kind: got_kind,
                        why,
                    },
                ) => {
                    assert_eq!(kind, got_kind, "{name}");
                    assert_eq!(expect["why"].as_str().unwrap(), why, "{name}");
                }
                (kind, other) => panic!("{name}: expected {kind}, got {other:?}"),
            }
        }
    }

    /// Every refusal this node can give is a case, in its own words, so a
    /// reworded refusal fails here until the shared cases (and the web view's
    /// classification) are checked against it.
    #[test]
    fn every_refusal_the_node_can_give_is_a_shared_case() {
        let cases = read("tests/fixtures/receipt-cases.json");
        for why in [
            crate::deal_receipt::Refusal::NoDeal.why(),
            crate::deal_receipt::Refusal::NotReported.why(),
            crate::deal_receipt::Refusal::NotCheckpointed.why(),
            crate::deal_receipt::Refusal::PaddingInInterval.why(),
            crate::deal_receipt::Refusal::PayloadMissing("cd".into()).why(),
            crate::provider_receipt::Refusal::NoPayment
                .why()
                .to_string(),
            crate::provider_receipt::Refusal::NoExchange
                .why()
                .to_string(),
            crate::provider_receipt::Refusal::NotCheckpointed
                .why()
                .to_string(),
        ] {
            assert!(
                cases.contains(&format!("\"{why}\"")),
                "no shared case for: {why}"
            );
        }
    }
}
