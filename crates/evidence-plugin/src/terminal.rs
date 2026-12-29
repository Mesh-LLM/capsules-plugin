//! The Evidence in a terminal (Mesh-LLM/capsules-plugin#393): readable
//! `ops`, `list`, `summary`, `show`, `receipt` and `doctor` commands of the
//! `capsules` binary, each with a stable `--json` form, and the one log line a
//! payment adds.
//!
//! They are a person's hand run, not the host's: they read this node's ledger
//! directory the way `deal-receipts` does, without the writer lock, never
//! creating a key or a file there. A running node is asked for what only it
//! knows (`doctor`) through `mesh-llm plugins call`. Words follow the Evidence
//! page (#504): "payment" only where a wallet moved money, "request"
//! otherwise.

use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};

use crate::deal_receipt::Invoiced;
use crate::receipt_page::{UNNAMED_DEAL_WHY, UNNAMED_INVOICE_WHY};
use crate::settlement_channel::{PaymentLifecycleEvent, Phase, Role, Source};

/// Exit codes, said in `--help`.
const EXIT_FAILED: i32 = 1;
const EXIT_USAGE: i32 = 2;
const EXIT_NOT_FOUND: i32 = 3;

pub const HELP: &str = "\
capsules: the Evidence of this node, read in a terminal.

usage: capsules <command> [options]

commands:
  ops                 list the plugin's operations, one line each
  list                paid requests: time, counterparty, model, tokens, amount,
                      whether both sides agree (yes, no or not checked), over-cap flag
  summary             paid and received as the host reported them (not a wallet
                      balance; received money on no recorded request counts too),
                      and each agreement's spend against its cap (over it flagged)
  show <id>           one request, by its shared id, request id, client nonce,
                      local alias, capsule id or payment hash
  receipt <id>        write that request's receipt page (as the web view saves it) to a file
  doctor              what is in place and what is not, in plain words

options:
  --json              stable JSON on stdout instead of text
  --data-dir DIR      read this data directory (default: the plugin's own)
  --since YYYY-MM-DD  summary: money paid or received from that UTC day on
                      (the spend-cap warning goes by request day)
  --out FILE          receipt: where to write the page (default mesh-receipt-<key>-<time>.html;
                      an existing file is never overwritten)
  --bundle            receipt: write the receipt bundle's JSON instead of the page
                      (default receipt-bundle.json)
  --port N            doctor: the local node's console port (default: from
                      CAPSULES_HOST_CONSOLE_URL or MESH_LLM_CONSOLE_URL, else 3131)

examples:
  capsules list
  capsules summary --since 2026-12-01 --json
  capsules show c6eaad59
  capsules receipt c6eaad59 --out receipt.html
  capsules receipt c6eaad59 --bundle --out receipt.json
  capsules doctor --json

exit codes: 0 done, 1 failed, 2 wrong usage, 3 no such request, or an id that names more than one.
With --json an error is {\"error\": {\"code\": \"<failed|usage|not_found|ambiguous>\", \"message\": \"...\"}} on stderr.
";

#[derive(Debug, Default)]
struct Options {
    json: bool,
    data_dir: Option<PathBuf>,
    since: Option<String>,
    out: Option<PathBuf>,
    bundle: bool,
    id: Option<String>,
    port: Option<u16>,
}

fn parse(args: &[String]) -> Result<Options, String> {
    let mut options = Options::default();
    let mut rest = args.iter();
    while let Some(arg) = rest.next() {
        match arg.as_str() {
            "--json" => options.json = true,
            "--bundle" => options.bundle = true,
            "--data-dir" | "--since" | "--out" | "--port" => {
                let value = rest
                    .next()
                    .filter(|v| !v.is_empty() && !v.starts_with("--"))
                    .ok_or_else(|| format!("{arg} needs a value"))?;
                match arg.as_str() {
                    "--data-dir" => options.data_dir = Some(PathBuf::from(value)),
                    "--since" if value.len() == 10 => options.since = Some(value.clone()),
                    "--since" => return Err("--since takes YYYY-MM-DD".into()),
                    "--port" => {
                        options.port =
                            Some(value.parse().map_err(|_| "--port takes a port number")?)
                    }
                    _ => options.out = Some(PathBuf::from(value)),
                }
            }
            flag if flag.starts_with("--") => return Err(format!("unknown option {flag}")),
            // An id copied with its label: `local alias digest:…`.
            "local"
                if options.id.is_none()
                    && rest
                        .as_slice()
                        .first()
                        .is_some_and(|a| a == "alias" || a == "alias:") =>
            {
                rest.next();
            }
            id if options.id.is_none() => {
                let bare = id
                    .strip_prefix("local alias ")
                    .or_else(|| id.strip_prefix("local alias: "))
                    .unwrap_or(id);
                options.id = Some(bare.to_string());
            }
            extra => return Err(format!("unexpected argument {extra}")),
        }
    }
    Ok(options)
}

fn fail(json: bool, code: &str, message: &str, exit: i32) -> i32 {
    if json {
        eprintln!("{}", json!({"error": {"code": code, "message": message}}));
    } else {
        eprintln!("capsules: {message}");
    }
    exit
}

/// Run a terminal command: `args` are everything after the program name.
/// `operations` gives the plugin's declared operations (name, description).
pub fn cli(args: &[String], operations: &dyn Fn() -> Vec<(String, String)>) -> i32 {
    let Some(command) = args.first().map(String::as_str) else {
        print!("{HELP}");
        return 0;
    };
    if matches!(command, "help" | "--help" | "-h") {
        print!("{HELP}");
        return 0;
    }
    if args[1..].iter().any(|a| a == "--help" || a == "-h") {
        print!("{HELP}");
        return 0;
    }
    let options = match parse(&args[1..]) {
        Ok(options) => options,
        Err(message) => {
            return fail(
                args.iter().any(|a| a == "--json"),
                "usage",
                &message,
                EXIT_USAGE,
            )
        }
    };
    if args[1..].iter().any(|a| a == "--help" || a == "-h") {
        print!("{HELP}");
        return 0;
    }
    match command {
        "ops" => {
            let ops = operations();
            if options.json {
                let items: Vec<Value> = ops
                    .iter()
                    .map(|(name, description)| json!({"name": name, "description": description}))
                    .collect();
                println!("{}", json!({"operations": items}));
            } else {
                for (name, description) in ops {
                    println!("{name:<34} {}", first_line(&description));
                }
            }
            0
        }
        "list" | "summary" | "show" | "receipt" => ledger_command(command, &options),
        "doctor" => doctor(&options),
        other => fail(
            options.json,
            "usage",
            &format!("unknown command {other}; try `capsules --help`"),
            EXIT_USAGE,
        ),
    }
}

fn first_line(text: &str) -> &str {
    text.lines().next().unwrap_or("").trim()
}

fn data_dir_of(options: &Options) -> Result<PathBuf, String> {
    match &options.data_dir {
        Some(dir) => Ok(dir.clone()),
        None => crate::data_dir::data_dir().map_err(|e| format!("{e:#}")),
    }
}

/// Rows, the provider books no row carries, and the payments made that no
/// request is known for.
pub(crate) type Books = (Vec<Value>, Vec<Value>, Vec<Value>);

/// The Exchanges pane's rows, and the provider books of the money no row
/// carries, read from the ledger without the writer lock.
pub(crate) fn rows_of(ledger_dir: &Path) -> Result<Books, String> {
    // The panes read an unreadable ledger as an empty one; a person asking
    // what was paid must be told instead.
    crate::chain_store::chain_text(ledger_dir).map_err(|e| {
        format!(
            "the ledger at {} is not readable: {e}",
            ledger_dir.display()
        )
    })?;
    let payload = crate::evidence_routes::pane_json(ledger_dir, "pane-c", None)
        .map_err(|e| format!("the ledger is not readable: {e}"))?;
    let list = |key: &str| {
        payload
            .get(key)
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    };
    let mut rows = list("rows");
    let unlisted = list("settlement_provider_unlisted");
    let unmatched = list("settlement_unmatched");
    // The pane embeds this node's own record only on a paired row: read the
    // others by their capsule id, so a one-sided request still has its model,
    // tokens and client nonce.
    let records: std::collections::HashMap<String, Value> =
        crate::evidence_panes::read_capsule_records(ledger_dir)
            .into_iter()
            .filter_map(|r| Some((r.get("capsule_id")?.as_str()?.to_string(), r)))
            .collect();
    for row in &mut rows {
        if row.pointer("/mine/record").is_some_and(|r| !r.is_null()) {
            continue;
        }
        let found = row
            .pointer("/mine/capsule_id")
            .and_then(Value::as_str)
            .and_then(|id| records.get(id))
            .cloned();
        if let (Some(record), Some(mine)) =
            (found, row.get_mut("mine").and_then(Value::as_object_mut))
        {
            mine.insert("record".into(), record);
        }
    }
    Ok((rows, unlisted, unmatched))
}

fn ledger_command(command: &str, options: &Options) -> i32 {
    let data_dir = match data_dir_of(options) {
        Ok(dir) => dir,
        Err(message) => return fail(options.json, "failed", &message, EXIT_FAILED),
    };
    let ledger_dir = data_dir.join("ledger");
    if !ledger_dir.is_dir() {
        let message = format!("no ledger at {}; pass --data-dir", ledger_dir.display());
        return fail(options.json, "failed", &message, EXIT_FAILED);
    }
    let (rows, unlisted, unmatched) = match rows_of(&ledger_dir) {
        Ok(read) => read,
        Err(message) => return fail(options.json, "failed", &message, EXIT_FAILED),
    };
    match command {
        "list" => {
            let lines = paid_lines(&rows);
            if options.json {
                println!(
                    "{}",
                    json!({"requests": lines.iter().map(Line::json).collect::<Vec<_>>()})
                );
            } else {
                print!("{}", list_text(&lines, unlisted_msat(&unlisted, None)));
            }
            0
        }
        "summary" => {
            let mut summary = summarise(&rows, &unlisted, options.since.as_deref());
            add_unmatched(&mut summary, &rows, &unmatched, options.since.as_deref());
            if options.json {
                println!("{summary}");
            } else {
                print!("{}", summary_text(&summary));
            }
            0
        }
        "show" | "receipt" => {
            let Some(id) = options.id.as_deref() else {
                return fail(
                    options.json,
                    "usage",
                    &format!("{command} needs an id"),
                    EXIT_USAGE,
                );
            };
            let row = match lookup(&rows, id) {
                Found::One(row) => row,
                Found::Ambiguous(rows) => {
                    return fail(
                        options.json,
                        "ambiguous",
                        &ambiguous_text(id, &rows),
                        EXIT_NOT_FOUND,
                    )
                }
                Found::Nothing => {
                    return fail(
                        options.json,
                        "not_found",
                        &not_found_text(id),
                        EXIT_NOT_FOUND,
                    )
                }
            };
            if command == "show" {
                // Asked of this node's own record, whatever the row's payment
                // books hold: the deal is read from the log.
                let invoiced = row
                    .pointer("/mine/capsule_id")
                    .and_then(Value::as_str)
                    .filter(|_| row["role_tag"] == json!("ASKED"))
                    .and_then(|capsule| {
                        crate::deal_receipt::invoiced_on(&data_dir, &ledger_dir, capsule)
                    });
                if options.json {
                    println!("{}", with_invoiced(row, invoiced.as_ref()));
                } else {
                    print!("{}", show_text(row, invoiced.as_ref()));
                }
                0
            } else {
                receipt(row, &data_dir, options)
            }
        }
        _ => EXIT_USAGE,
    }
}

// ---- rows -------------------------------------------------------------

/// Whether the requester's own agreement spend passed its cap, judged from
/// the figures: a request-count limit reached first (`over_count`) does not
/// hide it.
fn spend_over_cap(row: &Value) -> bool {
    let agreement = &row["agreement"];
    if agreement["side"] == json!("provider") {
        return false;
    }
    let spend = &agreement["spend"];
    matches!(
        (spend["observed_msat"].as_u64(), spend["spend_cap_msat"].as_u64()),
        (Some(observed), Some(cap)) if observed > cap
    )
}

/// One paid request, as `list` shows it.
#[derive(Debug, PartialEq)]
pub struct Line {
    pub time: String,
    pub exchange_key: String,
    /// The id both sides share, when this request has one.
    pub subject_id: Option<String>,
    /// This node's own name for the request.
    pub local_alias: String,
    pub side: &'static str,
    pub counterparty: String,
    pub model: String,
    pub tokens: String,
    pub msat: u64,
    pub both_agree: bool,
    /// False where this command cannot judge agreement (a served row, or
    /// no digest comparison recorded): shown as "not checked", never "no".
    pub agree_checked: bool,
    pub over_cap: bool,
}

impl Line {
    fn agree_text(&self) -> &'static str {
        match (self.agree_checked, self.both_agree) {
            (false, _) => "not checked",
            (true, true) => "yes",
            (true, false) => "no",
        }
    }

    /// The shared id, or the local alias marked as this node's own.
    fn id_text(&self) -> String {
        match &self.subject_id {
            Some(id) => id.clone(),
            None => format!("local alias {}", self.local_alias),
        }
    }

    fn json(&self) -> Value {
        json!({
            "time": self.time,
            "exchange_key": self.exchange_key,
            "subject_id": self.subject_id,
            "local_alias": self.local_alias,
            "side": self.side,
            "counterparty": self.counterparty,
            "model": self.model,
            "tokens": self.tokens,
            "amount_msat": self.msat,
            "both_sides_agree": self.both_agree,
            "agreement_checked": self.agree_checked,
            "over_cap": self.over_cap,
        })
    }
}

fn entries(book: &Value) -> impl Iterator<Item = &Value> {
    book.get("entries")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|entry| {
            entry.get("source").and_then(Value::as_str) == Some("wallet_reported")
                && entry
                    .get("phase")
                    .and_then(Value::as_str)
                    .is_some_and(|p| p.ends_with("_settlement_observed"))
        })
}

/// What this node's wallet paid (a payer book) or credited (a provider book;
/// the amount recorded when the wallet gives no credited figure), over the
/// payments dated `since` or later. A payment is dated by its own record,
/// never its row's, so it never moves when its request is sealed; one with no
/// time counts only when no `since` is asked.
fn book_msat(book: &Value, side: &str, since: Option<&str>) -> u64 {
    entries(book)
        .filter(|e| {
            since.is_none_or(|day| {
                e.get("timestamp")
                    .and_then(Value::as_str)
                    .is_some_and(|t| t.get(..10) >= Some(day))
            })
        })
        .filter_map(|e| {
            (side == "received")
                .then(|| e.get("credited_msat").and_then(Value::as_u64))
                .flatten()
                .or_else(|| e.get("amount_msat").and_then(Value::as_u64))
        })
        .sum()
}

/// One request's book, counted once however many rows carry it.
fn book_key(book: &Value, row: &Value) -> String {
    let mut ids: Vec<&str> = book
        .get("exchange_ids")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    ids.sort_unstable();
    if ids.is_empty() {
        format!("row:{}", row["exchange_key"].as_str().unwrap_or(""))
    } else {
        format!("ids:{}", ids.join(" "))
    }
}

/// A node by its short id; a signing key keeps its `key:` label, never
/// passed off as a node id (the pane keys a peer row by key first).
fn short(id: &str) -> String {
    let (kind, bare) = id.split_once(':').unwrap_or(("", id));
    if bare.len() >= 10 && bare.bytes().all(|b| b.is_ascii_hexdigit()) {
        let head = bare[..10].to_ascii_lowercase();
        return if kind == "key" {
            format!("key:{head}")
        } else {
            head
        };
    }
    id.to_string()
}

fn poc(row: &Value) -> Option<&Value> {
    row.pointer("/mine/record/model_attestation/compute_attestation/x-mesh-poc-v1")
}

/// The model this node's own record names: the canonical ref, else the model
/// the request named (a local GGUF's hash id and "auto" are no name). `-`
/// when the record names none.
fn model_of(row: &Value) -> String {
    // The request's own string is printed, so one with control characters (a
    // newline forging a line, a terminal escape) is no name.
    let canonical = poc(row).and_then(|p| {
        p.pointer("/serving_provenance/model_canonical_ref")
            .or_else(|| p.pointer("/serving_provenance/model/canonical_ref"))
    });
    let asked = row
        .pointer("/mine/record/model_attestation/model_id")
        .filter(|m| {
            m.as_str().is_some_and(|m| {
                !matches!(m, "" | "auto" | "unknown") && !m.starts_with("local-gguf/")
            })
        });
    // A record states an unknown canonical ref as `null`.
    canonical
        .and_then(Value::as_str)
        .filter(|m| !m.chars().any(char::is_control))
        .or(asked
            .and_then(Value::as_str)
            .filter(|m| !m.chars().any(char::is_control)))
        .unwrap_or("-")
        .to_string()
}

/// The tokens of a request as the exchange record states them (a served
/// request's usage), `-` when it holds none. Lists and their JSON read this:
/// the billed count is shown only where its label can be (`show`).
fn tokens_of(row: &Value) -> String {
    exchange_tokens(row).unwrap_or_else(|| "-".into())
}

fn exchange_tokens(row: &Value) -> Option<String> {
    let usage = poc(row).and_then(|p| p.pointer("/serving_provenance/usage"));
    let get = |k: &str| usage.and_then(|u| u.get(k)).and_then(Value::as_u64);
    match (get("prompt_tokens"), get("completion_tokens")) {
        (None, None) => None,
        (p, c) => Some(format!(
            "{} -> {}",
            p.map_or("?".into(), |n| n.to_string()),
            c.map_or("?".into(), |n| n.to_string())
        )),
    }
}

/// The label a billed count carries on a person's screen.
const BILLED_USAGE_LABEL: &str = "provider's statement of what it billed";

/// What `show` prints for a request's tokens. A request this node paid for
/// (its row carries a payer settlement book) shows the seller's billed counts
/// from that book, labelled as the provider's statement, and `-` when the book
/// holds none: never an inference count presented as what it was charged for.
/// Any other request shows the exchange record's usage, else `-`. Only a
/// record labelled `provider_billed` counts as billed.
fn tokens_and_source(row: &Value) -> (String, Option<&'static str>) {
    let paid = row
        .pointer("/settlement/observed_by")
        .and_then(Value::as_str)
        == Some("payer");
    let billed = row
        .pointer("/settlement/billed_usage")
        .filter(|b| b["usage_source"] == "provider_billed");
    if let (Some(p), Some(c)) = (
        billed.and_then(|b| b["prompt_tokens"].as_u64()),
        billed.and_then(|b| b["completion_tokens"].as_u64()),
    ) {
        return (format!("{p} -> {c}"), Some(BILLED_USAGE_LABEL));
    }
    if paid {
        return ("-".into(), None);
    }
    (tokens_of(row), None)
}

/// The rows a wallet paid on or received on, each request once.
pub fn paid_lines(rows: &[Value]) -> Vec<Line> {
    lines_since(rows, None)
}

/// What the wallet received on requests no row lists, from `since` on.
fn unlisted_msat(unlisted: &[Value], since: Option<&str>) -> u64 {
    unlisted
        .iter()
        .map(|book| book_msat(book, "received", since))
        .sum()
}

fn unlisted_text(msat: u64) -> String {
    format!("{} msat received that no request lists.", grouped(msat))
}

/// [`paid_lines`], counting only the payments dated `since` or later.
fn lines_since(rows: &[Value], since: Option<&str>) -> Vec<Line> {
    let mut counted = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for row in rows {
        for (field, side) in [("settlement", "paid"), ("provider_settlement", "received")] {
            let Some(book) = row.get(field).filter(|b| !b.is_null()) else {
                continue;
            };
            let msat = book_msat(book, side, since);
            if msat == 0 || !counted.insert(format!("{side}:{}", book_key(book, row))) {
                continue;
            }
            out.push(Line {
                time: row["timestamp"].as_str().unwrap_or("-").to_string(),
                exchange_key: row["exchange_key"].as_str().unwrap_or("").to_string(),
                subject_id: row["subject_id"].as_str().map(str::to_string),
                local_alias: local_alias(row).to_string(),
                side,
                counterparty: row["counterparty"].as_str().map_or("-".into(), short),
                model: model_of(row),
                tokens: tokens_of(row),
                msat,
                // Only a request this node made: on a served row the page
                // also checks the record is signed by the key the requester
                // announced, which this command cannot do, so it never says
                // "yes" there.
                both_agree: row.pointer("/mine/role").and_then(Value::as_str) != Some("served")
                    && row.pointer("/digest_match/state").and_then(Value::as_str)
                        == Some("verified")
                    && row.pointer("/theirs/state").and_then(Value::as_str) != Some("absent")
                    && row.pointer("/theirs/signature_ok") == Some(&json!(true)),
                agree_checked: row.pointer("/mine/role").and_then(Value::as_str) != Some("served")
                    && matches!(
                        row.pointer("/digest_match/state").and_then(Value::as_str),
                        Some("verified" | "failed")
                    ),
                over_cap: spend_over_cap(row),
            });
        }
    }
    out
}

fn sats(msat: u64) -> String {
    let whole = msat / 1000;
    let part = msat % 1000;
    if part == 0 {
        format!("{whole} {}", if whole == 1 { "sat" } else { "sats" })
    } else {
        format!(
            "{whole}.{} sats",
            format!("{part:03}").trim_end_matches('0')
        )
    }
}

/// "3,100 msat · 3.1 sats", as the page writes it.
pub fn amount_text(msat: u64) -> String {
    format!("{} msat · {}", grouped(msat), sats(msat))
}

/// An msat figure with thousands separators.
fn grouped(msat: u64) -> String {
    let digits = msat.to_string();
    let mut grouped = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            grouped.push(',');
        }
        grouped.push(c);
    }
    grouped
}

/// What `list` prints: the table, or with nothing to put in it the money no
/// request lists when there is some.
fn list_text(lines: &[Line], unlisted_msat: u64) -> String {
    if lines.is_empty() && unlisted_msat > 0 {
        return format!("{}\n", unlisted_text(unlisted_msat));
    }
    table(lines)
}

fn table(lines: &[Line]) -> String {
    if lines.is_empty() {
        return "No payments to list.\n".into();
    }
    // The header and the rows share one set of widths.
    let mut out = format!(
        "{:<21} {:<13} {:<20} {:<13} {:<30} {:<12} {:<8} {}\n",
        "time", "counterparty", "model", "tokens", "amount", "agree", "over cap", "id"
    );
    for l in lines {
        out.push_str(&format!(
            "{:<21} {:<13} {:<20} {:<13} {:<30} {:<12} {:<8} {}\n",
            l.time.chars().take(20).collect::<String>(),
            l.counterparty,
            l.model.chars().take(20).collect::<String>(),
            l.tokens,
            format!(
                "{} {}",
                if l.side == "paid" { "paid" } else { "received" },
                amount_text(l.msat)
            ),
            l.agree_text(),
            if l.over_cap { "OVER CAP" } else { "-" },
            l.id_text(),
        ));
    }
    out
}

/// Add what this node paid that no request is known for (from `since` on, UTC
/// days) to a summary's spend: once per payment hash, never one a row's book
/// already holds. A payment with no settlement time counts only for all time.
pub fn add_unmatched(
    summary: &mut Value,
    rows: &[Value],
    unmatched: &[Value],
    since: Option<&str>,
) {
    let on_rows: std::collections::HashSet<&str> = rows
        .iter()
        .filter_map(|row| row.get("settlement"))
        .flat_map(entries)
        // One dated before `since` is not in this period's spend.
        .filter(|entry| {
            since.is_none_or(|day| {
                entry
                    .get("timestamp")
                    .and_then(Value::as_str)
                    .is_some_and(|t| t.get(..10) >= Some(day))
            })
        })
        .filter_map(|entry| entry.get("payment_hash")?.as_str())
        .collect();
    let msat: u64 = unmatched
        .iter()
        .filter(|p| {
            p["payment_hash"]
                .as_str()
                .is_some_and(|h| !on_rows.contains(h))
        })
        .filter(|p| {
            since.is_none_or(|day| {
                p["settled_at_ms"]
                    .as_i64()
                    .and_then(chrono::DateTime::from_timestamp_millis)
                    .is_some_and(|at| at.format("%Y-%m-%d").to_string().as_str() >= day)
            })
        })
        .filter_map(|p| p["amount_msat"].as_u64())
        .sum();
    let spent = summary["spent_msat"].as_u64().unwrap_or(0);
    summary["spent_msat"] = json!(spent.saturating_add(msat));
    summary["paid_no_request_msat"] = json!(msat);
}

/// Spent and earned over the rows (from `since` on, UTC days), and every
/// agreement whose own cumulative spend passed its own cap.
pub fn summarise(rows: &[Value], unlisted: &[Value], since: Option<&str>) -> Value {
    let kept: Vec<&Value> = rows
        .iter()
        .filter(|row| {
            since.is_none_or(|day| {
                row["timestamp"]
                    .as_str()
                    .is_some_and(|t| t.get(..10) >= Some(day))
            })
        })
        .collect();
    // Money is dated per payment, not per row (`book_msat`).
    let lines = lines_since(rows, since);
    let spent: u64 = lines
        .iter()
        .filter(|l| l.side == "paid")
        .map(|l| l.msat)
        .sum();
    let unlisted = unlisted_msat(unlisted, since);
    let earned: u64 = unlisted
        + lines
            .iter()
            .filter(|l| l.side == "received")
            .map(|l| l.msat)
            .sum::<u64>();
    // Each agreement's latest snapshot, by its position in the agreement's
    // own count: the running total only grows, so the latest says whether
    // the cap was passed, and rows seen in any order agree.
    struct Snapshot {
        position: u64,
        observed: u64,
        lower_bound: bool,
        cap: u64,
    }
    let mut latest: std::collections::BTreeMap<String, Snapshot> = Default::default();
    for row in &kept {
        let agreement = &row["agreement"];
        if agreement["side"] == json!("provider") {
            continue;
        }
        let Some(spend) = agreement.get("spend") else {
            continue;
        };
        let key = agreement["acceptance_digest"].as_str().map_or_else(
            || format!("cap:{}", spend["spend_cap_msat"]),
            str::to_string,
        );
        let snapshot = Snapshot {
            position: agreement
                .pointer("/count/position")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            observed: spend["observed_msat"].as_u64().unwrap_or(0),
            lower_bound: spend["lower_bound"] == json!(true),
            cap: spend["spend_cap_msat"].as_u64().unwrap_or(0),
        };
        // Same position: keep the one that admits it is a lower bound.
        let newer = latest.get(&key).is_none_or(|have| {
            snapshot.position > have.position
                || (snapshot.position == have.position && snapshot.lower_bound && !have.lower_bound)
        });
        if newer {
            latest.insert(key, snapshot);
        }
    }
    let (mut over_cap, mut within_cap, mut cap_not_judged) = (vec![], vec![], vec![]);
    for snap in latest.values() {
        let entry = json!({
            "observed_msat": snap.observed,
            "lower_bound": snap.lower_bound,
            "spend_cap_msat": snap.cap,
        });
        if snap.observed > snap.cap {
            let mut over = entry;
            over["note"] = json!("this plugin does not enforce it.");
            over_cap.push(over);
        } else if snap.lower_bound {
            // A payment's amount is missing: the cap cannot be judged yet.
            cap_not_judged.push(entry);
        } else {
            within_cap.push(entry);
        }
    }
    json!({
        "since": since,
        "spent_msat": spent,
        "earned_msat": earned,
        "earned_unlisted_msat": unlisted,
        "requests_paid": lines.iter().filter(|l| l.side == "paid").count(),
        "requests_received": lines.iter().filter(|l| l.side == "received").count(),
        "over_cap": over_cap,
        "within_cap": within_cap,
        "cap_not_judged": cap_not_judged,
        "cap_basis": "agreement_total",
    })
}

fn summary_text(summary: &Value) -> String {
    let since = summary["since"]
        .as_str()
        .map_or("all time".to_string(), |d| format!("since {d}"));
    let mut out = format!(
        "Paid ({since}): {}\nReceived ({since}): {}\n",
        amount_text(summary["spent_msat"].as_u64().unwrap_or(0)),
        amount_text(summary["earned_msat"].as_u64().unwrap_or(0)),
    );
    if let Some(msat) = summary["paid_no_request_msat"].as_u64().filter(|m| *m > 0) {
        out.push_str(&format!(
            "Paid includes {} that no request on this device matches.\n",
            amount_text(msat)
        ));
    }
    out.push_str("Counts only payments the host reported, not a wallet balance.\n");
    let unlisted = summary["earned_unlisted_msat"].as_u64().unwrap_or(0);
    if unlisted > 0 {
        out.push_str(&format!("Includes {}\n", unlisted_text(unlisted)));
    }
    for over in summary["over_cap"].as_array().into_iter().flatten() {
        out.push_str(&format!(
            "OVER THE SPEND CAP (agreement total, not limited to the period): {}{} spent against a {} cap; {}\n",
            if over["lower_bound"] == json!(true) {
                "at least "
            } else {
                ""
            },
            amount_text(over["observed_msat"].as_u64().unwrap_or(0)),
            amount_text(over["spend_cap_msat"].as_u64().unwrap_or(0)),
            over["note"].as_str().unwrap_or(""),
        ));
    }
    for within in summary["within_cap"].as_array().into_iter().flatten() {
        out.push_str(&format!(
            "Within the spend cap (agreement total, not limited to the period): {} spent against a {} cap\n",
            amount_text(within["observed_msat"].as_u64().unwrap_or(0)),
            amount_text(within["spend_cap_msat"].as_u64().unwrap_or(0)),
        ));
    }
    for unjudged in summary["cap_not_judged"].as_array().into_iter().flatten() {
        out.push_str(&format!(
            "Spend cap not judged yet (agreement total; a payment's amount is missing): at least {} spent against a {} cap\n",
            amount_text(unjudged["observed_msat"].as_u64().unwrap_or(0)),
            amount_text(unjudged["spend_cap_msat"].as_u64().unwrap_or(0)),
        ));
    }
    out
}

/// This node's own name for a row (`local_alias`).
fn local_alias(row: &Value) -> &str {
    row["local_alias"]
        .as_str()
        .or_else(|| row["exchange_key"].as_str())
        .unwrap_or("")
}

/// The id a row is printed with: the shared id, else the local alias.
fn printed_id(row: &Value) -> &str {
    row["subject_id"]
        .as_str()
        .unwrap_or_else(|| local_alias(row))
}

/// The id a command wrote for, labelled as what it is.
fn id_line(row: &Value) -> String {
    let label = if row["subject_id"].is_string() {
        "request"
    } else {
        "local alias"
    };
    format!("{label}: {}", printed_id(row))
}

/// Whether `id` selects any of `rows`, for tests of the rows themselves.
#[cfg(test)]
pub(crate) fn names_a_row(rows: &[Value], id: &str) -> bool {
    !matches!(lookup(rows, id), Found::Nothing)
}

/// Every id a row answers to: its request/exchange ids, exchange key, record
/// ids, client nonce and payment hashes.
fn ids_of(row: &Value) -> Vec<String> {
    let mut ids = Vec::new();
    let mut push = |v: Option<&Value>| {
        // "unknown" is what a record carries when it has no exchange id: it
        // names no request.
        if let Some(s) = v
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty() && *s != "unknown")
        {
            if !ids.iter().any(|held| held == s) {
                ids.push(s.to_string());
            }
        }
    };
    push(row.get("exchange_key"));
    push(row.get("subject_id"));
    push(row.get("local_alias"));
    push(row.pointer("/mine/capsule_id"));
    // A half that may be another request's does not name this one.
    if row["half_unproven"] != true {
        push(row.pointer("/theirs/capsule_id"));
        // The other node's own exchange id. A reply's `X-Exchange-Id` is the
        // calling node's, so this is how the serving node finds a request by
        // the id its caller holds (#849).
        push(row.pointer(
            "/theirs/record/model_attestation/compute_attestation/x-mesh-poc-v1/serving_provenance/exchange_id",
        ));
    }
    push(poc(row).and_then(|p| p.get("client_nonce")));
    push(poc(row).and_then(|p| p.pointer("/serving_provenance/exchange_id")));
    for field in ["settlement", "provider_settlement"] {
        let Some(book) = row.get(field).filter(|b| !b.is_null()) else {
            continue;
        };
        for id in book
            .get("exchange_ids")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            push(Some(id));
        }
        for entry in book
            .get("entries")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            push(entry.get("payment_hash"));
            push(entry.get("capsule_id"));
        }
    }
    ids
}

/// What an id names on this node.
enum Found<'a> {
    One(&'a Value),
    /// More than one request: never guess one.
    Ambiguous(Vec<&'a Value>),
    Nothing,
}

/// The row an id names, by an exact id or an unambiguous prefix of at least
/// 6 characters. An id that names more than one row names none: `show` must
/// never answer with the wrong request. A `digest:` id is matched whole: the
/// request body's digest alone, or any prefix of it, is shared by every
/// request with that body, on every node.
fn lookup<'a>(rows: &'a [Value], id: &str) -> Found<'a> {
    let found = |hits: Vec<&'a Value>| match hits.as_slice() {
        [] => Found::Nothing,
        [row] => Found::One(row),
        _ => Found::Ambiguous(hits),
    };
    let pick = |matches: &dyn Fn(&str) -> bool| {
        found(
            rows.iter()
                .filter(|row| ids_of(row).iter().any(|i| matches(i)))
                .collect(),
        )
    };
    match pick(&|i| i == id) {
        Found::Nothing if id.starts_with("digest") => {
            let same_body: Vec<&Value> = rows
                .iter()
                .filter(|row| !id.contains('@') && local_alias(row).starts_with(id))
                .collect();
            if same_body.len() > 1 {
                Found::Ambiguous(same_body)
            } else {
                Found::Nothing
            }
        }
        Found::Nothing if id.len() >= 6 => pick(&|i| i.starts_with(id)),
        found => found,
    }
}

/// An id no row answers to. One shaped like the host's exchange ids may be the
/// other node's, which this node holds only with that node's record.
fn not_found_text(id: &str) -> String {
    let text = format!("{id} is not found on this node");
    let exchange_id = id.len() == 36 && id.matches('-').count() == 4;
    if exchange_id {
        format!(
            "{text}. A reply's X-Exchange-Id is the id on the node your client sent the request to: \
             another node finds it once that node's record of the request has arrived and is matched to it"
        )
    } else {
        text
    }
}

/// What a refused ambiguous id could mean: each request it names.
fn ambiguous_text(id: &str, rows: &[&Value]) -> String {
    let mut out = format!("{id} names more than one request on this node:");
    for row in rows {
        out.push_str(&format!(
            "\n  {}  local alias: {}",
            row["timestamp"].as_str().unwrap_or("-"),
            local_alias(row)
        ));
    }
    out.push_str("\nName one by its local alias.");
    out
}

/// `show --json`'s row: the agreed amount only where signed records hold it,
/// and always how that check came out.
pub(crate) fn with_invoiced(row: &Value, invoiced: Option<&Invoiced>) -> Value {
    let mut row = row.clone();
    if let Some(Invoiced::Signed {
        msat,
        record_sealed_at,
    }) = invoiced
    {
        row["invoiced_when_deal_agreed"] =
            json!({"msat": msat, "record_sealed_at": record_sealed_at});
    }
    let result = match invoiced {
        Some(Invoiced::Signed { .. }) => "matches",
        Some(Invoiced::NotYet) => "not_signed_yet",
        Some(Invoiced::FileDiffers) => "file_differs",
        Some(Invoiced::Unreadable(_)) => "cannot_check",
        None => "no_amount",
    };
    let mut check = json!({"result": result});
    if let Some(warning) = invoiced.and_then(Invoiced::warning) {
        check["warning"] = json!(warning);
    }
    row["invoiced_when_deal_agreed_check"] = check;
    row
}

pub(crate) fn show_text(row: &Value, invoiced: Option<&Invoiced>) -> String {
    let lines = paid_lines(std::slice::from_ref(row));
    let ids = if row["subject_id"].is_string() {
        format!("  local alias: {}\n", local_alias(row))
    } else {
        "  no shared id: client sent no nonce\n  this is a local alias\n".to_string()
    };
    let amount_line =
        |stated: String| format!("  amount invoiced when the deal was agreed: {stated}\n");
    // A fault is read first, before the rest of the deal.
    let fault = invoiced
        .and_then(Invoiced::warning)
        .map_or_else(String::new, |w| amount_line(format!("not shown. {w}")));
    let mut out = format!(
        "Request {}\n{fault}{ids}  role: {}\n  time: {}\n  counterparty: {}\n  model: {}\n  tokens: {}\n",
        printed_id(row),
        row["role_tag"].as_str().unwrap_or("-"),
        row["timestamp"].as_str().unwrap_or("-"),
        row["counterparty"].as_str().map_or("-".into(), short),
        model_of(row),
        match tokens_and_source(row) {
            (text, Some(source)) => format!("{text} ({source})"),
            (text, None) => text,
        },
    );
    match lines.first() {
        Some(l) => out.push_str(&format!(
            "  {}: {}\n  both sides agree: {}\n",
            if l.side == "paid" {
                "your wallet made this payment"
            } else {
                "your wallet received this payment"
            },
            amount_text(l.msat),
            l.agree_text(),
        )),
        None => out.push_str("  no payment amount to display for this request\n"),
    }
    match invoiced {
        Some(Invoiced::Signed {
            msat,
            record_sealed_at,
        }) => out.push_str(&amount_line(format!(
            "{}, matches this node's signed record (sealed {record_sealed_at})",
            amount_text(*msat)
        ))),
        Some(Invoiced::NotYet) => out.push_str(&amount_line(
            "not shown yet. It appears once this node has signed the deal's report.".to_string(),
        )),
        Some(Invoiced::FileDiffers | Invoiced::Unreadable(_)) | None => {}
    }
    out.push_str(&format!("  ids: {}\n", ids_of(row).join(", ")));
    out
}

/// Which receipt a row can ask for: the web view's rule (`receiptRequest`).
/// A payer asks by its own record; a provider only when its payment record
/// names exactly one exchange.
#[derive(Debug, PartialEq)]
enum ReceiptTarget<'a> {
    Payer(&'a str),
    Provider(&'a str),
}

fn receipt_target(row: &Value) -> Result<ReceiptTarget<'_>, String> {
    let payer_book = row
        .get("settlement")
        .filter(|b| !b.is_null() && b["state"] != json!("terms_only"));
    if let Some(capsule) = row
        .pointer("/mine/capsule_id")
        .and_then(Value::as_str)
        .filter(|_| row["role_tag"] == json!("ASKED") && payer_book.is_some())
    {
        return Ok(ReceiptTarget::Payer(capsule));
    }
    let own_half = matches!(row["role_tag"].as_str(), Some("SERVED" | "FAILED"));
    let book = row.get("provider_settlement").filter(|b| !b.is_null());
    let ids = book
        .filter(|b| b["state"] != json!("terms_only"))
        .and_then(|b| b["exchange_ids"].as_array())
        .filter(|_| own_half);
    match ids.map(Vec::as_slice) {
        Some([only]) if only.as_str().is_some() => {
            Ok(ReceiptTarget::Provider(only.as_str().unwrap_or_default()))
        }
        Some([_, _, ..]) => Err("this node's payment record names more than one exchange for this request, so there is no single receipt to write".into()),
        _ => Err("there is no receipt for this request: no payment record names it".into()),
    }
}

/// Create `path` and write `bytes` to it, never over an existing file: a
/// second receipt must not erase the first. Only a file this call created is
/// removed when its write fails.
fn write_new(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .and_then(|mut file| {
            file.write_all(bytes).inspect_err(|_| {
                let _ = std::fs::remove_file(path);
            })
        })
}

/// What the node answers for the receipt `target` names, through the same
/// `answer()` the web view's routes call (so the same id checks apply): the
/// bundle's JSON text, or the node's own refusal. Unlike those routes, this
/// reads the ledger without the writer lock and cuts no checkpoint, so a
/// payment no signed checkpoint covers yet is a refusal here, in the node's words.
fn receipt_answer(
    target: &ReceiptTarget<'_>,
    data_dir: &Path,
) -> Result<Result<String, String>, String> {
    let ledger_dir = data_dir.join("ledger");
    let key_id = std::fs::read_to_string(data_dir.join("keys").join("node-key.pem"))
        .map_err(|e| e.to_string())
        .and_then(|pem| {
            crate::producer::keys::load_signing_key_pem(&pem).map_err(|e| e.to_string())
        })
        .map(|key| crate::commitment::key_id(&key))
        .map_err(|why| format!("the node's key is not readable: {why}"))?;
    let answer = match target {
        ReceiptTarget::Payer(capsule) => {
            crate::deal_receipt::answer(&ledger_dir, &key_id, &json!(capsule))
        }
        ReceiptTarget::Provider(exchange) => {
            crate::provider_receipt::answer(&ledger_dir, &key_id, &json!(exchange))
        }
    }?;
    match (
        answer["state"].as_str(),
        answer["bundle"].as_str(),
        answer["why"].as_str(),
    ) {
        (Some("bundle"), Some(bundle), _) => Ok(Ok(bundle.to_string())),
        (Some("refused"), _, Some(why)) => Ok(Err(why.to_string())),
        _ => Err("the node answered something this command does not know".into()),
    }
}

/// Said when a served request's receipt leaves out a record the other side sent:
/// confirming it needs the keys their node announced, which only the running
/// node holds (#798).
const OTHER_SIDE_NOT_JUDGED: &str = "This command can't check the other side's record of a request you served, so this receipt doesn't list it. The web view's receipt may list it.";

fn leaves_their_record_unjudged(row: &Value, target: &ReceiptTarget<'_>, bundle: &str) -> bool {
    matches!(target, ReceiptTarget::Provider(_))
        && row["theirs"]["capsule_id"].is_string()
        && serde_json::from_str::<Value>(bundle).is_ok_and(|bundle| {
            bundle["extensions"]
                .get(crate::other_side::EXTENSION)
                .is_none()
        })
}

/// The `--json` line after a write: `--bundle` keeps its earlier shape
/// (`{"written": path}`); a page also says which page it is.
fn written_json(path: &Path, kind: &str) -> Value {
    let written = path.display().to_string();
    if kind == "bundle" {
        json!({"written": written})
    } else {
        json!({"written": written, "kind": kind})
    }
}

/// What the terminal says after a write (Sherlock2's wording, 2026-12-12).
fn written_text(path: &Path, kind: &str, why: &str) -> String {
    let path = path.display();
    match kind {
        "bundle" => format!("Wrote the receipt bundle to {path}"),
        "receipt" => format!("Wrote the receipt page to {path}"),
        // The record cannot be named: no checkpoint would change that.
        "no_receipt_yet" if [UNNAMED_DEAL_WHY, UNNAMED_INVOICE_WHY].contains(&why) => {
            format!("Wrote a page to {path} that says there is no receipt yet: {why}.")
        }
        "no_receipt_yet" => format!(
            "Wrote a page to {path} that says there is no receipt yet. The node has not signed a checkpoint that covers this payment; run this again later."
        ),
        // The node's own reason, as the page says it.
        _ => format!(
            "Wrote a page to {path} that says there is no receipt: {}.",
            why.trim_end_matches('.')
        ),
    }
}

/// `receipt <id>`: write the same receipt page the web view saves
/// (`receipt_page`), or with `--bundle` the bundle's JSON alone.
fn receipt(row: &Value, data_dir: &Path, options: &Options) -> i32 {
    let target = receipt_target(row);
    let mut why = String::new();
    let mut unjudged = false;
    let (bytes, default_name, kind) = if options.bundle {
        // The bundle's exact bytes, as before: no page, and no note when there is none.
        let target = match &target {
            Ok(target) => target,
            Err(why) => return fail(options.json, "failed", why, EXIT_FAILED),
        };
        match receipt_answer(target, data_dir) {
            Ok(Ok(bundle)) => {
                unjudged = leaves_their_record_unjudged(row, target, &bundle);
                (
                    bundle.into_bytes(),
                    "receipt-bundle.json".to_string(),
                    "bundle",
                )
            }
            Ok(Err(why)) | Err(why) => return fail(options.json, "failed", &why, EXIT_FAILED),
        }
    } else {
        let answer = match &target {
            Ok(target) => match receipt_answer(target, data_dir) {
                Ok(Ok(bundle)) => {
                    unjudged = leaves_their_record_unjudged(row, target, &bundle);
                    Some(crate::receipt_page::Answer::Bundle(bundle))
                }
                Ok(Err(why)) => Some(crate::receipt_page::Answer::Refused(why)),
                Err(why) => return fail(options.json, "failed", &why, EXIT_FAILED),
            },
            // The row names no single record: the web view saves a note, not an error.
            Err(_) => None,
        };
        let source = crate::receipt_page::classify(row, answer);
        let saved_at = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let key = row["exchange_key"].as_str().unwrap_or("");
        let request = crate::receipt_page::request_name(row);
        let again = crate::receipt_page::find_again(row);
        let page = crate::receipt_page::page(&source, key, &request, again.as_deref(), &saved_at);
        if let crate::receipt_page::Source::Note { why: said, .. } = &source {
            why = said.clone();
        }
        let kind = match &source {
            crate::receipt_page::Source::Bundle(_) => "receipt",
            crate::receipt_page::Source::Note { kind, .. } => kind,
        };
        (page.html.into_bytes(), page.file_name, kind)
    };
    let path = options
        .out
        .clone()
        .unwrap_or_else(|| PathBuf::from(default_name));
    match write_new(&path, &bytes) {
        Ok(()) => {
            // On stderr, so `--json` output stays one object.
            if unjudged {
                eprintln!("{OTHER_SIDE_NOT_JUDGED}");
            }
            if options.json {
                println!("{}", written_json(&path, kind));
            } else {
                println!("{}\n  {}", written_text(&path, kind, &why), id_line(row));
                if let (Ok(ReceiptTarget::Payer(capsule)), "receipt" | "bundle") = (&target, kind) {
                    if let Some(deal) =
                        crate::deal_receipt::deal_id(&data_dir.join("ledger"), capsule)
                    {
                        println!("  deal: {deal}");
                    }
                }
            }
            0
        }
        Err(e) => fail(
            options.json,
            "failed",
            &format!("{}: {e}", path.display()),
            EXIT_FAILED,
        ),
    }
}

// ---- doctor ------------------------------------------------------------

/// A finding, in plain words.
pub fn finding_text(finding: &Value) -> String {
    let words = |s: &str| s.replace('_', " ");
    format!(
        "{}: {} - {}",
        words(finding["check"].as_str().unwrap_or("check")),
        match finding["state"].as_str().unwrap_or("") {
            "NOT_CHECKED" => "not checked".to_string(),
            other => words(other),
        },
        finding["detail"].as_str().unwrap_or("")
    )
}

/// The console `doctor` asks: `--port` on this machine, else the address the
/// plugin itself uses. `mesh-llm plugins call` takes only a port, so an
/// address a port cannot state is refused, never asked at another one.
fn doctor_console(port: Option<u16>, configured: &str) -> Result<(u16, String), String> {
    if let Some(port) = port {
        return Ok((port, format!("http://127.0.0.1:{port}")));
    }
    let Ok(mut url) = reqwest::Url::parse(configured.trim()) else {
        return Err("the console address set for this node does not parse; give --port".into());
    };
    let plain = url.scheme() == "http"
        && matches!(url.host_str(), Some("127.0.0.1" | "localhost"))
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
        && url.path() == "/";
    // The parser drops a written `:80`, which is still a stated port.
    let port = url.port().or_else(|| {
        configured
            .trim()
            .trim_end_matches('/')
            .ends_with(":80")
            .then_some(80)
    });
    match port {
        Some(port) if plain => Ok((port, configured.trim().trim_end_matches('/').to_string())),
        _ => {
            // Named without what could hold a secret.
            let _ = url.set_username("");
            let _ = url.set_password(None);
            url.set_query(None);
            url.set_fragment(None);
            Err(format!(
                "doctor can ask only http://127.0.0.1:PORT or http://localhost:PORT, and the \
                 console address set for this node is {url}; give --port"
            ))
        }
    }
}

fn doctor(options: &Options) -> i32 {
    let configured = crate::peer_keys::announced::console_url();
    let (port, console) = match doctor_console(options.port, &configured) {
        Ok(chosen) => chosen,
        Err(why) => return fail(options.json, "failed", &why, EXIT_FAILED),
    };
    let output = std::process::Command::new("mesh-llm")
        .args([
            "plugins",
            "call",
            crate::PLUGIN_ID,
            "doctor",
            "--input",
            "{}",
        ])
        .args(["--port".to_string(), port.to_string()])
        .stdin(std::process::Stdio::null())
        .output();
    let output = match output {
        Ok(output) if output.status.success() => output,
        Ok(output) => {
            return fail(
                options.json,
                "failed",
                &format!(
                    "the node at {console} did not answer doctor (--port takes its console port): {}",
                    String::from_utf8_lossy(&output.stderr).trim()
                ),
                EXIT_FAILED,
            )
        }
        Err(e) => {
            return fail(
                options.json,
                "failed",
                &format!("doctor asks the running node through `mesh-llm plugins call`, which did not start: {e}"),
                EXIT_FAILED,
            )
        }
    };
    let text = String::from_utf8_lossy(&output.stdout);
    let Ok(mut body) = serde_json::from_str::<Value>(&text) else {
        return fail(
            options.json,
            "failed",
            "the node's doctor answer was not JSON",
            EXIT_FAILED,
        );
    };
    if options.json {
        body["console"] = json!(console);
        println!("{body}");
        return 0;
    }
    println!("asked the node at {console}");
    let findings = body
        .get("findings")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    for finding in &findings {
        println!("{}", finding_text(finding));
    }
    0
}

// ---- the log line --------------------------------------------------------

/// What the wallet moved for `event`: the verb, the amount and the word
/// before the other node. `None` for an event that is no payment.
fn paid(event: &PaymentLifecycleEvent) -> Option<(&'static str, u64, &'static str)> {
    if event.source != Source::WalletReported
        || !matches!(
            event.phase,
            Phase::InputSettlementObserved | Phase::OutputSettlementObserved
        )
    {
        return None;
    }
    Some(match event.role {
        Some(Role::Provider) => (
            "received",
            event.credited_msat.unwrap_or(event.amount_msat),
            "from",
        ),
        _ => ("paid", event.amount_msat, "to"),
    })
}

/// The one readable line a paid request adds to the node log: whom, how much
/// and which request. `None` for an event that is no payment (terms, an
/// invoice, a delivery) and for a payer-asserted or provider-asserted
/// settlement the wallet did not report. `counterparty` is whom this node's
/// own exchange record names, if it is sealed yet.
/// `shared_id` is the exchange's, when this node knows its client nonce.
pub fn payment_line(
    event: &PaymentLifecycleEvent,
    counterparty: Option<&str>,
    shared_id: Option<&str>,
) -> Option<String> {
    let (verb, msat, who) = paid(event)?;
    let mut line = format!("{verb} {}", amount_text(msat));
    match counterparty {
        Some(peer) => line.push_str(&format!(" {who} {}", short(peer))),
        None => line.push_str(&format!(" {who} a node not yet recorded here")),
    }
    match shared_id {
        Some(id) => line.push_str(&format!(" for request {id}")),
        None => line.push_str(&format!(
            " for request {} (no shared id)",
            event.exchange_id
        )),
    }
    if let Some(segment) = event.segment.filter(|s| *s > 0) {
        line.push_str(&format!(" (payment {})", segment + 1));
    }
    Some(line)
}

/// How long a payment line waits for its exchange's record before it is
/// printed with what is known.
pub const PAYMENT_LINE_WAIT: Duration = Duration::from_secs(10 * 60);

/// Payment events held at most.
const MAX_HELD_LINES: usize = 1024;

/// Payment lines waiting for their exchange's record. A deposit settles before
/// the response, when neither whom it paid nor (on a host that states the
/// nonce only on the finished exchange) the shared id is known yet. Held in
/// memory: a restart drops the line, never the settlement record.
#[derive(Default)]
pub struct HeldPaymentLines(Mutex<Vec<(Instant, PaymentLifecycleEvent)>>);

/// The lines the running node holds.
pub fn held_payment_lines() -> &'static HeldPaymentLines {
    static HELD: OnceLock<HeldPaymentLines> = OnceLock::new();
    HELD.get_or_init(HeldPaymentLines::default)
}

impl HeldPaymentLines {
    fn held(&self) -> std::sync::MutexGuard<'_, Vec<(Instant, PaymentLifecycleEvent)>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn is_empty(&self) -> bool {
        self.held().is_empty()
    }

    /// Hold `event`'s line until [`Self::release`] finds it due. False when
    /// the event is no payment, so has no line.
    pub fn hold(&self, event: PaymentLifecycleEvent, now: Instant) -> bool {
        if payment_line(&event, None, None).is_none() {
            return false;
        }
        let mut held = self.held();
        if held.len() >= MAX_HELD_LINES {
            held.remove(0);
        }
        held.push((now, event));
        true
    }

    /// What to say at once about a line still held, so a settled payment
    /// never goes unmentioned while its exchange runs.
    pub fn waiting_notice(&self, event: &PaymentLifecycleEvent) -> Option<String> {
        if !self
            .held()
            .iter()
            .any(|(_, e)| e.event_ref == event.event_ref)
        {
            return None;
        }
        let (verb, msat, _) = paid(event)?;
        Some(format!(
            "payment settled, waiting for the exchange record: {verb} {}",
            amount_text(msat)
        ))
    }

    /// The lines now due, oldest first: the exchange's record is sealed, or
    /// the line waited [`PAYMENT_LINE_WAIT`].
    pub fn release(&self, records: &[Value], now: Instant) -> Vec<String> {
        let mut lines = Vec::new();
        self.held().retain(|(since, event)| {
            let sealed = records.iter().any(|r| {
                crate::evidence_panes::record_exchange_id(r) == Some(event.exchange_id.as_str())
            });
            if !sealed && now.duration_since(*since) < PAYMENT_LINE_WAIT {
                return true;
            }
            lines.extend(payment_line(
                event,
                counterparty_of(records, &event.exchange_id, event.role).as_deref(),
                request_shared_id(records, &event.exchange_id).as_deref(),
            ));
            false
        });
        lines
    }
}

/// The shared id of the exchange `exchange_id`, for the payment line: from
/// the nonce its request carried, held since the request came (a deposit
/// settles before the exchange record is sealed), else from this node's own
/// sealed record.
pub fn request_shared_id(records: &[Value], exchange_id: &str) -> Option<String> {
    crate::exchange_ctx::book()
        .nonce_of(exchange_id)
        .and_then(|n| crate::evidence_log::nonce_digest(&n))
        .or_else(|| shared_id_of(records, exchange_id))
}

/// The shared id of this node's own sealed record of `exchange_id`.
fn shared_id_of(records: &[Value], exchange_id: &str) -> Option<String> {
    records
        .iter()
        .rev()
        .filter(|r| crate::evidence_panes::record_exchange_id(r) == Some(exchange_id))
        .find_map(crate::evidence_panes::shared_id)
}

/// Whom this node's own record of `exchange_id` names: the server it asked
/// (payer) or the requester it served (provider).
pub fn counterparty_of(records: &[Value], exchange_id: &str, role: Option<Role>) -> Option<String> {
    let record = records
        .iter()
        .rev()
        .find(|r| crate::evidence_panes::record_exchange_id(r) == Some(exchange_id))?;
    let poc = record.pointer("/model_attestation/compute_attestation/x-mesh-poc-v1")?;
    let field = if role == Some(Role::Provider) {
        "requesting_party"
    } else {
        "served_by_node_id"
    };
    poc.pointer(&format!("/serving_provenance/{field}"))
        .and_then(Value::as_str)
        .filter(|who| !who.is_empty() && *who != "unknown")
        .map(str::to_string)
}

#[allow(dead_code)]
fn _keep(_: Map<String, Value>) {}

#[cfg(test)]
mod tests {
    use super::*;

    fn find_row<'a>(rows: &'a [Value], id: &str) -> Option<&'a Value> {
        match lookup(rows, id) {
            Found::One(row) => Some(row),
            _ => None,
        }
    }

    fn is_ambiguous(rows: &[Value], id: &str) -> bool {
        matches!(lookup(rows, id), Found::Ambiguous(_))
    }

    fn wallet(amount: u64, credited: Option<u64>) -> Value {
        let mut entry = json!({"source": "wallet_reported", "phase": "input_settlement_observed", "amount_msat": amount, "payment_hash": "ph1", "timestamp": "2026-12-10T15:00:00Z"});
        if let Some(c) = credited {
            entry["credited_msat"] = json!(c);
        }
        json!({"state": "settled", "entries": [entry], "exchange_ids": ["ex-1"]})
    }

    fn payer_row() -> Value {
        json!({
            "exchange_key": "digest:aa", "role_tag": "ASKED", "timestamp": "2026-12-10T15:00:00Z",
            "counterparty": "node:c5e7af08d8aabbcc", "digest_match": {"state": "verified"}, "theirs": {"state": "present-unverified", "signature_ok": true},
            "mine": {"capsule_id": "cap1", "record": {"model_attestation": {"compute_attestation": {"x-mesh-poc-v1": {
                "client_nonce": "nonce-1",
                "serving_provenance": {"model_canonical_ref": "qwen", "usage": {"prompt_tokens": 12, "completion_tokens": 30}}
            }}}}},
            "settlement": wallet(3100, None),
            "agreement": {"coverage": "over_cap", "side": "requester", "acceptance_digest": "A",
                "spend": {"observed_msat": 26100, "lower_bound": false, "spend_cap_msat": 3000}}
        })
    }

    fn provider_row() -> Value {
        json!({"exchange_key": "digest:bb", "role_tag": "SERVED", "timestamp": "2026-12-10T15:00:01Z",
            "provider_settlement": wallet(1000, Some(990))})
    }

    #[test]
    fn list_reads_paid_and_received_with_the_credited_amount() {
        let lines = paid_lines(&[payer_row(), provider_row(), json!({"exchange_key": "free"})]);
        assert_eq!(lines.len(), 2);
        assert_eq!(
            (
                lines[0].side,
                lines[0].msat,
                lines[0].both_agree,
                lines[0].over_cap
            ),
            ("paid", 3100, true, true)
        );
        assert_eq!(lines[0].counterparty, "c5e7af08d8");
        assert_eq!(lines[0].model, "qwen");
        assert_eq!(lines[0].tokens, "12 -> 30");
        assert_eq!((lines[1].side, lines[1].msat), ("received", 990));
        assert_eq!(amount_text(3100), "3,100 msat · 3.1 sats");
        assert_eq!(amount_text(1000), "1,000 msat · 1 sat");
    }

    /// Mesh-LLM/capsules-plugin#560: a local GGUF served by a name is shown
    /// by that name; its hash id and "auto" are not names.
    #[test]
    fn show_names_the_model_the_record_asked_for() {
        let row = |model_id: &str| {
            json!({"mine": {"record": {"model_attestation": {"model_id": model_id,
                "compute_attestation": {"x-mesh-poc-v1": {"serving_provenance":
                    {"model": {"canonical_ref": null}}}}}}}})
        };
        assert_eq!(model_of(&row("e2e-model")), "e2e-model");
        for none in [
            "local-gguf/sha256-abc",
            "auto",
            "unknown",
            "",
            "m\n  role: SERVED",
            "\u{1b}[2J",
        ] {
            assert_eq!(model_of(&row(none)), "-", "{none}");
        }
    }

    /// Mesh-LLM/capsules-plugin#557: the deal's invoiced amount is shown only
    /// where a record states it, never worded as paid or as a total.
    #[test]
    fn show_states_the_amount_invoiced_when_the_deal_was_agreed() {
        let row = payer_row();
        let invoiced = Invoiced::Signed {
            msat: 1000,
            record_sealed_at: "2026-10-21T00:00:00Z".to_string(),
        };
        let text = show_text(&row, Some(&invoiced));
        assert!(
            text.contains("\n  amount invoiced when the deal was agreed: 1,000 msat · 1 sat, matches this node's signed record (sealed 2026-10-21T00:00:00Z)\n"),
            "{text}"
        );
        assert!(!show_text(&row, None).contains("invoiced when"));
    }

    /// Mesh-LLM/capsules-plugin#569: a request this node paid for shows the
    /// seller's billed counts from its own settlement record, labelled as the
    /// provider's statement; a stated zero shows as `0`; with no billed usage
    /// (or one not labelled as the provider's billing) the line stays `-`, and
    /// an exchange record's own usage is shown without that label.
    #[test]
    fn show_labels_the_billed_tokens_of_a_request_this_node_paid_for() {
        let paid = |billed: Value| {
            json!({"exchange_key": "digest:cc", "role_tag": "REQUESTED",
            "settlement": {"observed_by": "payer", "billed_usage": billed}})
        };
        let billed = json!({"prompt_tokens": 38, "completion_tokens": 1,
            "usage_source": "provider_billed"});
        let line = "\n  tokens: 38 -> 1 (provider's statement of what it billed)\n";
        assert!(show_text(&paid(billed.clone()), None).contains(line));
        let zero = json!({"prompt_tokens": 12, "completion_tokens": 0,
            "usage_source": "provider_billed"});
        assert!(show_text(&paid(zero), None)
            .contains("\n  tokens: 12 -> 0 (provider's statement of what it billed)\n"));
        for none in [
            Value::Null,
            json!({"prompt_tokens": 1, "completion_tokens": 1,
            "usage_source": "payer_counted"}),
        ] {
            assert!(show_text(&paid(none), None).contains("\n  tokens: -\n"));
        }
        assert!(show_text(&json!({"exchange_key": "digest:cc"}), None).contains("\n  tokens: -\n"));
        let mut served = paid(billed);
        served["mine"] = json!({"record": {"model_attestation": {"compute_attestation":
            {"x-mesh-poc-v1": {"serving_provenance": {"usage":
                {"prompt_tokens": 3, "completion_tokens": 5, "total_tokens": 8}}}}}}});
        // A node that paid shows the bill, not an exchange-record count that
        // may be inference usage, and a list never prints the billed count
        // (it has no room for the label).
        assert!(show_text(&served, None).contains(line));
        assert_eq!(tokens_of(&served), "3 -> 5");
        assert_eq!(
            tokens_of(&paid(json!({"prompt_tokens": 38, "completion_tokens": 1,
            "usage_source": "provider_billed"}))),
            "-"
        );
        // With no billed usage a payer row shows `-`, never the exchange count.
        served["settlement"]["billed_usage"] = Value::Null;
        assert!(show_text(&served, None).contains("\n  tokens: -\n"));
        // A row with no payer book (a served request) shows its own usage.
        served["settlement"] = Value::Null;
        assert!(show_text(&served, None).contains("\n  tokens: 3 -> 5\n"));
    }

    /// Mesh-LLM/capsules-plugin#558: a request or list with no amount to
    /// show never says that no payment was made or received.
    #[test]
    fn a_request_with_no_counted_amount_claims_nothing_about_payment() {
        let credited_nothing = json!({"exchange_key": "digest:bb", "role_tag": "SERVED",
            "provider_settlement": wallet(1000, Some(0))});
        let mut no_amount = credited_nothing.clone();
        no_amount["provider_settlement"]["entries"][0] =
            json!({"source": "wallet_reported", "phase": "output_settlement_observed"});
        for row in [credited_nothing, no_amount] {
            let text = show_text(&row, None);
            assert!(
                text.contains("\n  no payment amount to display for this request\n"),
                "{text}"
            );
            let listed = list_text(&paid_lines(std::slice::from_ref(&row)), 0);
            assert_eq!(listed, "No payments to list.\n");
        }
        assert_eq!(
            list_text(&[], 990),
            "990 msat received that no request lists.\n"
        );
    }

    #[test]
    fn a_request_is_counted_once_and_an_unpaid_one_not_at_all() {
        let mut twin = payer_row();
        twin["exchange_key"] = json!("digest:aa2");
        let invoiced = json!({"exchange_key": "inv", "settlement": {"state": "outcome_not_reported", "entries": [{"source": "host", "phase": "input_invoice_observed", "amount_msat": 5}], "exchange_ids": []}});
        assert_eq!(paid_lines(&[payer_row(), twin, invoiced]).len(), 1);
    }

    #[test]
    fn summary_totals_and_flags_a_spend_over_its_agreements_cap() {
        let all = summarise(&[payer_row(), provider_row()], &[], None);
        assert_eq!(
            (all["spent_msat"].as_u64(), all["earned_msat"].as_u64()),
            (Some(3100), Some(990))
        );
        assert_eq!(all["over_cap"][0]["observed_msat"], json!(26100));
        let later = summarise(&[payer_row(), provider_row()], &[], Some("2026-12-11"));
        assert_eq!(later["spent_msat"], json!(0));
        assert!(summary_text(&all).contains("OVER THE SPEND CAP"));
    }

    fn earned(summary: &Value) -> (Option<u64>, Option<u64>, Option<u64>) {
        (
            summary["earned_msat"].as_u64(),
            summary["earned_unlisted_msat"].as_u64(),
            summary["requests_received"].as_u64(),
        )
    }

    #[test]
    fn money_no_request_lists_is_received_and_named() {
        let book = wallet(1000, Some(990));
        let summary = summarise(&[], std::slice::from_ref(&book), None);
        assert_eq!(earned(&summary), (Some(990), Some(990), Some(0)));
        let text = summary_text(&summary);
        assert!(
            text.contains("Includes 990 msat received that no request lists."),
            "{text}"
        );
        assert!(!summary_text(&summarise(&[], &[], None)).contains("no request lists"));
    }

    #[test]
    fn a_payment_keeps_its_day_when_its_request_appears() {
        // Paid on the 10th; the row sealed after midnight is dated the 11th.
        let book = wallet(1000, Some(990));
        let mut row = provider_row();
        row["timestamp"] = json!("2026-12-11T00:00:05Z");
        row["provider_settlement"] = book.clone();
        for (since, msat) in [("2026-12-10", 990), ("2026-12-11", 0)] {
            let before = summarise(&[], std::slice::from_ref(&book), Some(since));
            let after = summarise(std::slice::from_ref(&row), &[], Some(since));
            assert_eq!(before["earned_msat"].as_u64(), Some(msat), "{since}");
            assert_eq!(after["earned_msat"].as_u64(), Some(msat), "{since}");
        }
        // An untimed payment counts in the all-time total only, both ways.
        let mut untimed = book.clone();
        untimed["entries"][0]
            .as_object_mut()
            .unwrap()
            .remove("timestamp");
        row["provider_settlement"] = untimed.clone();
        for since in [None, Some("2026-12-01")] {
            let msat = since.map_or(990, |_| 0);
            let before = summarise(&[], std::slice::from_ref(&untimed), since);
            let after = summarise(std::slice::from_ref(&row), &[], since);
            assert_eq!(before["earned_msat"].as_u64(), Some(msat), "{since:?}");
            assert_eq!(after["earned_msat"].as_u64(), Some(msat), "{since:?}");
        }
    }

    #[test]
    fn a_request_count_limit_never_hides_a_spend_over_its_cap() {
        let mut row = payer_row();
        row["agreement"]["coverage"] = json!("over_count");
        assert!(spend_over_cap(&row));
        row["agreement"]["spend"]["observed_msat"] = json!(3000);
        assert!(!spend_over_cap(&row), "at the cap is not over it");
        let provider = json!({"agreement": {"side": "provider", "spend": {"observed_msat": 9, "spend_cap_msat": 1}}});
        assert!(!spend_over_cap(&provider));
    }

    #[test]
    fn a_signing_key_is_never_shown_as_a_node_id() {
        assert_eq!(short("node:C5E7AF08D8AABBCC"), "c5e7af08d8");
        assert_eq!(short("key:c5e7af08d8aabbcc"), "key:c5e7af08d8");
        assert_eq!(short("endpoint:abc"), "endpoint:abc");
    }

    #[test]
    fn both_sides_agree_needs_their_signed_record_and_matching_digests() {
        let mut row = payer_row();
        assert!(paid_lines(&[row.clone()])[0].both_agree);
        row["theirs"]["signature_ok"] = json!(false);
        assert!(!paid_lines(&[row.clone()])[0].both_agree);
        // A served row is never "yes": the requester's key is not checked here.
        let mut served = payer_row();
        served["mine"]["role"] = json!("served");
        assert!(!paid_lines(&[served])[0].both_agree);
        row["theirs"] = json!({"state": "absent"});
        assert!(!paid_lines(&[row])[0].both_agree);
    }

    #[test]
    fn show_resolves_every_kind_of_id_to_the_same_request() {
        let mut other = provider_row();
        other["provider_settlement"]["exchange_ids"] = json!(["ex-2"]);
        other["provider_settlement"]["entries"][0]["payment_hash"] = json!("ph2");
        let rows = [payer_row(), other];
        for id in ["digest:aa", "cap1", "nonce-1", "ex-1", "ph1"] {
            assert_eq!(
                find_row(&rows, id).unwrap()["exchange_key"],
                json!("digest:aa"),
                "{id}"
            );
        }
        assert_eq!(
            find_row(&rows, "ex-2").unwrap()["exchange_key"],
            json!("digest:bb")
        );
        assert!(find_row(&rows, "nope").is_none());
        assert!(
            find_row(&rows, "cap").is_none(),
            "a prefix shorter than 6 never guesses"
        );
    }

    #[test]
    fn an_id_naming_two_requests_names_none_and_a_settlement_record_id_resolves() {
        let rows = [payer_row(), provider_row()];
        // Both fixture rows carry ex-1 and ph1: never guess one of them.
        for id in ["ex-1", "ph1"] {
            assert!(find_row(&rows, id).is_none(), "{id}");
            assert!(is_ambiguous(&rows, id), "{id}");
        }
        assert!(!is_ambiguous(&rows, "nope"));
        let mut row = payer_row();
        row["settlement"]["entries"][0]["capsule_id"] = json!("settle-cap-1");
        assert_eq!(
            find_row(&[row], "settle-cap-1").unwrap()["exchange_key"],
            json!("digest:aa")
        );
    }

    /// Mesh-LLM/capsules-plugin#849, with the ids of the paid run that showed
    /// it: the reply's header was the calling node's own exchange id, and the
    /// serving node held that id only in the caller's record.
    #[test]
    fn a_replys_exchange_id_is_the_callers_and_both_nodes_find_the_request_by_it() {
        let header = "81dc444b-9d05-8dd7-aa20-103e651af27f";
        let serving = "7bbc79b6-172d-8270-8341-05a801e53e37";
        let poc = |id: &str| {
            json!({"model_attestation": {"compute_attestation": {
                "x-mesh-poc-v1": {"serving_provenance": {"exchange_id": id}}}}})
        };

        let mut caller = payer_row();
        assert!(find_row(&[caller.clone()], header).is_none());
        caller["mine"]["record"] = poc(header);
        assert!(find_row(&[caller], header).is_some());

        let mut server = payer_row();
        server["mine"]["record"] = poc(serving);
        assert!(find_row(&[server.clone()], header).is_none());
        assert!(not_found_text(header).contains("your client sent the request to"));
        assert!(!not_found_text("c6eaad59").contains("your client sent the request to"));
        server["theirs"] = json!({ "record": poc(header) });
        assert!(find_row(&[server.clone()], header).is_some());
        server["half_unproven"] = json!(true);
        assert!(find_row(&[server], header).is_none());
    }

    #[test]
    fn agreement_not_judged_reads_not_checked_and_summary_shows_a_cap_not_passed() {
        let mut row = payer_row();
        row["digest_match"] = json!({});
        let line = &paid_lines(&[row])[0];
        assert_eq!(line.agree_text(), "not checked");
        let mut served = payer_row();
        served["mine"]["role"] = json!("served");
        assert_eq!(paid_lines(&[served])[0].agree_text(), "not checked");
        assert_eq!(paid_lines(&[payer_row()])[0].agree_text(), "yes");
        let mut under = payer_row();
        under["agreement"] = json!({"side": "requester", "acceptance_digest": "d",
            "spend": {"observed_msat": 1000, "spend_cap_msat": 5000}});
        let summary = summarise(&[under], &[], None);
        assert_eq!(summary["over_cap"].as_array().unwrap().len(), 0);
        assert_eq!(summary["within_cap"][0]["spend_cap_msat"], json!(5000));
        assert!(summary_text(&summary).contains(
            "Within the spend cap (agreement total, not limited to the period): 1,000 msat · 1 sat spent against a 5,000 msat · 5 sats cap"
        ));
    }

    #[test]
    fn a_placeholder_exchange_id_names_no_request() {
        let mut row = payer_row();
        row["settlement"]["exchange_ids"] = json!(["unknown"]);
        assert!(find_row(&[row], "unknown").is_none());
    }

    #[test]
    fn agreement_is_judged_only_from_a_real_comparison() {
        for (state, text) in [
            ("verified", "yes"),
            ("failed", "no"),
            ("absent", "not checked"),
            ("present-unverified", "not checked"),
        ] {
            let mut row = payer_row();
            row["digest_match"] = json!({ "state": state });
            assert_eq!(paid_lines(&[row])[0].agree_text(), text, "{state}");
        }
        let mut row = payer_row();
        row["digest_match"] = json!({ "state": "absent" });
        row["exchange_key"] = json!("digest:cc");
        row["settlement"]["exchange_ids"] = json!(["ex-7"]);
        row["settlement"]["entries"][0]["payment_hash"] = json!("ph7");
        let table = table(&paid_lines(&[payer_row(), row]));
        // The "over cap" column starts at the same place in the header and in
        // every row, whichever agreement word a row carries.
        let header = table.lines().next().unwrap();
        let header_col = header[..header.find("over cap").unwrap()].chars().count();
        for line in table.lines().skip(1) {
            assert_eq!(line.chars().nth(header_col - 1), Some(' '), "{line}");
            assert!(
                matches!(line.chars().nth(header_col), Some('-' | 'O')),
                "{line}"
            );
        }
        assert!(table.contains("not checked"));
    }

    #[test]
    fn a_lower_bound_spend_is_not_called_within_its_cap() {
        let mut row = payer_row();
        row["agreement"] = json!({"side": "requester", "acceptance_digest": "d",
            "spend": {"observed_msat": 1000, "spend_cap_msat": 5000, "lower_bound": true}});
        let summary = summarise(&[row], &[], None);
        assert_eq!(summary["within_cap"].as_array().unwrap().len(), 0);
        assert_eq!(summary["cap_not_judged"][0]["spend_cap_msat"], json!(5000));
        let text = summary_text(&summary);
        assert!(text.contains("Spend cap not judged yet"), "{text}");
        assert!(!text.contains("Within the spend cap"), "{text}");
        assert_eq!(summary["cap_basis"], json!("agreement_total"));
    }

    #[test]
    fn the_cap_is_judged_from_the_latest_snapshot_whatever_the_row_order() {
        let snap = |key: &str, position: u64, observed: u64, lower: bool| {
            let mut row = payer_row();
            row["exchange_key"] = json!(key);
            row["agreement"] = json!({"side": "requester", "acceptance_digest": "d",
                "count": {"position": position},
                "spend": {"observed_msat": observed, "spend_cap_msat": 5000, "lower_bound": lower}});
            row
        };
        // Same agreement: the latest snapshot lost a payment's amount (lower
        // bound) at the same figure as an earlier one, in either order.
        let (a1, a2) = (snap("a1", 1, 1000, false), snap("a2", 2, 1000, true));
        for rows in [[a1.clone(), a2.clone()], [a2, a1]] {
            let summary = summarise(&rows, &[], None);
            assert_eq!(summary["within_cap"].as_array().unwrap().len(), 0);
            assert_eq!(summary["cap_not_judged"].as_array().unwrap().len(), 1);
        }
        let over = summarise(
            &[snap("a3", 3, 6000, false), snap("a1", 1, 1000, false)],
            &[],
            None,
        );
        assert_eq!(over["over_cap"].as_array().unwrap().len(), 1);
        assert!(summary_text(&over).contains("OVER THE SPEND CAP (agreement total"));
    }

    #[test]
    fn a_placeholder_counterparty_reads_as_not_recorded() {
        let record = json!({"model_attestation": {"compute_attestation": {"x-mesh-poc-v1": {
            "serving_provenance": {"exchange_id": "ex-9", "requesting_party": "unknown"}}}}});
        assert!(counterparty_of(&[record], "ex-9", Some(Role::Provider)).is_none());
    }

    /// A provider row over two exchanges names no single record.
    fn unnamed_row() -> Value {
        json!({"exchange_key": "digest:aa/b", "role_tag": "SERVED", "mine": {"state": "ok", "capsule_id": null},
            "provider_settlement": {"state": "settled", "entries": [], "exchange_ids": ["a", "b"]}})
    }

    fn receipt_options(out: Option<&Path>, bundle: bool) -> Options {
        Options {
            out: out.map(Path::to_path_buf),
            bundle,
            ..Options::default()
        }
    }

    #[test]
    fn a_row_naming_no_single_record_gets_the_web_views_note_page_and_never_erases_a_file() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("receipt.html");
        assert_eq!(
            receipt(
                &unnamed_row(),
                dir.path(),
                &receipt_options(Some(&out), false)
            ),
            0
        );
        let page = std::fs::read_to_string(&out).unwrap();
        assert!(page.contains("data-kind=\"receipt-note\""));
        assert!(page.contains("No receipt for this exchange"));
        // A second receipt must not erase the first.
        assert_eq!(
            receipt(
                &unnamed_row(),
                dir.path(),
                &receipt_options(Some(&out), false)
            ),
            EXIT_FAILED
        );
        assert_eq!(std::fs::read_to_string(&out).unwrap(), page);
    }

    #[test]
    fn the_bundle_flag_keeps_the_old_behaviour_for_a_row_naming_no_single_record() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("receipt.json");
        assert_eq!(
            receipt(
                &unnamed_row(),
                dir.path(),
                &receipt_options(Some(&out), true)
            ),
            EXIT_FAILED
        );
        assert!(!out.exists());
    }

    #[test]
    fn a_page_without_an_out_path_is_named_as_the_web_view_names_it() {
        let options = parse(&[
            "abc".into(),
            "--bundle".into(),
            "--out".into(),
            "x.json".into(),
        ])
        .unwrap();
        assert!(options.bundle);
        assert_eq!(options.out, Some(PathBuf::from("x.json")));
        assert!(!parse(&["abc".into()]).unwrap().bundle);
    }

    /// The command run against a node's real ledger, as `capsules receipt` runs
    /// it: the page carries the bundle the node's own route builds, and one no
    /// checkpoint covers yet is the web view's "no receipt yet" page.
    #[test]
    fn a_payers_receipt_is_the_page_of_the_bundle_its_ledger_builds() {
        use base64::Engine;
        let (dir, state) = crate::deal_receipt::tests::node(true);
        let capsule = crate::deal_receipt::tests::exchange_capsule();
        let row = json!({"exchange_key": "digest:aa", "role_tag": "ASKED", "mine": {"state": "ok", "capsule_id": capsule},
            "settlement": {"state": "settled", "entries": []}});
        let embedded = |path: &Path| -> String {
            let html = std::fs::read_to_string(path).unwrap();
            let b64 = html
                .split("data-encoding=\"base64\">")
                .nth(1)
                .and_then(|r| r.split("</script>").next())
                .unwrap()
                .to_string();
            String::from_utf8(
                base64::engine::general_purpose::STANDARD
                    .decode(b64)
                    .unwrap(),
            )
            .unwrap()
        };

        // No signed checkpoint covers the deal yet: the node's words, on a note page.
        let before = dir.path().join("before.html");
        assert_eq!(
            receipt(&row, dir.path(), &receipt_options(Some(&before), false)),
            0
        );
        let note: Value = serde_json::from_str(&embedded(&before)).unwrap();
        assert_eq!(note["source"], "dashboard");
        assert_eq!(note["case"], "no_receipt_yet");
        assert_eq!(note["why"], "no signed checkpoint covers the deal yet");

        crate::deal_receipt::tests::cut(&state);
        let ledger = dir.path().join("ledger");
        let key_id = crate::commitment::key_id(state.signing_key());
        let want = crate::deal_receipt::bundle(&ledger, &key_id, &capsule)
            .unwrap()
            .to_string();

        let page = dir.path().join("after.html");
        assert_eq!(
            receipt(&row, dir.path(), &receipt_options(Some(&page), false)),
            0
        );
        assert_eq!(embedded(&page), want);
        assert!(std::fs::read_to_string(&page)
            .unwrap()
            .contains("data-kind=\"receipt\""));

        // `--bundle` writes exactly those bytes.
        let json_out = dir.path().join("bundle.json");
        assert_eq!(
            receipt(&row, dir.path(), &receipt_options(Some(&json_out), true)),
            0
        );
        assert_eq!(std::fs::read_to_string(&json_out).unwrap(), want);
    }

    #[test]
    fn the_shared_receipt_cases_ask_the_node_for_the_route_and_id_the_web_view_does() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/receipt-cases.json"
        );
        let cases: Vec<Value> =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        for case in cases {
            let asked = match receipt_target(&case["row"]) {
                Ok(ReceiptTarget::Payer(id)) => Some(("http/deal-receipt-bundle", id.to_string())),
                Ok(ReceiptTarget::Provider(id)) => {
                    Some(("http/provider-receipt-bundle", id.to_string()))
                }
                Err(_) => None,
            };
            let want = case["asks"]["route"]
                .as_str()
                .map(|route| (route, case["asks"]["id"].as_str().unwrap().to_string()));
            assert_eq!(asked, want, "{}", case["name"]);
        }
    }

    /// #798: said only for a served request's receipt that leaves out a record
    /// the other side sent.
    #[test]
    fn the_cannot_judge_line_is_for_a_served_receipt_without_their_record() {
        let theirs = json!({"theirs": {"capsule_id": "ab"}});
        let none = json!({"theirs": {"capsule_id": null}});
        let without = r#"{"extensions":{}}"#;
        let with =
            json!({"extensions": {crate::other_side::EXTENSION: {"statement": "confirmed"}}})
                .to_string();
        let served = ReceiptTarget::Provider("x");
        let asked = ReceiptTarget::Payer("x");
        assert!(leaves_their_record_unjudged(&theirs, &served, without));
        assert!(!leaves_their_record_unjudged(&theirs, &served, &with));
        assert!(!leaves_their_record_unjudged(&none, &served, without));
        assert!(!leaves_their_record_unjudged(&theirs, &asked, without));
    }

    #[test]
    fn a_summary_with_no_payment_still_says_what_it_counts() {
        assert_eq!(
            summary_text(&json!({})),
            "Paid (all time): 0 msat · 0 sats\nReceived (all time): 0 msat · 0 sats\nCounts only payments the host reported, not a wallet balance.\n"
        );
    }

    /// A provider's own ledger through the command, and an id the route
    /// itself would refuse.
    #[test]
    fn a_providers_receipt_is_the_page_of_its_bundle_and_a_refused_id_writes_nothing() {
        use base64::Engine;
        let dir = tempfile::tempdir().unwrap();
        let (state, _exchange) = crate::provider_receipt::tests::provider(dir.path());
        crate::deal_receipt::tests::cut(&state);
        let id = crate::provider_receipt::tests::HOST_EXCHANGE;
        let row = json!({"exchange_key": "digest:bb", "role_tag": "SERVED", "mine": {"state": "ok", "capsule_id": null},
            "provider_settlement": {"state": "settled", "entries": [], "exchange_ids": [id]}});
        let out = dir.path().join("p.html");
        assert_eq!(
            receipt(&row, dir.path(), &receipt_options(Some(&out), false)),
            0
        );
        let html = std::fs::read_to_string(&out).unwrap();
        let b64 = html
            .split("data-encoding=\"base64\">")
            .nth(1)
            .and_then(|r| r.split("</script>").next())
            .unwrap();
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .unwrap();
        let key_id = crate::commitment::key_id(state.signing_key());
        let want = crate::provider_receipt::bundle(&dir.path().join("ledger"), &key_id, id)
            .unwrap()
            .to_string();
        assert_eq!(String::from_utf8(bytes).unwrap(), want);
        assert!(html.contains("data-kind=\"receipt\""));

        // The route refuses an id over 256 bytes; so does the command.
        let long = json!({"exchange_key": "k", "role_tag": "SERVED", "mine": {"state": "ok", "capsule_id": null},
            "provider_settlement": {"state": "settled", "entries": [], "exchange_ids": ["x".repeat(300)]}});
        let refused = dir.path().join("refused.html");
        assert_eq!(
            receipt(&long, dir.path(), &receipt_options(Some(&refused), false)),
            EXIT_FAILED
        );
        assert!(!refused.exists());
    }

    #[test]
    fn an_option_value_never_swallows_the_next_option() {
        let args = |a: &[&str]| parse(&a.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert!(args(&["id", "--out", "--bundle"]).is_err());
        assert!(args(&["id", "--data-dir", "--json"]).is_err());
        assert!(args(&["id", "--out", "page.html"]).is_ok());
    }

    #[test]
    fn the_closing_line_advises_a_retry_only_where_a_retry_can_help() {
        let p = Path::new("p.html");
        assert!(
            written_text(p, "no_receipt_yet", "the node's reason").contains("run this again later")
        );
        let none = written_text(p, "no_record", "the node's reason");
        assert!(!none.contains("again later") && !none.contains("no_record"));
        assert!(none.ends_with("says there is no receipt: the node's reason."));
        for why in [UNNAMED_DEAL_WHY, UNNAMED_INVOICE_WHY] {
            assert_eq!(
                written_text(p, "no_receipt_yet", why),
                format!("Wrote a page to p.html that says there is no receipt yet: {why}.")
            );
        }
    }

    #[test]
    fn the_bundle_flag_keeps_its_json_shape() {
        assert_eq!(
            written_json(Path::new("b.json"), "bundle"),
            json!({"written": "b.json"})
        );
        assert_eq!(
            written_json(Path::new("p.html"), "receipt"),
            json!({"written": "p.html", "kind": "receipt"})
        );
    }

    #[test]
    fn a_receipt_is_asked_by_the_web_views_rule() {
        let payer = payer_row();
        assert_eq!(receipt_target(&payer), Ok(ReceiptTarget::Payer("cap1")));
        let mut served = provider_row();
        assert_eq!(receipt_target(&served), Ok(ReceiptTarget::Provider("ex-1")));
        served["role_tag"] = json!("FAILED");
        assert_eq!(receipt_target(&served), Ok(ReceiptTarget::Provider("ex-1")));
        served["provider_settlement"]["exchange_ids"] = json!(["ex-1", "ex-2"]);
        assert!(receipt_target(&served)
            .unwrap_err()
            .contains("more than one exchange"));
        served["provider_settlement"]["exchange_ids"] = json!([]);
        assert!(receipt_target(&served)
            .unwrap_err()
            .contains("no payment record names it"));
        let mut payer_terms = payer_row();
        payer_terms["settlement"]["state"] = json!("terms_only");
        assert!(receipt_target(&payer_terms).is_err());
        payer_terms["settlement"] = Value::Null;
        assert!(receipt_target(&payer_terms).is_err());
        let mut terms = provider_row();
        terms["provider_settlement"]["state"] = json!("terms_only");
        assert!(receipt_target(&terms).is_err());
    }

    #[test]
    fn doctor_asks_the_console_the_plugin_uses_or_says_why_not() {
        let chosen = |port, url: &str| doctor_console(port, url);
        assert_eq!(
            chosen(None, "http://127.0.0.1:4140"),
            Ok((4140, "http://127.0.0.1:4140".into()))
        );
        assert_eq!(chosen(None, "http://localhost:4140/").unwrap().0, 4140);
        assert_eq!(chosen(None, "http://127.0.0.1:80/").unwrap().0, 80);
        assert_eq!(chosen(Some(3199), "https://elsewhere").unwrap().0, 3199);
        for refused in [
            "https://127.0.0.1:4140",
            "http://10.0.0.2:4140",
            "http://127.0.0.1:4140/api",
            "http://127.0.0.1",
            "not a url",
        ] {
            assert!(chosen(None, refused).is_err(), "{refused}");
        }
        let why = chosen(None, "http://me:s3cret@10.0.0.2:4140/?t=k3y#f").unwrap_err();
        assert!(why.contains("http://10.0.0.2:4140/"), "{why}");
        assert!(!why.contains("s3cret") && !why.contains("k3y"), "{why}");
    }

    #[test]
    fn doctor_findings_read_in_plain_words() {
        let text =
            finding_text(&json!({"check": "not_checked", "state": "NOT_CHECKED", "detail": "x"}));
        assert_eq!(text, "not checked: not checked - x");
    }

    #[test]
    fn the_command_line_refuses_what_it_does_not_know() {
        let none = || Vec::new();
        assert_eq!(cli(&["frobnicate".into()], &none), EXIT_USAGE);
        assert_eq!(
            cli(&["list".into(), "--since".into(), "bad".into()], &none),
            EXIT_USAGE
        );
        assert_eq!(cli(&["--help".into()], &none), 0);
        assert_eq!(cli(&[], &none), 0);
    }

    #[test]
    fn a_payment_adds_one_readable_line_and_nothing_else_does() {
        let event: PaymentLifecycleEvent = serde_json::from_value(json!({
            "exchange_id": "ex-9", "event_ref": "r", "terms_digest": "t", "phase": "input_settlement_observed",
            "source": "wallet_reported", "settlement": "terminal", "segment": 1, "payment_hash": "ph",
            "amount_msat": 1000, "role": "provider", "credited_msat": 990, "fee_msat": 10
        }))
        .unwrap();
        assert_eq!(
            payment_line(&event, Some("node:c5e7af08d8aa"), Some("f00d")).unwrap(),
            "received 990 msat · 0.99 sats from c5e7af08d8 for request f00d (payment 2)"
        );
        assert!(payment_line(&event, None, None)
            .unwrap()
            .contains("from a node not yet recorded here for request ex-9 (no shared id)"));
        let mut invoice = event.clone();
        invoice.phase = Phase::InputInvoiceIssued;
        assert!(payment_line(&invoice, None, None).is_none());
        let mut asserted = event;
        asserted.source = Source::PayerAsserted;
        assert!(payment_line(&asserted, None, None).is_none());
    }

    /// One node's record of one request: `nonce` from `source`, under the
    /// host's own exchange id `ex`. Every request has the same body.
    fn half(id: &str, role: &str, nonce: &str, source: &str, ex: &str) -> Value {
        json!({
            "capsule_id": id.repeat(64), "timestamp": "2026-12-13T09:41:15Z",
            "effect": {"request_digest": "5".repeat(64), "response_digest": "7".repeat(64)},
            "model_attestation": {"compute_attestation": {"x-mesh-poc-v1": {
                "role": role, "client_nonce": nonce, "client_nonce_source": source,
                "serving_provenance": {"exchange_id": ex, "served_by_node_id": "node-b"},
            }}},
        })
    }

    fn rows_from(records: &[Value]) -> Vec<Value> {
        let dir = tempfile::tempdir().unwrap();
        let lines: String = records.iter().map(|r| format!("{r}\n")).collect();
        std::fs::write(dir.path().join("capsules.jsonl"), lines).unwrap();
        rows_of(dir.path()).unwrap().0
    }

    /// Mesh-LLM/capsules-plugin#549: both nodes print one id per request, and
    /// an id from one node never names a different request on the other.
    #[test]
    fn two_nodes_name_each_request_alike_and_never_each_others() {
        let header = "host_forwarded_nonce";
        // The same body twice, in a different order on each node.
        let payer = rows_from(&[
            half("a", "requested", "n-1", header, "payer-1"),
            half("b", "requested", "n-2", header, "payer-2"),
        ]);
        let provider = rows_from(&[
            half("c", "served", "n-2", header, "provider-2"),
            half("d", "served", "n-1", header, "provider-1"),
        ]);
        assert_eq!((payer.len(), provider.len()), (2, 2));
        for nonce in ["n-1", "n-2"] {
            let id = crate::evidence_log::nonce_digest(nonce).unwrap();
            for rows in [&payer, &provider] {
                let row = find_row(rows, &id).unwrap();
                assert_eq!(row["exchange_key"], json!(id));
                assert!(show_text(row, None).starts_with(&format!("Request {id}\n")));
                assert_eq!(find_row(rows, nonce).unwrap()["subject_id"], json!(id));
            }
        }
        // One node's alias, and any part of it, on the other node.
        for row in &payer {
            let alias = local_alias(row);
            assert!(find_row(&provider, alias).is_none(), "{alias}");
            assert!(find_row(&provider, &alias[..80]).is_none());
            assert_eq!(
                find_row(&payer, alias).unwrap()["subject_id"],
                row["subject_id"]
            );
        }
        // The body alone names both requests: neither is picked.
        let body = format!("digest:{}", "5".repeat(64));
        for id in [body.as_str(), &body[..20]] {
            let Found::Ambiguous(named) = lookup(&payer, id) else {
                panic!("{id} picked a request");
            };
            let text = ambiguous_text(id, &named);
            assert!(
                payer.iter().all(|r| text.contains(local_alias(r))),
                "{text}"
            );
        }
        // With one request of that body, the bare digest still names none.
        assert!(find_row(&payer[..1], &body).is_none());
    }

    #[test]
    fn a_local_alias_copied_with_its_label_names_the_same_row() {
        let id = |args: &[&str]| {
            let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
            parse(&args).map(|o| o.id)
        };
        let alias = "digest:abc@def";
        for args in [
            &["local alias digest:abc@def"][..],
            &["local alias: digest:abc@def"],
            &["local", "alias", "digest:abc@def"],
            &["local", "alias:", "digest:abc@def"],
        ] {
            assert_eq!(id(args), Ok(Some(alias.to_string())), "{args:?}");
        }
        assert!(id(&["digest:abc", "other"]).is_err());
    }

    #[test]
    fn a_request_without_a_shared_nonce_has_only_a_local_alias() {
        for (nonce, source) in [
            ("minted", "plugin_generated_fallback"),
            (
                crate::evidence_log::HOST_SERVED_NO_NONCE,
                "host_served_observed",
            ),
            ("", "host_served_observed"),
        ] {
            let rows = rows_from(&[half("a", "requested", nonce, source, "ex-1")]);
            let row = &rows[0];
            assert_eq!(row["subject_id"], Value::Null, "{source}");
            assert_eq!(row["exchange_key"], json!(local_alias(row)));
            let text = show_text(row, None);
            assert!(
                text.contains("no shared id: client sent no nonce"),
                "{text}"
            );
            assert!(text.contains("local alias"), "{text}");
        }
    }

    #[test]
    fn a_nonce_used_twice_is_ambiguous_on_one_node() {
        let header = "host_forwarded_nonce";
        let rows = rows_from(&[
            half("a", "requested", "n-1", header, "ex-1"),
            half("b", "requested", "n-1", header, "ex-2"),
        ]);
        let id = crate::evidence_log::nonce_digest("n-1").unwrap();
        for named in [id.as_str(), "n-1"] {
            assert!(
                matches!(lookup(&rows, named), Found::Ambiguous(_)),
                "{named}"
            );
        }
        for row in &rows {
            assert_eq!(row["exchange_key"], json!(local_alias(row)));
            // What a receipt page tells a reader to type finds this row (#819).
            let key = row["exchange_key"].as_str().unwrap();
            assert!(matches!(lookup(&rows, key), Found::One(found) if found == row));
            // The shared id is reused, so the page offers no command.
            assert_eq!(crate::receipt_page::find_again(row), None);
        }
    }

    /// The payment line's id comes from the request's nonce header before any
    /// record is sealed (a deposit settles first).
    #[test]
    fn the_payment_line_has_the_shared_id_before_the_exchange_is_sealed() {
        let nonce = "0b1d6f1e-5a2c-4a43-9a7e-1f2e3d4c5b6a";
        let exchange = "deposit-before-seal";
        crate::exchange_ctx::book().on_event(
            &json!({"phase": "request_received", "exchange_id": exchange,
                    "observation_id": "o-deposit",
                    "headers": {crate::exchange_ctx::NONCE_HEADER: nonce},
                    "origin_class": "local_ingress"}),
            false,
        );
        assert_eq!(
            request_shared_id(&[], exchange),
            crate::evidence_log::nonce_digest(nonce)
        );
        assert_eq!(request_shared_id(&[], "never-seen"), None);
    }

    /// Mesh-LLM/capsules-plugin#550: a wallet-paid request with no deal is
    /// told why, not that no payment record names it.
    #[test]
    fn a_paid_request_with_no_deal_is_told_the_nodes_reason() {
        let row = payer_row();
        let why = crate::deal_receipt::Refusal::NoDeal.why();
        let source =
            crate::receipt_page::classify(&row, Some(crate::receipt_page::Answer::Refused(why)));
        let crate::receipt_page::Source::Note { kind, why } = source else {
            panic!("a note page");
        };
        let text = written_text(Path::new("p.html"), kind, &why);
        assert!(
            text.ends_with("this node holds no deal for that exchange."),
            "{text}"
        );
        assert!(!text.contains("no payment record"), "{text}");
        let stopped = written_text(Path::new("p.html"), "no_record", "a reason.");
        assert!(stopped.ends_with("no receipt: a reason."), "{stopped}");
        assert_eq!(id_line(&row), format!("local alias: {}", local_alias(&row)));
    }

    /// A deposit settles before its exchange is sealed, so its line waits for
    /// the record, which says whom was paid and for which request (#549).
    #[test]
    fn a_payment_line_waits_for_its_exchanges_record() {
        let event = crate::settlement_channel::parse_and_check(
            br#"{"exchange_id":"ex-held","event_ref":"3e48c4453ba271a44b7a57adab82794f954e61fff82c43f8cec4bb56c761e011","terms_digest":"7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d7d","role":"payer","phase":"input_settlement_observed","source":"wallet_reported","settlement":"terminal","segment":0,"payment_hash":"ph","amount_msat":1000,"tokens":null}"#,
        )
        .unwrap();
        let held = HeldPaymentLines::default();
        let now = Instant::now();
        assert!(held.hold(event.clone(), now));
        assert!(held.release(&[], now).is_empty());
        assert_eq!(
            held.waiting_notice(&event).unwrap(),
            "payment settled, waiting for the exchange record: paid 1,000 msat · 1 sat"
        );
        let record = json!({"model_attestation": {"compute_attestation": {"x-mesh-poc-v1": {
            "client_nonce": "n-held",
            "serving_provenance": {"exchange_id": "ex-held", "served_by_node_id": "c5e7af08d8aabbcc"}
        }}}});
        let lines = held.release(std::slice::from_ref(&record), now);
        let shared = crate::evidence_log::nonce_digest("n-held").unwrap();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(
            lines[0].ends_with(&format!("for request {shared}")),
            "{lines:?}"
        );
        assert!(!lines[0].contains("not yet recorded"), "{lines:?}");
        assert!(held.is_empty());
        assert!(held.waiting_notice(&event).is_none());

        // No record by the bound: printed with what is known.
        assert!(held.hold(event, now));
        let lines = held.release(&[], now + PAYMENT_LINE_WAIT);
        assert!(
            lines[0].ends_with("for request ex-held (no shared id)"),
            "{lines:?}"
        );
    }
}

#[cfg(test)]
mod unmatched_summary_tests {
    use super::*;

    #[test]
    fn a_payment_with_no_request_is_spent_once() {
        let unmatched = [json!({"payment_hash": "h", "amount_msat": 1000,
            "settled_at_ms": 1_798_000_000_000_i64})];
        for (since, spent) in [
            (None, 1000),
            (Some("2026-01-01"), 1000),
            (Some("2030-01-01"), 0),
        ] {
            let mut summary = summarise(&[], &[], since);
            add_unmatched(&mut summary, &[], &unmatched, since);
            assert_eq!(summary["spent_msat"], json!(spent), "{since:?}");
        }
        let row = json!({"settlement": {"entries": [{"payment_hash": "h", "source": "wallet_reported",
            "phase": "input_settlement_observed", "amount_msat": 7}]}});
        let mut summary = json!({"spent_msat": 7});
        add_unmatched(&mut summary, std::slice::from_ref(&row), &unmatched, None);
        assert_eq!(summary["spent_msat"], json!(7));
        // A row's entry dated before `since` does not hide the payment.
        let mut early = row.clone();
        early["settlement"]["entries"][0]["timestamp"] = json!("2025-01-01T00:00:00Z");
        let mut summary = json!({"spent_msat": 0});
        add_unmatched(&mut summary, &[early], &unmatched, Some("2026-01-01"));
        assert_eq!(summary["spent_msat"], json!(1000));
    }
}
