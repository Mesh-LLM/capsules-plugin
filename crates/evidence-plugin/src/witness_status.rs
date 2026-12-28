//! Where each witness stands with this node's checkpoints, and whether its
//! receipts check.
//!
//! The operator names witnesses in one setting, a list (the console's
//! `witness`, or a comma list in `CAPSULES_CHECKPOINT_WITNESS_URLS`). Unset,
//! empty or `off` contacts none.
//!
//! A witness that accepts a checkpoint returns a receipt, which the
//! checkpoint cadence stores on the checkpoint's line in `checkpoints.jsonl`.
//! A receipt counts only once it is **checked** here, offline:
//!
//! 1. the checkpoint's digest is recomputed from the line's own signed fields
//!    (`sha256` of the sorted, compact JSON of `v, kind, log_id, mmr_size,
//!    root, prev_size, prev_root, key_id, timestamp`), and the entry the
//!    witness logged is `sha256` of that digest;
//! 2. the receipt's `entry_hash` must equal that entry;
//! 3. the COSE receipt must verify for that entry under the witness's key
//!    (`scitt_cose_receipt::verify_receipt`: the inclusion proof and the
//!    witness's signature over the tree head).
//!
//! The witness's key: the operator gives it with the URL (the console's
//! `public_key` on the witness's row, or `CAPSULES_CHECKPOINT_WITNESS_KEYS`),
//! the same endpoint-plus-key shape capsule-cli takes. Only when none is given
//! is the key fetched from that witness, the first time it is needed, and
//! pinned in `<ledger>/witness-keys.json`; the page then says the key was
//! pinned on first contact, not configured. A later different key from the
//! same URL is not taken, and its receipts stay unchecked. A witness is never
//! trusted for more than this: it holds a checkpoint, so a later rewrite of
//! the log is detectable by someone else.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use base64::Engine as _;
use ed25519_dalek::{Signer as _, SigningKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// The pinned witness keys, beside `checkpoints.jsonl`.
const KEYS_FILE: &str = "witness-keys.json";
/// The fields a checkpoint's signature covers, and the witness's digest.
const SIGNED_FIELDS: [&str; 9] = [
    "v",
    "kind",
    "log_id",
    "mmr_size",
    "root",
    "prev_size",
    "prev_root",
    "key_id",
    "timestamp",
];

/// One witness's key, as first fetched from it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinnedKey {
    /// The raw 32-byte Ed25519 public key, hex.
    pub pubkey_hex: String,
    pub key_id: String,
    pub pinned_at: String,
}

/// One form of a witness URL for every comparison: scheme and host
/// lower-cased, no trailing `/`. `https://W.example/` and `https://w.example`
/// are one witness. Contact still uses the URL as the operator wrote it.
pub fn normalize_url(url: &str) -> String {
    let url = url.trim();
    let (scheme, rest) = match url.split_once("://") {
        // A SCRAPI entry is one witness whether it is spelled as the operator
        // wrote it (`scrapi+https`) or as its store row is keyed (`scrapi:https`).
        Some((scheme, rest)) => (
            match scheme.to_ascii_lowercase().strip_prefix("scrapi:") {
                Some(inner) => format!("{SCRAPI_MARKER}{inner}"),
                None => scheme.to_ascii_lowercase(),
            },
            rest,
        ),
        None => (String::new(), url),
    };
    let (authority, path) = rest.find('/').map_or((rest, ""), |i| rest.split_at(i));
    let path = path.trim_end_matches('/');
    if scheme.is_empty() {
        format!("{}{path}", authority.to_ascii_lowercase())
    } else {
        format!("{scheme}://{}{path}", authority.to_ascii_lowercase())
    }
}

/// The pinned keys. A missing file is no keys; a file that cannot be read
/// or parsed is an error, never "no keys": an unreadable pin must not let a
/// witness be pinned again on first contact.
fn load_keys(ledger_dir: &Path) -> Result<BTreeMap<String, PinnedKey>, String> {
    let path = ledger_dir.join(KEYS_FILE);
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    serde_json::from_str::<BTreeMap<String, PinnedKey>>(&text)
        .map(|keys| {
            keys.into_iter()
                .map(|(url, key)| (normalize_url(&url), key))
                .collect()
        })
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// Write `bytes` to `path` whole: a temporary file, flushed to disk, renamed
/// over `path`, and the directory flushed, so a crash leaves the old file or
/// the new one, never a torn one.
pub(crate) fn write_synced(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let dir = path.parent().unwrap_or(Path::new("."));
    let tmp = dir.join(format!(
        ".{}.tmp",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("file")
    ));
    {
        let mut file = std::fs::File::create(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    if let Ok(dir) = std::fs::File::open(dir) {
        let _ = dir.sync_all();
    }
    Ok(())
}

fn save_keys(ledger_dir: &Path, keys: &BTreeMap<String, PinnedKey>) -> anyhow::Result<()> {
    write_synced(
        &ledger_dir.join(KEYS_FILE),
        &serde_json::to_vec_pretty(keys)?,
    )?;
    Ok(())
}

/// A PEM SubjectPublicKeyInfo for a raw Ed25519 key.
fn ed25519_pem(pubkey_hex: &str) -> Option<String> {
    let raw = hex::decode(pubkey_hex).ok().filter(|k| k.len() == 32)?;
    let mut der = hex::decode("302a300506032b6570032100").ok()?;
    der.extend_from_slice(&raw);
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    Some(format!(
        "-----BEGIN PUBLIC KEY-----\n{b64}\n-----END PUBLIC KEY-----\n"
    ))
}

/// The marker a witness list entry carries to name a SCRAPI Transparency
/// Service (`scrapi+https://host`), the convention agent-action-capsule's Go
/// and Python witness clients already use. Delivery strips it (capsule-evidence
/// picks `cll::scrapi::ScrapiClient`); the entry stays as written in the
/// list and in each receipt's `ts_url`.
const SCRAPI_MARKER: &str = "scrapi+";
/// How a store-backed log keys that entry's rows (see [`is_scrapi`]).
const SCRAPI_ROW_MARKER: &str = "scrapi:";

/// Whether a witness list entry names a SCRAPI Transparency Service rather
/// than a CLL `/checkpoints` witness.
///
/// A store-backed node keys the entry's rows `scrapi:https://host`, since `+`
/// cannot key a CLL witness row (capsule-evidence#514); that spelling, which is
/// what a stored receipt's `ts_url` then holds, names the same service.
pub fn is_scrapi(url: &str) -> bool {
    let url = url.trim().to_ascii_lowercase();
    url.strip_prefix(SCRAPI_MARKER)
        .or_else(|| url.strip_prefix(SCRAPI_ROW_MARKER))
        .is_some_and(|rest| rest.starts_with("http://") || rest.starts_with("https://"))
}

/// The key a witness row is filed under: a `scrapi+` entry's `+` is not a CLL
/// identifier character, so its rows carry `scrapi:`; any other entry is its
/// own key.
pub(crate) fn row_key(ts_url: &str) -> String {
    let url = ts_url.trim();
    match url.get(..SCRAPI_MARKER.len()) {
        Some(head) if head.eq_ignore_ascii_case(SCRAPI_MARKER) && is_scrapi(url) => {
            format!("{SCRAPI_ROW_MARKER}{}", &url[SCRAPI_MARKER.len()..])
        }
        _ => url.to_string(),
    }
}

/// A SCRAPI receipt checked for the checkpoint statement it was registered
/// for. A SCRAPI service logs `SHA-256(statement)` (its COSE octets), so the
/// receipt's `entry_hash` must be that digest and the receipt's inclusion
/// proof must cover it under the service's key, an Ed25519 key in hex as
/// every configured witness key is (a service that signs with another
/// algorithm is `Failed` here, not unchecked). With no key it is `NoKey`:
/// the key is never fetched, as a SCRAPI service publishes no key route.
pub(crate) fn check_scrapi_receipt(
    statement: &[u8],
    entry_hash: &str,
    receipt: &[u8],
    key_hex: Option<&str>,
) -> Check {
    if entry_hash != hex::encode(Sha256::digest(statement)) {
        return Check::Failed(
            "the receipt is for a different statement than this checkpoint".into(),
        );
    }
    // Before the form check, which calls an unknown format malformed.
    if unknown_alg(receipt, &SCRAPI_ALGS) {
        return Check::Unchecked(UNKNOWN_FORMAT.into());
    }
    // Bytes that are no receipt are refused with or without a key, as for a
    // CLL receipt.
    if evidence_request::receipt::check_form(receipt).is_err() {
        return Check::Failed("the receipt is malformed".into());
    }
    let Some(key_hex) = key_hex else {
        return Check::NoKey;
    };
    let Some(raw) = hex::decode(key_hex).ok().filter(|k| k.len() == 32) else {
        return Check::Unchecked(UNREADABLE_KEY.into());
    };
    let mut der = vec![
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    der.extend_from_slice(&raw);
    let result =
        agent_action_capsule::witness::verify_scrapi_receipt(receipt, statement, Some(&der));
    if result.ok {
        Check::Checked
    } else {
        Check::Failed(result.reason)
    }
}

/// The last contact with each witness, beside the pinned keys.
const REACH_FILE: &str = "witness-reach.json";
/// How often a lagging witness is contacted again.
const CONTACT_EVERY: Duration = Duration::from_secs(60);

/// What the last contact with a witness found.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reach {
    pub at: String,
    /// `ok`, `timeout`, `refused`, `dns`, `http`, `not_a_witness`, `diverged`,
    /// `read_refused`, `unproven_only`, `read_not_sent`,
    /// `key_mismatch` or `unreachable`.
    pub outcome: String,
    /// The reason in words, for the page.
    pub reason: String,
}

fn load_reach(ledger_dir: &Path) -> BTreeMap<String, Reach> {
    std::fs::read_to_string(ledger_dir.join(REACH_FILE))
        .ok()
        .and_then(|text| serde_json::from_str::<BTreeMap<String, Reach>>(&text).ok())
        .unwrap_or_default()
        .into_iter()
        .map(|(url, reach)| (normalize_url(&url), reach))
        .collect()
}

/// Why a witness could not be reached, from the client's error.
fn classify(err: &crate::producer::anchor::AnchorError) -> (&'static str, String) {
    use crate::producer::anchor::AnchorError;
    match err {
        AnchorError::Status { status, .. } => ("http", format!("answered HTTP {status}")),
        AnchorError::Decode(_) => ("not_a_witness", "answered, but not as a witness".into()),
        AnchorError::TooLarge(cap) => (
            "not_a_witness",
            format!("answered with more than {cap} bytes"),
        ),
        AnchorError::Transport(msg) => {
            let m = msg.to_ascii_lowercase();
            if m.contains("timed out") || m.contains("timeout") {
                ("timeout", "did not answer in time".into())
            } else if m.contains("refused") {
                ("refused", "refused the connection".into())
            } else if m.contains("dns") || m.contains("lookup") || m.contains("resolve") {
                ("dns", "its host name does not resolve".into())
            } else {
                ("unreachable", format!("unreachable: {msg}"))
            }
        }
    }
}

/// One GET to a witness: no redirects (a witness never sends this plugin
/// elsewhere), 10 s, and at most 64 KiB of answer read. Registering a
/// checkpoint goes through capsule-evidence's client, which also follows no
/// redirect (and reads at most 1 MiB).
fn get_json(url: &str) -> Result<Value, crate::producer::anchor::AnchorError> {
    get_json_with(url, ureq::tls::TlsConfig::default(), &[])
}

/// [`get_json`] over `tls` (tests pass their own roots).
fn get_json_with(
    url: &str,
    tls: ureq::tls::TlsConfig,
    headers: &[(&str, String)],
) -> Result<Value, crate::producer::anchor::AnchorError> {
    use crate::producer::anchor::AnchorError;
    use std::io::Read;
    // ureq 3 reads the proxy variables by default and ureq 2 did not: a
    // witness is reached directly. A redirect or an error status comes back
    // as a response here, not an error, so each is answered below.
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(10)))
        .max_redirects(0)
        .http_status_as_error(false)
        .proxy(None)
        .tls_config(tls)
        .build()
        .into();
    let mut request = agent.get(url);
    for (name, value) in headers {
        request = request.header(*name, value);
    }
    match request.call() {
        Ok(response) => {
            let status = response.status().as_u16();
            if status >= 300 {
                // Only a refusal's short body is read: it carries the code.
                let mut body = String::new();
                if status == 403 {
                    let _ = response
                        .into_body()
                        .into_reader()
                        .take(1024)
                        .read_to_string(&mut body);
                }
                return Err(AnchorError::Status { status, body });
            }
            let mut body = String::new();
            response
                .into_body()
                .into_reader()
                .take(64 * 1024)
                .read_to_string(&mut body)
                .map_err(|e| AnchorError::Transport(e.to_string()))?;
            serde_json::from_str(&body).map_err(|e| AnchorError::Decode(e.to_string()))
        }
        Err(error) => Err(AnchorError::Transport(error.to_string())),
    }
}

/// The key a witness presents: its raw Ed25519 key in hex, and its key id.
fn fetch_key(base: &str) -> Result<(String, String), crate::producer::anchor::AnchorError> {
    let body = get_json(&format!(
        "{}/anchor/authority-pubkey",
        base.trim_end_matches('/')
    ))?;
    match (
        body.get("pubkey_hex").and_then(Value::as_str),
        body.get("key_id").and_then(Value::as_str),
    ) {
        (Some(key), Some(id)) => Ok((key.to_string(), id.to_string())),
        _ => Err(crate::producer::anchor::AnchorError::Decode(
            "no pubkey_hex/key_id".into(),
        )),
    }
}

/// What a witness answered about the last checkpoint it holds of a log.
enum Held {
    /// The last checkpoint it checked: its size and root.
    Checkpoint(u64, String),
    /// Only checkpoints it took without a consistency proof.
    UnprovenOnly,
    /// It holds none of this log.
    Nothing,
}

/// The two headers that prove a read comes from the holder of the log's
/// checkpoint key (capsule-anchor#110, `anchoring/checkpoint_read.py`). A
/// witness accepts them for a few minutes, so they are never logged.
fn read_headers(log_id: &str, key: &SigningKey, now: i64) -> [(&'static str, String); 2] {
    let message = format!("capsule-anchor/checkpoint-read/v1\n{log_id}\n{now}");
    let signature = key.sign(message.as_bytes()).to_bytes();
    [
        ("Checkpoint-Read-Time", now.to_string()),
        (
            "Checkpoint-Read-Signature",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(signature),
        ),
    ]
}

/// Whether a signed read may go to `base`: over https, or to this machine.
fn may_sign_for(base: &str) -> bool {
    let Ok(uri) = base.parse::<ureq::http::Uri>() else {
        return false;
    };
    let host = uri.host().unwrap_or("").trim_matches(['[', ']']);
    uri.scheme_str() == Some("https")
        || host == "localhost"
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// `log_id` as a URL path: every byte but the unreserved ones and the `/`
/// between its segments percent-encoded, so the witness decodes the very id
/// the read signs.
fn encode_log_id(log_id: &str) -> String {
    log_id
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'/' => {
                char::from(b).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// The last checkpoint a witness holds of `log_id`, asked for with a read
/// signed by the log's checkpoint `key`.
fn witness_latest(
    base: &str,
    log_id: &str,
    key: &SigningKey,
) -> Result<Held, (&'static str, String)> {
    use crate::producer::anchor::AnchorError;
    // A signed read can be replayed for a few minutes, so it is never sent
    // in the clear beyond this machine.
    if !may_sign_for(base) {
        return Err((
            "read_not_sent",
            "its address is not https, so this node did not ask it for this log's checkpoint; use an https address"
                .to_string(),
        ));
    }
    let url = format!(
        "{}/checkpoints/{}",
        base.trim_end_matches('/'),
        encode_log_id(log_id)
    );
    let headers = read_headers(log_id, key, chrono::Utc::now().timestamp());
    match get_json_with(&url, ureq::tls::TlsConfig::default(), &headers) {
        Ok(held) => match (
            held.get("mmr_size").and_then(Value::as_u64),
            held.get("root").and_then(Value::as_str),
        ) {
            (Some(size), Some(root)) => Ok(Held::Checkpoint(size, root.to_string())),
            _ if held.get("unproven").is_some_and(Value::is_array) => Ok(Held::UnprovenOnly),
            // What an unsigned read gets: the log id and nothing about it.
            _ if held.get("log_id").is_some() && held.get("equivocations").is_some() => Err((
                "read_refused",
                "answered without the checkpoint record of this log, so this node could not compare it with its own"
                    .to_string(),
            )),
            _ => Err((
                "not_a_witness",
                "answered, but not as a witness".to_string(),
            )),
        },
        Err(AnchorError::Status { status: 404, .. }) => Ok(Held::Nothing),
        Err(AnchorError::Status { status: 403, body }) => {
            let code = serde_json::from_str::<Value>(&body).ok().and_then(|b| {
                b.pointer("/detail/code")
                    .and_then(Value::as_str)
                    .map(|c| c.chars().take(64).collect::<String>())
            });
            let why = match code.as_deref() {
                Some("read_time_skew") => "refused this node's read of this log's checkpoint: this node's clock \
                     is more than 5 minutes from the witness's (read_time_skew)"
                    .to_string(),
                Some("read_key_mismatch") => "refused this node's read of this log's checkpoint: the witness could \
                     not verify the read with this log's checkpoint key (read_key_mismatch)"
                    .to_string(),
                code => format!(
                    "refused the signed read of this log's checkpoint ({})",
                    code.unwrap_or("HTTP 403")
                ),
            };
            Err(("read_refused", why))
        }
        Err(error) => Err(classify(&error)),
    }
}

/// Whether this node's checkpoints include one of `size` with `root`.
fn local_holds(ledger_dir: &Path, size: u64, root: &str) -> bool {
    crate::chain_store::checkpoints_string(ledger_dir)
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line.trim()).ok())
        .any(|cp| {
            cp.get("mmr_size").and_then(Value::as_u64) == Some(size)
                && cp.get("root").and_then(Value::as_str) == Some(root)
        })
}

/// The latest checkpoint line, if any.
fn latest_line(ledger_dir: &Path) -> Option<Value> {
    crate::chain_store::checkpoints_string(ledger_dir)
        .lines()
        .rev()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .and_then(|line| serde_json::from_str::<Value>(line).ok())
}

/// Whether `url` holds the latest checkpoint with a receipt that checks
/// under `key_hex`.
fn holds_latest_checked(latest: Option<&Value>, url: &str, key_hex: &str) -> bool {
    let Some(cp) = latest else {
        return false;
    };
    cp.get("witnesses")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|w| {
            w.get("ts_url")
                .and_then(Value::as_str)
                .map(normalize_url)
                .as_deref()
                == Some(url)
        })
        .any(|w| check_receipt(cp, w, Some(key_hex)) == Check::Checked)
}

/// Contact each named witness that needs it, to that witness only: one with
/// no key (configured or pinned) has its key fetched and pinned; one that
/// does not hold the latest checkpoint is asked for its key, which tells
/// whether it answers and whether it still presents the key its receipts are
/// checked under. The outcome is kept in `<ledger>/witness-reach.json` for
/// its row on the page. A witness holding the latest checkpoint is not
/// contacted, and none is when none is named. Blocking; call it off the
/// async runtime. Each witness is contacted at most every [`CONTACT_EVERY`].
pub fn refresh_witnesses(
    ledger_dir: &Path,
    witness_urls: &[String],
    configured_keys: &BTreeMap<String, String>,
    log: Option<(&str, &SigningKey)>,
) {
    static LAST_TRY: Mutex<Option<HashMap<String, Instant>>> = Mutex::new(None);
    if witness_urls.is_empty() {
        return;
    }
    // An unreadable keys file pins nothing new: a witness is never pinned
    // again on first contact because its earlier pin could not be read.
    let (mut keys, keys_readable) = match load_keys(ledger_dir) {
        Ok(keys) => (keys, true),
        Err(error) => {
            tracing::warn!(%error, "the pinned witness keys cannot be read; no key is pinned until it is fixed");
            (BTreeMap::new(), false)
        }
    };
    let configured_keys: BTreeMap<String, String> = configured_keys
        .iter()
        .map(|(url, key)| (normalize_url(url), key.clone()))
        .collect();
    let mut reach = load_reach(ledger_dir);
    let latest = latest_line(ledger_dir);
    let (mut keys_changed, mut reach_changed) = (false, false);
    for raw_url in witness_urls {
        // A SCRAPI service has no key route and no `/checkpoints/<log>` to
        // read back: nothing is asked of it here. Delivery is its only
        // contact, and its key is the one the operator configured.
        if is_scrapi(raw_url) {
            continue;
        }
        let url = &normalize_url(raw_url);
        let expected = configured_keys
            .get(url)
            .map(|k| (k.clone(), "configured"))
            .or_else(|| {
                keys.get(url)
                    .map(|k| (k.pubkey_hex.clone(), "pinned on first contact"))
            });
        {
            let mut tries = LAST_TRY.lock().unwrap_or_else(|e| e.into_inner());
            let tries = tries.get_or_insert_with(HashMap::new);
            // Holding the latest checkpoint with a receipt that checks: nothing
            // to explain, so not contacted -- except once per start, so a log
            // rolled back behind what a witness holds is found.
            let first_this_start = !tries.contains_key(url);
            if !first_this_start
                && expected
                    .as_ref()
                    .is_some_and(|(key, _)| holds_latest_checked(latest.as_ref(), url, key))
            {
                continue;
            }
            if tries
                .get(url)
                .is_some_and(|at| at.elapsed() < CONTACT_EVERY)
            {
                continue;
            }
            tries.insert(url.clone(), Instant::now());
        }
        // The URL as the operator gave it: never rewritten to another host.
        let base = raw_url.trim().to_string();
        let (outcome, reason) = match fetch_key(&base) {
            Ok((pubkey_hex, _)) if ed25519_pem(&pubkey_hex).is_none() => (
                "not_a_witness",
                "answered with a key that is not a 32-byte Ed25519 key".to_string(),
            ),
            Ok((pubkey_hex, key_id)) => {
                let presented = pubkey_hex.to_ascii_lowercase();
                match &expected {
                    Some((want, source)) if *want != presented => (
                        "key_mismatch",
                        format!("presents a different key than the one {source} (key id {key_id})"),
                    ),
                    Some(_) => ("ok", "answers".to_string()),
                    None if !keys_readable => (
                        "keys_unreadable",
                        "its key cannot be pinned: the pinned keys file cannot be read".to_string(),
                    ),
                    None if !url.starts_with("https://") => (
                        "insecure",
                        "its key is not pinned over plain http; configure its public_key"
                            .to_string(),
                    ),
                    None => {
                        tracing::info!(witness = %display_url(url), %key_id, "pinned the witness's key");
                        keys.insert(
                            url.clone(),
                            PinnedKey {
                                pubkey_hex: presented,
                                key_id: key_id.clone(),
                                pinned_at: chrono::Utc::now().to_rfc3339(),
                            },
                        );
                        keys_changed = true;
                        ("ok", "answers".to_string())
                    }
                }
            }
            Err(err) => {
                let (outcome, reason) = classify(&err);
                tracing::warn!(witness = %display_url(url), %err, "{reason}");
                (outcome, reason)
            }
        };
        // What the witness holds of this log must be a checkpoint this log has:
        // one it does not have means the log was rolled back, or another node
        // uses this log id.
        let (outcome, reason) = match (outcome, log) {
            ("ok", Some((log_id, key))) => match witness_latest(&base, log_id, key) {
                Ok(Held::Checkpoint(size, root)) if !local_holds(ledger_dir, size, &root) => (
                    "diverged",
                    format!(
                        "holds a checkpoint of this log (size {size}) that this node's log does not have: \
                         the log was rolled back, or another node uses this log id"
                    ),
                ),
                Ok(Held::UnprovenOnly) => (
                    "unproven_only",
                    "holds checkpoints of this log, but the witness took each without checking it \
                     against an earlier one, so it cannot show the log was not rewritten"
                        .to_string(),
                ),
                Ok(_) => ("ok", reason),
                Err((outcome, reason)) => (outcome, reason),
            },
            other => (other.0, reason),
        };
        reach.insert(
            url.clone(),
            Reach {
                at: chrono::Utc::now().to_rfc3339(),
                outcome: outcome.to_string(),
                reason,
            },
        );
        reach_changed = true;
    }
    if keys_changed {
        if let Err(err) = save_keys(ledger_dir, &keys) {
            tracing::warn!(%err, "could not save the pinned witness keys");
        }
    }
    if reach_changed {
        let written = serde_json::to_vec_pretty(&reach)
            .map_err(anyhow::Error::from)
            .and_then(|bytes| {
                write_synced(&ledger_dir.join(REACH_FILE), &bytes).map_err(Into::into)
            });
        if let Err(err) = written {
            tracing::warn!(%err, "could not save the witness contact record");
        }
    }
}

/// The entry a witness logs for this checkpoint line: `sha256(digest)`, hex.
fn expected_entry_hash(cp: &Value) -> Option<String> {
    let mut body = BTreeMap::new();
    for field in SIGNED_FIELDS {
        body.insert(field, cp.get(field)?.clone());
    }
    let digest = Sha256::digest(serde_json::to_vec(&body).ok()?);
    Some(hex::encode(Sha256::digest(digest)))
}

/// Whether one receipt on one checkpoint line checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Check {
    Checked,
    /// Not checked yet: no key pinned for this witness.
    NoKey,
    /// Could not be checked at all, with why: a signature format this plugin
    /// does not know, or a pinned key it cannot read.
    Unchecked(String),
    /// Checked and refused, with the reason.
    Failed(String),
}

/// Why a receipt in a format this plugin does not know could not be checked.
pub(crate) const UNKNOWN_FORMAT: &str =
    "this plugin does not know the witness's signature format. Update the plugin.";

/// A key is held for the witness and is no Ed25519 key.
const UNREADABLE_KEY: &str = "the witness key this node holds cannot be read";

/// The COSE `alg` values a receipt's check reads: a CLL witness receipt's
/// (the verifier's own list) and a SCRAPI one's (Ed25519 under either code).
const CLL_ALGS: [i128; 5] = [-8, -19, -7, -49, -50];
const SCRAPI_ALGS: [i128; 2] = [-8, -19];

/// Whether `receipt` is a COSE_Sign1 whose protected `alg` is none of
/// `known`. Bytes that are no COSE_Sign1 are not: they are a bad receipt.
fn unknown_alg(receipt: &[u8], known: &[i128]) -> bool {
    use ciborium::value::Value as Cbor;
    let read = || {
        let mut item = ciborium::from_reader::<Cbor, _>(receipt).ok()?;
        if let Cbor::Tag(18, inner) = item {
            item = *inner;
        }
        let parts = item.into_array().ok()?;
        let [Cbor::Bytes(protected), _, _, Cbor::Bytes(_)] = parts.as_slice() else {
            return None;
        };
        let header = ciborium::from_reader::<Cbor, _>(protected.as_slice())
            .ok()?
            .into_map()
            .ok()?;
        let alg = header
            .iter()
            .find(|(k, _)| k.as_integer().is_some_and(|k| i128::from(k) == 1))?;
        alg.1.as_integer().map(i128::from)
    };
    read().is_some_and(|alg| !known.contains(&alg))
}

/// What is said of a receipt that is held and does not count: the two cases,
/// each in its own words.
pub(crate) fn receipt_sentence(failed: bool, reason: &str) -> String {
    let what = if failed {
        "did not pass the check"
    } else {
        "could not be checked"
    };
    format!("a witness receipt is held, but {what}: {reason}")
}

fn check_receipt(cp: &Value, receipt: &Value, key_hex: Option<&str>) -> Check {
    if receipt.get("is_stub").and_then(Value::as_bool) == Some(true) {
        return Check::Failed("a placeholder, not a receipt".into());
    }
    if receipt
        .get("ts_url")
        .and_then(Value::as_str)
        .is_some_and(is_scrapi)
    {
        return check_scrapi_line(cp, receipt, key_hex);
    }
    let Some(expected) = expected_entry_hash(cp) else {
        return Check::Failed("the checkpoint line lacks a signed field".into());
    };
    if receipt.get("entry_hash").and_then(Value::as_str) != Some(expected.as_str()) {
        return Check::Failed("the receipt is for a different entry than this checkpoint".into());
    }
    let Some(key_hex) = key_hex else {
        return Check::NoKey;
    };
    let Some(pem) = ed25519_pem(key_hex) else {
        return Check::Unchecked(UNREADABLE_KEY.into());
    };
    let Some(bytes) = receipt
        .get("receipt_b64")
        .and_then(Value::as_str)
        .and_then(|b| base64::engine::general_purpose::STANDARD.decode(b).ok())
    else {
        return Check::Failed("the receipt is not base64".into());
    };
    let Ok(leaf) = hex::decode(&expected) else {
        return Check::Failed("the entry is not hex".into());
    };
    if unknown_alg(&bytes, &CLL_ALGS) {
        return Check::Unchecked(UNKNOWN_FORMAT.into());
    }
    let result = scitt_cose_receipt::verify_receipt(&bytes, &leaf, &pem);
    if result.ok {
        Check::Checked
    } else {
        Check::Failed(format!(
            "the receipt does not verify under the witness's key: {}",
            result.errors.join("; ")
        ))
    }
}

/// A SCRAPI receipt on one checkpoint line: the statement the line carries
/// (`checkpoint_cose`) must decode, verify and be this line's checkpoint, so a
/// statement and receipt pair copied from another checkpoint does not count
/// for this one; then the receipt is checked against that statement.
fn check_scrapi_line(cp: &Value, receipt: &Value, key_hex: Option<&str>) -> Check {
    let Some(statement) = cp
        .get("checkpoint_cose")
        .and_then(Value::as_str)
        .and_then(|h| hex::decode(h).ok())
    else {
        return Check::Failed(
            "the checkpoint line carries no statement to check the receipt against".into(),
        );
    };
    let verified = cll::checkpoint::verify_checkpoint_cose_offline(&statement);
    // Every signed field of the line is the statement's, so the timestamp the
    // page shows for a checked receipt is the one the statement carries.
    let line_is_it = verified.ok
        && verified
            .decoded
            .as_ref()
            .and_then(|d| serde_json::to_value(d.to_checkpoint_record()).ok())
            .is_some_and(|stated| SIGNED_FIELDS.iter().all(|f| cp.get(*f) == stated.get(*f)));
    if !line_is_it {
        return Check::Failed("the statement on this line is not this line's checkpoint".into());
    }
    let Some(bytes) = receipt
        .get("receipt_b64")
        .and_then(Value::as_str)
        .and_then(|b| base64::engine::general_purpose::STANDARD.decode(b).ok())
    else {
        return Check::Failed("the receipt is not base64".into());
    };
    let entry_hash = receipt
        .get("entry_hash")
        .and_then(Value::as_str)
        .unwrap_or_default();
    check_scrapi_receipt(&statement, entry_hash, &bytes, key_hex)
}

/// The key a witness's receipts are checked under, and where it came from:
/// the operator's, else one pinned on first contact.
fn key_for<'a>(
    url: &str,
    configured: &'a BTreeMap<String, String>,
    pinned: &'a BTreeMap<String, PinnedKey>,
) -> Option<(&'a str, &'static str)> {
    configured
        .get(url)
        .map(|k| (k.as_str(), "configured"))
        .or_else(|| {
            pinned
                .get(url)
                .map(|k| (k.pubkey_hex.as_str(), "pinned_on_first_contact"))
        })
}

/// A witness URL as shown: no userinfo, query or fragment.
pub fn display_url(url: &str) -> String {
    crate::owner_maintenance::without_credentials(url)
}

/// A short name for a witness: its host.
fn witness_name(url: &str) -> String {
    let shown = display_url(url);
    let rest = shown.split_once("://").map_or(shown.as_str(), |(_, r)| r);
    rest.split('/').next().unwrap_or(rest).to_string()
}

/// The checkpoint card's witness fields, from `checkpoints.jsonl`'s lines,
/// the configured witness URLs and the pinned keys.
///
/// - Each receipt on a checkpoint gains `checked` (true only when it
///   verified) and, when not, `check` (why).
/// - `witness_status` lists every configured witness, and every witness a
///   receipt names, with what it holds.
pub fn annotate(
    checkpoints: &mut [Value],
    configured: &[String],
    configured_keys: &BTreeMap<String, String>,
    ledger_dir: &Path,
) -> Value {
    let (pinned, pinned_error) = match load_keys(ledger_dir) {
        Ok(keys) => (keys, None),
        Err(error) => (BTreeMap::new(), Some(error)),
    };
    let reach = load_reach(ledger_dir);
    let configured: Vec<String> = configured.iter().map(|u| normalize_url(u)).collect();
    let configured_keys: BTreeMap<String, String> = configured_keys
        .iter()
        .map(|(url, key)| (normalize_url(url), key.clone()))
        .collect();
    let configured_keys = &configured_keys;
    let mut urls: Vec<String> = configured.clone();
    let mut seen: BTreeSet<String> = configured.iter().cloned().collect();
    #[derive(Default)]
    struct Tally {
        held: usize,
        checked: usize,
        latest_checked: Option<(Value, Value)>,
        holds_latest: bool,
        problem: Option<String>,
        /// Receipts on the latest checkpoint: whether one checks, and the
        /// worst of those that do not, as (failed, reason).
        latest_passes: bool,
        latest_unpassed: Option<(bool, String)>,
        newest_unpassed: Option<(bool, String)>,
    }
    let mut tally: HashMap<String, Tally> = HashMap::new();
    let last = checkpoints.len().saturating_sub(1);
    // The lines that are the latest checkpoint, by what a receipt is for.
    let latest_signed = checkpoints.last().and_then(crate::doctor::signing_body);
    for (index, cp) in checkpoints.iter_mut().enumerate() {
        let snapshot = cp.clone();
        let Some(receipts) = cp.get_mut("witnesses").and_then(Value::as_array_mut) else {
            continue;
        };
        for receipt in receipts.iter_mut() {
            let Some(url) = receipt
                .get("ts_url")
                .and_then(Value::as_str)
                .map(normalize_url)
            else {
                continue;
            };
            if seen.insert(url.clone()) {
                urls.push(url.clone());
            }
            let key = key_for(&url, configured_keys, &pinned).map(|(k, _)| k);
            let check = match (key, &pinned_error) {
                // An unreadable pin is a mismatch, never "no key yet".
                (None, Some(_)) => {
                    Check::Unchecked("the pinned witness keys file cannot be read".into())
                }
                (key, _) => check_receipt(&snapshot, receipt, key),
            };
            let scrapi = is_scrapi(&url);
            let t = tally.entry(url).or_default();
            t.held += 1;
            let on_latest =
                latest_signed.is_some() && crate::doctor::signing_body(&snapshot) == latest_signed;
            match &check {
                Check::Checked => {
                    t.checked += 1;
                    t.latest_checked = Some((
                        snapshot.get("mmr_size").cloned().unwrap_or(Value::Null),
                        snapshot.get("timestamp").cloned().unwrap_or(Value::Null),
                    ));
                    if index == last {
                        t.holds_latest = true;
                    }
                    receipt["checked"] = json!(true);
                }
                Check::NoKey => {
                    let why = if scrapi {
                        "no key is configured for this SCRAPI service (this plugin does not fetch one)"
                    } else {
                        "its key is not fetched yet"
                    };
                    t.problem = Some(why.into());
                    receipt["checked"] = json!(false);
                    receipt["check"] = json!(why);
                    receipt["check_kind"] = json!("unchecked");
                }
                Check::Unchecked(why) => {
                    t.problem = Some(why.clone());
                    receipt["checked"] = json!(false);
                    receipt["check"] = json!(why);
                    receipt["check_kind"] = json!("unchecked");
                }
                Check::Failed(why) => {
                    t.problem = Some(why.clone());
                    receipt["checked"] = json!(false);
                    receipt["check"] = json!(why);
                    receipt["check_kind"] = json!("failed");
                }
            }
            if check == Check::Checked {
                t.latest_passes |= on_latest;
            } else {
                let failed = matches!(check, Check::Failed(_));
                let why = receipt["check"].as_str().unwrap_or_default().to_string();
                if on_latest && t.latest_unpassed.as_ref().is_none_or(|(f, _)| failed >= *f) {
                    t.latest_unpassed = Some((failed, why.clone()));
                }
                t.newest_unpassed = Some((failed, why));
            }
        }
    }
    let mut rows: Vec<Value> = urls
        .iter()
        .map(|url| {
            let t = tally.remove(url).unwrap_or_default();
            let is_configured = configured.contains(url);
            // A witness no longer named says so first; its checked
            // receipts still show in the counts.
            let state = if !is_configured {
                "removed"
            } else if t.holds_latest {
                "latest"
            } else if t.checked > 0 {
                "earlier"
            } else if t.held > 0 {
                "unchecked"
            } else {
                "pending"
            };
            // What is held and does not count: the latest checkpoint's, else,
            // with nothing from this witness checking, its newest.
            // Whether it speaks of the latest checkpoint or an older one.
            let on_latest = t.latest_unpassed.is_some();
            let receipt_check = if t.latest_passes {
                None
            } else {
                t.latest_unpassed
                    .clone()
                    .or_else(|| t.newest_unpassed.clone().filter(|_| t.checked == 0))
            };
            json!({
                "receipt_check": receipt_check.map(|(failed, reason)| json!({
                    "kind": if failed { "failed" } else { "unchecked" },
                    "reason": reason,
                    "latest": on_latest,
                })),
                "name": witness_name(url),
                "url": display_url(url),
                "configured": is_configured,
                "state": state,
                "held_count": t.held,
                "checked_count": t.checked,
                "latest_checked": t.latest_checked.map(|(size, ts)| json!({"mmr_size": size, "timestamp": ts})),
                "key_source": key_for(url, configured_keys, &pinned).map_or(Value::Null, |(_, source)| Value::from(source)),
                // Why it does not hold the latest checkpoint: what the last
                // contact found, when that was not a plain answer; else why
                // its receipts did not check.
                "problem": if t.holds_latest {
                    Value::Null
                } else {
                    let contact = reach.get(url).filter(|r| r.outcome != "ok");
                    // What the read-back found never hides why its receipts
                    // did not check; a witness that could not be reached does.
                    match (contact, t.problem) {
                        (Some(r), Some(receipts))
                            if matches!(
                                r.outcome.as_str(),
                                "read_refused" | "unproven_only" | "read_not_sent"
                            ) =>
                        {
                            Some(receipts)
                        }
                        (contact, receipts) => contact.map(|r| r.reason.clone()).or(receipts),
                    }
                    .map_or(Value::Null, Value::from)
                },
                "last_contact": reach.get(url).map_or(Value::Null, |r| json!({"at": r.at, "outcome": r.outcome})),
            })
        })
        .collect();
    // A key given for a URL that is not in the witness list matches nothing:
    // most often the same witness written another way.
    // The key that ships with the plugin for the hosted witness is not one the
    // operator configured, so it is not reported when that witness is not named.
    let shipped = normalize_url(crate::share_policy::DEFAULT_WITNESS_URL);
    for (url, _) in configured_keys.iter().filter(|(url, key)| {
        !configured.contains(url)
            && !(**url == shipped && **key == crate::share_policy::DEFAULT_WITNESS_KEY)
    }) {
        tracing::warn!(witness = %display_url(url), "a public key is configured for a URL that is not in the witness list");
        rows.push(json!({
            "name": witness_name(url),
            "url": display_url(url),
            "configured": false,
            "state": "key_unmatched",
            "held_count": 0,
            "checked_count": 0,
            "latest_checked": Value::Null,
            "receipt_check": Value::Null,
            "key_source": "configured",
            "problem": "a public key is configured for this URL, but it is not in the witness list",
            "last_contact": Value::Null,
        }));
    }
    Value::Array(rows)
}

/// A real receipt for a test checkpoint line, minted with the scitt-cose
/// Python reference (`build_receipt`, EdDSA, leaf 1 of 3) under a fixed test
/// key, so the check is exercised end to end.
#[cfg(test)]
pub(crate) mod fixture {
    use serde_json::{json, Value};

    pub const WITNESS: &str = "https://witness.example";
    pub const PUBKEY_HEX: &str = "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8";
    pub const ENTRY_HASH: &str = "7806d5f2218209cdbb7d39731ba7660adeac388a7e81b0b2b4b6816501f0384e";
    pub const RECEIPT_B64: &str = "0oRHohkBiwEBJ6EZAYyhIIFYSIMDAYJYIK62o1zzpFj3BEvbbsO75spXLmTortiof8oJ6bdE+jkFWCCutqNc86RY9wRL227Du+bKVy5k6K7YqH/KCem3RPo5BfZYQERw5RI05xQ/90nrG+KgrgVUbv0wnLkelwjF/Zlc+jYQSA4Fm48N/pb0vS8peh5gwnF8Yi8VbANtuwrUSiDocgc=";

    /// The checkpoint line the receipt was minted for (mmr_size 3).
    pub fn held_line() -> Value {
        json!({"v": 1, "kind": "mmr_checkpoint", "log_id": "capsules/abc", "mmr_size": 3,
               "root": "aa", "prev_size": 0, "prev_root": "", "key_id": "k1",
               "timestamp": "2026-10-04T00:00:00Z",
               "witnesses": [{"ts_url": WITNESS, "entry_hash": ENTRY_HASH,
                              "receipt_b64": RECEIPT_B64, "leaf_index": 1, "tree_size": 3}]})
    }

    /// `witness-keys.json` pinning the test key for [`WITNESS`].
    pub fn keys_json() -> String {
        json!({WITNESS: {"pubkey_hex": PUBKEY_HEX, "key_id": "test", "pinned_at": "t"}}).to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_real_receipt_under_the_pinned_key_checks_and_counts() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(KEYS_FILE), fixture::keys_json()).unwrap();
        let mut lines = vec![fixture::held_line()];
        let rows = annotate(
            &mut lines,
            &[fixture::WITNESS.to_string()],
            &BTreeMap::new(),
            dir.path(),
        );
        assert_eq!(rows[0]["state"], json!("latest"));
        assert_eq!(rows[0]["key_source"], json!("pinned_on_first_contact"));
        assert_eq!(rows[0]["checked_count"], json!(1));
        assert_eq!(rows[0]["latest_checked"]["mmr_size"], json!(3));
        assert_eq!(rows[0]["problem"], Value::Null);
        assert_eq!(lines[0]["witnesses"][0]["checked"], json!(true));
    }

    #[test]
    fn the_same_receipt_under_another_key_or_on_another_checkpoint_does_not_check() {
        let cp = fixture::held_line();
        let receipt = cp["witnesses"][0].clone();
        let other_key = "11".repeat(32);
        assert!(matches!(
            check_receipt(&cp, &receipt, Some(&other_key)),
            Check::Failed(_)
        ));
        let mut moved = cp.clone();
        moved["root"] = json!("bb");
        assert_eq!(
            check_receipt(&cp, &receipt, Some(fixture::PUBKEY_HEX)),
            Check::Checked
        );
        assert!(matches!(
            check_receipt(&moved, &receipt, Some(fixture::PUBKEY_HEX)),
            Check::Failed(_)
        ));
    }

    fn line(mmr: u64, witnesses: Value) -> Value {
        json!({"v": 1, "kind": "mmr_checkpoint", "log_id": "capsules/abc", "mmr_size": mmr,
               "root": "aa", "prev_size": 0, "prev_root": "", "key_id": "k1",
               "timestamp": "2026-10-04T00:00:00Z", "witnesses": witnesses})
    }

    #[test]
    fn the_entry_is_sha256_of_the_sorted_compact_signed_body() {
        // The same bytes capsule-anchor's _checkpoint_digest hashes:
        // json.dumps(body, sort_keys=True, separators=(",", ":")).
        let cp = line(3, json!([]));
        let body = r#"{"key_id":"k1","kind":"mmr_checkpoint","log_id":"capsules/abc","mmr_size":3,"prev_root":"","prev_size":0,"root":"aa","timestamp":"2026-10-04T00:00:00Z","v":1}"#;
        let digest = Sha256::digest(body.as_bytes());
        assert_eq!(
            expected_entry_hash(&cp).unwrap(),
            hex::encode(Sha256::digest(digest))
        );
    }

    #[test]
    fn a_pem_is_built_for_a_32_byte_key_only() {
        let pem = ed25519_pem(&"11".repeat(32)).unwrap();
        assert!(pem.starts_with("-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA"));
        assert!(ed25519_pem("11").is_none());
        assert!(ed25519_pem("zz").is_none());
    }

    #[test]
    fn a_receipt_for_another_entry_or_without_a_key_does_not_count() {
        let dir = tempfile::tempdir().unwrap();
        let cp = line(3, json!([]));
        let wrong = json!({"ts_url": "https://w.example", "entry_hash": "00", "receipt_b64": ""});
        assert!(matches!(check_receipt(&cp, &wrong, None), Check::Failed(_)));
        let right = json!({"ts_url": "https://w.example",
                           "entry_hash": expected_entry_hash(&cp).unwrap(), "receipt_b64": ""});
        assert_eq!(check_receipt(&cp, &right, None), Check::NoKey);
        let stub = json!({"ts_url": "https://w.example", "is_stub": true});
        assert!(matches!(check_receipt(&cp, &stub, None), Check::Failed(_)));
        // A key and garbage receipt bytes: refused, never counted.
        let key = "11".repeat(32);
        let garbage = json!({"ts_url": "https://w.example",
                             "entry_hash": expected_entry_hash(&cp).unwrap(), "receipt_b64": "AAEC"});
        assert!(matches!(
            check_receipt(&cp, &garbage, Some(&key)),
            Check::Failed(_)
        ));
        drop(dir);
    }

    /// A witness that moved from COSE alg -8 to -19 (#827): one history holds
    /// receipts of both, made by the two witness releases, and both count.
    #[test]
    fn receipts_of_both_eddsa_code_points_count_in_one_history() {
        let doc: Value = serde_json::from_str(include_str!(
            "../tests/fixtures/witness-receipts-alg8-alg19.json"
        ))
        .unwrap();
        let key = doc["witness_pubkey_hex"].as_str().unwrap();
        for (line, alg) in doc["lines"].as_array().unwrap().iter().zip([-8, -19]) {
            assert_eq!(
                check_receipt(line, &line["witnesses"][0], Some(key)),
                Check::Checked,
                "alg {alg}"
            );
        }
    }

    /// `receipt` (base64) with its protected `alg` replaced by `alg`.
    fn with_alg(receipt: &str, alg: i64) -> String {
        use ciborium::value::Value as Cbor;
        let b64 = base64::engine::general_purpose::STANDARD;
        let bytes = b64.decode(receipt).unwrap();
        let mut item: Cbor = ciborium::from_reader(bytes.as_slice()).unwrap();
        let Cbor::Tag(18, inner) = &mut item else {
            panic!("a tagged COSE_Sign1")
        };
        let Cbor::Array(parts) = inner.as_mut() else {
            panic!("four parts")
        };
        let Cbor::Bytes(protected) = &mut parts[0] else {
            panic!("protected bytes")
        };
        let mut header: Cbor = ciborium::from_reader(protected.as_slice()).unwrap();
        for (k, v) in header.as_map_mut().unwrap() {
            if k.as_integer() == Some(1.into()) {
                *v = Cbor::Integer(alg.into());
            }
        }
        protected.clear();
        ciborium::into_writer(&header, &mut *protected).unwrap();
        let mut out = Vec::new();
        ciborium::into_writer(&item, &mut out).unwrap();
        b64.encode(out)
    }

    /// An unknown format could not be checked, a wrong key or signature did
    /// not pass, and a witness with no receipt has neither said of it.
    #[test]
    fn a_held_receipt_says_whether_it_could_be_checked() {
        let cp = fixture::held_line();
        let receipt = cp["witnesses"][0].clone();
        let mut unknown = receipt.clone();
        unknown["receipt_b64"] = json!(with_alg(receipt["receipt_b64"].as_str().unwrap(), -65000));
        assert_eq!(
            check_receipt(&cp, &unknown, Some(fixture::PUBKEY_HEX)),
            Check::Unchecked(UNKNOWN_FORMAT.into())
        );
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(unknown["receipt_b64"].as_str().unwrap())
            .unwrap();
        assert_eq!(
            check_scrapi_receipt(b"s", &hex::encode(Sha256::digest(b"s")), &bytes, None),
            Check::Unchecked(UNKNOWN_FORMAT.into())
        );
        let other = hex::encode(SigningKey::from_bytes(&[9; 32]).verifying_key().to_bytes());
        assert!(matches!(
            check_receipt(&cp, &receipt, Some(&other)),
            Check::Failed(_)
        ));

        let dir = tempfile::tempdir().unwrap();
        let url = receipt["ts_url"].as_str().unwrap().to_string();
        let row = |receipts: &[&Value], key: &str, url_of: &str| {
            let mut line = fixture::held_line();
            line["witnesses"] = json!(receipts);
            // A written line carries it, and the signing body is read with it.
            line["signature"] = json!("");
            let keys = BTreeMap::from([(url.clone(), key.to_string())]);
            let rows = annotate(&mut [line], &[url_of.to_string()], &keys, dir.path());
            rows.as_array()
                .unwrap()
                .iter()
                .find(|r| r["url"] == json!(display_url(&normalize_url(url_of))))
                .unwrap()["receipt_check"]
                .clone()
        };
        assert_eq!(
            row(&[&unknown], fixture::PUBKEY_HEX, &url),
            json!({"kind": "unchecked", "reason": UNKNOWN_FORMAT, "latest": true})
        );
        assert_eq!(row(&[&receipt], &other, &url)["kind"], json!("failed"));
        assert_eq!(row(&[&receipt], fixture::PUBKEY_HEX, &url), Value::Null);
        assert_eq!(row(&[], fixture::PUBKEY_HEX, &url), Value::Null);
        assert_eq!(
            row(&[&receipt], fixture::PUBKEY_HEX, "https://none.example"),
            Value::Null
        );
        // A failure outranks "could not be checked", whichever comes first; a
        // receipt that checks clears both.
        for bad in ["zz", "ab"] {
            assert_eq!(
                check_receipt(&cp, &receipt, Some(bad)),
                Check::Unchecked(UNREADABLE_KEY.into())
            );
        }
        for receipts in [[&unknown, &receipt], [&receipt, &unknown]] {
            assert_eq!(row(&receipts, &other, &url)["kind"], json!("failed"));
            assert_eq!(row(&receipts, fixture::PUBKEY_HEX, &url), Value::Null);
        }
    }

    #[test]
    fn every_configured_witness_has_a_row_and_none_counts_without_a_checked_receipt() {
        let dir = tempfile::tempdir().unwrap();
        let mut lines = vec![
            line(
                3,
                json!([{"ts_url": "https://a.example/log", "entry_hash": "00", "receipt_b64": ""}]),
            ),
            line(7, json!([])),
        ];
        let configured = vec![
            "https://a.example/log".to_string(),
            "https://user:pw@b.example".to_string(),
        ];
        let rows = annotate(&mut lines, &configured, &BTreeMap::new(), dir.path());
        let rows = rows.as_array().unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["name"], json!("a.example"));
        assert_eq!(rows[0]["state"], json!("unchecked"));
        assert_eq!(rows[0]["held_count"], json!(1));
        assert_eq!(rows[0]["checked_count"], json!(0));
        assert_eq!(rows[1]["name"], json!("b.example"));
        assert_eq!(
            rows[1]["url"],
            json!("https://b.example"),
            "no credentials shown"
        );
        assert_eq!(rows[1]["state"], json!("pending"));
        assert_eq!(lines[0]["witnesses"][0]["checked"], json!(false));
    }

    #[test]
    fn a_witness_no_longer_configured_still_shows_what_it_holds() {
        let dir = tempfile::tempdir().unwrap();
        let mut lines = vec![line(
            3,
            json!([{"ts_url": "https://old.example", "entry_hash": "00", "receipt_b64": ""}]),
        )];
        let rows = annotate(&mut lines, &[], &BTreeMap::new(), dir.path());
        assert_eq!(rows[0]["configured"], json!(false));
        assert_eq!(rows[0]["state"], json!("removed"));
        assert_eq!(rows[0]["held_count"], json!(1));
    }

    /// The hosted witness's key ships with the plugin but is not the
    /// operator's: with the witness unnamed it makes no `key_unmatched` row,
    /// while a key the operator gave for a URL not in the list still does.
    #[test]
    fn the_shipped_key_is_no_unmatched_key_but_a_given_one_is() {
        let dir = tempfile::tempdir().unwrap();
        let mut lines = vec![line(3, json!([]))];
        let shipped = BTreeMap::from([(
            crate::share_policy::DEFAULT_WITNESS_URL.to_string(),
            crate::share_policy::DEFAULT_WITNESS_KEY.to_string(),
        )]);
        assert!(annotate(&mut lines, &[], &shipped, dir.path())
            .as_array()
            .unwrap()
            .is_empty());
        let given = BTreeMap::from([("https://w.example".to_string(), "ab".repeat(32))]);
        let rows = annotate(&mut lines, &[], &given, dir.path());
        assert_eq!(rows[0]["state"], json!("key_unmatched"));
    }

    #[test]
    fn with_no_witness_configured_nothing_is_contacted() {
        let dir = tempfile::tempdir().unwrap();
        refresh_witnesses(dir.path(), &[], &BTreeMap::new(), None);
        assert!(!dir.path().join(KEYS_FILE).exists());
        assert!(!dir.path().join(REACH_FILE).exists());
    }

    /// A witness that is down: its row says why, in words, and a configured
    /// key is never replaced by a fetch.
    #[test]
    fn a_down_witness_row_says_why() {
        let dir = tempfile::tempdir().unwrap();
        // Nothing listens on port 1: the connection is refused at once.
        let down = "http://127.0.0.1:1".to_string();
        let given = BTreeMap::from([(down.clone(), fixture::PUBKEY_HEX.to_string())]);
        refresh_witnesses(dir.path(), std::slice::from_ref(&down), &given, None);
        assert!(
            !dir.path().join(KEYS_FILE).exists(),
            "a configured key is never fetched over"
        );
        let reach = load_reach(dir.path());
        assert_eq!(reach[&down].outcome, "refused");
        let mut lines = vec![line(3, json!([]))];
        let rows = annotate(&mut lines, std::slice::from_ref(&down), &given, dir.path());
        assert_eq!(rows[0]["state"], json!("pending"));
        assert_eq!(rows[0]["problem"], json!("refused the connection"));
        assert_eq!(rows[0]["last_contact"]["outcome"], json!("refused"));
        // Contacted at most once a minute: a second call right away does not
        // contact it again (the record keeps its first time).
        let first = reach[&down].at.clone();
        refresh_witnesses(dir.path(), std::slice::from_ref(&down), &given, None);
        assert_eq!(load_reach(dir.path())[&down].at, first);
    }

    /// A one-shot local HTTP server that answers every request with `body`.
    fn serve_once(status: &'static str, body: String) -> String {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf);
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        url
    }

    #[test]
    fn a_witness_presenting_another_key_or_an_error_says_so() {
        let dir = tempfile::tempdir().unwrap();
        let other = json!({"pubkey_hex": "22".repeat(32), "key_id": "other-id"}).to_string();
        let swapped = serve_once("200 OK", other);
        let failing = serve_once("503 Service Unavailable", "{}".to_string());
        let given = BTreeMap::from([(swapped.clone(), fixture::PUBKEY_HEX.to_string())]);
        refresh_witnesses(
            dir.path(),
            &[swapped.clone(), failing.clone()],
            &given,
            None,
        );
        let reach = load_reach(dir.path());
        assert_eq!(reach[&swapped].outcome, "key_mismatch");
        assert!(
            reach[&swapped]
                .reason
                .contains("different key than the one configured"),
            "{}",
            reach[&swapped].reason
        );
        assert!(reach[&swapped].reason.contains("other-id"));
        assert_eq!(reach[&failing].outcome, "http");
        assert_eq!(reach[&failing].reason, "answered HTTP 503");
        assert!(
            !dir.path().join(KEYS_FILE).exists(),
            "nothing pinned from a failing witness"
        );
    }

    /// A local server answering each request, in order, with the next of
    /// `answers` (status line, body); then it stops.
    fn serve_seq(answers: Vec<(&'static str, String)>) -> String {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for (status, body) in answers {
                let Ok((mut stream, _)) = listener.accept() else {
                    return;
                };
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf);
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        url
    }

    fn held_line_from(url: &str) -> Value {
        let mut line = fixture::held_line();
        line["witnesses"][0]["ts_url"] = json!(url);
        line
    }

    /// A witness holding the latest checkpoint with a receipt that checks is
    /// contacted once per start (to find a rolled-back log), then not again.
    #[test]
    fn a_witness_holding_the_latest_is_contacted_once_per_start_only() {
        let dir = tempfile::tempdir().unwrap();
        let key = json!({"pubkey_hex": fixture::PUBKEY_HEX, "key_id": "t"}).to_string();
        let w = serve_seq(vec![("200 OK", key)]);
        std::fs::write(
            dir.path().join("checkpoints.jsonl"),
            format!("{}\n", held_line_from(&w)),
        )
        .unwrap();
        let given = BTreeMap::from([(w.clone(), fixture::PUBKEY_HEX.to_string())]);
        refresh_witnesses(dir.path(), std::slice::from_ref(&w), &given, None);
        assert_eq!(
            load_reach(dir.path())[&normalize_url(&w)].outcome,
            "ok",
            "contacted once at start"
        );
        // The server is gone now; a second contact would read as refused.
        refresh_witnesses(dir.path(), std::slice::from_ref(&w), &given, None);
        assert_eq!(
            load_reach(dir.path())[&normalize_url(&w)].outcome,
            "ok",
            "not contacted again"
        );
        let latest = latest_line(dir.path());
        assert!(holds_latest_checked(
            latest.as_ref(),
            &normalize_url(&w),
            fixture::PUBKEY_HEX
        ));
        assert!(!holds_latest_checked(
            latest.as_ref(),
            &normalize_url(&w),
            &"11".repeat(32)
        ));
    }

    /// The witness holds a checkpoint of this log that the log no longer
    /// has: the log was rolled back (or another node uses its log id).
    #[test]
    fn a_log_rolled_back_behind_its_witness_is_named() {
        let key = || json!({"pubkey_hex": fixture::PUBKEY_HEX, "key_id": "t"}).to_string();
        for (held, expected) in [
            (json!({"mmr_size": 7, "root": "bb"}), "diverged"),
            (json!({"mmr_size": 3, "root": "aa"}), "ok"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let w = serve_seq(vec![("200 OK", key()), ("200 OK", held.to_string())]);
            // This node's log has the size-3 checkpoint only, with no receipt.
            let mut line = fixture::held_line();
            line["witnesses"] = json!([]);
            std::fs::write(dir.path().join("checkpoints.jsonl"), format!("{line}\n")).unwrap();
            let given = BTreeMap::from([(w.clone(), fixture::PUBKEY_HEX.to_string())]);
            refresh_witnesses(
                dir.path(),
                std::slice::from_ref(&w),
                &given,
                Some((
                    "capsules/abc",
                    &ed25519_dalek::SigningKey::from_bytes(&[5; 32]),
                )),
            );
            let reach = &load_reach(dir.path())[&normalize_url(&w)];
            assert_eq!(reach.outcome, expected, "{}", reach.reason);
            if expected == "diverged" {
                assert!(reach.reason.contains("rolled back"), "{}", reach.reason);
            }
        }
    }

    /// A witness at capsule-anchor#110: its key, then the read-back of the
    /// log, answered in full only to a read signed with `log_key` as
    /// `anchoring/checkpoint_read.py` states, else as `refused` says.
    fn serve_signed_reads(
        log_key: ed25519_dalek::VerifyingKey,
        full: Value,
        refused: (&'static str, Value),
    ) -> String {
        use base64::Engine as _;
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for stream in listener.incoming().take(2) {
                let Ok(mut stream) = stream else { return };
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]).to_string();
                let header = |name: &str| {
                    request.lines().find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        k.eq_ignore_ascii_case(name).then(|| v.trim().to_string())
                    })
                };
                let (status, body) = if request.contains("/anchor/authority-pubkey") {
                    let key = json!({"pubkey_hex": fixture::PUBKEY_HEX, "key_id": "t"});
                    ("200 OK", key)
                } else {
                    let signed = header("Checkpoint-Read-Time")
                        .zip(header("Checkpoint-Read-Signature"))
                        .and_then(|(time, signature)| {
                            let signature = base64::engine::general_purpose::URL_SAFE_NO_PAD
                                .decode(signature)
                                .ok()?;
                            let signature =
                                ed25519_dalek::Signature::from_slice(&signature).ok()?;
                            let message =
                                format!("capsule-anchor/checkpoint-read/v1\ncapsules/abc\n{time}");
                            log_key.verify_strict(message.as_bytes(), &signature).ok()
                        });
                    match signed {
                        Some(()) => ("200 OK", full.clone()),
                        None => refused.clone(),
                    }
                };
                let body = body.to_string();
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        url
    }

    /// The read-back is signed with the log's checkpoint key (#827). A refused
    /// read and an answer holding only unproven checkpoints each say so, and
    /// neither is called "not a witness".
    #[test]
    fn the_read_back_is_signed_with_the_logs_checkpoint_key() {
        let node = ed25519_dalek::SigningKey::from_bytes(&[5; 32]);
        let other = ed25519_dalek::SigningKey::from_bytes(&[6; 32]);
        let record = json!({"mmr_size": 7, "root": "bb"});
        let refusal = (
            "403 Forbidden",
            json!({"detail": {"error": "no", "code": "read_key_mismatch"}}),
        );
        let unproven = json!({"log_id": "capsules/abc", "equivocations": [],
            "unproven": [{"mmr_size": 3, "root": "aa", "timestamp": "t", "entry_hash": "00"}]});
        let bare = json!({"log_id": "capsules/abc", "equivocations": []});
        for (signer, full, outcome, words) in [
            (&node, record.clone(), "diverged", "rolled back"),
            (&other, record.clone(), "read_refused", "read_key_mismatch"),
            (&node, unproven, "unproven_only", "without checking it"),
            (&node, bare, "read_refused", "without the checkpoint"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let w = serve_signed_reads(node.verifying_key(), full, refusal.clone());
            let mut line = fixture::held_line();
            line["witnesses"] = json!([]);
            std::fs::write(dir.path().join("checkpoints.jsonl"), format!("{line}\n")).unwrap();
            let given = BTreeMap::from([(w.clone(), fixture::PUBKEY_HEX.to_string())]);
            refresh_witnesses(
                dir.path(),
                std::slice::from_ref(&w),
                &given,
                Some(("capsules/abc", signer)),
            );
            let reach = &load_reach(dir.path())[&normalize_url(&w)];
            assert_eq!(reach.outcome, outcome, "{}", reach.reason);
            assert!(reach.reason.contains(words), "{}", reach.reason);
        }
    }

    #[test]
    fn a_signed_read_goes_only_over_https_or_to_this_machine() {
        for url in [
            "https://w.example",
            "http://127.0.0.1:9",
            "http://[::1]:9",
            "http://localhost",
        ] {
            assert!(may_sign_for(url), "{url}");
        }
        for url in [
            "http://w.example",
            "http://10.0.0.1",
            "http://127.example",
            "nonsense",
        ] {
            assert!(!may_sign_for(url), "{url}");
        }
    }

    #[test]
    fn a_read_that_is_not_sent_says_so_and_each_refusal_code_says_why() {
        let key = ed25519_dalek::SigningKey::from_bytes(&[5; 32]);
        let Err((outcome, why)) = witness_latest("http://w.example", "log", &key) else {
            panic!("not sent");
        };
        assert_eq!(outcome, "read_not_sent");
        assert!(why.ends_with("use an https address"), "{why}");
        for (code, words) in [
            ("read_time_skew", "clock is more than 5 minutes"),
            (
                "read_key_mismatch",
                "could not verify the read with this log's checkpoint key",
            ),
            ("read_signature_malformed", "refused the signed read"),
        ] {
            let body = json!({"detail": {"code": code}}).to_string();
            let w = serve_once("403 Forbidden", body);
            let Err((outcome, why)) = witness_latest(&w, "log", &key) else {
                panic!("{code}");
            };
            assert_eq!(outcome, "read_refused");
            assert!(why.contains(words) && why.contains(code), "{why}");
        }
    }

    #[test]
    fn a_log_id_is_sent_as_the_id_that_is_signed() {
        assert_eq!(encode_log_id("capsules/abc"), "capsules/abc");
        assert_eq!(
            encode_log_id("a?b#c%2F d\u{e9}"),
            "a%3Fb%23c%252F%20d%C3%A9"
        );
    }

    /// A refused read-back does not hide why the receipts did not check: that
    /// is what the row says (#827).
    #[test]
    fn a_refused_read_never_hides_a_receipt_that_did_not_check() {
        let dir = tempfile::tempdir().unwrap();
        let url = "https://w.example";
        let mut line = fixture::held_line();
        line["witnesses"][0]["ts_url"] = json!(url);
        line["witnesses"][0]["receipt_b64"] = json!("AAEC");
        let given = BTreeMap::from([(url.to_string(), fixture::PUBKEY_HEX.to_string())]);
        for (outcome, hidden) in [
            ("read_refused", false),
            ("unproven_only", false),
            ("refused", true),
        ] {
            let reach = BTreeMap::from([(
                url.to_string(),
                Reach {
                    at: "t".into(),
                    outcome: outcome.into(),
                    reason: "what the contact found".into(),
                },
            )]);
            std::fs::write(
                dir.path().join(REACH_FILE),
                serde_json::to_vec(&reach).unwrap(),
            )
            .unwrap();
            let mut lines = vec![line.clone()];
            let rows = annotate(&mut lines, &[url.to_string()], &given, dir.path());
            let problem = rows[0]["problem"].as_str().unwrap();
            assert_eq!(
                problem == "what the contact found",
                hidden,
                "{outcome}: {problem}"
            );
        }
    }

    /// A witness never sends this plugin elsewhere: a redirect is an answer
    /// to report, not to follow.
    #[test]
    fn a_redirect_is_not_followed() {
        let w = serve_seq(vec![(
            "302 Found\r\nLocation: http://169.254.169.254/",
            String::new(),
        )]);
        let refused = fetch_key(&w).unwrap_err();
        assert!(
            matches!(
                refused,
                crate::producer::anchor::AnchorError::Status { status: 302, .. }
            ),
            "{refused}"
        );
    }

    #[test]
    fn client_errors_read_as_reasons() {
        use crate::producer::anchor::AnchorError;
        let words = |e: AnchorError| classify(&e).1;
        assert_eq!(
            words(AnchorError::Status {
                status: 503,
                body: String::new()
            }),
            "answered HTTP 503"
        );
        assert_eq!(
            words(AnchorError::Transport(
                "…: timed out reading response".into()
            )),
            "did not answer in time"
        );
        assert_eq!(
            words(AnchorError::Transport(
                "Connection refused (os error 111)".into()
            )),
            "refused the connection"
        );
        assert_eq!(
            words(AnchorError::Transport(
                "Dns Failed: failed to lookup address".into()
            )),
            "its host name does not resolve"
        );
        assert_eq!(
            words(AnchorError::Decode("x".into())),
            "answered, but not as a witness"
        );
    }

    #[test]
    fn a_configured_key_is_used_and_wins_over_a_pinned_one() {
        let dir = tempfile::tempdir().unwrap();
        // A wrong key pinned on first contact, the right one configured.
        std::fs::write(
            dir.path().join(KEYS_FILE),
            json!({fixture::WITNESS: {"pubkey_hex": "11".repeat(32), "key_id": "x", "pinned_at": "t"}}).to_string(),
        )
        .unwrap();
        let given = BTreeMap::from([(
            fixture::WITNESS.to_string(),
            fixture::PUBKEY_HEX.to_string(),
        )]);
        let mut lines = vec![fixture::held_line()];
        let rows = annotate(
            &mut lines,
            &[fixture::WITNESS.to_string()],
            &given,
            dir.path(),
        );
        assert_eq!(rows[0]["state"], json!("latest"));
        assert_eq!(rows[0]["key_source"], json!("configured"));
        // Without the configured key, the wrong pinned one leaves it unchecked.
        let mut lines = vec![fixture::held_line()];
        let rows = annotate(
            &mut lines,
            &[fixture::WITNESS.to_string()],
            &BTreeMap::new(),
            dir.path(),
        );
        assert_eq!(rows[0]["state"], json!("unchecked"));
        assert_eq!(rows[0]["key_source"], json!("pinned_on_first_contact"));
    }

    // --- SCRAPI Transparency Services ---------------------------------------

    const SCRAPI: &str = "scrapi+https://ts.example";

    fn scrapi_key() -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[31; 32])
    }

    fn key_hex(key: &ed25519_dalek::SigningKey) -> String {
        hex::encode(key.verifying_key().to_bytes())
    }

    /// The node's checkpoint lines (statement included), the first two.
    fn corpus_lines() -> Vec<Value> {
        let key =
            ed25519_dalek::SigningKey::from_bytes(&crate::evidence_request_parity::NODE_KEY_SEED);
        crate::evidence_request_parity::corpus_checkpoints(
            &crate::evidence_request_parity::corpus_ledger(),
            &key,
        )
        .iter()
        .map(|cp| cp.line())
        .collect()
    }

    /// `line` with one receipt from [`SCRAPI`] for `statement`, signed by `signer`.
    fn registered(mut line: Value, statement: &[u8], signer: &ed25519_dalek::SigningKey) -> Value {
        let entry: [u8; 32] = Sha256::digest(statement).into();
        line["witnesses"] = json!([{
            "ts_url": SCRAPI, "entry_hash": hex::encode(entry),
            "receipt_b64": crate::evidence_answer::tests::mint_receipt(&entry, signer),
            "leaf_index": 0, "tree_size": 1,
        }]);
        line
    }

    fn statement_of(line: &Value) -> Vec<u8> {
        hex::decode(line["checkpoint_cose"].as_str().unwrap()).unwrap()
    }

    #[test]
    fn a_scrapi_receipt_checks_against_the_statement_under_the_services_key() {
        let signer = scrapi_key();
        let line = corpus_lines().remove(0);
        let line = registered(line.clone(), &statement_of(&line), &signer);
        let receipt = line["witnesses"][0].clone();
        assert!(is_scrapi(SCRAPI) && is_scrapi(" SCRAPI+http://x ") && !is_scrapi("https://x"));
        assert_eq!(
            check_receipt(&line, &receipt, Some(&key_hex(&signer))),
            Check::Checked
        );
        // No key is configured: never fetched, never guessed.
        assert_eq!(check_receipt(&line, &receipt, None), Check::NoKey);
        let other = ed25519_dalek::SigningKey::from_bytes(&[32; 32]);
        assert!(matches!(
            check_receipt(&line, &receipt, Some(&key_hex(&other))),
            Check::Failed(_)
        ));
    }

    #[test]
    fn a_scrapi_receipt_that_is_tampered_or_for_another_statement_does_not_check() {
        use base64::Engine as _;
        let signer = scrapi_key();
        let lines = corpus_lines();
        let (first, second) = (lines[0].clone(), lines[1].clone());
        let line = registered(first.clone(), &statement_of(&first), &signer);
        let key = key_hex(&signer);
        let mut bytes = base64::engine::general_purpose::STANDARD
            .decode(line["witnesses"][0]["receipt_b64"].as_str().unwrap())
            .unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        let mut tampered = line["witnesses"][0].clone();
        tampered["receipt_b64"] = json!(base64::engine::general_purpose::STANDARD.encode(bytes));
        assert!(matches!(
            check_receipt(&line, &tampered, Some(&key)),
            Check::Failed(_)
        ));
        // The receipt of one checkpoint on another's line: its entry is not this statement.
        let other = registered(second.clone(), &statement_of(&second), &signer);
        assert!(matches!(
            check_receipt(&line, &other["witnesses"][0], Some(&key)),
            Check::Failed(why) if why.contains("different statement")
        ));
        // A statement and its matching receipt copied onto a different line.
        let mut transplanted = second.clone();
        transplanted["checkpoint_cose"] = first["checkpoint_cose"].clone();
        let carried = registered(transplanted, &statement_of(&first), &signer);
        assert!(matches!(
            check_receipt(&carried, &carried["witnesses"][0], Some(&key)),
            Check::Failed(why) if why.contains("not this line's checkpoint")
        ));
        // Any other signed field of the line must be the statement's too.
        for (field, value) in [
            ("timestamp", json!("2030-01-01T00:00:00Z")),
            ("key_id", json!("ff")),
            ("prev_size", json!(999)),
            ("prev_root", json!("00")),
        ] {
            let mut altered = line.clone();
            altered[field] = value;
            assert!(
                matches!(
                    check_receipt(&altered, &altered["witnesses"][0], Some(&key)),
                    Check::Failed(_)
                ),
                "{field}"
            );
        }
        // Bytes that are no receipt are refused even with no key to check them under.
        for junk in ["", "AAAA"] {
            let mut bad = line["witnesses"][0].clone();
            bad["receipt_b64"] = json!(junk);
            assert!(
                matches!(check_receipt(&line, &bad, None), Check::Failed(_)),
                "{junk:?}"
            );
        }
        // A line with no statement has nothing to check the receipt against.
        let mut bare = line.clone();
        bare.as_object_mut().unwrap().remove("checkpoint_cose");
        assert!(matches!(
            check_receipt(&bare, &bare["witnesses"][0], Some(&key)),
            Check::Failed(_)
        ));
    }

    #[test]
    fn a_scrapi_entry_is_counted_on_the_page_only_once_its_receipt_checks() {
        let signer = scrapi_key();
        let dir = tempfile::tempdir().unwrap();
        let line = corpus_lines().remove(0);
        let mut lines = vec![registered(line.clone(), &statement_of(&line), &signer)];
        let keys = BTreeMap::from([(SCRAPI.to_string(), key_hex(&signer))]);
        let rows = annotate(&mut lines, &[SCRAPI.to_string()], &keys, dir.path());
        assert_eq!(rows[0]["checked_count"], json!(1), "{rows:?}");
        assert_eq!(rows[0]["key_source"], json!("configured"));
        assert_eq!(lines[0]["witnesses"][0]["checked"], json!(true));
        // Without the key it is held but not counted, and the page says why.
        let mut lines = vec![registered(line.clone(), &statement_of(&line), &signer)];
        let rows = annotate(
            &mut lines,
            &[SCRAPI.to_string()],
            &BTreeMap::new(),
            dir.path(),
        );
        assert_eq!(rows[0]["checked_count"], json!(0));
        assert!(
            rows[0]["problem"].as_str().unwrap().contains("SCRAPI"),
            "{rows:?}"
        );
    }

    #[test]
    fn a_scrapi_entry_is_never_contacted_for_a_key_or_a_held_checkpoint() {
        let dir = tempfile::tempdir().unwrap();
        // Nothing listens here: a CLL witness would be recorded as refused.
        let urls = [
            "scrapi+http://127.0.0.1:2".to_string(),
            "http://127.0.0.1:2".to_string(),
        ];
        refresh_witnesses(
            dir.path(),
            &urls,
            &BTreeMap::new(),
            Some(("log", &ed25519_dalek::SigningKey::from_bytes(&[5; 32]))),
        );
        let reach = load_reach(dir.path());
        assert!(!reach.contains_key(&normalize_url(&urls[0])), "{reach:?}");
        assert_eq!(reach[&normalize_url(&urls[1])].outcome, "refused");
        assert!(
            load_keys(dir.path()).unwrap().is_empty(),
            "no key pinned for either"
        );
    }

    /// Only `scrapi+` is a marker. Any other prefix (`rekor+https://`) is not
    /// stripped or understood: the entry is a CLL witness URL that cannot be
    /// reached, so its row says so and nothing is delivered to it.
    #[test]
    fn another_marker_is_no_scrapi_entry_and_is_reported_unreachable() {
        let dir = tempfile::tempdir().unwrap();
        let url = "rekor+https://log.example".to_string();
        assert!(!is_scrapi(&url));
        refresh_witnesses(
            dir.path(),
            std::slice::from_ref(&url),
            &BTreeMap::new(),
            Some(("log", &ed25519_dalek::SigningKey::from_bytes(&[5; 32]))),
        );
        let reach = load_reach(dir.path());
        let row = &reach[&normalize_url(&url)];
        assert_eq!(row.outcome, "unreachable", "{row:?}");
    }

    /// A store-backed log files a `scrapi+` entry's receipts under
    /// `scrapi:`; both spellings are one witness for the page, the keys and
    /// the receipt check.
    #[test]
    fn a_scrapi_entry_and_its_row_key_are_one_witness() {
        assert!(is_scrapi("scrapi:https://ts.example") && is_scrapi("scrapi:http://ts.example"));
        assert!(!is_scrapi("scrapi:ftp://ts.example") && !is_scrapi("scrapi:"));
        assert_eq!(
            normalize_url("scrapi:HTTPS://Ts.Example/"),
            normalize_url("scrapi+https://ts.example")
        );
        assert_eq!(
            row_key("scrapi+https://ts.example/b"),
            "scrapi:https://ts.example/b"
        );
        assert_eq!(
            row_key("scrapi:https://ts.example"),
            "scrapi:https://ts.example"
        );
        assert_eq!(row_key("https://w.example"), "https://w.example");
        // A receipt stored under the row key checks under the key configured for the entry.
        let signer = scrapi_key();
        let line = corpus_lines().remove(0);
        let mut line = registered(line.clone(), &statement_of(&line), &signer);
        line["witnesses"][0]["ts_url"] = json!(row_key(SCRAPI));
        let dir = tempfile::tempdir().unwrap();
        let keys = BTreeMap::from([(SCRAPI.to_string(), key_hex(&signer))]);
        let mut lines = vec![line];
        let rows = annotate(&mut lines, &[SCRAPI.to_string()], &keys, dir.path());
        assert_eq!(rows.as_array().unwrap().len(), 1, "{rows:?}");
        assert_eq!(rows[0]["checked_count"], json!(1), "{rows:?}");
    }
}

/// A witness reached over HTTPS: the ureq 3 client (aws-lc-rs provider) reads
/// the answer over a good certificate and refuses a bad one, and it reaches
/// the witness directly when a proxy is set in the environment.
#[cfg(test)]
mod https_tests {
    use super::*;
    use crate::nostr_announce::tests::tls_server::*;

    fn install_provider() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    }

    fn tls_trusting(ca: &Ca) -> ureq::tls::TlsConfig {
        ureq::tls::TlsConfig::builder()
            .root_certs(ureq::tls::RootCerts::new_with_certs(&[
                ureq::tls::Certificate::from_der(ca.der.as_ref()).to_owned(),
            ]))
            .build()
    }

    #[test]
    fn a_good_certificate_is_read_and_the_hybrid_group_is_negotiated() {
        install_provider();
        let ca = ca("test ca");
        let (chain, key) = ca.leaf("localhost");
        let (addr, server) = serve(
            chain,
            key,
            vec![mlkem(), x25519()],
            r#"{"pubkey_hex":"ab"}"#,
        );
        let url = format!("https://localhost:{}/anchor/authority-pubkey", addr.port());
        let got = get_json_with(&url, tls_trusting(&ca), &[]).unwrap();
        assert_eq!(got["pubkey_hex"], "ab");
        assert_eq!(
            server.recv().unwrap().unwrap(),
            rustls::NamedGroup::X25519MLKEM768
        );
    }

    #[test]
    fn a_certificate_from_an_unknown_ca_is_refused() {
        install_provider();
        let trusted = ca("trusted ca");
        let other = ca("other ca");
        let (chain, key) = other.leaf("localhost");
        let (addr, _server) = serve(chain, key, vec![mlkem(), x25519()], "{}");
        let url = format!("https://localhost:{}/x", addr.port());
        let error = get_json_with(&url, tls_trusting(&trusted), &[]).unwrap_err();
        assert!(
            matches!(&error, crate::producer::anchor::AnchorError::Transport(m) if m.contains("UnknownIssuer")),
            "{error:?}"
        );
        // The default roots (the web's) do not trust the test CA either.
        assert!(get_json(&url).is_err());
    }

    #[test]
    fn a_certificate_for_another_name_is_refused() {
        install_provider();
        let ca = ca("test ca");
        let (chain, key) = ca.leaf("other.test");
        let (addr, _server) = serve(chain, key, vec![mlkem(), x25519()], "{}");
        let url = format!("https://localhost:{}/x", addr.port());
        let error = get_json_with(&url, tls_trusting(&ca), &[]).unwrap_err();
        assert!(
            matches!(&error, crate::producer::anchor::AnchorError::Transport(m) if m.contains("not valid for name")),
            "{error:?}"
        );
    }

    #[test]
    fn a_witness_without_the_hybrid_group_is_read_over_x25519() {
        install_provider();
        let ca = ca("test ca");
        let (chain, key) = ca.leaf("localhost");
        let (addr, server) = serve(chain, key, vec![x25519()], r#"{"pubkey_hex":"ab"}"#);
        let url = format!("https://localhost:{}/x", addr.port());
        let got = get_json_with(&url, tls_trusting(&ca), &[]).unwrap();
        assert_eq!(got["pubkey_hex"], "ab");
        assert_eq!(server.recv().unwrap().unwrap(), rustls::NamedGroup::X25519);
    }

    /// The environment-proxy variables are set only on a child process, never
    /// in this one (`set_var` races the other tests' name lookups). The child
    /// runs `proxy_child` against a plain local witness while every proxy
    /// variable names a proxy of this test that answers 502, with any inherited
    /// bypass list cleared. Returns whether the child succeeded and how many
    /// requests the proxy received.
    fn run_proxy_child(mode: &str) -> (bool, usize) {
        use std::io::{Read, Write};
        use std::sync::atomic::{AtomicUsize, Ordering};
        let proxy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_url = format!("http://{}", proxy.local_addr().unwrap());
        let seen = std::sync::Arc::new(AtomicUsize::new(0));
        let counter = seen.clone();
        std::thread::spawn(move || {
            for mut tcp in proxy.incoming().flatten() {
                let mut head = [0u8; 2048];
                if tcp.read(&mut head).unwrap_or(0) > 0 {
                    counter.fetch_add(1, Ordering::SeqCst);
                }
                let _ = tcp.write_all(
                    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
        });
        let mut child = std::process::Command::new(std::env::current_exe().unwrap());
        child
            .args([
                "--exact",
                "witness_status::https_tests::proxy_child",
                "--ignored",
                "--test-threads=1",
            ])
            .env("PROXY_CHILD_MODE", mode)
            .env_remove("NO_PROXY")
            .env_remove("no_proxy");
        for name in [
            "ALL_PROXY",
            "all_proxy",
            "HTTP_PROXY",
            "http_proxy",
            "HTTPS_PROXY",
            "https_proxy",
        ] {
            child.env(name, &proxy_url);
        }
        let ok = child.status().unwrap().success();
        (ok, seen.load(Ordering::SeqCst))
    }

    #[test]
    fn a_plain_witness_is_reached_without_the_environment_proxy() {
        let (ok, proxied) = run_proxy_child("plugin");
        assert!(ok, "the witness was not reached");
        assert_eq!(proxied, 0, "the plugin's client used the proxy");
    }

    #[test]
    fn the_control_client_does_use_the_environment_proxy() {
        // Without this the test above could pass for any client that ignores
        // the variables: a default ureq 3 agent must send its request to the proxy.
        let (ok, proxied) = run_proxy_child("default");
        assert!(ok);
        assert!(proxied >= 1, "a default agent did not use the proxy");
    }

    #[test]
    #[ignore = "run by the proxy tests in a child process"]
    fn proxy_child() {
        install_provider();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            use std::io::{Read, Write};
            for mut tcp in listener.incoming().flatten() {
                let mut head = [0u8; 2048];
                let _ = tcp.read(&mut head);
                let _ = tcp.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                );
            }
        });
        let url = format!("http://127.0.0.1:{port}/x");
        match std::env::var("PROXY_CHILD_MODE").as_deref() {
            Ok("plugin") => assert!(get_json(&url).is_ok()),
            Ok("default") => assert!(ureq::get(&url).call().is_err()),
            _ => panic!("PROXY_CHILD_MODE is not set"),
        }
    }

    #[test]
    fn a_redirect_and_a_404_are_status_errors() {
        install_provider();
        for (status_line, expect) in [("302 Found", 302u16), ("404 Not Found", 404)] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            std::thread::spawn(move || {
                use std::io::{Read, Write};
                if let Some(mut tcp) = listener.incoming().flatten().next() {
                    let mut head = [0u8; 2048];
                    let _ = tcp.read(&mut head);
                    let _ = write!(
                        tcp,
                        "HTTP/1.1 {status_line}\r\nLocation: http://127.0.0.1:1/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                }
            });
            match get_json(&format!("http://127.0.0.1:{port}/x")) {
                Err(crate::producer::anchor::AnchorError::Status { status, .. }) => {
                    assert_eq!(status, expect)
                }
                other => panic!("{other:?}"),
            }
        }
    }
}
