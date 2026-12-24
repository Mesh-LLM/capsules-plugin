//! Seals the plugin's records (COSE-sign -> chain -> ledger). Every ALLOWED
//! chat-completion exchange this plugin itself serves is turned into a
//! signed, chained, ledgered AAC (`x-mesh-poc-v1` mapping) --
//! `effect_request_digest`/`effect_response_digest` are the canonical
//! JSON-DIGEST (RFC 8785 JCS, spec §5.1) of the parsed request/response
//! body, the same digest the Agent Action Capsule reference implementation
//! computes -- NOT a raw hash of the wire bytes, so reserializing the
//! identical semantic content (key order, whitespace) does not change the
//! digest, and it stays comparable across implementations. Mutating the
//! actual content still changes `capsule_id`.

use crate::lifecycle_channel::{dispatch_path_wire_value, role_for_dispatch_path, DispatchPath};
use crate::producer::capsule::{
    seal_owner_maintenance_record, CapsuleInput, ChainLink, FailedExchange, HostBinding, MeshPocV1,
    OwnerMaintenance, ServingProvenance, TokenUsage,
};
use crate::producer::cose::{build_signed_statement_with, SignedStatementInput};
use crate::producer::jcs;
use crate::producer::keys::KeyPair;
use crate::producer::ledger::{Ledger, LedgerEntry};
use crate::producer::sequence::SequenceCounterStore;
use crate::producer::timestamp::utc_now_minute;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};

mod startup;

/// Derive `(role, observation_point)` for an exchange this plugin only
/// OBSERVED on the `openai.exchange.v1` channel (2026-09-06 role ruling).
///
/// `dispatch_path` is the AUTHORITATIVE signal: `RemoteMesh` means this node
/// routed the exchange to a peer (role `"requested"`), `TypedFrontend`/
/// `RawProxy` mean this node served it (`"served"`), and an unrecognized
/// value is labeled `"unknown"` -- NEVER silently defaulted to `"served"`,
/// which was the actual bug (a missing/unrecognized field silently became a
/// claim). Keying on `dispatch_path` rather than the fork-only
/// `served_by_node_id` enrichment means this plugin labels correctly against
/// bare upstream `main` the day mesh-llm#1668 merges, not only against the
/// fork.
///
/// `served_by_node_id` (fork-only enrichment; `None` on bare upstream) is
/// then a CONSISTENCY CHECK, applied only when BOTH it and `self_node_id`
/// are present -- agreement seals the `dispatch_path`-derived role
/// unchanged; disagreement seals `role: "conflict"` instead of guessing
/// which signal is right. Both raw facts (`dispatch_path` and
/// `served_by_node_id`) still ride the sealed record (see
/// `ServingProvenance::dispatch_path`/`served_by_node_id`) so a reader never
/// has to take the resolved label's word for it.
///
/// `self_node_id` (2026-09-06 domain fix) is this node's own mesh identity
/// in the SAME domain as `served_by_node_id` -- LEARNED from a prior
/// locally-served terminal event (see [`LearnedSelfNodeId`]), never a
/// compile-time plugin-type label like `PLUGIN_ID`. `None` until learned
/// (fresh node, or no locally-served event observed yet): the check is then
/// SKIPPED (same as the `served_by_node_id: None` arm) rather than compared
/// against a placeholder that can never legitimately match, which was the
/// bug (`PLUGIN_ID` vs mesh node id domain confusion sealed `role:
/// "conflict"` on every locally-served exchange).
///
/// `observation_point` is complementary vantage provenance (ruling option
/// C): `Some("client_egress")` on the `RemoteMesh` path only, `None`
/// elsewhere -- independent of `role`, never a restatement of it.
fn role_and_observation_point(
    dispatch_path: &DispatchPath,
    served_by_node_id: Option<&str>,
    self_node_id: Option<&str>,
) -> (String, Option<String>) {
    let dispatch_role = role_for_dispatch_path(dispatch_path);
    let observation_point =
        matches!(dispatch_path, DispatchPath::RemoteMesh).then(|| "client_egress".to_string());

    let role = if dispatch_role == "unknown" {
        "unknown".to_string()
    } else {
        match (served_by_node_id, self_node_id) {
            // Both signals present -- the actual consistency check.
            (Some(served_by), Some(self_id)) => {
                let dispatch_implies_this_node_served = dispatch_role == "served";
                let node_id_implies_this_node_served = served_by == self_id;
                if dispatch_implies_this_node_served == node_id_implies_this_node_served {
                    dispatch_role.to_string()
                } else {
                    "conflict".to_string()
                }
            }
            // No fork enrichment on this event, or this node's own mesh
            // identity is not yet learned -- the dispatch_path-derived role
            // is the only signal available; never compared against a
            // placeholder.
            _ => dispatch_role.to_string(),
        }
    };
    (role, observation_point)
}

/// Recursively replace JSON floats with their exact decimal-string form,
/// as the Agent Action Capsule reference implementation does:
/// the JSON-DIGEST (spec §5.1) refuses any float in a digest-bearing value
/// (float serialization isn't cross-implementation deterministic), and
/// OpenAI-shaped chat request/response bodies are full of floats
/// (temperature, top_p, penalties, ...). `python_repr_f64` spells every
/// finite float as Python's `repr()` does, because the host seals its own
/// digests from that spelling and the two must agree (token logprobs are
/// small floats, `9.07e-06`).
fn stringify_floats(value: Value) -> Value {
    match value {
        Value::Number(n) => match n.as_f64() {
            Some(f) if n.is_f64() && !(n.is_i64() || n.is_u64()) => {
                Value::String(python_repr_f64(f))
            }
            _ => Value::Number(n),
        },
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(k, v)| (k, stringify_floats(v)))
                .collect(),
        ),
        Value::Array(arr) => Value::Array(arr.into_iter().map(stringify_floats).collect()),
        other => other,
    }
}

/// Python's `repr(float)`: the shortest decimal digit sequence that
/// round-trips to `f`, in fixed-point form when the decimal exponent is in
/// `[-4, 16)` and in exponent form (`d[.ddd]e+NN` / `e-NN`) otherwise.
///
/// The **digits** come from `ryu`, not Rust's `Display`/`{:e}`: both are
/// shortest-round-trip, but on a tie between two candidates Rust may pick
/// another last digit than Python's `repr` and the host's `float_repr` (also
/// `ryu`): `-2.7862319946289062` here would otherwise spell `...063`, change
/// the response digest and leave the referee unable to find its own sealed
/// record. Only the *placement* is derived here, since `ryu` switches to
/// exponent form at other exponents than Python does.
///
/// JSON carries no non-finite number, so `NaN`/`inf` keep Rust's rendering.
fn python_repr_f64(f: f64) -> String {
    if !f.is_finite() {
        return format!("{f}");
    }
    if f == 0.0 {
        return if f.is_sign_negative() { "-0.0" } else { "0.0" }.to_string();
    }
    let sign = if f.is_sign_negative() { "-" } else { "" };
    let shortest = ryu::Buffer::new().format(f.abs()).to_string();
    let (digits, exponent) = significant_digits(&shortest);
    if (-4..16).contains(&exponent) {
        let body = if exponent >= 0 {
            let int_len = exponent as usize + 1;
            if digits.len() > int_len {
                format!("{}.{}", &digits[..int_len], &digits[int_len..])
            } else {
                format!("{digits}{}.0", "0".repeat(int_len - digits.len()))
            }
        } else {
            format!("0.{}{digits}", "0".repeat((-exponent - 1) as usize))
        };
        format!("{sign}{body}")
    } else {
        let mantissa = if digits.len() == 1 {
            digits
        } else {
            format!("{}.{}", &digits[..1], &digits[1..])
        };
        let exp_sign = if exponent < 0 { '-' } else { '+' };
        format!("{sign}{mantissa}e{exp_sign}{:02}", exponent.abs())
    }
}

/// Split `ryu`'s shortest-round-trip output (fixed or exponent form) into its
/// significant digits, without leading or trailing zeros, and the decimal
/// exponent of the first digit: `0.00001` -> (`"1"`, -5), `123456789.0` ->
/// (`"123456789"`, 8).
fn significant_digits(shortest: &str) -> (String, i32) {
    let (mantissa, exponent) = match shortest.split_once(['e', 'E']) {
        Some((m, e)) => (m, e.parse::<i32>().unwrap_or(0)),
        None => (shortest, 0),
    };
    let (int_part, frac_part) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let combined = format!("{int_part}{frac_part}");
    let leading_zeros = combined.chars().take_while(|c| *c == '0').count();
    let significant = combined[leading_zeros..].trim_end_matches('0');
    let significant = if significant.is_empty() {
        "0"
    } else {
        significant
    };
    (
        significant.to_string(),
        int_part.len() as i32 - 1 + exponent - leading_zeros as i32,
    )
}

/// The JSON-DIGEST of a value, floats stringified first: the digest a signed
/// record's `request_digest` / `response_digest` holds for a body, and the
/// referee's digests over its own inputs (`crate::referee`).
pub(crate) fn digest_json(value: &Value) -> Result<String, jcs::JcsError> {
    jcs::json_digest(&stringify_floats(value.clone()))
}

/// The canonical JSON-DIGEST of a request/response body: parse as JSON,
/// stringify floats, then `jcs::json_digest`. See the module docs for why
/// this replaces a raw hash of the wire bytes.
fn canonical_body_digest(bytes: &[u8]) -> anyhow::Result<String> {
    let value: Value = serde_json::from_slice(bytes)?;
    Ok(jcs::json_digest(&stringify_floats(value))?)
}

/// Extract real token accounting from an OpenAI-shaped response body's `usage`
/// object (`openai-frontend`'s `Usage`: `prompt_tokens` / `completion_tokens` /
/// `total_tokens`). Returns `None` — never a fabricated zero — when the served
/// body carried no well-formed `usage` (e.g. an allow-stub or error body). This
/// is the only honest source of usage the plugin has: the counts come from the
/// response the host actually produced, not from anything this plugin invents.
fn parse_usage(response_bytes: &[u8]) -> Option<TokenUsage> {
    let value: Value = serde_json::from_slice(response_bytes).ok()?;
    let usage = value.get("usage")?;
    let prompt_tokens = usage.get("prompt_tokens")?.as_u64()?;
    let completion_tokens = usage.get("completion_tokens")?.as_u64()?;
    // total_tokens: prefer the server-reported value; fall back to the sum only
    // when the body omitted it (still a real derivation, not an invention).
    let total_tokens = usage
        .get("total_tokens")
        .and_then(Value::as_u64)
        .unwrap_or_else(|| prompt_tokens.saturating_add(completion_tokens));
    Some(TokenUsage {
        prompt_tokens,
        completion_tokens,
        total_tokens,
    })
}

/// The generation-parameter (sampling knob) keys carried verbatim in the
/// capsule, in step with the reference implementation's
/// `GENERATION_PARAM_KEYS`. These are the settings the CLIENT asked for in the
/// request -- requested, not proven-effective -- and are legible policy values
/// (not prompt content), so they ride as-is rather than digested. Kept
/// byte-identical to the Python list so both capture paths seal the SAME param
/// set.
const GENERATION_PARAM_KEYS: &[&str] = &[
    "temperature",
    "top_p",
    "top_k",
    "min_p",
    "seed",
    "max_tokens",
    "max_completion_tokens",
    "n",
    "presence_penalty",
    "frequency_penalty",
    "repeat_penalty",
    "stop",
];

/// Lift the generation parameters the client ACTUALLY sent in this request body
/// into a map for the capsule, by the allowlist above. Honest-by-absence: a
/// key that was
/// not present in the request (or was JSON `null`) is OMITTED, never defaulted
/// to a fabricated value -- so a request that carried only `temperature` seals
/// exactly `temperature`, and the old hardcoded `temperature=0.0` is gone.
/// Values are stringified through the same `stringify_floats` used for the
/// digest path, so `0.7` -> `"0.7"` (float) while integers like `seed`/`n`
/// stay JSON numbers -- the reference implementation's convention, keeping
/// the sealed shape stable across implementations.
/// A non-JSON or non-object body yields an empty map (no params claimed).
fn parse_generation_parameters(request_bytes: &[u8]) -> Map<String, Value> {
    let mut out = Map::new();
    let Ok(Value::Object(request)) = serde_json::from_slice::<Value>(request_bytes) else {
        return out;
    };
    for &key in GENERATION_PARAM_KEYS {
        match request.get(key) {
            Some(value) if !value.is_null() => {
                out.insert(key.to_string(), stringify_floats(value.clone()));
            }
            _ => {}
        }
    }
    out
}

/// The OPTIONAL labeled sub-digests over one response body: `tool_calls_digest`
/// and `reasoning_digest`, each the canonical `jcs::json_digest` (plain JCS,
/// matching the capsule-ledger package's `digest_conversation_exchange`) of
/// the flattened `tool_calls` /
/// `reasoning_content` across the response's assistant message(s). Each is
/// `None` -- and then ABSENT from the sealed capsule, never a fabricated digest
/// over `[]` -- when the response carried none. Used by the plugin-served path,
/// which holds the response bytes directly (the host-served observe path instead
/// binds the digests the host forwarded). No float-stringification: tool_calls /
/// reasoning are strings/structural JSON with no floats, so plain JCS matches
/// the Python reference exactly.
fn output_sub_digests(response_bytes: &[u8]) -> (Option<String>, Option<String>) {
    let Ok(value) = serde_json::from_slice::<Value>(response_bytes) else {
        return (None, None);
    };
    let mut tool_calls: Vec<Value> = Vec::new();
    let mut reasoning: Vec<Value> = Vec::new();
    if let Some(choices) = value.get("choices").and_then(Value::as_array) {
        for choice in choices {
            let Some(message) = choice.get("message") else {
                continue;
            };
            if let Some(tcs) = message.get("tool_calls").and_then(Value::as_array) {
                tool_calls.extend(tcs.iter().cloned());
            }
            if let Some(r) = message.get("reasoning_content").filter(|r| !r.is_null()) {
                if !matches!(r, Value::String(s) if s.is_empty()) {
                    reasoning.push(r.clone());
                }
            }
        }
    }
    let tool_calls_digest = (!tool_calls.is_empty())
        .then(|| jcs::json_digest(&Value::Array(tool_calls)))
        .transpose()
        .ok()
        .flatten();
    let reasoning_digest = (!reasoning.is_empty())
        .then(|| jcs::json_digest(&Value::Array(reasoning)))
        .transpose()
        .ok()
        .flatten();
    (tool_calls_digest, reasoning_digest)
}

/// Operator opt-in for sealing the serving host's name. The sealed body is
/// pushed at completion to every counterparty, so the machine name is
/// withheld unless the operator sets this to `1`, `true` or `on`.
pub const ENV_SEAL_HOSTNAME: &str = "CAPSULES_SEAL_HOSTNAME";

fn hostname_opt_in() -> bool {
    hostname_opt_in_for(crate::settings::var(ENV_SEAL_HOSTNAME).ok().as_deref())
}

fn hostname_opt_in_for(raw: Option<&str>) -> bool {
    matches!(raw, Some("1" | "true" | "on"))
}

/// The hostname to seal: the host-reported value only when the operator
/// opted in; otherwise `None`, which the producer omits from the record.
fn sealed_hostname(host: &HostProvenance, opted_in: bool) -> Option<String> {
    if opted_in {
        host.hostname.clone()
    } else {
        None
    }
}

/// The signed statement's content type. Its `profile` is the spec version the
/// sealed record itself declares, so the two cannot drift apart.
static CAPSULE_CONTENT_TYPE: LazyLock<String> = LazyLock::new(|| {
    format!(
        "application/vnd.agent-action-capsule+json; profile={}",
        crate::producer::capsule::SPEC_VERSION
    )
});

/// Persisted cache of this node's own mesh identity (2026-09-06 self-id
/// domain fix), beside the ledger at `<data_dir>/learned_self_node_id.json`
/// (same restart-safe, best-effort convention as `SequenceCounterStore`).
///
/// `PLUGIN_ID` (`"capsules"`) is a compile-time plugin-TYPE label,
/// not a mesh node id, and this plugin has no other source for its own real
/// mesh identity -- the host never sends one directly. But the host DOES
/// tell us, on every locally-served terminal event
/// (`dispatch_path` in {`TypedFrontend`, `RawProxy`}) that carries the
/// fork's `served_by_node_id` enrichment, exactly who served it -- and since
/// this plugin observed that event as locally-served, that value IS this
/// node's own asserted mesh identity. So: LEARN it from the first such
/// observation; a later locally-served event naming a DIFFERENT id is a
/// real identity ROTATION (replace + log), never a conflict -- conflict is
/// reserved for a REMOTE-dispatched event that claims our own learned id
/// (see `role_and_observation_point`).
struct LearnedSelfNodeId {
    path: PathBuf,
    value: Option<String>,
}

impl LearnedSelfNodeId {
    fn open(path: PathBuf) -> Self {
        let value = fs::read(&path)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Option<String>>(&bytes).ok())
            .flatten();
        Self { path, value }
    }

    fn get(&self) -> Option<&str> {
        self.value.as_deref()
    }

    /// Learn, confirm, or rotate this node's self id from a locally-served
    /// terminal event's `served_by_node_id`. No-op when unchanged; logs and
    /// replaces on rotation; persists on any change. A persist failure is
    /// logged, never panics -- the in-memory value still updates so the
    /// current process behaves correctly even if the disk write failed.
    fn observe(&mut self, served_by_node_id: &str) {
        match self.value.as_deref() {
            Some(current) if current == served_by_node_id => {}
            Some(current) => {
                tracing::warn!(
                    previous_self_node_id = current,
                    new_self_node_id = served_by_node_id,
                    "learned self node id rotated"
                );
                self.value = Some(served_by_node_id.to_string());
                self.save();
            }
            None => {
                tracing::info!(self_node_id = served_by_node_id, "learned self node id");
                self.value = Some(served_by_node_id.to_string());
                self.save();
            }
        }
    }

    fn save(&self) {
        let Ok(bytes) = serde_json::to_vec(&self.value) else {
            return;
        };
        let tmp = self.path.with_extension("tmp");
        if let Err(err) = fs::write(&tmp, bytes) {
            tracing::warn!(%err, "failed to write learned_self_node_id.json.tmp");
            return;
        }
        if let Err(err) = fs::rename(&tmp, &self.path) {
            tracing::warn!(%err, "failed to persist learned_self_node_id.json");
        }
    }
}

/// LOCK POISONING NOTE: every mutex here is taken with
/// `unwrap_or_else(PoisonError::into_inner)` rather than a panicking
/// `expect` -- capsule production is best-effort OBSERVABILITY on the
/// serving path, so one panicked seal (its own exchange already failed) must
/// not poison the lock and turn every later seal into a panic cascade. The
/// guarded state stays consistent across a mid-seal panic: `Ledger::append`
/// orders its writes (statement fsync before the jsonl line) exactly so a
/// torn stop is recoverable, and reload re-validates everything on open.
/// Beside the ledger: one line per cut of a torn last line.
const REPAIRS_FILE: &str = "repairs.jsonl";

/// This process's own setting naming the algorithm this node seals its
/// records with: `ed25519` (the default) or `ml-dsa-65`. Peers learn this
/// node's key only as mesh-llm announces it, which carries an Ed25519 key
/// alone, so a peer verifies this node's ML-DSA-65 records only once its
/// operator lists the node's ML-DSA public key in `CAPSULES_PEER_KEYS`
/// (Mesh-LLM/capsules-plugin#465 keeps the default switch open). The node's
/// identity (checkpoints, its History responder id, the controller binding,
/// evidence-request refusals) stays its Ed25519 key either way.
pub const ENV_RECORD_SIGNER: &str = "CAPSULES_RECORD_SIGNER";

/// The algorithm [`ENV_RECORD_SIGNER`] chooses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordAlgorithm {
    /// Ed25519 (COSE -8), the node's `node-key.pem`.
    Ed25519,
    /// ML-DSA-65 (COSE -49), the node's `node-key.ml-dsa-65.seed`.
    MlDsa65,
}

/// The algorithm `raw` chooses: [`RecordAlgorithm::Ed25519`] when unset or
/// empty, and an `Err` naming why any other value is not one.
pub(crate) fn record_algorithm_for(raw: Option<&str>) -> Result<RecordAlgorithm, String> {
    match raw.map(str::trim).filter(|v| !v.is_empty()) {
        None => Ok(RecordAlgorithm::Ed25519),
        Some(v) if v.eq_ignore_ascii_case("ed25519") => Ok(RecordAlgorithm::Ed25519),
        Some(v) if v.eq_ignore_ascii_case("ml-dsa-65") => Ok(RecordAlgorithm::MlDsa65),
        Some(v) => Err(format!(
            "{ENV_RECORD_SIGNER} is {v:?}, which is neither ed25519 nor ml-dsa-65; \
             set one of them, or unset it for ed25519"
        )),
    }
}

/// The algorithm this node seals with ([`ENV_RECORD_SIGNER`]). A value it
/// does not know keeps the plugin from starting (mesh-llm goes on without
/// it): an operator who asked for post-quantum signing never gets Ed25519 by
/// a guess.
fn record_algorithm() -> anyhow::Result<RecordAlgorithm> {
    let raw = match crate::settings::var(ENV_RECORD_SIGNER) {
        Ok(value) => Some(value),
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => Some("(not UTF-8)".to_string()),
    };
    record_algorithm_for(raw.as_deref()).map_err(|why| anyhow::anyhow!(why))
}

/// The key this node seals its records with: its Ed25519 node key, or its
/// ML-DSA-65 record key ([`ENV_RECORD_SIGNER`]). Signing is capsule-evidence's
/// (`cose::ProducerSigner`); this only says which key.
#[derive(Debug, Clone)]
pub enum RecordSigner {
    Ed25519(ed25519_dalek::SigningKey),
    MlDsa65(capsule_evidence_lib::mldsa::MlDsaSigningKey),
    /// A signer that refuses to sign (`record_signer_tests`).
    #[cfg(test)]
    Failing(record_signer_tests::FailingSigner),
}

impl RecordSigner {
    /// The signer capsule-evidence's seal and statement functions take.
    pub fn signer(&self) -> &dyn crate::producer::capsule::ProducerSigner {
        match self {
            Self::Ed25519(key) => key,
            Self::MlDsa65(key) => key,
            #[cfg(test)]
            Self::Failing(signer) => signer,
        }
    }
}

pub struct CapsuleState {
    keys: KeyPair,
    /// The key records are sealed with ([`ENV_RECORD_SIGNER`]).
    record_signer: RecordSigner,
    /// Taken only through [`Self::ledger`], after `append_turn`. `None`
    /// until the ledger is loaded (`startup`).
    ledger: Mutex<Option<Ledger>>,
    /// Where the ledger's load and recovery stand (`startup`): every use of
    /// the ledger waits on it before taking a lock.
    gate: startup::Gate,
    /// Whose turn it is to write the ledger. Every ledger use takes it first
    /// ([`Self::ledger`]); it is re-entrant, so a caller that holds it across
    /// several writes ([`Self::hold_appends`]) still writes through the usual
    /// paths while every other thread waits. Lock order: the checkpoint state
    /// (`checkpoint_cadence`), then this, then `ledger`, then
    /// `sequence_counters`.
    append_turn: parking_lot::ReentrantMutex<()>,
    /// Where `ledger` lives.
    ledger_dir: PathBuf,
    /// The chain's stores (`crate::chain_store`), opened once: `ledger` and
    /// the checkpoint cadence write through them, and an owner cleanup
    /// re-opens the ledger over them (`rebuild_index`), so a second writer
    /// never exists. `None` for a node that stays on the flat ledger
    /// (`chain_store::stays_flat`).
    stores: std::sync::OnceLock<Option<crate::chain_store::ChainStores>>,
    node_id: String,
    /// Per-`(self, counterparty)` monotone `seq`/`prev_seq` cache, persisted
    /// beside the ledger at `<data_dir>/sequence_counters.json` (see
    /// `crate::producer::sequence` for why this cache is never the source
    /// of truth for continuity).
    sequence_counters: Mutex<SequenceCounterStore>,
    /// This node's own mesh identity, LEARNED from observed traffic -- see
    /// [`LearnedSelfNodeId`]. Distinct from `node_id` above (a plugin-type
    /// label used for the ledger issuer / sequence-counter key), which is
    /// NEVER used as a stand-in for the mesh node id domain.
    learned_self_node_id: Mutex<LearnedSelfNodeId>,
    /// The byte offset the ledger was cut back to when it was opened, when
    /// its last line was torn (a write cut short, e.g. by a crash): that line
    /// is gone. Logged, and shown in the records status.
    torn_write_cut_at: std::sync::OnceLock<Option<u64>>,
    /// Settlement-records legs waiting on the other side (in memory only).
    settlement_legs: crate::settlement_legs::Legs,
    /// The payer's `x-deal-v0` deals for paid exchanges.
    deals: crate::deal_flow::Deals,
    /// See [`CapsuleState::observed_not_sealed`].
    observed_not_sealed: std::sync::atomic::AtomicU64,
    /// Where a TDX quote for a record comes from (`producer::tee_attest`).
    quote_source: Box<dyn crate::producer::tee_attest::QuoteSource>,
    /// The data directory's writer lock when this process did not hold it
    /// already (the plugin's `main` takes it first; a test or tool opening a
    /// node takes it here), so the node's shelf always opens on a held lock.
    /// Declared last: it is let go after the stores close.
    _data_dir_lock: Option<crate::data_dir::DataDirLock>,
}

/// The ledger, held: the append turn, then the ledger mutex (dropped in the
/// reverse order, as the fields are declared).
struct LedgerGuard<'a> {
    ledger: std::sync::MutexGuard<'a, Option<Ledger>>,
    _turn: parking_lot::ReentrantMutexGuard<'a, ()>,
}

impl std::ops::Deref for LedgerGuard<'_> {
    type Target = Ledger;
    fn deref(&self) -> &Ledger {
        self.ledger.as_ref().expect("the ledger is loaded")
    }
}

impl std::ops::DerefMut for LedgerGuard<'_> {
    fn deref_mut(&mut self) -> &mut Ledger {
        self.ledger.as_mut().expect("the ledger is loaded")
    }
}

/// This thread's turn to write the ledger, held across several writes
/// ([`CapsuleState::hold_appends`]). No other thread appends while it lives.
pub struct AppendTurn<'a>(#[allow(dead_code)] parking_lot::ReentrantMutexGuard<'a, ()>);

pub struct EmittedCapsule {
    pub capsule_id: String,
    pub capsule: Value,
}

/// The host's serving-provenance facts for the served model, captured from the
/// `openai.exchange.v1` terminal event (mirror `lifecycle_channel::
/// HostServingProvenance`). Every field is `Option`: a fact the host did not
/// report stays `None` and lands as an honest `unknown`/`null` in the capsule —
/// never fabricated. Passed as owned data (not a borrow of the channel state)
/// so the emit path holds no lock on the lifecycle store.
#[derive(Clone, Default)]
pub struct HostProvenance {
    pub served_by_node_id: Option<String>,
    pub hostname: Option<String>,
    pub quantization: Option<String>,
    pub architecture: Option<String>,
    pub context_length: Option<u32>,
    pub parameter_size: Option<String>,
    pub layer_count: Option<u32>,
    pub model_identity_hash: Option<String>,
    /// SHA-256 of the served GGUF's file BYTES (mirror `lifecycle_channel::
    /// HostServingProvenance::weights_digest`) -- a different fact from
    /// `model_identity_hash`, never a replacement for it.
    pub weights_digest: Option<String>,
    pub model_canonical_ref: Option<String>,
    /// `lifecycle_channel::HostServingProvenance::listed_as`.
    pub model_listed_as: Option<String>,
    pub model_revision: Option<String>,
    pub gpu: Option<String>,
    pub vram_bytes: Option<u64>,
    pub is_soc: Option<bool>,
    /// The mesh node that asked this node to serve the exchange (mirror
    /// `lifecycle_channel::HostServingProvenance::requested_by_node_id`):
    /// the host's QUIC-authenticated remote id, never the request's word.
    pub requested_by_node_id: Option<String>,
    /// The exchange was served by another plugin's endpoint (an openai-endpoint
    /// backend such as Ollama, vLLM or LM Studio), so the model name is the
    /// provider's own statement and nothing about the model or the hardware was
    /// observed (mirror `lifecycle_channel::OpenAiExchangeEnvelope::served_by_plugin`).
    pub provider_stated: bool,
    /// The answer came from a plugin's virtual model (`dispatch_path`
    /// `virtual_model`): no model ran in this exchange.
    pub virtual_model_answer: bool,
    /// The virtual-model exchange this model call was made for, as the host
    /// named it; `None` when it named none.
    pub parent_exchange_id: Option<String>,
}

/// One admitted exchange to seal into a capsule — the raw request/response
/// bytes (digested, never stored raw) plus the provenance metadata the host
/// exposed for it. Grouped into a struct so the provenance surface can grow
/// without churning the `emit_for_exchange` signature.
pub struct ExchangeRecord<'a> {
    pub model: &'a str,
    pub client_nonce: Option<&'a str>,
    pub request_bytes: &'a [u8],
    pub response_bytes: &'a [u8],
    pub latency_ms: f64,
    /// Stable per-exchange correlation id — the host's `exchange_id` /
    /// response `id` / `x-request-id` lineage, so the record ties back to the
    /// host's own terminal-event log. `None` -> `"unknown"`, never faked.
    pub exchange_id: Option<&'a str>,
    /// Requesting party / client identity beyond the (optional) client nonce.
    /// `None` -> `"unknown"`, never invented.
    pub requesting_party: Option<&'a str>,
    /// The host's serving provenance for this model, captured from the
    /// `openai.exchange.v1` terminal event. `None` when the host has published
    /// none yet — quantization/hardware/model-digest then stay honest defaults.
    pub host_provenance: Option<HostProvenance>,
}

impl CapsuleState {
    /// Loads (or creates, on first run) a persistent Ed25519 signing key and
    /// opens the durable local ledger under `data_dir` -- both restart-safe,
    /// mirroring the acceptance already proven in isolation by
    /// `mesh-rust-capsule-production-m2`'s `chain_ledger_conformance` test.
    pub fn open(data_dir: &Path, node_id: impl Into<String>) -> anyhow::Result<Self> {
        Self::open_as(data_dir, node_id, record_algorithm()?)
    }

    /// [`Self::open`], sealing with `algorithm` rather than the one
    /// [`ENV_RECORD_SIGNER`] names.
    pub(crate) fn open_as(
        data_dir: &Path,
        node_id: impl Into<String>,
        algorithm: RecordAlgorithm,
    ) -> anyhow::Result<Self> {
        let state = Self::open_deferred_as(data_dir, node_id, algorithm)?;
        // Nothing else holds the state yet: load on this thread, then open it.
        state.gate.set_worker();
        if let Err(error) = state.load() {
            state.gate.fail(format!("{error:#}"));
            return Err(error);
        }
        state.gate.ready();
        Ok(state)
    }

    /// [`Self::open`] without the ledger: the lock, the key and the small
    /// stores are opened now, the ledger is not. Replaying it takes time in
    /// proportion to its size, so [`Self::spawn_startup`] does that on a
    /// thread of its own; until it is done every use of the ledger waits
    /// (`startup`).
    pub fn open_deferred(data_dir: &Path, node_id: impl Into<String>) -> anyhow::Result<Self> {
        Self::open_deferred_as(data_dir, node_id, record_algorithm()?)
    }

    fn open_deferred_as(
        data_dir: &Path,
        node_id: impl Into<String>,
        algorithm: RecordAlgorithm,
    ) -> anyhow::Result<Self> {
        let ledger_dir = data_dir.join("ledger");
        let data_dir_lock = if crate::data_dir::holds_ledger(&ledger_dir) {
            None
        } else {
            Some(crate::data_dir::lock_waiting(
                data_dir,
                std::time::Duration::from_secs(2),
            )?)
        };
        let keys = crate::service_history::load_or_create_key(&data_dir.join("keys"))?;
        // A seed file that is there but does not read keeps the plugin from
        // starting, under either setting: the ledger's ML-DSA records need it
        // to reopen, and without it this node could take its own records for a
        // peer's.
        crate::chain_store::node_ml_dsa_key(&data_dir.join("keys"))?;
        let record_signer = match algorithm {
            RecordAlgorithm::Ed25519 => RecordSigner::Ed25519(keys.signing_key.clone()),
            // Made when there is none, and its `.pub.hex` written again when
            // a start was cut short before it.
            RecordAlgorithm::MlDsa65 => RecordSigner::MlDsa65(
                crate::chain_store::load_or_create_ml_dsa_key(&data_dir.join("keys"))?,
            ),
        };
        let sequence_counters = SequenceCounterStore::open(data_dir.join("sequence_counters.json"));
        let learned_self_node_id =
            LearnedSelfNodeId::open(data_dir.join("learned_self_node_id.json"));
        let deals = crate::deal_flow::Deals::new(&ledger_dir, data_dir);
        Ok(Self {
            keys,
            record_signer,
            ledger: Mutex::new(None),
            gate: startup::Gate::pending(),
            append_turn: parking_lot::ReentrantMutex::new(()),
            ledger_dir,
            stores: std::sync::OnceLock::new(),
            node_id: node_id.into(),
            sequence_counters: Mutex::new(sequence_counters),
            learned_self_node_id: Mutex::new(learned_self_node_id),
            settlement_legs: crate::settlement_legs::Legs::open(data_dir),
            deals,
            observed_not_sealed: std::sync::atomic::AtomicU64::new(0),
            torn_write_cut_at: std::sync::OnceLock::new(),
            quote_source: Box::new(crate::producer::tee_attest::ConfigfsTsm::default()),
            _data_dir_lock: data_dir_lock,
        })
    }

    /// Load the ledger: choose its layout, move a flat one onto the stores,
    /// replay it, and cut back a torn last line. The state's own startup
    /// work, run by [`Self::open`] or by [`Self::spawn_startup`]'s thread.
    fn load(&self) -> anyhow::Result<()> {
        let opened_at = std::time::Instant::now();
        let ledger_dir = self.ledger_dir.clone();
        let data_dir = ledger_dir
            .parent()
            .ok_or_else(|| anyhow::anyhow!("{} has no parent", ledger_dir.display()))?;
        // After whatever the startup settles first (a new history moves the
        // whole `ledger/`): the format stamp belongs to the ledger it opens.
        crate::ledger_format::check_and_stamp(&ledger_dir)?;
        let keys = &self.keys;
        let node_keys = crate::chain_store::node_signing_keys(&data_dir.join("keys"));
        let (stores, (ledger, report)) = match crate::chain_store::stays_flat(&ledger_dir)? {
            // A flat history the stores cannot hold whole stays flat, as
            // today, until the owner starts a new history.
            Some(why) => {
                tracing::info!("{why}");
                (
                    None,
                    crate::producer::ledger::Ledger::open_with_keys(
                        &ledger_dir,
                        crate::producer::index::record_index_keys,
                        &crate::chain_store::ml_dsa_candidates!(&ledger_dir),
                    )?,
                )
            }
            None => {
                // The id a shelf with no chain yet starts its log under: the
                // node's log id (`owner_maintenance::resolve_log_id`, recorded
                // before this runs), else its default. A shelf that holds the
                // chain keeps the id it started with.
                let log_id = crate::owner_maintenance::current_log_id(
                    data_dir,
                    &crate::owner_maintenance::default_log_id(
                        "capsules",
                        &hex::encode(keys.verifying_key().to_bytes()),
                    ),
                );
                let stores =
                    crate::chain_store::ChainStores::open(&ledger_dir, &log_id, &node_keys)?;
                // A node an earlier release wrote keeps its chain in the flat
                // layout until this moves it onto the stores: resumable, and
                // bounded per start so the host's plugin-load deadline holds.
                // A start that runs out of time runs on the flat ledger.
                let deadline = opened_at + crate::chain_store::import_budget();
                match crate::chain_store::import_flat(&ledger_dir, &stores, &node_keys, deadline)? {
                    crate::chain_store::ImportOutcome::Pending { .. } => {
                        drop(stores);
                        (
                            None,
                            crate::producer::ledger::Ledger::open_with_keys(
                                &ledger_dir,
                                crate::producer::index::record_index_keys,
                                &crate::chain_store::ml_dsa_candidates!(&ledger_dir),
                            )?,
                        )
                    }
                    _ => {
                        let opened = stores.open_ledger()?;
                        (Some(stores), opened)
                    }
                }
            }
        };
        tracing::info!(recovered_entries = report.valid_entries, "ledger opened");
        if let Some(offset) = report.truncated_torn_write_at {
            tracing::warn!(
                offset,
                "the ledger's last line was torn (a write cut short); it was cut back to the last whole record"
            );
            // Kept beside the ledger, so the page still says so after the
            // next restart.
            let line = serde_json::json!({
                "at": crate::producer::timestamp::utc_now_iso8601(),
                "torn_write_cut_at": offset,
            });
            if let Err(error) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(ledger_dir.join(REPAIRS_FILE))
                .and_then(|mut f| std::io::Write::write_all(&mut f, format!("{line}\n").as_bytes()))
            {
                tracing::warn!(%error, "the ledger repair was not noted");
            }
        }
        let _ = self.stores.set(stores);
        let _ = self.torn_write_cut_at.set(report.truncated_torn_write_at);
        *self
            .ledger
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(ledger);
        self.gate.loaded();
        Ok(())
    }

    /// Run the node's startup on a thread of its own, so the host handshake
    /// does not wait for it: `prelude` (what must come before the ledger
    /// opens, such as settling a new history), then the load, then `recovery`
    /// (what a restart owes on the loaded ledger), after which the ledger is
    /// ready for everyone. Recovery runs on that thread and may use the
    /// ledger; every other thread waits (`startup`). A failure in any step is
    /// kept, returned to every caller, and handed to `on_failure`, which the
    /// node uses to stop. Only for a state from [`Self::open_deferred`].
    pub fn spawn_startup(
        self: &std::sync::Arc<Self>,
        prelude: impl FnOnce() -> anyhow::Result<()> + Send + 'static,
        recovery: impl FnOnce(&std::sync::Arc<Self>) -> anyhow::Result<()> + Send + 'static,
        on_failure: impl FnOnce(&startup::StartupError) + Send + 'static,
    ) -> std::io::Result<std::thread::JoinHandle<()>> {
        let state = self.clone();
        std::thread::Builder::new()
            .name("ledger-startup".into())
            .spawn(move || {
                state.gate.set_worker();
                // A panic is a failed startup too: without this the waiters
                // would wait for a `Ready` that can no longer come.
                let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    prelude()
                        .and_then(|()| state.load())
                        .and_then(|()| recovery(&state))
                }))
                .unwrap_or_else(|panic| {
                    let what = panic
                        .downcast_ref::<&str>()
                        .map(|s| (*s).to_string())
                        .or_else(|| panic.downcast_ref::<String>().cloned())
                        .unwrap_or_else(|| "a panic".to_string());
                    Err(anyhow::anyhow!("the startup panicked: {what}"))
                });
                match outcome {
                    Ok(()) => state.gate.ready(),
                    Err(error) => {
                        state.gate.fail(format!("{error:#}"));
                        if let Some(failure) = state.gate.failure() {
                            on_failure(&failure);
                        }
                    }
                }
            })
    }

    /// Wait for the ledger's startup to finish. An error is the startup's
    /// first failure, the same for every caller.
    pub fn wait_ready(&self) -> Result<(), startup::StartupError> {
        self.gate.wait()
    }

    /// Whether the startup has finished (no waiting).
    #[cfg(test)]
    pub fn is_ready(&self) -> bool {
        self.gate.is_ready()
    }

    /// Take TDX quotes from `source` instead of the kernel's configfs-tsm.
    #[cfg(test)]
    pub fn set_quote_source(&mut self, source: Box<dyn crate::producer::tee_attest::QuoteSource>) {
        self.quote_source = source;
    }

    /// The `tee_attestation` slot for a record about to be sealed with these
    /// values. Called before the ledger lock: a quote can take a while.
    fn tee_slot(
        &self,
        agent_input_digest: Option<&str>,
        agent_output_digest: Option<&str>,
        client_nonce: Option<&str>,
        client_nonce_source: &str,
    ) -> serde_json::Value {
        // The quote binds the key that signs the record: an Ed25519 key's
        // bytes, or an ML-DSA key's RFC 9679 thumbprint (its `key_id`).
        let ed25519 = self.keys.signing_key.verifying_key().to_bytes();
        let thumbprint: [u8; 32];
        let producer_key = match &self.record_signer {
            RecordSigner::MlDsa65(_) => {
                match <[u8; 32]>::try_from(self.record_signer.signer().kid().as_slice()) {
                    Ok(kid) => {
                        thumbprint = kid;
                        crate::producer::tee_attest::ProducerKey::MlDsa(&thumbprint)
                    }
                    Err(_) => {
                        return crate::producer::tee_attest::empty(
                            "no TEE quote taken: this node's ML-DSA key id is not a 32-byte thumbprint; recorded absent, never fabricated",
                        )
                    }
                }
            }
            _ => crate::producer::tee_attest::ProducerKey::Ed25519(&ed25519),
        };
        crate::producer::tee_attest::slot_for(
            self.quote_source.as_ref(),
            agent_input_digest,
            agent_output_digest,
            client_nonce.map(|value| crate::producer::tee_attest::ClientNonce {
                value,
                source: client_nonce_source,
            }),
            producer_key,
        )
    }

    /// Where the ledger was cut back to when it was opened, if its last line
    /// was torn.
    pub fn torn_write_cut_at(&self) -> Option<u64> {
        self.wait_loaded();
        self.torn_write_cut_at.get().copied().flatten()
    }

    /// Wait until the ledger's load is done, for what it sets once
    /// (`stores`, `torn_write_cut_at`); panics on a failed startup, as
    /// [`Self::ledger`] does.
    fn wait_loaded(&self) {
        if let Err(error) = self.gate.wait() {
            panic!("{error}");
        }
    }

    /// The chain's stores, `None` on a node that stays on the flat ledger.
    fn stores(&self) -> Option<&crate::chain_store::ChainStores> {
        self.wait_loaded();
        self.stores.get().and_then(Option::as_ref)
    }

    /// Every cut of a torn last line this ledger has had, oldest first:
    /// `{at, torn_write_cut_at}`.
    pub fn ledger_repairs(&self) -> Vec<serde_json::Value> {
        std::fs::read_to_string(self.ledger_dir.join(REPAIRS_FILE))
            .unwrap_or_default()
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect()
    }

    /// This node's deals ([`crate::deal_flow`]).
    ///
    /// Waits for the ledger's startup first: the startup's recovery takes the
    /// deals' lock, and a thread that took it and then waited for the ledger
    /// would hold the startup up.
    pub fn deals(&self) -> &crate::deal_flow::Deals {
        self.wait_loaded();
        &self.deals
    }

    /// This node's settlement-records state ([`crate::settlement_legs`]).
    /// Waits for the ledger's startup, as [`Self::deals`] does.
    pub fn settlement_legs(&self) -> &crate::settlement_legs::Legs {
        self.wait_loaded();
        &self.settlement_legs
    }

    /// Observed host-served exchanges this node failed to seal since start.
    /// A refusal is counted and logged, never dropped silently.
    pub fn observed_not_sealed(&self) -> u64 {
        self.observed_not_sealed
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// This node's own mesh identity as LEARNED so far (see
    /// [`LearnedSelfNodeId`]) -- `None` until a locally-served terminal
    /// event has carried the fork's `served_by_node_id` enrichment.
    fn learned_self_node_id(&self) -> Option<String> {
        self.learned_self_node_id
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get()
            .map(str::to_string)
    }

    /// Read by the `ledger-fetch/1` responder (`ledger_fetch_bridge`) so a
    /// peer's fetch response carries the key its own COSE_Sign1 verifies
    /// against, without a second attestation wrapper.
    pub fn public_key_pem(&self) -> String {
        self.keys.public_key_pem()
    }

    /// This node's own already-loaded signing key -- for a caller (the
    /// checkpoint cadence task) that needs to sign something ELSE with the
    /// SAME node identity that signs capsules, through the `&dyn
    /// CheckpointSigner` trait indirection (`ed25519_dalek::SigningKey`
    /// implements it), never a second, purpose-minted key.
    pub fn signing_key(&self) -> &ed25519_dalek::SigningKey {
        &self.keys.signing_key
    }

    /// The key this node seals its records with ([`ENV_RECORD_SIGNER`]).
    pub fn record_signer(&self) -> &RecordSigner {
        &self.record_signer
    }

    /// The node's raw Ed25519 public key: the key it announces
    /// (`crate::peer_keys::own`) and its identity. Its records verify against
    /// it unless it seals with ML-DSA-65 ([`Self::record_signer`]).
    pub fn public_key(&self) -> [u8; 32] {
        self.keys.signing_key.verifying_key().to_bytes()
    }

    /// The ledger, under this thread's append turn (see `append_turn`).
    ///
    /// Waits, before it takes any lock, until the ledger's startup is done
    /// (`startup`). A node whose startup failed cannot answer from its
    /// ledger: its owner stops it (`spawn_startup`'s `on_failure`), and a
    /// thread that still gets here panics with the first failure rather than
    /// answer from nothing.
    fn ledger(&self) -> LedgerGuard<'_> {
        if let Err(error) = self.gate.wait() {
            panic!("{error}");
        }
        let turn = self.append_turn.lock();
        LedgerGuard {
            ledger: self
                .ledger
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            _turn: turn,
        }
    }

    /// Hold the ledger for this thread until the turn is dropped: this
    /// thread's own seals and padding go through as usual, and no other
    /// thread's record lands in between. A served half is sealed and its
    /// checkpoint cut under one turn (`CheckpointHandle::seal_and_cover`).
    pub fn hold_appends(&self) -> AppendTurn<'_> {
        if let Err(error) = self.gate.wait() {
            panic!("{error}");
        }
        AppendTurn(self.append_turn.lock())
    }

    /// Pad the ledger to a multiple of `bucket` lines under the SAME writer
    /// lock every seal takes, so a real record never lands between two
    /// padding records (Evidence Layer -00 §12.1; see
    /// `crate::producer::padding`). Returns the padded line count.
    pub fn pad_ledger_to_bucket(&self, bucket: u64) -> anyhow::Result<u64> {
        let mut ledger = self.ledger();
        Ok(ledger.pad_to_bucket(bucket, self.record_signer.signer(), &self.node_id)?)
    }

    /// Pad the ledger so that `records` more records end it on a multiple of
    /// `bucket` (`0`: no padding), under the same writer lock: a served half
    /// sealed next, as the last of those records, is then where a checkpoint
    /// is cut with no padding after it (`CheckpointHandle::seal_and_cover`).
    /// Returns the line count.
    pub fn pad_ahead_of(&self, records: u64, bucket: u64) -> anyhow::Result<u64> {
        let mut ledger = self.ledger();
        let entries = ledger.entries();
        if bucket == 0 {
            return Ok(entries);
        }
        let short = (bucket - (entries + records) % bucket) % bucket;
        if short == 0 {
            return Ok(entries);
        }
        if entries == 0 {
            // `pad_to_bucket` counts an empty ledger as on every bucket, so
            // its first padding record is written here, as `pad_to_bucket`
            // writes each one.
            let mut record = crate::producer::padding::build_padding_record()?;
            crate::producer::capsule::attach_producer_envelope(
                &mut record,
                self.record_signer.signer(),
            )?;
            let capsule_id = record["capsule_id"]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("a padding record has no capsule_id"))?
                .to_string();
            let statement = build_signed_statement_with(
                &SignedStatementInput {
                    payload: &crate::producer::capsule::payload_bytes(&record),
                    issuer: &self.node_id,
                    subject: &capsule_id,
                    content_type: crate::producer::padding::PADDING_CONTENT_TYPE,
                },
                self.record_signer.signer(),
            )?;
            ledger.append_padding(&record, &statement)?;
        }
        // A bucket of the target count itself pads to exactly it, as
        // `pad_one` does.
        Ok(ledger.pad_to_bucket(entries + short, self.record_signer.signer(), &self.node_id)?)
    }

    /// Append exactly one padding record under the same writer lock, so the
    /// next checkpoint has a record to cover even when the last one covers
    /// every other (the Service History's boundary checkpoint,
    /// `crate::checkpoint_cadence`). Returns the line count.
    pub fn pad_one(&self) -> anyhow::Result<u64> {
        let mut ledger = self.ledger();
        // A bucket one past the count is short exactly one line.
        let bucket = ledger.entries() + 1;
        Ok(ledger.pad_to_bucket(bucket, self.record_signer.signer(), &self.node_id)?)
    }

    /// Looks up one previously-sealed capsule by id -- the `ledger-fetch/1`
    /// responder's only data source. A thin passthrough: whatever `Ledger::
    /// lookup` returns (or doesn't) is exactly what goes out, nothing
    /// re-derived or fabricated here.
    pub fn lookup(&self, capsule_id: &str) -> anyhow::Result<Option<LedgerEntry>> {
        Ok(self.ledger().lookup(capsule_id)?)
    }

    pub fn chain_head(&self) -> Option<String> {
        self.ledger().chain_head().map(str::to_string)
    }

    /// Seal, sign, chain, and ledger one admitted exchange this plugin's own
    /// `/v1/chat/completions` handler just served.
    pub fn emit_for_exchange(&self, exchange: &ExchangeRecord) -> anyhow::Result<EmittedCapsule> {
        let ExchangeRecord {
            model,
            client_nonce,
            request_bytes,
            response_bytes,
            latency_ms,
            exchange_id,
            requesting_party,
            host_provenance,
        } = exchange;
        let (
            model,
            client_nonce,
            request_bytes,
            response_bytes,
            latency_ms,
            exchange_id,
            requesting_party,
        ) = (
            *model,
            *client_nonce,
            *request_bytes,
            *response_bytes,
            *latency_ms,
            *exchange_id,
            *requesting_party,
        );
        // Honest defaults for every host-provenance fact; each is overwritten
        // only if the host actually reported it (never fabricated).
        let host = host_provenance.clone().unwrap_or_default();
        let agent_input_digest = canonical_body_digest(request_bytes)?;
        let agent_output_digest = canonical_body_digest(response_bytes)?;
        // The nonce source as this record carries it (`client_nonce_source`
        // below): a nonce is only ever the client's own on this path.
        let tee_attestation = self.tee_slot(
            Some(&agent_input_digest),
            Some(&agent_output_digest),
            client_nonce,
            "client_supplied",
        );
        let usage = parse_usage(response_bytes);
        // This path serves the response itself, so it holds the bytes -- compute
        // the OPTIONAL tool_calls/reasoning sub-digests directly (absent when the
        // model emitted none). Real digests over the real served response.
        let (tool_calls_digest, reasoning_digest) = output_sub_digests(response_bytes);

        let mut ledger = self.ledger();
        // The exchange's subject root is sealed first, so this record chains
        // after it and cites it.
        let subject = self.subject_member(&mut ledger, client_nonce)?;
        let chain = ledger.chain_head().map(|parent| ChainLink {
            parent_capsule_id: parent.to_string(),
            relation: "follows".to_string(),
        });

        // The REAL sampling settings the client requested, parsed straight from
        // the request body this path holds -- only the keys actually present,
        // never a fabricated default.
        let generation_parameters = parse_generation_parameters(request_bytes);

        // Runtime/binary attestation rung (task B3, extended by rung 3a): measure
        // the serving binary this node runs and sign the hash with the node key.
        // On macOS this upgrades to `os_measured` (the kernel independently
        // reports the running process's cdhash via csops(2)); elsewhere it stays
        // `self_measured`. `None` when the binary path is unresolvable/unreadable
        // -- the rung then degrades gracefully (empty evidence slot + placeholder
        // runtime field), never a fabricated hash. See
        // `crate::producer::runtime_attest` for the honesty grades and their
        // trust ceilings.
        let binary_attestation =
            crate::producer::runtime_attest::measure_self(&self.keys, utc_now_minute());

        // Provider-side pair key (history proposal §1): self = this node
        // (`served_by_node_id` below); counterparty = the requesting party,
        // from a forwarded identity header when present, else the honest
        // "unknown" bucket -- never invented.
        let requesting_party_id = requesting_party.unwrap_or("unknown").to_string();
        // Peeked, not consumed: committed only after the ledger write, so a
        // record that fails to seal leaves no `seq` gap.
        let mut sequence_counters = self
            .sequence_counters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let sequence = sequence_counters.peek(&self.node_id, &requesting_party_id);

        let input = CapsuleInput {
            action_id: format!("mesh-poc/capsule-emit-mesh-integration/{agent_input_digest}"),
            action_type: "decide".to_string(),
            operator: "capsule-emit-mesh-poc-rust".to_string(),
            developer: crate::producer::capsule::LOCAL_RECORD_DEVELOPER.to_string(),
            timestamp: utc_now_minute(),
            domain: Some("action".to_string()),
            provenance: Some("collector".to_string()),
            model_id: model.to_string(),
            provider: "mesh-llm".to_string(),
            agent_input_digest: agent_input_digest.clone(),
            agent_output_digest: Some(agent_output_digest.clone()),
            // OPTIONAL labeled sub-digests over the served response body; absent
            // when the model emitted none (never fabricated).
            tool_calls_digest,
            reasoning_digest,
            // This path serves the exchange itself -- there is no SEPARATE
            // host-native digest to bind (this plugin IS the one computing
            // `agent_input_digest`, over the same bytes, under our own
            // construction) -- so `host_binding` is not applicable here.
            host_binding: None,
            // The REAL measured serving-binary hash + its honesty grade
            // (`os_measured` on macOS, else `self_measured`) when the binary
            // was measurable; the old `0*64` placeholder ONLY when it was not
            // (graceful degradation, never a fabricated hash).
            runtime: runtime_field(&binary_attestation),
            mesh_poc: MeshPocV1 {
                client_nonce: client_nonce.unwrap_or("plugin_generated").to_string(),
                client_nonce_source: if client_nonce.is_some() {
                    "client_supplied"
                } else {
                    "plugin_generated_fallback"
                }
                .to_string(),
                // Renamed from the overclaiming `model_package_digest`: this is
                // SHA-256 of the model NAME only, not the weights/package: the
                // live plugin only has the request's model name.
                model_name_digest: hex_sha256(model.as_bytes()),
                serving_provenance: ServingProvenance {
                    // Prefer the host event's serving node id; fall back to
                    // this node's LEARNED mesh identity (real domain, never
                    // the `PLUGIN_ID` plugin-type label) when the host
                    // reported none; honest "unknown" when nothing has been
                    // learned yet -- never a fabricated identity claim.
                    served_by_node_id: host.served_by_node_id.clone().unwrap_or_else(|| {
                        self.learned_self_node_id()
                            .unwrap_or_else(|| "unknown".to_string())
                    }),
                    // This admitted exchange came through this plugin's own
                    // `/v1` handler directly -- no host envelope, so no
                    // dispatch_path signal exists on this path at all.
                    dispatch_path: None,
                    requesting_party: requesting_party_id.clone(),
                    exchange_id: exchange_id.unwrap_or("unknown").to_string(),
                    hostname: sealed_hostname(&host, hostname_opt_in()),
                    // Quantization from the host serving-provenance block when it
                    // carried one; else "unknown" — never guessed.
                    quantization: host
                        .quantization
                        .clone()
                        .unwrap_or_else(|| "unknown".to_string()),
                    // Serving hardware from the host serving-provenance block.
                    // `hardware_device` stays None (host carries is_soc, not a
                    // cpu/cuda/metal device enum) — never fabricated.
                    hardware_gpu: host.gpu.clone(),
                    hardware_vram_bytes: host.vram_bytes,
                    hardware_device: None,
                    hardware_is_soc: host.is_soc,
                    // Model identity / fidelity from the host block.
                    architecture: host.architecture.clone(),
                    context_length: host.context_length,
                    parameter_size: host.parameter_size.clone(),
                    layer_count: host.layer_count,
                    model_identity_hash: host.model_identity_hash.clone(),
                    weights_digest: host.weights_digest.clone(),
                    model_canonical_ref: host.model_canonical_ref.clone(),
                    model_listed_as: host.model_listed_as.clone(),
                    model_revision: host.model_revision.clone(),
                    // Real token counts from the response body's `usage`, if any.
                    usage,
                    seq: sequence.seq,
                    prev_seq: sequence.prev_seq,
                    // This path serves the exchange itself -- there is no
                    // peer half to name (this node IS the server), never a
                    // fabricated self-reference.
                    peer_capsule_id: None,
                    peer_capsule_id_provenance: None,
                    // This path is admitted directly by this plugin's own
                    // `/v1` handler -- there is no mesh terminal envelope to
                    // read a twin bracket off of, so this is never
                    // twinned on this path.
                    twin_bracket_id: None,
                    response_text_digest: None,
                    provider_stated: false,
                    virtual_model_answer: false,
                    parent_exchange_id: None,
                },
                // This exchange was admitted and served by THIS plugin's own
                // `/v1` handler -- unambiguously "served", not a guess: there
                // is no dispatch_path signal on this path because there is no
                // ambiguity to resolve on it.
                role: "served".to_string(),
                observation_point: None,
                generation_parameters,
                latency_ms: crate::producer::capsule::committed_latency_ms(latency_ms),
                binary_attestation,
                tee_attestation: Some(tee_attestation),
                // This path serves a local request: no mesh counterparty, no agreement.
                acceptance_digest: None,
                inference_deals_digest: None,
                failure: None,
            },
            effect_status: "confirmed".to_string(),
            effect_type: "inference_completion".to_string(),
            effect_request_digest: Some(agent_input_digest),
            effect_response_digest: Some(agent_output_digest),
            effect_attestation: "gate_executed".to_string(),
            disposition_decision: "accept".to_string(),
            // §5.4: disposition.approver MUST be `human` or `policy` -- the
            // plugin is the latter (an automated policy
            // engine, not a human disposer), never its own plugin name.
            disposition_approver: "policy".to_string(),
            disposition_human_disposed: false,
            disposition_verdict_class: "executed".to_string(),
            chain,
            store_nonce: crate::producer::capsule::fresh_store_nonce(),
        };

        let mut capsule = crate::producer::capsule::seal_with_subject(&input, subject.as_ref())?;
        let capsule_id = capsule["capsule_id"]
            .as_str()
            .expect("seal() always sets capsule_id")
            .to_string();
        // Attach the inline producer-signature envelope BEFORE building the
        // detached `.cose` statement, so the ledgered capsule, the `.cose`
        // payload, and any pushed half are ONE shape (`signature`/`key_id`
        // present) -- a peer that receives just the pushed half verifies it in
        // isolation, exactly as a `capsule_evidence.seal()` capsule does. Excluded
        // from the `capsule_id` preimage, so `capsule_id` is unchanged.
        crate::producer::capsule::attach_producer_envelope(
            &mut capsule,
            self.record_signer.signer(),
        )?;
        let payload = crate::producer::capsule::payload_bytes(&capsule);
        let statement = build_signed_statement_with(
            &SignedStatementInput {
                payload: &payload,
                issuer: &self.node_id,
                subject: &capsule_id,
                content_type: &CAPSULE_CONTENT_TYPE,
            },
            self.record_signer.signer(),
        )?;
        ledger.append(&capsule, &statement)?;
        sequence_counters.commit(&self.node_id, &requesting_party_id, sequence)?;

        Ok(EmittedCapsule {
            capsule_id,
            capsule,
        })
    }
}

/// A host-forwarded digest as a 64-lowercase-hex JSON-DIGEST: lowercased,
/// with a `sha256:` prefix stripped; `None` for anything else.
fn normalise_host_digest(raw: Option<&str>) -> Option<String> {
    let raw = raw?;
    let hex = raw
        .strip_prefix("sha256:")
        .unwrap_or(raw)
        .to_ascii_lowercase();
    (hex.len() == 64 && hex.chars().all(|c| c.is_ascii_hexdigit())).then_some(hex)
}

fn hex_sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// The `compute_attestation.runtime` value for the SERVED path: the runtime/
/// model extension draft's `{name, runtime_digest, measurement_class,
/// platform_integrity}` object, from the real measured serving-binary hash +
/// its honesty grade (`os_measured` on macOS, else `self_measured`) when the
/// binary was measurable, else `name` alone (graceful degradation — never a
/// fabricated digest/class). Runtime name identifies the serving runtime
/// this plugin fronts.
fn runtime_field(att: &Option<crate::producer::runtime_attest::BinaryAttestation>) -> Value {
    const NAME: &str = "capsule-emit-mesh/mesh-llm-host-runtime";
    match att {
        Some(a) => a.runtime_value(NAME),
        None => json!({"name": NAME}),
    }
}

/// The `runtime` value for the OBSERVE path. HONESTY: the measured binary is the
/// OBSERVING plugin, NOT the host runtime that actually served the inference —
/// so the runtime name says `observer/...` to keep that distinction legible in
/// the sealed capsule. Same graceful-degradation shape on `None`.
fn observer_runtime_field(
    att: &Option<crate::producer::runtime_attest::BinaryAttestation>,
) -> Value {
    const NAME: &str = "observer/capsule-emit-mesh";
    match att {
        Some(a) => a.runtime_value(NAME),
        None => json!({"name": NAME}),
    }
}

/// One host-served exchange this plugin only OBSERVED (never served itself),
/// reconstructed from its `openai.exchange.v1` terminal event. Unlike
/// [`ExchangeRecord`], the plugin holds no request/response *bytes* here -- a
/// host-served GGUF exchange routes host->native-runtime and never reaches this
/// plugin's HTTP handler. What it does hold, off the terminal event, is:
///   - the host's real `serving_provenance` (model identity + hardware),
///   - the backend's real `usage` (token counts),
///   - the canonical digest of the REAL request body (`request_digest`),
///     forwarded by the host so the capsule's `agent_input_digest` binds the
///     real bytes without the plugin ever seeing the prompt.
///
/// Every field is real-or-honest-default; nothing is fabricated.
pub struct ObservedHostExchange<'a> {
    pub model: &'a str,
    /// Host-minted per-exchange correlation id from the terminal event.
    pub exchange_id: Option<&'a str>,
    /// Canonical JSON-DIGEST of the REAL request body, forwarded by the host.
    /// `None` when the host did not forward one (older host / non-JSON body) --
    /// the capsule then records an honest "unknown-request" sentinel, never a
    /// fabricated digest.
    pub request_digest: Option<&'a str>,
    /// Canonical JSON-DIGEST of the REAL response body, forwarded by the host
    /// (computed at its JSON-relay delivery point). When present, the capsule's
    /// `agent_output_digest` binds the REAL response bytes rather than merely
    /// the terminal accounting facts. `None` on a host that did not forward one
    /// (older host / streamed body) -- the capsule then falls back to the
    /// observed-terminal-facts digest, documented as such, never fabricated.
    pub response_digest: Option<&'a str>,
    /// Canonical JSON-DIGEST of the flattened `tool_calls` the model emitted,
    /// forwarded by the host (byte-for-byte the Python reference
    /// `json_digest(tool_calls)`). `None` -- and then ABSENT from the capsule,
    /// never a fabricated digest over `[]` -- when the model emitted none.
    pub tool_calls_digest: Option<&'a str>,
    /// Canonical JSON-DIGEST of the model's `reasoning_content`, forwarded by
    /// the host. `None` -- and ABSENT from the capsule -- for a non-reasoning
    /// model (honest null), never fabricated.
    pub reasoning_digest: Option<&'a str>,
    /// The backend's real token usage from the terminal event.
    pub usage: Option<TokenUsage>,
    /// The host's serving provenance for this served model.
    pub host_provenance: HostProvenance,
    /// Which real dispatch path produced this terminal event -- the
    /// AUTHORITATIVE signal `role_and_observation_point` derives `role` from
    /// (2026-09-06 role ruling). See `lifecycle_channel::DispatchPath`.
    pub dispatch_path: DispatchPath,
    /// The client-forwarded nonce off the terminal event, when the host
    /// reported one (requester-side sealing on a proxied exchange) --
    /// this is the JOIN KEY between a proxied exchange's two sealed halves
    /// (this node's requester-role capsule and the peer's served-role
    /// capsule): both sides forward the SAME client nonce, while
    /// `exchange_id` is minted per-node and cannot be relied on to match.
    /// `None` when the host did not forward one -- the capsule then falls
    /// back to the pre-existing honest "no nonce observed" default, never a
    /// fabricated value.
    pub nonce: Option<&'a str>,
    /// On a `dispatch_path == RemoteMesh` (requester-side) terminal event:
    /// the capsule id the PEER asserted for its own half, off the host's
    /// `capsule_id` field. `None` on every other dispatch path (there is no
    /// peer half to name) and when the host observed none.
    pub peer_capsule_id: Option<&'a str>,
    /// The wire value of the host's `CapsuleIdProvenance` for
    /// `peer_capsule_id` (`lifecycle_channel::capsule_id_provenance_wire_value`)
    /// -- `None` exactly when `peer_capsule_id` is `None`.
    pub peer_capsule_id_provenance: Option<&'a str>,
    /// The id shared by BOTH halves of a client-marked twin pair, forwarded
    /// verbatim off the terminal envelope's own `twin_bracket_id` -- this
    /// plugin never mints or derives one, only relays what the host already
    /// minted. `None` on every exchange the envelope reports as not twinned
    /// (the overwhelming majority) -- the capsule then omits the field
    /// entirely, never a fabricated bracket.
    pub twin_bracket_id: Option<&'a str>,
    /// The host's digest of the answer text, forwarded verbatim (see
    /// `ServingProvenance::response_text_digest`). `None` when the host sent none.
    pub response_text_digest: Option<&'a str>,
    /// Set when the exchange FAILED (`lifecycle_channel::is_sealable_failed`).
    /// The record is then the same exchange record with `outcome: "failed"`
    /// and the reason class, and carries no request, response, tool-call or
    /// reasoning digest, no usage and no response-text digest, even when the
    /// envelope sent them: the host's failure event carries none today, and
    /// a failed record states that the exchange failed, not what was said.
    pub failure: Option<FailedExchange>,
}

impl CapsuleState {
    /// Seal, sign, chain, and ledger one host-served exchange this plugin only
    /// OBSERVED on the `openai.exchange.v1` channel -- closing the gap where a
    /// host-served GGUF (routed host->native-runtime, never through this
    /// plugin's own handler) produced NO capsule at all. The three real facts
    /// come straight off the host's terminal event (serving provenance, usage,
    /// request digest); no bytes are handled here.
    ///
    /// DIGEST BINDING (honest, precise):
    ///   * `agent_input_digest` = the host-forwarded `request_digest`, the
    ///     canonical JSON-DIGEST of the REAL request body (computed host-side
    ///     the same way this plugin's `canonical_body_digest` does). When the
    ///     host forwarded none, an explicit `unknown-request:<model>` sentinel.
    ///   * `agent_output_digest` = the host-forwarded response-body digest, or
    ///     absent when the host forwarded none.
    ///   * `effect` (AAC-05 §5.2) carries ONLY digests of real bodies:
    ///     `request_digest` is the host-forwarded request digest or absent;
    ///     `status` is `confirmed` with `response_digest` = the host-forwarded
    ///     response-body digest, and `dispatched` with no `response_digest`
    ///     when the host forwarded none. The sentinel never enters the effect.
    ///   * `action_type` is `fyi`: the plugin decided nothing on this path.
    pub fn emit_for_observed_host_exchange(
        &self,
        observed: &ObservedHostExchange,
    ) -> anyhow::Result<EmittedCapsule> {
        let result = self.seal_observed_host_exchange(observed);
        if let Err(error) = &result {
            let count = self
                .observed_not_sealed
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                + 1;
            tracing::warn!(%error, observed_not_sealed = count, "observed exchange NOT sealed");
        }
        result
    }

    /// The coordinator's main record of a split request: the same observed
    /// exchange record [`Self::emit_for_observed_host_exchange`] seals, with
    /// the split added. Its stage-exchange records are appended first, under
    /// the same ledger lock, so the main record chains straight after them
    /// and names each one.
    pub fn emit_for_observed_split_exchange(
        &self,
        observed: &ObservedHostExchange,
        plan: &crate::split_stage::SplitPlan,
    ) -> anyhow::Result<EmittedCapsule> {
        let result = self.seal_observed_host_exchange_with(observed, Some(plan));
        if let Err(error) = &result {
            let count = self
                .observed_not_sealed
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                + 1;
            tracing::warn!(%error, observed_not_sealed = count, "observed split exchange NOT sealed");
        }
        result
    }

    /// A stage node's own record of one request (`side: stage`), through the
    /// single-writer path every local record uses.
    pub fn emit_stage_record(
        &self,
        block: &crate::producer::stage::StageBlock,
    ) -> anyhow::Result<EmittedCapsule> {
        // A stage record is pushed to the coordinator: the policy in force
        // is sealed before it, so the version that governs its push is its own.
        let _turn = self.hold_appends();
        self.seal_exchange_prelude(None)?;
        let mut ledger = self.ledger();
        self.append_stage_record(&mut ledger, block, None)
    }

    fn append_stage_record(
        &self,
        ledger: &mut Ledger,
        block: &crate::producer::stage::StageBlock,
        stage_record_id: Option<&str>,
    ) -> anyhow::Result<EmittedCapsule> {
        let (emitted, statement) =
            self.seal_stage_record_unappended(ledger.chain_head(), block, stage_record_id)?;
        ledger.append(&emitted.capsule, &statement)?;
        Ok(emitted)
    }

    /// A stage record sealed and signed (record and statement) after the
    /// chain head `chain_head`, but not yet on the ledger: its `capsule_id`
    /// is fixed before any signature, so a record that follows it can be
    /// sealed without it being appended first.
    fn seal_stage_record_unappended(
        &self,
        chain_head: Option<&str>,
        block: &crate::producer::stage::StageBlock,
        stage_record_id: Option<&str>,
    ) -> anyhow::Result<(EmittedCapsule, Vec<u8>)> {
        let capsule = crate::producer::stage::seal_stage_record(
            block,
            stage_record_id,
            chain_head,
            self.record_signer.signer(),
        )?;
        let capsule_id = capsule["capsule_id"]
            .as_str()
            .expect("seal_stage_record always sets capsule_id")
            .to_string();
        let statement = self.local_statement(&capsule, &capsule_id)?;
        Ok((
            EmittedCapsule {
                capsule_id,
                capsule,
            },
            statement,
        ))
    }

    fn local_statement(&self, capsule: &Value, capsule_id: &str) -> anyhow::Result<Vec<u8>> {
        let payload = crate::producer::capsule::payload_bytes(capsule);
        Ok(build_signed_statement_with(
            &SignedStatementInput {
                payload: &payload,
                issuer: &self.node_id,
                subject: capsule_id,
                content_type: &CAPSULE_CONTENT_TYPE,
            },
            self.record_signer.signer(),
        )?)
    }

    fn append_local(
        &self,
        ledger: &mut Ledger,
        capsule: &Value,
        capsule_id: &str,
    ) -> anyhow::Result<()> {
        let statement = self.local_statement(capsule, capsule_id)?;
        ledger.append(capsule, &statement)?;
        Ok(())
    }

    fn seal_observed_host_exchange(
        &self,
        observed: &ObservedHostExchange,
    ) -> anyhow::Result<EmittedCapsule> {
        self.seal_observed_host_exchange_with(observed, None)
    }

    /// This node's record of a sample exchange with `peer`, as it seals it.
    #[cfg(test)]
    pub(crate) fn exchange_record_for_test(&self, peer: &str) -> Value {
        self.emit_for_exchange(&tests::sample_exchange(peer))
            .unwrap()
            .capsule
    }

    /// This node's record of a sample exchange with `peer`, enveloped again
    /// under the ML-DSA key `key` (its `capsule_id` unchanged): a peer's
    /// record as a peer that signs with ML-DSA sends it
    /// (Mesh-LLM/capsules-plugin#465).
    #[cfg(test)]
    pub(crate) fn ml_dsa_exchange_record_for_test(
        &self,
        peer: &str,
        key: &capsule_evidence_lib::mldsa::MlDsaSigningKey,
    ) -> Value {
        let mut record = self
            .emit_for_exchange(&tests::sample_exchange(peer))
            .unwrap()
            .capsule;
        let fields = record.as_object_mut().unwrap();
        fields.remove("signature");
        fields.remove("key_id");
        capsule_evidence_lib::capsule::attach_producer_envelope(&mut record, key).unwrap();
        record
    }

    /// Seal one local record signed with the ML-DSA key `key` onto this
    /// node's chain, as a later build that signs with ML-DSA-65 does
    /// (Mesh-LLM/capsules-plugin#465): for the tests that reopen a chain
    /// holding such records. Returns its `capsule_id`.
    #[cfg(test)]
    pub(crate) fn append_ml_dsa_record_for_test(
        &self,
        key: &capsule_evidence_lib::mldsa::MlDsaSigningKey,
    ) -> String {
        let mut ledger = self.ledger();
        let chain = ledger.chain_head().map(|parent| ChainLink {
            parent_capsule_id: parent.to_string(),
            relation: crate::producer::capsule::CHAIN_RELATION_FOLLOWS.to_string(),
        });
        let header = capsule_evidence_lib::capsule::LocalRecordHeader {
            operator: crate::producer::capsule::LOCAL_RECORD_OPERATOR,
            developer: crate::producer::capsule::LOCAL_RECORD_DEVELOPER,
            provider: "mesh-llm",
            model_id: "m",
        };
        let mut blocks = serde_json::Map::new();
        blocks.insert("ml_dsa_test".into(), json!({"n": ledger.lines().len()}));
        let capsule = capsule_evidence_lib::capsule::seal_local_record(
            &header,
            format!(
                "mesh-poc/ml-dsa-test/{}",
                crate::producer::capsule::fresh_store_nonce()
            ),
            blocks,
            None,
            chain,
            key,
        )
        .unwrap();
        let capsule_id = capsule["capsule_id"].as_str().unwrap().to_string();
        let payload = crate::producer::capsule::payload_bytes(&capsule);
        let statement = crate::producer::cose::build_signed_statement_with(
            &SignedStatementInput {
                payload: &payload,
                issuer: &self.node_id,
                subject: &capsule_id,
                content_type: &CAPSULE_CONTENT_TYPE,
            },
            key,
        )
        .unwrap();
        ledger.append(&capsule, &statement).unwrap();
        capsule_id
    }

    fn seal_observed_host_exchange_with(
        &self,
        observed: &ObservedHostExchange,
        split: Option<&crate::split_stage::SplitPlan>,
    ) -> anyhow::Result<EmittedCapsule> {
        let ObservedHostExchange {
            model,
            exchange_id,
            request_digest,
            response_digest,
            tool_calls_digest,
            reasoning_digest,
            usage,
            host_provenance,
            dispatch_path,
            nonce,
            peer_capsule_id,
            peer_capsule_id_provenance,
            twin_bracket_id,
            response_text_digest,
            failure,
        } = observed;
        let failed = failure.is_some();
        // A failed record states that the exchange failed and why, never what
        // was said: every digest and count below is dropped, whatever the
        // envelope carried.
        let response_text_digest = response_text_digest.filter(|_| !failed);
        let response_text_digest = response_text_digest
            .map(|d| d.trim().to_ascii_lowercase())
            .filter(|d| d.len() == 64 && d.bytes().all(|b| b.is_ascii_hexdigit()));
        let (
            model,
            exchange_id,
            request_digest,
            response_digest,
            tool_calls_digest,
            reasoning_digest,
            usage,
            nonce,
            peer_capsule_id,
            peer_capsule_id_provenance,
            twin_bracket_id,
        ) = (
            *model,
            *exchange_id,
            request_digest.filter(|_| !failed),
            response_digest.filter(|_| !failed),
            tool_calls_digest.filter(|_| !failed),
            reasoning_digest.filter(|_| !failed),
            usage.clone().filter(|_| !failed),
            *nonce,
            *peer_capsule_id,
            *peer_capsule_id_provenance,
            *twin_bracket_id,
        );
        let host = host_provenance.clone();
        // Host digests in a recoverable spelling are normalised; anything
        // else is treated as absent -- never passed on to be refused at seal.
        let request_digest_owned = normalise_host_digest(request_digest);
        let response_digest_owned = normalise_host_digest(response_digest);
        let request_digest = request_digest_owned.as_deref();
        let response_digest = response_digest_owned.as_deref();

        // LEARN (or confirm, or rotate) this node's own mesh identity: a
        // locally-served event (`TypedFrontend`/`RawProxy`) that carries the
        // fork's `served_by_node_id` enrichment IS this node telling us who
        // it is -- see `LearnedSelfNodeId`. A `RemoteMesh` event never
        // learns (this node is the REQUESTER there, not the server).
        if role_for_dispatch_path(dispatch_path) == "served" {
            if let Some(served_by) = host.served_by_node_id.as_deref() {
                self.learned_self_node_id
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .observe(served_by);
            }
        }
        let learned_self = self.learned_self_node_id();

        let (role, observation_point) = role_and_observation_point(
            dispatch_path,
            host.served_by_node_id.as_deref(),
            learned_self.as_deref(),
        );
        // The service evidence agreement this half is under, if any (R5, R6):
        // the decision each side made at the exchange's terminal event,
        // before a session could be set up from it (main.rs). With none
        // made, the half cites nothing.
        let legs = self.settlement_legs();
        let acceptance_digest = match role.as_str() {
            "requested" => exchange_id.and_then(|id| legs.citation_of(id)),
            "served" => exchange_id.and_then(|id| legs.served_citation_of(id)),
            _ => None,
        }
        .flatten();
        if split.is_some() && role != "served" {
            anyhow::bail!("a split's main record is the coordinator's served record, not {role:?}");
        }

        // agent_input_digest: the host-forwarded canonical request-body digest
        // when present; an explicit honest sentinel otherwise (never fabricated).
        let agent_input_digest = request_digest
            .map(str::to_string)
            .unwrap_or_else(|| format!("unknown-request:{model}"));

        // host_binding: the SAME host-forwarded value, ALSO carried as an
        // independent reverse-direction composition binding under mesh-llm's
        // OWN construction -- not a re-derivation of `agent_input_digest`
        // above, and never presumed byte-equal to it (see
        // `crate::producer::capsule::HostBinding`'s INDEPENDENCE RULE). This
        // is what lets the record join mesh-llm's own ops log even if a
        // future mesh-llm canonicalization change makes the two values
        // diverge: the record already carries mesh-llm's digest labeled AS
        // mesh-llm's own scheme, not smuggled in under ours. Absent -- never
        // null -- when the host forwarded none.
        let host_binding = request_digest.map(|rd| HostBinding {
            digest: rd.to_string(),
            construction: crate::producer::capsule::MESH_LLM_REQUEST_BODY_SHA256_V1.to_string(),
            purpose: crate::producer::capsule::HOST_LOG_JOIN.to_string(),
        });

        // agent_output_digest: the host-forwarded canonical digest of the REAL
        // response body, or ABSENT when the host forwarded none (older host, or
        // a streamed body it could not buffer). Never a digest of the terminal
        // facts in its place: a bare 64-hex there reads as a body digest.
        let agent_output_digest = response_digest.map(str::to_string);
        // As this record carries it: a nonce here is always host-forwarded.
        let tee_attestation = self.tee_slot(
            request_digest,
            agent_output_digest.as_deref(),
            nonce,
            "host_forwarded_nonce",
        );

        let mut ledger = self.ledger();
        let subject = self.subject_member(&mut ledger, nonce)?;
        // A split's stage-exchange records chain before the main record, which
        // cites them. Every record is sealed and signed in memory first (a
        // record's id is fixed before its signature, so each is chained to the
        // one before without it being on the ledger) and appended only once
        // the main record is signed too: a signing failure leaves none of the
        // exchange's records behind.
        let mut stage_records = Vec::new();
        let mut head = ledger.chain_head().map(str::to_string);
        let split = match split {
            Some(plan) => {
                let mut stage_exchange_records = Vec::new();
                for (block, stage_record_id) in &plan.exchanges {
                    let (emitted, statement) = self.seal_stage_record_unappended(
                        head.as_deref(),
                        block,
                        stage_record_id.as_deref(),
                    )?;
                    head = Some(emitted.capsule_id.clone());
                    stage_exchange_records.push((block.stage_index, emitted.capsule_id.clone()));
                    stage_records.push((emitted, statement));
                }
                Some(crate::producer::stage::SplitMainExtension {
                    own_slice: plan.own_slice.clone(),
                    receipt: plan.receipt.clone(),
                    stage_exchange_records,
                })
            }
            None => None,
        };
        let chain = head.map(|parent| ChainLink {
            parent_capsule_id: parent,
            relation: "follows".to_string(),
        });

        // Honest-by-absence: a host-served exchange routes host->native-runtime
        // and never reaches this plugin's handler, so it holds NO request bytes
        // here (only the host-forwarded request DIGEST) -- the client's sampling
        // settings are simply not observable on this path. We therefore seal an
        // EMPTY generation-parameter set rather than the old fabricated
        // `temperature=0.0`; absent facts are recorded as absent, never invented.
        // (Full generation-parameter capture on the observe path would require
        // the host to forward them on the terminal event; see PROTOCOL-NOTE.md.)
        let generation_parameters = Map::new();

        // Runtime/binary attestation rung (task B3), OBSERVE path. IMPORTANT
        // HONESTY BOUND: on this path the binary that actually SERVED the
        // inference is the mesh-llm HOST's native runtime, which this plugin
        // never runs and cannot hash -- so this attestation is of the OBSERVING/
        // EMITTING binary (this plugin), NOT the serving one.
        // It is still self_measured/os_measured OF THE EMITTING NODE'S OWN
        // BINARY (never the host's), and is labeled as the observer's binary
        // via the runtime name, so no reader can mistake it for a measurement
        // of the host serving runtime.
        // Degrades to `None` (empty slot) when unmeasurable, never fabricated.
        let binary_attestation =
            crate::producer::runtime_attest::measure_self(&self.keys, utc_now_minute());

        // The node that asked this node to serve the exchange: the host's
        // `requested_by_node_id`, which it sets only on a host-served
        // exchange that came over the mesh, from that connection's
        // QUIC-authenticated remote id (never from the request). It is what
        // makes the asker this record's counterparty, so a signed request
        // from that node can get the record back. Any other exchange (one
        // that reached the local API, a requester-side half, an older host)
        // keeps the honest "unknown", never a fabricated party. The pair is
        // sequenced under the same id.
        let requesting_party = if role == "served" {
            host.requested_by_node_id
                .as_deref()
                .map(str::trim)
                .filter(|id| !id.is_empty() && *id != "unknown")
        } else {
            None
        }
        .unwrap_or("unknown")
        .to_string();
        let mut sequence_counters = self
            .sequence_counters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let sequence = sequence_counters.peek(&self.node_id, &requesting_party);

        let input = CapsuleInput {
            action_id: if failed {
                format!("mesh-poc/capsule-emit-mesh-host-failed/{agent_input_digest}")
            } else {
                format!("mesh-poc/capsule-emit-mesh-host-served/{agent_input_digest}")
            },
            // Observed, not admitted: this plugin decided nothing here.
            action_type: "fyi".to_string(),
            operator: "capsule-emit-mesh-poc-rust".to_string(),
            developer: crate::producer::capsule::LOCAL_RECORD_DEVELOPER.to_string(),
            timestamp: utc_now_minute(),
            domain: Some("action".to_string()),
            provenance: Some("collector".to_string()),
            model_id: model.to_string(),
            provider: "mesh-llm".to_string(),
            agent_input_digest: agent_input_digest.clone(),
            agent_output_digest: agent_output_digest.clone(),
            // The REAL labeled sub-digests the host forwarded off the response
            // body -- OPTIONAL, absent when the model emitted none (never
            // fabricated). This is where the real `tool_calls_digest` lands.
            tool_calls_digest: tool_calls_digest.map(str::to_string),
            reasoning_digest: reasoning_digest.map(str::to_string),
            host_binding: host_binding.clone(),
            // Observe path: this measures the OBSERVING plugin binary, not the
            // host serving runtime (see the note above) -- labeled as such in the
            // runtime name. Real self-measured hash when measurable; `0*64`
            // placeholder only on graceful degradation.
            runtime: observer_runtime_field(&binary_attestation),
            mesh_poc: MeshPocV1 {
                // The host-forwarded terminal-event nonce, when present
                // (requester-side sealing on a proxied exchange) -- THE JOIN
                // KEY between a proxied exchange's two sealed halves (see
                // `ObservedHostExchange::nonce`). A host that did not forward one
                // (predates the forwarding, or a locally-served exchange whose
                // client request never carried this plugin's own handler) keeps
                // the pre-existing honest default -- never a fabricated nonce.
                client_nonce: nonce
                    .map(str::to_string)
                    .unwrap_or_else(|| crate::evidence_log::HOST_SERVED_NO_NONCE.to_string()),
                client_nonce_source: if nonce.is_some() {
                    "host_forwarded_nonce"
                } else {
                    "host_served_observed"
                }
                .to_string(),
                model_name_digest: hex_sha256(model.as_bytes()),
                serving_provenance: ServingProvenance {
                    // Fall back to this node's LEARNED mesh identity ONLY
                    // when dispatch_path itself says this node served the
                    // exchange -- for a RemoteMesh event with no
                    // served_by_node_id (bare upstream, pre-enrichment), the
                    // honest value is "unknown", never a fabricated claim
                    // that this node served an exchange it just labeled
                    // `role: "requested"`. And when this IS a served event
                    // but nothing has been learned yet (no prior enrichment
                    // observed), "unknown" is still the honest answer --
                    // never the `PLUGIN_ID` plugin-type label.
                    served_by_node_id: host.served_by_node_id.clone().unwrap_or_else(|| {
                        if role_for_dispatch_path(dispatch_path) == "served" {
                            learned_self
                                .clone()
                                .unwrap_or_else(|| "unknown".to_string())
                        } else {
                            "unknown".to_string()
                        }
                    }),
                    dispatch_path: Some(dispatch_path_wire_value(dispatch_path).to_string()),
                    requesting_party: requesting_party.clone(),
                    exchange_id: exchange_id.unwrap_or("unknown").to_string(),
                    hostname: sealed_hostname(&host, hostname_opt_in()),
                    quantization: host
                        .quantization
                        .clone()
                        .unwrap_or_else(|| "unknown".to_string()),
                    hardware_gpu: host.gpu.clone(),
                    hardware_vram_bytes: host.vram_bytes,
                    hardware_device: None,
                    hardware_is_soc: host.is_soc,
                    architecture: host.architecture.clone(),
                    context_length: host.context_length,
                    parameter_size: host.parameter_size.clone(),
                    layer_count: host.layer_count,
                    model_identity_hash: host.model_identity_hash.clone(),
                    weights_digest: host.weights_digest.clone(),
                    model_canonical_ref: host.model_canonical_ref.clone(),
                    model_listed_as: host.model_listed_as.clone(),
                    model_revision: host.model_revision.clone(),
                    // The REAL token counts from the host terminal event.
                    usage,
                    seq: sequence.seq,
                    prev_seq: sequence.prev_seq,
                    // The peer's self-asserted capsule id for its own half of
                    // this exchange, forwarded verbatim off the host's
                    // RemoteMesh terminal envelope -- present only on the
                    // requester side (see `ObservedHostExchange::
                    // peer_capsule_id` doc), never fabricated when absent.
                    peer_capsule_id: peer_capsule_id.map(str::to_string),
                    peer_capsule_id_provenance: peer_capsule_id_provenance.map(str::to_string),
                    // Forwarded verbatim off the terminal envelope -- this
                    // plugin never mints or derives one. `None` on every
                    // exchange that wasn't ambiently twinned.
                    twin_bracket_id: twin_bracket_id.map(str::to_string),
                    response_text_digest: response_text_digest.clone(),
                    provider_stated: host.provider_stated,
                    virtual_model_answer: host.virtual_model_answer,
                    parent_exchange_id: host.parent_exchange_id.clone(),
                },
                role,
                observation_point,
                generation_parameters,
                // Latency is not carried on the observe path (the plugin did not
                // time the host's own dispatch) -- honest zero-marker, not faked.
                latency_ms: "0.000".to_string(),
                binary_attestation,
                tee_attestation: Some(tee_attestation),
                acceptance_digest: acceptance_digest.clone(),
                inference_deals_digest: acceptance_digest
                    .as_deref()
                    .and_then(|d| crate::agreement_bridge::cited_pack_digest(self, d)),
                failure: failure.clone(),
            },
            // Confirmed only over the host's digest of the REAL response body;
            // without one the completion was dispatched but its output is
            // unbound, so the effect carries no response digest (AAC-05 §5.2).
            effect_status: if failed {
                "failed"
            } else if response_digest.is_some() {
                "confirmed"
            } else {
                "dispatched"
            }
            .to_string(),
            effect_type: "inference_completion".to_string(),
            effect_request_digest: request_digest.map(str::to_string),
            effect_response_digest: response_digest.map(str::to_string),
            effect_attestation: if failed {
                "host_failed_observed"
            } else {
                "host_served_observed"
            }
            .to_string(),
            disposition_decision: "accept".to_string(),
            disposition_approver: "policy".to_string(),
            disposition_human_disposed: false,
            disposition_verdict_class: "executed".to_string(),
            chain,
            store_nonce: crate::producer::capsule::fresh_store_nonce(),
        };

        let mut capsule = match &split {
            Some(split) => {
                crate::producer::stage::seal_split_main_record(&input, split, subject.as_ref())?
            }
            None => crate::producer::capsule::seal_with_subject(&input, subject.as_ref())?,
        };
        let capsule_id = capsule["capsule_id"]
            .as_str()
            .expect("seal() always sets capsule_id")
            .to_string();
        // Attach the inline producer-signature envelope BEFORE building the
        // detached `.cose` statement, so the ledgered capsule, the `.cose`
        // payload, and any pushed half are ONE shape (`signature`/`key_id`
        // present) -- a peer that receives just the pushed half verifies it in
        // isolation, exactly as a `capsule_evidence.seal()` capsule does. Excluded
        // from the `capsule_id` preimage, so `capsule_id` is unchanged.
        crate::producer::capsule::attach_producer_envelope(
            &mut capsule,
            self.record_signer.signer(),
        )?;
        let statement = self.local_statement(&capsule, &capsule_id)?;
        for (stage, stage_statement) in &stage_records {
            ledger.append(&stage.capsule, stage_statement)?;
        }
        ledger.append(&capsule, &statement)?;
        sequence_counters.commit(&self.node_id, &requesting_party, sequence)?;

        Ok(EmittedCapsule {
            capsule_id,
            capsule,
        })
    }
}

/// What an index rebuild found: every record re-read and re-checked from disk.
pub struct IndexRebuild {
    pub records_checked: usize,
    pub head: Option<String>,
}

impl CapsuleState {
    /// Seal an owner cleanup ([`OwnerMaintenance`]) onto this node's chain
    /// through the same single-writer path every other local record uses.
    pub fn emit_owner_maintenance(
        &self,
        action: &OwnerMaintenance,
    ) -> anyhow::Result<EmittedCapsule> {
        let mut ledger = self.ledger();
        let capsule = seal_owner_maintenance_record(
            action,
            ledger.chain_head(),
            self.record_signer.signer(),
        )?;
        let capsule_id = capsule["capsule_id"]
            .as_str()
            .expect("seal_owner_maintenance_record always sets capsule_id")
            .to_string();
        let payload = crate::producer::capsule::payload_bytes(&capsule);
        let statement = build_signed_statement_with(
            &SignedStatementInput {
                payload: &payload,
                issuer: &self.node_id,
                subject: &capsule_id,
                content_type: &CAPSULE_CONTENT_TYPE,
            },
            self.record_signer.signer(),
        )?;
        ledger.append(&capsule, &statement)?;
        Ok(EmittedCapsule {
            capsule_id,
            capsule,
        })
    }

    /// Every record's `capsule_id`, in chain order.
    pub fn capsule_ids_in_order(&self) -> Vec<String> {
        self.ledger().capsule_ids_in_order()
    }

    /// Where the ledger lives, once its startup is done: whoever reads or
    /// writes under it through this waits for the load, so it never sees the
    /// directory half-moved (a flat import or a new history's archive) and
    /// never writes into a history that is about to be archived. [`Self::
    /// ledger_path`] is the path alone, for what only needs to name it.
    pub fn ledger_dir(&self) -> &Path {
        self.wait_loaded();
        &self.ledger_dir
    }

    /// The ledger's directory, without waiting for the startup.
    pub fn ledger_path(&self) -> &Path {
        &self.ledger_dir
    }

    /// The chain's stores, `None` on a node that stays on the flat ledger.
    #[cfg(test)]
    pub fn chain_stores(&self) -> Option<&crate::chain_store::ChainStores> {
        self.stores()
    }

    /// The checkpoint state of this node's chain, in its layout: in the
    /// chain log beside the entries (`chain_store::load_checkpoint_state`),
    /// or the flat `checkpoints.jsonl` and `mmr_nodes.dat` on a node that
    /// stays flat.
    pub fn load_checkpoint_state(
        &self,
        log_id: impl Into<String>,
        cfg: crate::producer::checkpoint::CheckpointCadenceConfig,
    ) -> Result<
        (
            crate::producer::checkpoint::CheckpointState,
            crate::producer::checkpoint::LoadReport,
        ),
        crate::producer::checkpoint::CheckpointStateError,
    > {
        match self.stores() {
            Some(stores) => crate::chain_store::load_checkpoint_state(
                stores,
                log_id,
                cfg,
                &self.node_signing_keys(),
            ),
            None => {
                crate::producer::checkpoint::CheckpointState::load(&self.ledger_dir, log_id, cfg)
            }
        }
    }

    /// Every key this node has signed with: its key, then the ones a
    /// rotation archived.
    pub fn node_signing_keys(&self) -> Vec<ed25519_dalek::SigningKey> {
        let mut keys = vec![self.keys.signing_key.clone()];
        if let Some(data_dir) = self.ledger_dir.parent() {
            for key in crate::chain_store::node_signing_keys(&data_dir.join("keys")) {
                if !keys
                    .iter()
                    .any(|k| k.verifying_key() == key.verifying_key())
                {
                    keys.push(key);
                }
            }
        }
        keys
    }

    /// Rebuild the in-memory index by re-opening the ledger from disk, which
    /// re-checks every record (id, chain link, signed statement). Swapped in
    /// only when the rebuilt chain ends at the same head this node already
    /// holds; a mismatch means something other than this process changed the
    /// file, and that is reported, never papered over.
    pub fn rebuild_index(&self) -> anyhow::Result<IndexRebuild> {
        let mut ledger = self.ledger();
        let (rebuilt, report) = match self.stores() {
            Some(stores) => stores.open_ledger()?,
            None => crate::producer::ledger::Ledger::open_with_keys(
                &self.ledger_dir,
                crate::producer::index::record_index_keys,
                &crate::chain_store::ml_dsa_candidates!(&self.ledger_dir),
            )?,
        };
        if rebuilt.chain_head() != ledger.chain_head() {
            anyhow::bail!(
                "the records on disk end at {:?} but this node holds {:?}; not replacing the index",
                rebuilt.chain_head(),
                ledger.chain_head()
            );
        }
        let head = rebuilt.chain_head().map(str::to_string);
        *ledger = rebuilt;
        Ok(IndexRebuild {
            records_checked: report.valid_entries,
            head,
        })
    }
}

/// The provenance a received counterparty half carries into its citing record
/// -- re-exported from `crate::producer` so `main.rs`/`record_push_bridge.rs`
/// name ONE type. See `crate::producer::capsule::ReceivedHalfProvenance`.
pub use crate::producer::capsule::ReceivedHalfProvenance;

impl CapsuleState {
    /// Seal, chain, and ledger the
    /// LOCAL CITING record for a received counterparty half, through the SAME
    /// single-writer path (`seal` -> `attach_producer_envelope` ->
    /// `Ledger::append`) every other local capsule uses -- so the received
    /// half produces a chained, checkpoint-covered record OF OURS without the
    /// foreign body ever entering `capsules.jsonl`. The record-push receiver
    /// has already verified the half and stored its bytes in the held-artifact
    /// store `received-capsules.jsonl`; this is the chained citation of it.
    /// "cite, never mutate."
    ///
    /// One writer: this locks the SAME ledger mutex `emit_for_exchange` /
    /// `emit_for_observed_host_exchange` lock, reads the current head, and
    /// appends -- so a citing record chains cleanly onto whatever this node
    /// last sealed, and no second process ever writes `capsules.jsonl`.
    ///
    /// DEDUP by foreign `capsule_id` (live-path sibling of the backfill's
    /// `already_cited`): a RE-pushed foreign half -- an authorized peer can
    /// re-push the same capsule any number of times -- must not seal a
    /// duplicate citing record every time (two fsyncs + a chain line per
    /// push: disk amplification). The ledger itself tracks which foreign ids
    /// its citing records already cite (`Ledger::cites_counterparty_half`,
    /// rebuilt on open, keyed on `citation_purpose == "counterparty_half"`
    /// alone); a duplicate returns `Ok(None)` --
    /// the half IS still received/held (the receiver stored it), there is just
    /// nothing new to cite.
    #[cfg(test)]
    pub fn emit_citing_record(
        &self,
        prov: &ReceivedHalfProvenance,
    ) -> anyhow::Result<Option<EmittedCapsule>> {
        self.emit_citing_record_checked(prov, |_| true)
    }

    /// [`Self::emit_citing_record`], with `prov.own_half_capsule_id` checked
    /// again by `still_tied` under the ledger lock, which every own half is
    /// appended under: an own half sealed since the caller looked can no
    /// longer slip in between the look and the seal. When the check fails the
    /// record is sealed without the member.
    pub fn emit_citing_record_checked(
        &self,
        prov: &ReceivedHalfProvenance,
        still_tied: impl FnOnce(&str) -> bool,
    ) -> anyhow::Result<Option<EmittedCapsule>> {
        let mut ledger = self.ledger();
        if ledger.cites_counterparty_half(prov.foreign_capsule_id) {
            return Ok(None);
        }
        let checked;
        let prov = match prov.own_half_capsule_id {
            Some(own) if !still_tied(own) => {
                checked = ReceivedHalfProvenance {
                    own_half_capsule_id: None,
                    ..*prov
                };
                &checked
            }
            _ => prov,
        };
        let capsule = crate::producer::capsule::seal_citing_record(
            prov,
            ledger.chain_head(),
            self.record_signer.signer(),
        )?;
        let capsule_id = capsule["capsule_id"]
            .as_str()
            .expect("seal_citing_record always sets capsule_id")
            .to_string();
        let payload = crate::producer::capsule::payload_bytes(&capsule);
        let statement = build_signed_statement_with(
            &SignedStatementInput {
                payload: &payload,
                issuer: &self.node_id,
                subject: &capsule_id,
                content_type: &CAPSULE_CONTENT_TYPE,
            },
            self.record_signer.signer(),
        )?;
        ledger.append(&capsule, &statement)?;
        Ok(Some(EmittedCapsule {
            capsule_id,
            capsule,
        }))
    }

    /// Seal, chain, and ledger the `counterparty_inclusion` citing record for
    /// a held half's inclusion evidence (a pushed bundle's proof + covering
    /// checkpoint, verified and stored by the receiver) -- the same single-writer
    /// path as [`Self::emit_citing_record`], and deduped the same way: a
    /// re-pushed bundle for a half already covered seals nothing (`Ok(None)`).
    pub fn emit_inclusion_citing_record(
        &self,
        citation: &InclusionCitation,
    ) -> anyhow::Result<Option<EmittedCapsule>> {
        let mut ledger = self.ledger();
        if ledger.cites_counterparty_inclusion(citation.half_capsule_id) {
            return Ok(None);
        }
        let capsule = crate::producer::capsule::seal_inclusion_citing_record(
            citation,
            ledger.chain_head(),
            self.record_signer.signer(),
        )?;
        let capsule_id = capsule["capsule_id"]
            .as_str()
            .expect("seal_inclusion_citing_record always sets capsule_id")
            .to_string();
        let payload = crate::producer::capsule::payload_bytes(&capsule);
        let statement = build_signed_statement_with(
            &SignedStatementInput {
                payload: &payload,
                issuer: &self.node_id,
                subject: &capsule_id,
                content_type: &CAPSULE_CONTENT_TYPE,
            },
            self.record_signer.signer(),
        )?;
        ledger.append(&capsule, &statement)?;
        Ok(Some(EmittedCapsule {
            capsule_id,
            capsule,
        }))
    }

    /// Seal the `checkpoint_equivocation` citing record of a contradicting
    /// checkpoint pair kept in `checkpoint-equivocations.jsonl` -- the same
    /// single-writer path as [`Self::emit_inclusion_citing_record`], deduped
    /// per unordered pair on the ledger's own index (rebuilt on open): a pair
    /// already cited seals nothing (`Ok(None)`).
    pub fn emit_equivocation_citing_record(
        &self,
        citation: &crate::producer::capsule::EquivocationCitation,
    ) -> anyhow::Result<Option<EmittedCapsule>> {
        let mut ledger = self.ledger();
        let key = crate::producer::index::checkpoint_equivocation_key(
            citation.key_id,
            citation.log_id,
            citation.held_checkpoint_digest,
            citation.claimed_checkpoint_digest,
        );
        if ledger.has_index_key(&key) {
            return Ok(None);
        }
        let capsule = crate::producer::capsule::seal_equivocation_citing_record(
            citation,
            ledger.chain_head(),
            self.record_signer.signer(),
        )?;
        let capsule_id = capsule["capsule_id"]
            .as_str()
            .expect("seal_equivocation_citing_record always sets capsule_id")
            .to_string();
        let payload = crate::producer::capsule::payload_bytes(&capsule);
        let statement = build_signed_statement_with(
            &SignedStatementInput {
                payload: &payload,
                issuer: &self.node_id,
                subject: &capsule_id,
                content_type: &CAPSULE_CONTENT_TYPE,
            },
            self.record_signer.signer(),
        )?;
        ledger.append(&capsule, &statement)?;
        Ok(Some(EmittedCapsule {
            capsule_id,
            capsule,
        }))
    }

    /// Seal the REFEREE's own record of a verdict it issued (see
    /// `crate::producer::capsule::seal_adjudication_issued_record`), on the
    /// same single-writer path as [`Self::emit_citing_record`]. A verdict
    /// already recorded seals nothing (`Ok(None)`).
    pub fn emit_adjudication_issued(
        &self,
        facts: &VerdictFacts,
        referee_capsule_id: Option<&str>,
        issued_at: &str,
    ) -> anyhow::Result<Option<EmittedCapsule>> {
        self.emit_adjudication_record(
            crate::producer::capsule::ADJUDICATION_ISSUED_BLOCK,
            facts,
            |head, key| {
                crate::producer::capsule::seal_adjudication_issued_record(
                    facts,
                    referee_capsule_id,
                    issued_at,
                    head,
                    key,
                )
            },
        )
    }

    /// Seal this node's own record of a verdict delivered to it (see
    /// `crate::producer::capsule::seal_adjudication_received_record`). A
    /// verdict already recorded seals nothing (`Ok(None)`).
    #[cfg(test)]
    pub fn emit_adjudication_received(
        &self,
        facts: &VerdictFacts,
        held_half_capsule_id: &str,
        received_from: &str,
        received_at: &str,
    ) -> anyhow::Result<Option<EmittedCapsule>> {
        self.emit_adjudication_received_as(
            facts,
            held_half_capsule_id,
            received_from,
            received_at,
            false,
        )
    }

    /// [`Self::emit_adjudication_received`], marking a verdict about this
    /// node's own served record `judged` (counted in its Service History).
    pub fn emit_adjudication_received_as(
        &self,
        facts: &VerdictFacts,
        held_half_capsule_id: &str,
        received_from: &str,
        received_at: &str,
        judged: bool,
    ) -> anyhow::Result<Option<EmittedCapsule>> {
        self.emit_adjudication_record(
            crate::producer::capsule::ADJUDICATION_RECEIVED_BLOCK,
            facts,
            |head, key| {
                crate::producer::capsule::seal_adjudication_received_record_as(
                    facts,
                    held_half_capsule_id,
                    received_from,
                    received_at,
                    judged,
                    head,
                    key,
                )
            },
        )
    }

    /// Seal the record that a requesting node's receipt audit of an exchange
    /// this node served is held (see
    /// `crate::producer::capsule::seal_receipt_audit_received_record`). The
    /// caller seals one per audit capsule id.
    pub fn emit_receipt_audit_received(
        &self,
        audit: &crate::producer::capsule::ReceivedAudit<'_>,
    ) -> anyhow::Result<Option<EmittedCapsule>> {
        self.emit_keyed_record(
            crate::producer::capsule::RECEIPT_AUDIT_RECEIVED_BLOCK,
            audit.audit_capsule_id,
            |head, key| {
                crate::producer::capsule::seal_receipt_audit_received_record(audit, head, key)
            },
        )
    }

    /// Seal the courier's own record of a delivery its receiver refused (see
    /// `crate::producer::capsule::seal_adjudication_ack_refused_record`). One
    /// per verdict and refusing peer; a repeat seals nothing (`Ok(None)`).
    pub fn emit_adjudication_ack_refused(
        &self,
        refused: &crate::producer::capsule::RefusedDelivery,
    ) -> anyhow::Result<Option<EmittedCapsule>> {
        self.emit_keyed_record(
            crate::producer::capsule::ADJUDICATION_ACK_REFUSED_BLOCK,
            &format!("{}/{}", refused.verdict_capsule_id, refused.refused_by),
            |head, key| {
                crate::producer::capsule::seal_adjudication_ack_refused_record(refused, head, key)
            },
        )
    }

    fn emit_adjudication_record(
        &self,
        block: &str,
        facts: &VerdictFacts,
        seal: impl FnOnce(
            Option<&str>,
            &dyn crate::producer::capsule::ProducerSigner,
        ) -> Result<Value, crate::producer::capsule::SealError>,
    ) -> anyhow::Result<Option<EmittedCapsule>> {
        self.emit_keyed_record(block, facts.verdict_capsule_id, seal)
    }

    fn emit_keyed_record(
        &self,
        block: &str,
        key: &str,
        seal: impl FnOnce(
            Option<&str>,
            &dyn crate::producer::capsule::ProducerSigner,
        ) -> Result<Value, crate::producer::capsule::SealError>,
    ) -> anyhow::Result<Option<EmittedCapsule>> {
        let mut ledger = self.ledger();
        if ledger.has_index_key(&crate::producer::index::adjudication_key(block, key)) {
            return Ok(None);
        }
        let capsule = seal(ledger.chain_head(), self.record_signer.signer())?;
        let capsule_id = capsule["capsule_id"]
            .as_str()
            .expect("an adjudication record always sets capsule_id")
            .to_string();
        let payload = crate::producer::capsule::payload_bytes(&capsule);
        let statement = build_signed_statement_with(
            &SignedStatementInput {
                payload: &payload,
                issuer: &self.node_id,
                subject: &capsule_id,
                content_type: &CAPSULE_CONTENT_TYPE,
            },
            self.record_signer.signer(),
        )?;
        ledger.append(&capsule, &statement)?;
        Ok(Some(EmittedCapsule {
            capsule_id,
            capsule,
        }))
    }

    /// Seal a local routing choice (block or unblock) onto the same
    /// single-writer chain, committing to the peer with the caller's salt. The
    /// caller keeps that salt; it is the only way to say later which peer the
    /// record's commitment names.
    pub fn emit_local_routing_choice(
        &self,
        change: crate::producer::capsule::RoutingChoiceChange,
        peer_id: &str,
        until: Option<&str>,
        salt: &[u8; 32],
        rule: Option<&crate::producer::capsule::RoutingRuleCitation<'_>>,
    ) -> anyhow::Result<EmittedRoutingChoice> {
        let choice = crate::producer::capsule::LocalRoutingChoice {
            change,
            peer_id,
            salt,
            until,
            rule,
        };
        let mut ledger = self.ledger();
        let capsule = crate::producer::capsule::seal_local_routing_choice(
            &choice,
            ledger.chain_head(),
            self.record_signer.signer(),
        )?;
        let capsule_id = capsule["capsule_id"]
            .as_str()
            .expect("seal_local_routing_choice always sets capsule_id")
            .to_string();
        let payload = crate::producer::capsule::payload_bytes(&capsule);
        let statement = build_signed_statement_with(
            &SignedStatementInput {
                payload: &payload,
                issuer: &self.node_id,
                subject: &capsule_id,
                content_type: &CAPSULE_CONTENT_TYPE,
            },
            self.record_signer.signer(),
        )?;
        ledger.append(&capsule, &statement)?;
        Ok(EmittedRoutingChoice {
            capsule_id,
            peer_commitment: crate::producer::capsule::peer_commitment(peer_id, salt),
        })
    }

    /// Seal one receipt audit verdict (`crate::exchange_ctx::AuditTrail`) onto
    /// the same single-writer chain, naming the exchange record it is about.
    pub fn emit_receipt_audit(
        &self,
        member: Value,
        exchange_capsule_id: &str,
        prior_capsule_id: Option<&str>,
    ) -> anyhow::Result<EmittedCapsule> {
        let mut ledger = self.ledger();
        let capsule = crate::producer::capsule::seal_receipt_audit_record(
            member,
            exchange_capsule_id,
            prior_capsule_id,
            ledger.chain_head(),
            self.record_signer.signer(),
        )?;
        let capsule_id = capsule["capsule_id"]
            .as_str()
            .expect("seal_receipt_audit_record always sets capsule_id")
            .to_string();
        let payload = crate::producer::capsule::payload_bytes(&capsule);
        let statement = build_signed_statement_with(
            &SignedStatementInput {
                payload: &payload,
                issuer: &self.node_id,
                subject: &capsule_id,
                content_type: &CAPSULE_CONTENT_TYPE,
            },
            self.record_signer.signer(),
        )?;
        ledger.append(&capsule, &statement)?;
        Ok(EmittedCapsule {
            capsule_id,
            capsule,
        })
    }

    /// Seal one admission decision (`crate::admission`) onto the same
    /// single-writer chain: a local record whose one block is the decision's
    /// facts, which name the peer only by commitment.
    pub fn emit_admission_decision(
        &self,
        block: serde_json::Map<String, Value>,
    ) -> anyhow::Result<EmittedCapsule> {
        self.emit_local_block(
            "admission-decision",
            "n/a-admission-decision",
            crate::admission::BLOCK,
            block,
        )
    }

    /// Seal one record of this node's book of asks (`crate::ask_book`):
    /// a local record whose one block is the evidencebook entry.
    pub fn emit_ask_record(
        &self,
        block: serde_json::Map<String, Value>,
    ) -> anyhow::Result<EmittedCapsule> {
        self.emit_local_block(
            "ask-record",
            "n/a-ask-record",
            crate::ask_book::BLOCK,
            block,
        )
    }

    /// Seal a local record whose one block is `block` under `block_name`,
    /// chained onto this node's head.
    fn emit_local_block(
        &self,
        kind: &str,
        model_id: &str,
        block_name: &str,
        block: serde_json::Map<String, Value>,
    ) -> anyhow::Result<EmittedCapsule> {
        let mut ledger = self.ledger();
        self.seal_local_block_locked(&mut ledger, kind, model_id, block_name, block)
    }

    /// [`Self::emit_local_block`] on a ledger whose writer lock the caller
    /// already holds.
    fn seal_local_block_locked(
        &self,
        ledger: &mut Ledger,
        kind: &str,
        model_id: &str,
        block_name: &str,
        block: serde_json::Map<String, Value>,
    ) -> anyhow::Result<EmittedCapsule> {
        let chain = ledger
            .chain_head()
            .map(|parent| crate::producer::capsule::ChainLink {
                parent_capsule_id: parent.to_string(),
                relation: crate::producer::capsule::CHAIN_RELATION_FOLLOWS.to_string(),
            });
        let action_id = format!(
            "mesh-poc/{kind}/{}",
            crate::producer::capsule::fresh_store_nonce()
        );
        let mut blocks = serde_json::Map::new();
        blocks.insert(block_name.into(), Value::Object(block));
        let capsule = crate::producer::capsule::seal_local_record(
            action_id,
            model_id,
            blocks,
            None,
            chain,
            self.record_signer.signer(),
        )?;
        let capsule_id = capsule["capsule_id"]
            .as_str()
            .expect("seal_local_record always sets capsule_id")
            .to_string();
        self.append_local(ledger, &capsule, &capsule_id)?;
        Ok(EmittedCapsule {
            capsule_id,
            capsule,
        })
    }

    /// What goes on the chain ahead of an exchange half: the disclosure
    /// policy version in force when it changed ([`crate::policy_seal`]), then
    /// the exchange's subject root when the ledger holds none. A node that
    /// seals no half seals neither, so an idle node has no record of its own.
    /// Call it before the half is sealed and before the ledger is padded for
    /// it, so neither counts among the records the padding makes room for.
    pub fn seal_exchange_prelude(&self, nonce: Option<&str>) -> anyhow::Result<()> {
        crate::policy_seal::seal_if_changed(self, &crate::producer::timestamp::utc_now_iso8601())?;
        self.ensure_subject_root(nonce)
    }

    /// Seal the subject root of the exchange with client nonce `nonce` when
    /// the ledger holds none, ahead of the half that will cite it
    /// (`CheckpointHandle::seal_and_cover` calls it before it pads, so the
    /// root is not one of the records the padding counts for the half).
    pub fn ensure_subject_root(&self, nonce: Option<&str>) -> anyhow::Result<()> {
        let mut ledger = self.ledger();
        self.subject_member(&mut ledger, nonce)?;
        Ok(())
    }

    /// The membership a record sealed from an exchange with client nonce
    /// `nonce` carries, with the exchange's `subject_root` sealed first when
    /// the ledger holds none ([`crate::subject_seal`]); `None` when the nonce
    /// names no exchange. `ledger` is held under the writer lock, so the
    /// lookup, the root and the member are one step.
    fn subject_member(
        &self,
        ledger: &mut Ledger,
        nonce: Option<&str>,
    ) -> anyhow::Result<Option<crate::producer::capsule::SubjectMember>> {
        let Some(subject_id) = nonce.and_then(crate::evidence_log::nonce_digest) else {
            return Ok(None);
        };
        let dir = self.ledger_dir.as_path();
        // The index says a root exists: find it, and when it cannot be found
        // (the chain would not read), seal nothing rather than a second one.
        let known = if ledger.has_index_key(&crate::producer::index::subject_root_key(&subject_id))
        {
            Some(
                crate::subject_seal::find_root(dir, &subject_id).ok_or_else(|| {
                    anyhow::anyhow!(
                        "the ledger holds a subject root for {subject_id} that could not be read"
                    )
                })?,
            )
        } else {
            None
        };
        let root = match known {
            Some(root) => root,
            None => {
                let now = crate::producer::timestamp::utc_now_iso8601();
                let entry = evidencebook::ask::Entry {
                    record_type: crate::subject_seal::ROOT_RECORD_TYPE.to_string(),
                    epistemic_type: evidencebook::record::EpistemicType::ProducerClaim,
                    links: Vec::new(),
                    statement: crate::subject_seal::root_statement(&subject_id),
                };
                let block = crate::ask_book::header(&entry, &now);
                let emitted = self.seal_local_block_locked(
                    ledger,
                    "ask-record",
                    "n/a-ask-record",
                    crate::ask_book::BLOCK,
                    block,
                )?;
                crate::subject_seal::remember(dir, &subject_id, &emitted.capsule_id);
                emitted.capsule_id
            }
        };
        Ok(Some(crate::producer::capsule::SubjectMember {
            subject_id,
            root,
        }))
    }
}

/// What [`CapsuleState::emit_local_routing_choice`] hands back to the host's
/// block store.
pub struct EmittedRoutingChoice {
    pub capsule_id: String,
    pub peer_commitment: String,
}

/// See `crate::producer::capsule::InclusionCitation`.
pub use crate::producer::capsule::InclusionCitation;
/// See `crate::producer::capsule::VerdictFacts`.
pub use crate::producer::capsule::VerdictFacts;

impl CapsuleState {
    /// Seal, chain, and ledger one SETTLEMENT record -- this payer node's
    /// sealed observation of one checked `payment.lifecycle.v1` event (see
    /// `crate::producer::capsule::seal_settlement_record` for what the record
    /// does and does not claim). Same single-writer path as
    /// [`CapsuleState::emit_citing_record`]: the one ledger mutex, the current
    /// head, the detached `.cose` statement, `Ledger::append`.
    ///
    /// DEDUP by `event_ref`: the host may deliver the same event more than
    /// once, and each delivery must not seal another record. The ledger tracks
    /// the `event_ref`s its settlement records already carry
    /// (`Ledger::has_settlement_event`, rebuilt on open); a repeat returns
    /// `Ok(None)`.
    pub fn emit_settlement_record(
        &self,
        ev: &crate::producer::capsule::SettlementObservation,
    ) -> anyhow::Result<Option<EmittedCapsule>> {
        let mut ledger = self.ledger();
        if ledger.has_index_key(&crate::producer::index::settlement_event_key(ev.event_ref)) {
            return Ok(None);
        }
        let capsule = crate::producer::capsule::seal_settlement_record(
            ev,
            ledger.chain_head(),
            self.record_signer.signer(),
        )?;
        let capsule_id = capsule["capsule_id"]
            .as_str()
            .expect("seal_settlement_record always sets capsule_id")
            .to_string();
        let payload = crate::producer::capsule::payload_bytes(&capsule);
        let statement = build_signed_statement_with(
            &SignedStatementInput {
                payload: &payload,
                issuer: &self.node_id,
                subject: &capsule_id,
                content_type: &CAPSULE_CONTENT_TYPE,
            },
            self.record_signer.signer(),
        )?;
        ledger.append(&capsule, &statement)?;
        Ok(Some(EmittedCapsule {
            capsule_id,
            capsule,
        }))
    }

    /// Seal one settlement-records leg (draft-mih-agent-settlement-records-00),
    /// chained onto this node's head, with its detached statement. A leg
    /// already on the ledger (same leg kind and payment, or same delivery) is
    /// not sealed again: `Ok(None)`.
    pub fn emit_settlement_leg(
        &self,
        action_id: String,
        member: Value,
        blocks: serde_json::Map<String, Value>,
        references: Option<Value>,
    ) -> anyhow::Result<Option<EmittedCapsule>> {
        let (leg, subject) =
            crate::producer::index::settlement_leg_subject(&member).ok_or_else(|| {
                anyhow::anyhow!("settlement leg has no payment hash or delivery subject")
            })?;
        // A leg is pushed: the policy in force is sealed before it, under the
        // same turn, so no other version lands between the two.
        let _turn = self.hold_appends();
        self.seal_exchange_prelude(None)?;
        let mut ledger = self.ledger();
        if ledger.has_index_key(&crate::producer::index::settlement_leg_key(&leg, &subject)) {
            return Ok(None);
        }
        let chain = ledger.chain_head().map(|parent| ChainLink {
            parent_capsule_id: parent.to_string(),
            relation: "follows".to_string(),
        });
        let capsule = crate::producer::capsule::seal_settlement_leg(
            action_id,
            member,
            blocks,
            references,
            chain,
            self.record_signer.signer(),
        )?;
        let capsule_id = capsule["capsule_id"]
            .as_str()
            .expect("seal_settlement_leg always sets capsule_id")
            .to_string();
        let payload = crate::producer::capsule::payload_bytes(&capsule);
        let statement = build_signed_statement_with(
            &SignedStatementInput {
                payload: &payload,
                issuer: &self.node_id,
                subject: &capsule_id,
                content_type: &CAPSULE_CONTENT_TYPE,
            },
            self.record_signer.signer(),
        )?;
        ledger.append(&capsule, &statement)?;
        Ok(Some(EmittedCapsule {
            capsule_id,
            capsule,
        }))
    }
}

/// The ledger seals a deal's Capsules ([`crate::deal_flow`]): under the one
/// writer lock, on the head, with the producer envelope and the detached
/// statement every local record carries.
impl crate::deal_flow::Sealer for CapsuleState {
    fn seal(
        &self,
        build: &dyn Fn(
            Option<&str>,
        ) -> Result<
            capsule_evidence_lib::produce::BuiltPayload,
            crate::deal_records::Error,
        >,
        before: &dyn Fn(&str) -> std::io::Result<()>,
    ) -> anyhow::Result<String> {
        let mut ledger = self.ledger();
        let built = build(ledger.chain_head())?;
        let mut capsule = Value::Object(built.value);
        crate::producer::capsule::attach_producer_envelope(
            &mut capsule,
            self.record_signer.signer(),
        )?;
        before(&built.capsule_id)?;
        let payload = crate::producer::capsule::payload_bytes(&capsule);
        let statement = build_signed_statement_with(
            &SignedStatementInput {
                payload: &payload,
                issuer: &self.node_id,
                subject: &built.capsule_id,
                content_type: &CAPSULE_CONTENT_TYPE,
            },
            self.record_signer.signer(),
        )?;
        ledger.append(&capsule, &statement)?;
        Ok(built.capsule_id)
    }

    fn holds(&self, capsule_id: &str) -> bool {
        matches!(self.lookup(capsule_id), Ok(Some(_)))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn the_content_type_profile_is_the_sealed_spec_version() {
        let profile = CAPSULE_CONTENT_TYPE
            .split_once("; profile=")
            .map(|(_, profile)| profile);
        assert_eq!(profile, Some(crate::producer::capsule::SPEC_VERSION));
        assert_eq!(profile, Some("draft-mih-scitt-agent-action-capsule-05"));
    }

    /// PARITY PIN: `output_sub_digests` over the REAL SETI@Home / web_search
    /// response computes a `tool_calls_digest` byte-for-byte identical to the
    /// Python reference `agent_action_capsule.json_digest(tool_calls)` — the
    /// value recorded requester-side in a live run. A non-reasoning model yields
    /// an absent reasoning digest (honest null), never fabricated.
    #[test]
    fn output_sub_digests_over_real_seti_response_matches_python_reference() {
        let body = br#"{"id":"chatcmpl-seti","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"","tool_calls":[{"function":{"arguments":"{\"query\": \"mesh-llm vs SETI@Home\"}","name":"web_search"},"id":"call_719a955fb46a41008dd847d412f00795","type":"function"}]},"finish_reason":"tool_calls"}]}"#;
        let (tool_calls_digest, reasoning_digest) = output_sub_digests(body);
        assert_eq!(
            tool_calls_digest.as_deref(),
            Some("f294be8a53bb9c29cd94472721f0857591f34b23fe010882de79b9fb210b1395"),
            "plugin tool_calls_digest must equal the Python reference json_digest(tool_calls)"
        );
        assert!(
            reasoning_digest.is_none(),
            "a non-reasoning model must yield an absent reasoning digest, not a fabricated one"
        );
    }

    /// A node that meets a ledger marked with a newer format stops at a start
    /// error naming the cause and leaves the ledger as it was (#308), and a
    /// fresh start marks its ledger.
    #[test]
    fn open_refuses_a_ledger_written_in_a_newer_format() {
        let dir = tempfile::tempdir().expect("tempdir");
        let marker = dir.path().join("ledger").join(crate::ledger_format::FILE);
        drop(CapsuleState::open(dir.path(), "node-under-test").expect("first open"));
        assert_eq!(
            std::fs::read_to_string(&marker).expect("marker").trim(),
            crate::ledger_format::CURRENT.to_string()
        );
        std::fs::write(&marker, "999\n").expect("mark newer");
        let err = CapsuleState::open(dir.path(), "node-under-test")
            .err()
            .expect("a newer ledger is refused")
            .to_string();
        assert!(err.contains("written by a newer plugin"), "{err}");
        assert_eq!(
            std::fs::read_to_string(&marker).expect("marker").trim(),
            "999"
        );
    }

    /// A block then an unblock both land on the chain, in order (the unblock
    /// chains onto the block), each carrying the commitment the caller's salt
    /// gives.
    #[test]
    fn routing_choices_chain_in_order_with_the_callers_salt() {
        use crate::producer::capsule::{peer_commitment, RoutingChoiceChange};
        let dir = std::env::temp_dir().join(format!("cap-route-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = CapsuleState::open(&dir, "node-under-test").expect("open state");
        let peer = "e5ba9d1001".repeat(6);
        let (block_salt, unblock_salt) = ([1u8; 32], [2u8; 32]);

        let block = state
            .emit_local_routing_choice(
                RoutingChoiceChange::Block,
                &peer,
                Some("2026-10-04T00:00:00Z"),
                &block_salt,
                None,
            )
            .expect("seal block");
        let unblock = state
            .emit_local_routing_choice(
                RoutingChoiceChange::Unblock,
                &peer,
                None,
                &unblock_salt,
                None,
            )
            .expect("seal unblock");

        let ledger = crate::chain_store::read_chain_string(&dir.join("ledger")).expect("ledger");
        let unblock_line: Value = ledger
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .find(|record| record["capsule_id"] == unblock.capsule_id.as_str())
            .expect("the unblock record is on the chain");
        assert_eq!(
            unblock_line["chain"]["parent_capsule_id"].as_str(),
            Some(block.capsule_id.as_str()),
            "the unblock chains onto the block"
        );
        assert_eq!(
            state.chain_head().as_deref(),
            Some(unblock.capsule_id.as_str())
        );
        assert_eq!(block.peer_commitment, peer_commitment(&peer, &block_salt));
        assert_eq!(
            unblock.peer_commitment,
            peer_commitment(&peer, &unblock_salt)
        );

        drop(state);
        let reopened = CapsuleState::open(&dir, "node-under-test").expect("reopen state");
        assert_eq!(
            reopened.chain_head().as_deref(),
            Some(unblock.capsule_id.as_str())
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `emit_citing_record` seals a
    /// citing record onto the SAME single-writer chain, chained onto whatever
    /// this node last sealed (`chain.relation == "follows"` -- the citation is
    /// the `references[]` entry), citing the foreign
    /// half by CPB typed digest -- and it reopens clean (proving the ledger
    /// accepts the new record shape without any `Ledger::open` change).
    #[test]
    fn emit_citing_record_chains_onto_the_local_head_and_reopens_clean() {
        let dir = std::env::temp_dir().join(format!("cap-cite-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = CapsuleState::open(&dir, "node-under-test").expect("open state");

        // First seal one of THIS node's own exchanges, so the citing record has
        // a real head to chain onto (the single-writer invariant in action).
        let exchange = ExchangeRecord {
            model: "m",
            client_nonce: Some("n"),
            request_bytes: br#"{"model":"m","messages":[{"role":"user","content":"hi"}]}"#,
            response_bytes:
                br#"{"id":"x","choices":[{"message":{"role":"assistant","content":"y"}}]}"#,
            latency_ms: 1.0,
            exchange_id: Some("e-1"),
            requesting_party: Some("party-1"),
            host_provenance: None,
        };
        let local = state.emit_for_exchange(&exchange).expect("seal local");

        let foreign_id = "d".repeat(64);
        let prov = ReceivedHalfProvenance {
            foreign_capsule_id: &foreign_id,
            received_from: "node-b",
            via: "push",
            received_at: "2026-09-25T00:00:00Z",
            signature_ok: true,
            digest_match: None,
            foreign_agent_input_digest: Some("a".repeat(64).leak()),
            foreign_agent_output_digest: None,
            sender_key_id: None,
            accepted_via: None,
            controller_binding: None,
            same_controller_as_receiver: None,
            own_half_capsule_id: None,
        };
        let citing = state
            .emit_citing_record(&prov)
            .expect("seal citing record")
            .expect("first citation of this half must seal a record");

        // Chained onto the local head with the bare "follows" relation (the
        // citation is the references[] entry, never a relation value), citing
        // the foreign half.
        assert_eq!(
            citing.capsule["chain"]["parent_capsule_id"].as_str(),
            Some(local.capsule_id.as_str())
        );
        assert_eq!(citing.capsule["chain"]["relation"], Value::from("follows"));
        assert_eq!(
            citing.capsule["references"][0]["digest"],
            Value::from(foreign_id.as_str())
        );
        assert_eq!(
            citing.capsule["references"][0]["citation_purpose"],
            Value::from("counterparty_half")
        );
        // The chain head advanced to the citing record.
        assert_eq!(
            state.chain_head().as_deref(),
            Some(citing.capsule_id.as_str())
        );

        // LIVE-PATH DEDUP: a re-pushed foreign half (same capsule_id) seals
        // NOTHING new -- Ok(None), head unchanged, no duplicate chain line.
        let dup = state
            .emit_citing_record(&prov)
            .expect("dedup path must not error");
        assert!(
            dup.is_none(),
            "a re-pushed half must not seal a duplicate citing record"
        );
        assert_eq!(
            state.chain_head().as_deref(),
            Some(citing.capsule_id.as_str())
        );

        // Cold reopen: a ledger with a local + a citing record recovers clean,
        // AND the dedup set is rebuilt from disk -- a re-push is still a
        // no-op after a restart.
        drop(state);
        let reopened = CapsuleState::open(&dir, "node-under-test").expect("reopen state");
        assert_eq!(
            reopened.chain_head().as_deref(),
            Some(citing.capsule_id.as_str())
        );
        let dup_after_restart = reopened
            .emit_citing_record(&prov)
            .expect("dedup path must not error after reopen");
        assert!(
            dup_after_restart.is_none(),
            "the dedup set must be rebuilt from the ledger on open"
        );
        assert_eq!(
            reopened.chain_head().as_deref(),
            Some(citing.capsule_id.as_str())
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The inclusion citing record lands on the SAME chain after the half's
    /// own citing record, and a re-pushed bundle (live or after a restart)
    /// seals nothing new.
    #[test]
    fn emit_inclusion_citing_record_chains_after_the_half_citation_and_dedups() {
        let dir = std::env::temp_dir().join(format!("cap-incl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = CapsuleState::open(&dir, "node-under-test").expect("open state");
        let half = "d".repeat(64);
        let prov = ReceivedHalfProvenance {
            foreign_capsule_id: &half,
            received_from: "node-b",
            via: "push",
            received_at: "2026-09-27T00:00:00Z",
            signature_ok: true,
            digest_match: None,
            foreign_agent_input_digest: None,
            foreign_agent_output_digest: None,
            sender_key_id: None,
            accepted_via: None,
            controller_binding: None,
            same_controller_as_receiver: None,
            own_half_capsule_id: None,
        };
        let half_citation = state.emit_citing_record(&prov).unwrap().unwrap();
        let citation = InclusionCitation {
            half_capsule_id: &half,
            received_from: "node-b",
            via: "push",
            received_at: "2026-09-27T00:00:00Z",
            leaf_index: 3,
            mmr_size: 7,
            checkpoint_digest: "1".repeat(64).leak(),
            inclusion_proof_digest: "2".repeat(64).leak(),
        };
        let inclusion = state
            .emit_inclusion_citing_record(&citation)
            .unwrap()
            .unwrap();
        assert_eq!(
            inclusion.capsule["chain"]["parent_capsule_id"].as_str(),
            Some(half_citation.capsule_id.as_str())
        );
        assert!(state
            .emit_inclusion_citing_record(&citation)
            .unwrap()
            .is_none());

        drop(state);
        let reopened = CapsuleState::open(&dir, "node-under-test").expect("reopen");
        assert!(reopened
            .emit_inclusion_citing_record(&citation)
            .unwrap()
            .is_none());
        assert_eq!(
            reopened.chain_head().as_deref(),
            Some(inclusion.capsule_id.as_str())
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A response with no tool call yields an absent tool_calls digest — never a
    /// digest over `[]`.
    #[test]
    fn output_sub_digests_absent_when_no_tool_calls() {
        let body = br#"{"choices":[{"message":{"role":"assistant","content":"hi"}}]}"#;
        let (tcd, rd) = output_sub_digests(body);
        assert!(tcd.is_none());
        assert!(rd.is_none());
    }

    /// A request carrying a spread of sampling knobs (float, int, and the
    /// llama.cpp-style `top_k`/`min_p`/`repeat_penalty`) seals ALL of them, with
    /// floats stringified (matching the digest-path convention) and ints kept as
    /// JSON numbers. This is the direct fix for the hardcoded `temperature=0.0`.
    #[test]
    fn parse_generation_parameters_captures_all_present_sampling_knobs() {
        let body = br#"{
            "model": "m",
            "messages": [{"role": "user", "content": "hi"}],
            "temperature": 0.7,
            "top_p": 0.95,
            "top_k": 40,
            "min_p": 0.05,
            "seed": 12345,
            "repeat_penalty": 1.1,
            "max_tokens": 512,
            "n": 1,
            "stop": ["\n\n"]
        }"#;
        let gp = parse_generation_parameters(body);
        // Floats stringified through the same convention as the digest path.
        assert_eq!(gp["temperature"], Value::String("0.7".into()));
        assert_eq!(gp["top_p"], Value::String("0.95".into()));
        assert_eq!(gp["min_p"], Value::String("0.05".into()));
        assert_eq!(gp["repeat_penalty"], Value::String("1.1".into()));
        // Integers stay JSON numbers.
        assert_eq!(gp["top_k"], Value::from(40));
        assert_eq!(gp["seed"], Value::from(12345));
        assert_eq!(gp["max_tokens"], Value::from(512));
        assert_eq!(gp["n"], Value::from(1));
        // Non-numeric values (stop list) carried verbatim.
        assert_eq!(gp["stop"], Value::Array(vec![Value::String("\n\n".into())]));
        // NOT the old fabricated default.
        assert_ne!(gp["temperature"], Value::String("0.0".into()));
    }

    /// Honest-by-absence: a request that sent ONLY `temperature` and `seed`
    /// seals exactly those two keys — no other sampling knob is defaulted into
    /// the capsule. Absent stays absent.
    #[test]
    fn parse_generation_parameters_absent_stays_absent() {
        let body = br#"{"model":"m","temperature":0.2,"seed":7}"#;
        let gp = parse_generation_parameters(body);
        assert_eq!(gp.len(), 2, "only the two present keys are sealed");
        assert!(gp.contains_key("temperature"));
        assert!(gp.contains_key("seed"));
        // None of the omitted knobs are present — not even as a zero/default.
        for absent in [
            "top_p",
            "top_k",
            "min_p",
            "max_tokens",
            "max_completion_tokens",
            "n",
            "presence_penalty",
            "frequency_penalty",
            "repeat_penalty",
            "stop",
        ] {
            assert!(
                !gp.contains_key(absent),
                "{absent} was not in the request and must NOT be sealed"
            );
        }
    }

    /// A JSON `null` value is treated as absent (not sealed as a fabricated
    /// value), matching the Python reference's `is not None` guard.
    #[test]
    fn parse_generation_parameters_treats_null_as_absent() {
        let body = br#"{"temperature":0.5,"top_p":null}"#;
        let gp = parse_generation_parameters(body);
        assert!(gp.contains_key("temperature"));
        assert!(!gp.contains_key("top_p"));
    }

    /// A non-object / non-JSON body claims NO generation parameters (empty map),
    /// never a fabricated default.
    #[test]
    fn parse_generation_parameters_empty_for_non_object_body() {
        assert!(parse_generation_parameters(b"not json").is_empty());
        assert!(parse_generation_parameters(b"[1,2,3]").is_empty());
    }

    /// END-TO-END (served path): a real admitted exchange whose request carried
    /// `temperature`, `top_k`, `min_p`, `repeat_penalty`, and `seed` seals a
    /// capsule whose `x-mesh-poc-v1.generation_parameters` holds exactly those,
    /// and NO hardcoded `temperature=0.0`.
    #[test]
    fn emit_for_exchange_seals_the_real_requested_generation_parameters() {
        let dir = std::env::temp_dir().join(format!("cap-gp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = CapsuleState::open(&dir, "node-under-test").expect("open state");

        let request_body = br#"{"model":"m","messages":[{"role":"user","content":"hi"}],"temperature":0.7,"top_k":40,"min_p":0.05,"repeat_penalty":1.1,"seed":99}"#;
        let response_body = br#"{"id":"x","choices":[{"message":{"role":"assistant","content":"hello"}}],"usage":{"prompt_tokens":3,"completion_tokens":2,"total_tokens":5}}"#;
        let exchange = ExchangeRecord {
            model: "m",
            client_nonce: Some("nonce-1"),
            request_bytes: request_body,
            response_bytes: response_body,
            latency_ms: 12.0,
            exchange_id: Some("e-1"),
            requesting_party: Some("party-1"),
            host_provenance: None,
        };
        let emitted = state.emit_for_exchange(&exchange).expect("seal exchange");
        let gp = &emitted.capsule["model_attestation"]["compute_attestation"]["x-mesh-poc-v1"]
            ["generation_parameters"];
        assert_eq!(gp["temperature"], Value::String("0.7".into()));
        assert_eq!(gp["min_p"], Value::String("0.05".into()));
        assert_eq!(gp["repeat_penalty"], Value::String("1.1".into()));
        assert_eq!(gp["top_k"], Value::from(40));
        assert_eq!(gp["seed"], Value::from(99));
        // Only what was requested — no other knob defaulted in.
        let obj = gp.as_object().expect("generation_parameters is an object");
        assert_eq!(obj.len(), 5);
        // The old fabricated default is gone.
        assert_ne!(gp["temperature"], Value::String("0.0".into()));

        // When AAC_CAPSULE_EXPORT_DIR is set, export the sealed capsule + its
        // detached COSE_Sign1 + the pubkey so an EXTERNAL verifier (the Python
        // agent_action_capsule / Go COSE reference) can confirm a capsule that
        // carries REAL requested generation parameters still verifies GREEN and
        // its capsule_id (which commits generation_parameters) is intact.
        if let Ok(export_dir) = std::env::var("AAC_CAPSULE_EXPORT_DIR") {
            let export = std::path::Path::new(&export_dir);
            std::fs::create_dir_all(export).expect("mk export dir");
            // Export the EXACT canonical payload bytes the COSE statement signs
            // (not a pretty reserialization), so an external verifier can
            // byte-compare the capsule.json against the COSE payload.
            std::fs::write(
                export.join("SEALED-with-generation-params.json"),
                crate::producer::capsule::payload_bytes(&emitted.capsule),
            )
            .expect("write capsule");
            let cose = crate::chain_store::statement(&dir.join("ledger"), &emitted.capsule_id)
                .expect("the record's signed statement");
            std::fs::write(export.join("SEALED-with-generation-params.cose"), cose)
                .expect("write cose");
            std::fs::copy(
                dir.join("keys").join("node-key.pub.pem"),
                export.join("node-key.pub.pem"),
            )
            .expect("copy pubkey");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The executable is read and hashed once per process, however many
    /// records are sealed, on either seal path, and every record carries the
    /// same measurement. (The read counter is process-wide, so this holds
    /// across every test in this binary, not only the seals below.)
    #[test]
    fn the_executable_is_read_once_per_process_across_many_seals() {
        let dir = std::env::temp_dir().join(format!("cap-self-hash-once-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = CapsuleState::open(&dir, "node-under-test").expect("open state");
        let digest_of = |capsule: &Value| {
            capsule
                .pointer("/model_attestation/compute_attestation/x-mesh-poc-v1/evidence_refs/binary_attestation/digest")
                .and_then(Value::as_str)
                .expect("a binary measurement on the record")
                .to_string()
        };
        let mut digests = Vec::new();
        for n in 0..4 {
            let id = format!("e-{n}");
            let exchange = ExchangeRecord {
                model: "m",
                client_nonce: Some("nonce"),
                request_bytes: br#"{"model":"m","messages":[{"role":"user","content":"hi"}]}"#,
                response_bytes:
                    br#"{"id":"x","choices":[{"message":{"role":"assistant","content":"hello"}}]}"#,
                latency_ms: 1.0,
                exchange_id: Some(id.as_str()),
                requesting_party: Some("party"),
                host_provenance: None,
            };
            digests.push(digest_of(
                &state.emit_for_exchange(&exchange).expect("seal").capsule,
            ));
            let observed = ObservedHostExchange {
                model: "m",
                exchange_id: Some(id.as_str()),
                request_digest: Some("a".repeat(64).leak()),
                response_digest: None,
                tool_calls_digest: None,
                reasoning_digest: None,
                usage: None,
                host_provenance: HostProvenance::default(),
                dispatch_path: DispatchPath::RawProxy,
                nonce: None,
                peer_capsule_id: None,
                peer_capsule_id_provenance: None,
                twin_bracket_id: None,
                response_text_digest: None,
                failure: None,
            };
            digests.push(digest_of(
                &state
                    .emit_for_observed_host_exchange(&observed)
                    .expect("seal")
                    .capsule,
            ));
        }
        assert_eq!(digests.len(), 8);
        assert!(digests.iter().all(|d| d == &digests[0]), "{digests:?}");
        assert_eq!(
            crate::producer::runtime_attest::exe_reads(),
            1,
            "the executable was read more than once in this process"
        );
    }

    /// The host-served OBSERVE path holds no request bytes (only a forwarded
    /// digest), so it seals an EMPTY generation-parameter set — never the old
    /// fabricated `temperature=0.0`. Absent facts stay absent.
    #[test]
    fn observed_host_exchange_seals_no_fabricated_generation_parameters() {
        let dir = std::env::temp_dir().join(format!("cap-gpo-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = CapsuleState::open(&dir, "node-under-test").expect("open state");
        let observed = ObservedHostExchange {
            model: "m",
            exchange_id: Some("e"),
            request_digest: Some("a".repeat(64).leak()),
            response_digest: None,
            tool_calls_digest: None,
            reasoning_digest: None,
            usage: None,
            host_provenance: HostProvenance::default(),
            dispatch_path: DispatchPath::RawProxy,
            nonce: None,
            peer_capsule_id: None,
            peer_capsule_id_provenance: None,
            twin_bracket_id: None,
            response_text_digest: None,
            failure: None,
        };
        let emitted = state
            .emit_for_observed_host_exchange(&observed)
            .expect("seal");
        let gp = &emitted.capsule["model_attestation"]["compute_attestation"]["x-mesh-poc-v1"]
            ["generation_parameters"];
        let obj = gp.as_object().expect("generation_parameters is an object");
        assert!(
            obj.is_empty(),
            "observe path holds no request -> no sampling knobs, and NO fabricated temperature=0.0"
        );
        assert!(gp.get("temperature").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// END-TO-END: a host-served observed exchange that forwarded a real
    /// `request_digest` seals a `host_binding` group carrying that SAME value
    /// under mesh-llm's own construction — an independent second claim
    /// alongside `agent_input_digest`, not a re-derivation of it.
    #[test]
    fn observed_host_exchange_seals_host_binding_from_forwarded_request_digest() {
        let dir = std::env::temp_dir().join(format!("cap-hb-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = CapsuleState::open(&dir, "node-under-test").expect("open state");
        let observed = ObservedHostExchange {
            model: "m",
            exchange_id: Some("e"),
            request_digest: Some(
                "a6329c5ebb66562f38a8136a8d8511b6aeed166e4c7d889b9133ac96fc49a9d5",
            ),
            response_digest: None,
            tool_calls_digest: None,
            reasoning_digest: None,
            usage: None,
            host_provenance: HostProvenance::default(),
            dispatch_path: DispatchPath::RawProxy,
            nonce: None,
            peer_capsule_id: None,
            peer_capsule_id_provenance: None,
            twin_bracket_id: None,
            response_text_digest: None,
            failure: None,
        };
        let emitted = state
            .emit_for_observed_host_exchange(&observed)
            .expect("seal");
        let ca = &emitted.capsule["model_attestation"]["compute_attestation"];
        assert_eq!(
            ca["host_binding"]["digest"],
            "a6329c5ebb66562f38a8136a8d8511b6aeed166e4c7d889b9133ac96fc49a9d5"
        );
        assert_eq!(
            ca["host_binding"]["construction"],
            crate::producer::capsule::MESH_LLM_REQUEST_BODY_SHA256_V1
        );
        assert_eq!(
            ca["host_binding"]["purpose"],
            crate::producer::capsule::HOST_LOG_JOIN
        );
        // Both are the SAME value here (this rig forwards one digest for
        // both), but structurally they are two independent claims: the
        // capsule carries them under two different keys, and the sealed
        // capsule validates structurally without comparing the two.
        assert_eq!(ca["agent_input_digest"], ca["host_binding"]["digest"]);
        assert!(crate::producer::capsule::validate_host_binding(&emitted.capsule).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Absence rule on the OBSERVE path: when the host forwards NO
    /// `request_digest`, `host_binding` is OMITTED entirely — never `null`,
    /// never a digest over an empty/unknown input.
    #[test]
    fn observed_host_exchange_omits_host_binding_when_host_forwards_no_digest() {
        let dir = std::env::temp_dir().join(format!("cap-hbn-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = CapsuleState::open(&dir, "node-under-test").expect("open state");
        let observed = ObservedHostExchange {
            model: "m",
            exchange_id: Some("e"),
            request_digest: None,
            response_digest: None,
            tool_calls_digest: None,
            reasoning_digest: None,
            usage: None,
            host_provenance: HostProvenance::default(),
            dispatch_path: DispatchPath::RawProxy,
            nonce: None,
            peer_capsule_id: None,
            peer_capsule_id_provenance: None,
            twin_bracket_id: None,
            response_text_digest: None,
            failure: None,
        };
        let emitted = state
            .emit_for_observed_host_exchange(&observed)
            .expect("seal");
        let ca = &emitted.capsule["model_attestation"]["compute_attestation"];
        assert!(
            ca.get("host_binding").is_none(),
            "no host-forwarded digest -> host_binding must be absent, not null"
        );
        assert!(crate::producer::capsule::validate_host_binding(&emitted.capsule).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The plugin-served (`emit_for_exchange`) path is not the host-served
    /// observe path — there is no separate mesh-llm-native digest to bind, so
    /// `host_binding` stays absent there too.
    #[test]
    fn plugin_served_exchange_carries_no_host_binding() {
        let dir = std::env::temp_dir().join(format!("cap-hbe-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = CapsuleState::open(&dir, "node-under-test").expect("open state");
        let exchange = ExchangeRecord {
            model: "m",
            client_nonce: Some("n"),
            request_bytes: br#"{"model":"m","messages":[]}"#,
            response_bytes: br#"{"model":"m","choices":[],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}"#,
            latency_ms: 1.0,
            exchange_id: Some("e"),
            requesting_party: Some("client"),
            host_provenance: None,
        };
        let emitted = state.emit_for_exchange(&exchange).expect("seal");
        let ca = &emitted.capsule["model_attestation"]["compute_attestation"];
        assert!(ca.get("host_binding").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Evidence Layer -00 §12.1 on the live seal path: every sealed record
    /// carries a fresh store nonce (never the client's) and minute-granular
    /// committed times; padding to the bucket goes through the same ledger
    /// writer, stays off the chain, and the ledger reopens clean with the
    /// next seal chaining to the last REAL record.
    #[test]
    fn seals_carry_a_store_nonce_and_coarse_time_and_padding_stays_off_the_chain() {
        let dir = std::env::temp_dir().join(format!("cap-pad-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = CapsuleState::open(&dir, "node-under-test").expect("open state");
        let exchange = ExchangeRecord {
            model: "m",
            client_nonce: Some("client-nonce"),
            request_bytes: br#"{"model":"m","messages":[]}"#,
            response_bytes: br#"{"model":"m","choices":[]}"#,
            latency_ms: 1.0,
            exchange_id: Some("e"),
            requesting_party: Some("client"),
            host_provenance: None,
        };
        let first = state.emit_for_exchange(&exchange).expect("seal");
        let second = state.emit_for_exchange(&exchange).expect("seal");
        let nonce = |c: &Value| {
            c["model_attestation"]["compute_attestation"]["store_nonce"]
                .as_str()
                .expect("store_nonce present")
                .to_string()
        };
        assert_eq!(nonce(&first.capsule).len(), 64);
        assert_ne!(nonce(&first.capsule), nonce(&second.capsule));
        for c in [&first.capsule, &second.capsule] {
            let ts = c["timestamp"].as_str().unwrap();
            assert!(crate::producer::timestamp::is_minute_granular(ts), "{ts}");
            let measured = &c["model_attestation"]["compute_attestation"]["x-mesh-poc-v1"]
                ["evidence_refs"]["binary_attestation"]["measured_at"];
            if let Some(m) = measured.as_str() {
                assert!(crate::producer::timestamp::is_minute_granular(m), "{m}");
            }
        }

        assert_eq!(state.pad_ledger_to_bucket(32).expect("pad"), 32);
        assert_eq!(
            state.pad_ledger_to_bucket(32).expect("pad again"),
            32,
            "no double pad"
        );
        assert_eq!(
            state.chain_head().as_deref(),
            Some(second.capsule_id.as_str())
        );
        let third = state
            .emit_for_exchange(&exchange)
            .expect("seal after padding");
        assert_eq!(
            third.capsule["chain"]["parent_capsule_id"],
            second.capsule_id.as_str(),
            "the chain skips padding"
        );
        drop(state);

        let (ledger, report) =
            crate::producer::index::open_ledger(&dir.join("ledger")).expect("reopen");
        assert_eq!(report.valid_entries, 33);
        assert_eq!(ledger.chain_head(), Some(third.capsule_id.as_str()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// caps-609: the provider's half of an exchange served through another
    /// plugin's endpoint is sealed as the provider's statement, not checked: it
    /// names the authenticated requester and the reported counts, attaches no
    /// weights, hardware or quantization, and a record with no counts says so
    /// instead of showing zero.
    #[test]
    fn provider_stated_exchange_seals_requester_counts_and_marker_without_node_facts() {
        let dir = std::env::temp_dir().join(format!("cap-pstated-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = CapsuleState::open(&dir, "node-under-test").expect("open state");
        let seal = |exchange_id: &'static str, usage: Option<TokenUsage>| {
            let observed = ObservedHostExchange {
                model: "llama3.2:3b",
                exchange_id: Some(exchange_id),
                request_digest: Some(
                    "a6329c5ebb66562f38a8136a8d8511b6aeed166e4c7d889b9133ac96fc49a9d5",
                ),
                response_digest: None,
                tool_calls_digest: None,
                reasoning_digest: None,
                usage,
                host_provenance: HostProvenance {
                    requested_by_node_id: Some("peer-a".to_string()),
                    provider_stated: true,
                    ..Default::default()
                },
                dispatch_path: DispatchPath::RawProxy,
                nonce: None,
                peer_capsule_id: None,
                peer_capsule_id_provenance: None,
                twin_bracket_id: None,
                response_text_digest: None,
                failure: None,
            };
            state
                .emit_for_observed_host_exchange(&observed)
                .expect("seal provider-stated exchange")
        };
        fn provenance(capsule: &Value) -> &Value {
            &capsule["model_attestation"]["compute_attestation"]["x-mesh-poc-v1"]
                ["serving_provenance"]
        }
        let counted = seal(
            "exch-ps-1",
            Some(TokenUsage {
                prompt_tokens: 5,
                completion_tokens: 7,
                total_tokens: 12,
            }),
        );
        let p = provenance(&counted.capsule);
        assert_eq!(p["model_stated_by_provider"], true);
        assert_eq!(p["requesting_party"], "peer-a");
        assert_eq!(p["usage"]["total_tokens"], 12);
        assert!(p.get("usage_reported").is_none());
        assert!(p["model"]["weights_digest"].is_null());
        assert!(p["model"]["identity_hash"].is_null());
        assert!(p["hardware"]["gpu"].is_null());
        assert_eq!(p["quantization"], "unknown");
        assert_eq!(
            counted.capsule["model_attestation"]["compute_attestation"]["x-mesh-poc-v1"]["role"],
            "served"
        );

        let uncounted = seal("exch-ps-2", None);
        let p = provenance(&uncounted.capsule);
        assert_eq!(p["model_stated_by_provider"], true);
        assert!(p["usage"].is_null());
        assert_eq!(p["usage_reported"], false);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// END-TO-END: a host-served observed exchange that forwarded a real
    /// `tool_calls_digest` and `response_digest` seals a capsule whose
    /// `compute_attestation.tool_calls_digest` equals the forwarded (Python-
    /// reference) value, and whose `agent_output_digest` binds the forwarded
    /// REAL response digest — not the terminal-facts fallback.
    #[test]
    fn observed_host_exchange_seals_real_tool_calls_and_response_digest() {
        let dir = std::env::temp_dir().join(format!("cap-tcd-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = CapsuleState::open(&dir, "node-under-test").expect("open state");

        // The REAL served SETI@Home response body carrying the model's real
        // web_search tool call (the exact tool_calls from a live capture), plus real usage. The host
        // computes response_digest / tool_calls_digest over exactly this body at
        // its JSON-relay delivery point; we reproduce those here to bind the
        // exported capsule to real values throughout (no placeholder digests).
        let response_body = br#"{"id":"chatcmpl-seti","object":"chat.completion","created":1788060371,"model":"llama-3.2-3b-instruct","choices":[{"index":0,"message":{"role":"assistant","content":"","tool_calls":[{"function":{"arguments":"{\"query\": \"mesh-llm vs SETI@Home\"}","name":"web_search"},"id":"call_719a955fb46a41008dd847d412f00795","type":"function"}]},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":202,"completion_tokens":25,"total_tokens":227}}"#;
        // Real response-body digest (host's `response_digest`) and real
        // tool_calls_digest (host's `tool_calls_digest`) over that body.
        let response_digest = canonical_body_digest(response_body).expect("resp digest");
        let (tool_calls_digest_owned, reasoning_digest_owned) = output_sub_digests(response_body);
        let tool_calls_digest = tool_calls_digest_owned.expect("real tool_calls digest");
        // Independent sanity: the tool_calls_digest equals the Python-reference value.
        assert_eq!(
            tool_calls_digest,
            "f294be8a53bb9c29cd94472721f0857591f34b23fe010882de79b9fb210b1395"
        );
        assert!(reasoning_digest_owned.is_none());
        let observed = ObservedHostExchange {
            model: "llama-3.2-3b-instruct",
            exchange_id: Some("exch-seti"),
            request_digest: Some(
                "a6329c5ebb66562f38a8136a8d8511b6aeed166e4c7d889b9133ac96fc49a9d5",
            ),
            response_digest: Some(&response_digest),
            tool_calls_digest: Some(&tool_calls_digest),
            reasoning_digest: None,
            usage: Some(TokenUsage {
                prompt_tokens: 202,
                completion_tokens: 25,
                total_tokens: 227,
            }),
            host_provenance: HostProvenance {
                architecture: Some("llama".to_string()),
                model_identity_hash: Some("904548955b8a6478".to_string()),
                ..Default::default()
            },
            dispatch_path: DispatchPath::RawProxy,
            nonce: None,
            peer_capsule_id: None,
            peer_capsule_id_provenance: None,
            twin_bracket_id: None,
            response_text_digest: None,
            failure: None,
        };
        let emitted = state
            .emit_for_observed_host_exchange(&observed)
            .expect("seal observed host exchange");
        let ca = &emitted.capsule["model_attestation"]["compute_attestation"];
        // The REAL tool_calls_digest is sealed into the capsule.
        assert_eq!(ca["tool_calls_digest"], tool_calls_digest);
        // agent_output_digest binds the forwarded REAL response digest.
        assert_eq!(ca["agent_output_digest"], response_digest);
        // Non-reasoning model -> reasoning_digest omitted entirely (honest null).
        assert!(ca.get("reasoning_digest").is_none());

        // When AAC_CAPSULE_EXPORT_DIR is set, export the sealed capsule + its
        // detached COSE_Sign1 statement + the signing pubkey to that dir, so an
        // EXTERNAL verifier (agent-action-capsule / the Rust verify_capsule bin)
        // can confirm the real-tool_calls capsule verifies GREEN out-of-process.
        if let Ok(export_dir) = std::env::var("AAC_CAPSULE_EXPORT_DIR") {
            let export = std::path::Path::new(&export_dir);
            std::fs::create_dir_all(export).expect("mk export dir");
            std::fs::write(
                export.join("SEALED-with-tool-calls.json"),
                serde_json::to_vec_pretty(&emitted.capsule).unwrap(),
            )
            .expect("write capsule");
            let cose = crate::chain_store::statement(&dir.join("ledger"), &emitted.capsule_id)
                .expect("the record's signed statement");
            std::fs::write(export.join("SEALED-with-tool-calls.cose"), cose).expect("write cose");
            std::fs::copy(
                dir.join("keys").join("node-key.pub.pem"),
                export.join("node-key.pub.pem"),
            )
            .expect("copy pubkey");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// When the host forwarded NO response digest, `agent_output_digest` is
    /// OMITTED (EM review #2): a digest of the terminal facts (model + usage)
    /// sealed as a bare 64-hex reads as a body digest and gets compared as
    /// one. tool_calls_digest is likewise absent when none was forwarded.
    #[test]
    fn observed_host_exchange_falls_back_when_no_response_digest_forwarded() {
        let dir = std::env::temp_dir().join(format!("cap-fb-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = CapsuleState::open(&dir, "node-under-test").expect("open state");
        let observed = ObservedHostExchange {
            model: "m",
            exchange_id: Some("e"),
            request_digest: Some("a".repeat(64).leak()),
            response_digest: None,
            tool_calls_digest: None,
            reasoning_digest: None,
            usage: None,
            host_provenance: HostProvenance {
                architecture: Some("llama".to_string()),
                ..Default::default()
            },
            dispatch_path: DispatchPath::RawProxy,
            nonce: None,
            peer_capsule_id: None,
            peer_capsule_id_provenance: None,
            twin_bracket_id: None,
            response_text_digest: None,
            failure: None,
        };
        let emitted = state
            .emit_for_observed_host_exchange(&observed)
            .expect("seal");
        let ca = &emitted.capsule["model_attestation"]["compute_attestation"];
        assert!(ca.get("tool_calls_digest").is_none());
        assert!(
            ca.get("agent_output_digest").is_none(),
            "no body digest, no output digest"
        );
        // The request side is unaffected.
        assert_eq!(ca["agent_input_digest"], "a".repeat(64));
        let _ = std::fs::remove_dir_all(&dir);
    }

    // =======================================================================
    // twin_bracket_id -- forwarded verbatim off the terminal envelope, never
    // minted here.
    // =======================================================================

    /// An observed host exchange whose terminal envelope carried a
    /// `twin_bracket_id` seals a capsule that carries the SAME id verbatim
    /// under `serving_provenance`. MUTANT: drop the forward (stop passing
    /// `twin_bracket_id` through in `emit_for_observed_host_exchange`) and
    /// this assertion goes red.
    #[test]
    fn observed_host_exchange_with_twin_bracket_id_seals_it_verbatim() {
        let dir = std::env::temp_dir().join(format!("cap-twin-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = CapsuleState::open(&dir, "node-under-test").expect("open state");
        let observed = ObservedHostExchange {
            model: "m",
            exchange_id: Some("e"),
            request_digest: None,
            response_digest: None,
            tool_calls_digest: None,
            reasoning_digest: None,
            usage: None,
            host_provenance: HostProvenance::default(),
            dispatch_path: DispatchPath::RawProxy,
            nonce: None,
            peer_capsule_id: None,
            peer_capsule_id_provenance: None,
            twin_bracket_id: Some("twin-abc123"),
            response_text_digest: None,
            failure: None,
        };
        let emitted = state
            .emit_for_observed_host_exchange(&observed)
            .expect("seal");
        let sp = &emitted.capsule["model_attestation"]["compute_attestation"]["x-mesh-poc-v1"]
            ["serving_provenance"];
        assert_eq!(sp["twin_bracket_id"], "twin-abc123");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Absence rule: when the terminal envelope carried no `twin_bracket_id`
    /// (the overwhelming majority of exchanges), the sealed capsule omits
    /// the field entirely -- never `null` -- so the row renders as an
    /// ordinary row, never a half-bracket.
    #[test]
    fn observed_host_exchange_without_twin_bracket_id_omits_it() {
        let dir = std::env::temp_dir().join(format!("cap-twin-abs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = CapsuleState::open(&dir, "node-under-test").expect("open state");
        let observed = ObservedHostExchange {
            model: "m",
            exchange_id: Some("e"),
            request_digest: None,
            response_digest: None,
            tool_calls_digest: None,
            reasoning_digest: None,
            usage: None,
            host_provenance: HostProvenance::default(),
            dispatch_path: DispatchPath::RawProxy,
            nonce: None,
            peer_capsule_id: None,
            peer_capsule_id_provenance: None,
            twin_bracket_id: None,
            response_text_digest: None,
            failure: None,
        };
        let emitted = state
            .emit_for_observed_host_exchange(&observed)
            .expect("seal");
        let sp = &emitted.capsule["model_attestation"]["compute_attestation"]["x-mesh-poc-v1"]
            ["serving_provenance"];
        assert!(
            sp.get("twin_bracket_id").is_none(),
            "an absent twin_bracket_id must be omitted, not null"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Two rows of one real twin -- this node's own requester-side capsule
    /// and a peer's served-side capsule (simulated here as two separate
    /// `CapsuleState`s, mirroring the requester/served pairing test above) --
    /// both forward the SAME host-minted `twin_bracket_id` off their own
    /// terminal envelope, so both sealed capsules carry the identical value
    /// even though everything else about them (node, exchange id) differs.
    /// This is what lets a reader bracket the two rows together.
    #[test]
    fn two_observed_host_exchanges_sharing_a_twin_bracket_id_seal_the_identical_value() {
        let dir_a = std::env::temp_dir().join(format!("cap-twin-a-{}", std::process::id()));
        let dir_b = std::env::temp_dir().join(format!("cap-twin-b-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir_a);
        let _ = std::fs::remove_dir_all(&dir_b);
        let state_a = CapsuleState::open(&dir_a, "node-a").expect("open state a");
        let state_b = CapsuleState::open(&dir_b, "node-b").expect("open state b");

        let observed_a = ObservedHostExchange {
            model: "m",
            exchange_id: Some("exch-a"),
            request_digest: None,
            response_digest: None,
            tool_calls_digest: None,
            reasoning_digest: None,
            usage: None,
            host_provenance: HostProvenance::default(),
            dispatch_path: DispatchPath::RawProxy,
            nonce: None,
            peer_capsule_id: None,
            peer_capsule_id_provenance: None,
            twin_bracket_id: Some("twin-shared"),
            response_text_digest: None,
            failure: None,
        };
        let observed_b = ObservedHostExchange {
            model: "m",
            exchange_id: Some("exch-b"),
            request_digest: None,
            response_digest: None,
            tool_calls_digest: None,
            reasoning_digest: None,
            usage: None,
            host_provenance: HostProvenance::default(),
            dispatch_path: DispatchPath::RawProxy,
            nonce: None,
            peer_capsule_id: None,
            peer_capsule_id_provenance: None,
            twin_bracket_id: Some("twin-shared"),
            response_text_digest: None,
            failure: None,
        };

        let emitted_a = state_a
            .emit_for_observed_host_exchange(&observed_a)
            .expect("seal a");
        let emitted_b = state_b
            .emit_for_observed_host_exchange(&observed_b)
            .expect("seal b");
        let sp_a = &emitted_a.capsule["model_attestation"]["compute_attestation"]["x-mesh-poc-v1"]
            ["serving_provenance"];
        let sp_b = &emitted_b.capsule["model_attestation"]["compute_attestation"]["x-mesh-poc-v1"]
            ["serving_provenance"];
        assert_eq!(sp_a["twin_bracket_id"], sp_b["twin_bracket_id"]);
        assert_eq!(sp_a["twin_bracket_id"], "twin-shared");
        // Different exchanges -- distinct capsule_ids, same bracket.
        assert_ne!(
            emitted_a.capsule["capsule_id"],
            emitted_b.capsule["capsule_id"]
        );

        let _ = std::fs::remove_dir_all(&dir_a);
        let _ = std::fs::remove_dir_all(&dir_b);
    }

    /// Regression: two byte-different, semantically
    /// identical request bodies (key order + whitespace only) must digest to
    /// the SAME value. Before the fix, `emit_for_exchange` hashed the raw wire
    /// bytes (`hex_sha256`), so this pair produced two different digests --
    /// the exact defect this test pins closed. Reproduced against the
    /// pre-fix `hex_sha256(bytes)` path directly, for contrast.
    #[test]
    fn canonical_body_digest_is_stable_across_key_order_and_whitespace() {
        let a = br#"{"model":"m","temperature":0.7}"#;
        let b = br#"{"temperature": 0.7, "model": "m"}"#;

        let digest_a = canonical_body_digest(a).expect("digest a");
        let digest_b = canonical_body_digest(b).expect("digest b");
        assert_eq!(
            digest_a, digest_b,
            "canonical_body_digest must be format-invariant"
        );

        // contrast: the pre-fix raw-byte hash IS format-sensitive -- proves
        // this pair is a real positive control, not a vacuous equality.
        assert_ne!(
            hex_sha256(a),
            hex_sha256(b),
            "sanity: raw hex_sha256 over wire bytes must differ for this pair \
             (otherwise the pair doesn't exercise the bug this test guards)"
        );
    }

    /// Digest equality with the reference implementation: the expected digest
    /// is the Agent Action Capsule reference JSON-DIGEST
    /// (`agent_action_capsule.canonical.json_digest`) over the identical JSON
    /// value, its floats written as decimal strings the way
    /// `stringify_floats` writes them (`"temperature": "0.7"`,
    /// `"top_p": "1.0"`).
    ///
    /// `top_p: 1.0` exercises the whole-number-float edge case
    /// (`python_repr_f64` must emit "1.0", not Rust's default "1") that a
    /// naive float-to-string port would get wrong.
    #[test]
    fn canonical_body_digest_matches_the_reference_json_digest() {
        let body = br#"{"model": "hermes-2-pro-mistral-7b", "messages": [{"role": "user", "content": "hello"}], "temperature": 0.7, "top_p": 1.0, "max_tokens": 512}"#;
        let expected = "a6329c5ebb66562f38a8136a8d8511b6aeed166e4c7d889b9133ac96fc49a9d5";
        assert_eq!(canonical_body_digest(body).expect("digest"), expected);
    }

    /// Digest equality with the reference implementation for a request that
    /// carries tool-call ids: an assistant turn's `tool_calls[].id` and the
    /// `tool` message's `tool_call_id` answering it. The expected digests are
    /// `agent_action_capsule.canonical.json_digest` over the same values
    /// (floats written as decimal strings), for the body as sent and for the
    /// same body with only the tool-call id changed: the id is committed, not
    /// normalized away.
    #[test]
    fn canonical_body_digest_commits_to_tool_call_ids_like_the_reference() {
        let body = br#"{"model": "hermes-2-pro-mistral-7b", "messages": [{"role": "user", "content": "What's the weather in Paris?"}, {"role": "assistant", "content": null, "tool_calls": [{"id": "call_7f3a9c", "type": "function", "function": {"name": "get_weather", "arguments": "{\"city\":\"Paris\"}"}}]}, {"role": "tool", "tool_call_id": "call_7f3a9c", "content": "{\"temp_c\":18.5}"}], "temperature": 0.2, "tools": [{"type": "function", "function": {"name": "get_weather", "parameters": {"type": "object", "properties": {"city": {"type": "string"}}, "required": ["city"]}}}]}"#;
        assert_eq!(
            canonical_body_digest(body).expect("digest"),
            "c3f3013671f173dbe338890ff2c725c0cf32ec94942fee5f552ec5987eb389bc"
        );
        let renamed = String::from_utf8(body.to_vec())
            .unwrap()
            .replace("call_7f3a9c", "call_000000");
        assert_eq!(
            canonical_body_digest(renamed.as_bytes()).expect("digest"),
            "951164bcd7fe49eef92566623bd2cce86bc123e4adc65f93f0c6ad778a1a3dd3"
        );
    }

    /// `parse_usage` lifts REAL token counts from the response body's `usage`
    /// object — the only honest source of usage the plugin has.
    #[test]
    fn parse_usage_reads_real_token_counts_from_the_response_body() {
        let body = br#"{"id":"x","usage":{"prompt_tokens":128,"completion_tokens":64,"total_tokens":192}}"#;
        let usage = parse_usage(body).expect("usage present");
        assert_eq!(usage.prompt_tokens, 128);
        assert_eq!(usage.completion_tokens, 64);
        assert_eq!(usage.total_tokens, 192);
    }

    /// A body with no `usage` yields `None` — never a fabricated zero-usage
    /// object. Absence of a fact is recorded as absence, not invented as zero.
    #[test]
    fn parse_usage_is_none_when_the_body_has_no_usage() {
        let body = br#"{"id":"x","choices":[]}"#;
        assert!(parse_usage(body).is_none());
    }

    /// When the body omits `total_tokens`, it is DERIVED from the two real
    /// counts (a genuine sum), not left blank or faked.
    #[test]
    fn parse_usage_derives_total_from_the_two_real_counts_when_absent() {
        let body = br#"{"usage":{"prompt_tokens":10,"completion_tokens":5}}"#;
        let usage = parse_usage(body).expect("usage present");
        assert_eq!(usage.total_tokens, 15);
    }

    #[test]
    fn python_repr_f64_keeps_the_decimal_point_python_repr_does() {
        assert_eq!(python_repr_f64(1.0), "1.0");
        assert_eq!(python_repr_f64(0.0), "0.0");
        assert_eq!(python_repr_f64(0.7), "0.7");
    }

    /// Python's `repr` switches to scientific form below 1e-4 and from 1e16,
    /// with a signed two-digit exponent. A token logprob like the host's
    /// `-9.071672138816211e-06` must digest as the host sealed it (the
    /// referee finds its own served record by that digest).
    #[test]
    fn python_repr_f64_spells_small_and_large_floats_as_python_does() {
        assert_eq!(
            python_repr_f64(-9.071672138816211e-06),
            "-9.071672138816211e-06"
        );
        assert_eq!(python_repr_f64(1e-5), "1e-05");
        assert_eq!(python_repr_f64(0.0001), "0.0001");
        assert_eq!(python_repr_f64(1.5e-10), "1.5e-10");
        assert_eq!(python_repr_f64(1e15), "1000000000000000.0");
        assert_eq!(python_repr_f64(1e16), "1e+16");
        assert_eq!(python_repr_f64(-2.5e100), "-2.5e+100");
    }

    /// The host seals `-2.7862319946289062` (ryu / Python repr); Rust's
    /// `Display` renders the same double as `...063`, which changed the
    /// response digest and left the S08 referee without its own record.
    #[test]
    fn python_repr_f64_takes_ryu_digits_on_shortest_round_trip_ties() {
        assert_eq!(python_repr_f64(-2.7862319946289062), "-2.7862319946289062");
        assert_eq!(python_repr_f64(1057279450645605.2), "1057279450645605.2");
        assert_eq!(python_repr_f64(-0.0), "-0.0");
        let body = br#"{"logprob":-2.7862319946289062}"#;
        let host = serde_json::json!({"logprob": "-2.7862319946289062"});
        assert_eq!(
            canonical_body_digest(body).expect("digest"),
            jcs::json_digest(&host).expect("digest")
        );
    }

    /// The mesh-llm host's `float_repr` (canonical_digest.rs), copied as the
    /// oracle: the plugin's spelling must equal it for every finite double.
    fn host_float_repr(f: f64) -> String {
        if f == 0.0 {
            return if f.is_sign_negative() { "-0.0" } else { "0.0" }.to_string();
        }
        let sign = if f.is_sign_negative() { "-" } else { "" };
        let shortest = ryu::Buffer::new().format(f.abs()).to_string();
        let (mantissa, exp) = match shortest.split_once('e') {
            Some((m, e)) => (m.to_string(), e.parse::<i32>().unwrap()),
            None => (shortest.clone(), 0),
        };
        let (ip, fp) = mantissa.split_once('.').unwrap_or((&mantissa, ""));
        let combined = format!("{ip}{fp}");
        let lz = combined.chars().take_while(|c| *c == '0').count();
        let digits = combined[lz..].trim_end_matches('0').to_string();
        let exponent = ip.len() as i32 - 1 + exp - lz as i32;
        if (-4..16).contains(&exponent) {
            let body = if exponent >= 0 {
                let n = exponent as usize + 1;
                if digits.len() > n {
                    format!("{}.{}", &digits[..n], &digits[n..])
                } else {
                    format!("{digits}{}.0", "0".repeat(n - digits.len()))
                }
            } else {
                format!("0.{}{digits}", "0".repeat((-exponent - 1) as usize))
            };
            format!("{sign}{body}")
        } else {
            let m = if digits.len() == 1 {
                digits
            } else {
                format!("{}.{}", &digits[..1], &digits[1..])
            };
            format!(
                "{sign}{m}e{}{:02}",
                if exponent < 0 { '-' } else { '+' },
                exponent.abs()
            )
        }
    }

    #[test]
    fn python_repr_f64_matches_the_host_float_repr_over_many_doubles() {
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut checked = 0u32;
        for i in 0..400_000u32 {
            // xorshift64*: deterministic, covers every exponent.
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            let bits = x.wrapping_mul(0x2545_F491_4F6C_DD1D);
            let f = match i % 3 {
                0 => f64::from_bits(bits),
                // Logprob-shaped values: the range where ties were seen.
                1 => -((bits >> 11) as f64 / (1u64 << 53) as f64) * 30.0,
                _ => ((bits >> 11) as f64) / 1e6,
            };
            if f.is_finite() {
                assert_eq!(
                    python_repr_f64(f),
                    host_float_repr(f),
                    "bits {:#x}",
                    f.to_bits()
                );
                assert_eq!(python_repr_f64(f).parse::<f64>().unwrap(), f);
                checked += 1;
            }
        }
        assert!(checked > 300_000);
    }

    /// [B3, extended by rung 3a] The runtime/binary-attestation rung: a real
    /// sealed exchange records the measured hash of the serving binary (the
    /// running test binary, via `current_exe`) in BOTH the
    /// `evidence_refs.binary_attestation` slot and the
    /// `compute_attestation.runtime` field, carrying an honesty label plus a
    /// node-key signature that verifies. This is the end-to-end proof the
    /// rung ships the hash + the label, not just the unit.
    ///
    /// The label itself is HOST-DEPENDENT and this test does not hardcode it:
    /// on macOS with a working kernel query the rung upgrades to
    /// `os_measured` (rung 3a — see `runtime_attest.rs`); elsewhere it is
    /// `self_measured`. What must hold regardless of platform: a real digest,
    /// a verifying signature, and an in-band trust-ceiling `context` naming
    /// whichever grade was actually produced.
    #[test]
    fn emit_for_exchange_records_binary_attestation_rung_honestly() {
        let dir = std::env::temp_dir().join(format!("cap-binary-rung-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = CapsuleState::open(&dir, "node-under-test").expect("open state");

        let request_body =
            br#"{"model":"m","messages":[{"role":"user","content":"hi"}],"temperature":0.7}"#;
        let response_body = br#"{"id":"x","choices":[{"message":{"role":"assistant","content":"hello"}}],"usage":{"prompt_tokens":3,"completion_tokens":2,"total_tokens":5}}"#;
        let exchange = ExchangeRecord {
            model: "m",
            client_nonce: Some("nonce-1"),
            request_bytes: request_body,
            response_bytes: response_body,
            latency_ms: 12.0,
            exchange_id: Some("e-1"),
            requesting_party: Some("party-1"),
            host_provenance: None,
        };
        let emitted = state.emit_for_exchange(&exchange).expect("seal exchange");

        // The test runner IS a resolvable, readable binary, so the rung must have
        // measured it (this is not the graceful-degradation branch).
        let mesh_poc =
            &emitted.capsule["model_attestation"]["compute_attestation"]["x-mesh-poc-v1"];
        let att = &mesh_poc["evidence_refs"]["binary_attestation"];

        // THE honesty label ships, in the evidence slot — self_measured or
        // os_measured, whichever this host's kernel query actually produced.
        let measurement_class = att["measurement_class"]
            .as_str()
            .expect("measurement_class present")
            .to_string();
        assert!(
            measurement_class == "self_measured" || measurement_class == "os_measured",
            "the rung must label itself one of the two grades it can honestly produce, got: {measurement_class}"
        );
        assert_eq!(att["type"], "binary_attestation");

        // It records a REAL 64-hex SHA-256 of the measured binary (not a
        // fabricated zero-hash), and the runtime field carries that same hash.
        let digest = att["digest"].as_str().expect("digest present");
        assert_eq!(digest.len(), 64, "records a real sha256 hex digest");
        assert!(
            digest.chars().all(|c| c.is_ascii_hexdigit()),
            "digest is hex"
        );
        assert_ne!(digest, "0".repeat(64), "not the placeholder zero-hash");

        // CHANGED (runtime/model extension draft): runtime moved from a flat
        // "<digest>:<class>:<name>" string to a {name, runtime_digest,
        // measurement_class} object -- same facts, structured fields.
        let runtime = &emitted.capsule["model_attestation"]["compute_attestation"]["runtime"];
        assert_eq!(
            runtime["runtime_digest"]
                .as_str()
                .expect("runtime_digest present"),
            digest,
            "runtime field carries the real measured binary hash, not the 0*64 placeholder"
        );
        assert_eq!(
            runtime["measurement_class"]
                .as_str()
                .expect("measurement_class present"),
            measurement_class,
            "runtime field carries whichever grade was actually produced"
        );

        // The trust ceiling is stated IN the sealed record (not only in docs),
        // whichever grade actually shipped.
        let context = att["context"].as_str().expect("context present");
        if measurement_class == "os_measured" {
            assert!(context.contains("os_measured"));
            assert!(context.contains("SIP"));
        } else {
            assert!(context.contains("self-measured"));
            assert!(context.contains("untampered before hashing"));
        }

        // The node-key signature over the hex digest verifies under the same key
        // the capsule is signed with (code-signing gesture, end to end).
        // Re-measure this binary with the SAME node key and confirm the sealed
        // attestation's signature verifies via the crate's own verify helper.
        let remeasured = crate::producer::runtime_attest::measure_self(
            &state.keys,
            "2026-08-30T00:00:00Z".to_string(),
        )
        .expect("test binary is measurable");
        assert_eq!(
            remeasured.binary_sha256, digest,
            "self-measurement is deterministic for the same binary"
        );
        assert_eq!(
            remeasured.signature,
            att["signature"].as_str().unwrap(),
            "the sealed signature is exactly the node key's signature over the binary hash"
        );
        assert!(
            remeasured.verify_signature(&state.keys.verifying_key()),
            "node key must verify the binary-hash signature it produced"
        );
        assert_eq!(
            att["signature"].as_str().unwrap().len(),
            128,
            "ed25519 hex sig"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Every string value in a sealed record, at any depth.
    fn sealed_strings(value: &Value, out: &mut Vec<String>) {
        match value {
            Value::String(s) => out.push(s.clone()),
            Value::Array(items) => items.iter().for_each(|v| sealed_strings(v, out)),
            Value::Object(map) => map.values().for_each(|v| sealed_strings(v, out)),
            _ => {}
        }
    }

    /// Fails if any sealed string names `hostname` or looks like an absolute
    /// path (POSIX root, Windows drive, this binary's directory or `$HOME`).
    fn assert_no_host_identifying_strings(capsule: &Value, hostname: &str) {
        let exe = std::env::current_exe().expect("test binary path");
        let exe_dir = exe
            .parent()
            .expect("exe has a parent")
            .display()
            .to_string();
        let home = std::env::var("HOME").ok().filter(|h| h.len() > 1);
        let mut strings = Vec::new();
        sealed_strings(capsule, &mut strings);
        for s in &strings {
            assert!(
                !s.contains(hostname),
                "sealed record carries the hostname: {s}"
            );
            assert!(
                !s.starts_with('/'),
                "sealed record carries an absolute path: {s}"
            );
            let bytes = s.as_bytes();
            assert!(
                !(bytes.len() > 2 && bytes[0].is_ascii_alphabetic() && &bytes[1..3] == b":\\"),
                "sealed record carries a drive path: {s}"
            );
            assert!(
                !s.contains(&exe_dir),
                "sealed record carries the binary's directory: {s}"
            );
            if let Some(home) = &home {
                assert!(
                    !s.contains(home.as_str()),
                    "sealed record carries $HOME: {s}"
                );
            }
        }
    }

    /// AAC-05 §5.2 on the OBSERVE path: with no host digest of the real
    /// response body, the effect is `dispatched` and carries no
    /// `response_digest` (never `confirmed` over the terminal-facts digest),
    /// no request digest when none was forwarded (never the sentinel), and
    /// the record is `fyi` -- the plugin decided nothing.
    #[test]
    fn observe_path_without_host_digests_is_dispatched_fyi_with_no_placeholders() {
        let dir = std::env::temp_dir().join(format!("cap-obs-nodig-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = CapsuleState::open(&dir, "node-under-test").expect("open state");
        let emitted = state
            .emit_for_observed_host_exchange(&observed_with(DispatchPath::RawProxy, None))
            .expect("seal observed");
        let c = &emitted.capsule;
        assert_eq!(c["action_type"], "fyi");
        assert_eq!(c["effect"]["status"], "dispatched");
        assert_eq!(c["effect"]["type"], "inference_completion");
        assert_eq!(c["effect"]["effect_attestation"], "host_served_observed");
        assert!(c["effect"].get("response_digest").is_none());
        assert!(c["effect"].get("request_digest").is_none());
        assert_eq!(c["assurance"]["effect_mode"], "dispatched_unconfirmed");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// With the host's real request/response body digests, the observe path
    /// seals `confirmed` over exactly those digests -- still `fyi`.
    #[test]
    fn observe_path_with_host_digests_is_confirmed_over_the_real_bodies() {
        let dir = std::env::temp_dir().join(format!("cap-obs-dig-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = CapsuleState::open(&dir, "node-under-test").expect("open state");
        let req = "1".repeat(64);
        let resp = "2".repeat(64);
        let mut observed = observed_with(DispatchPath::RawProxy, None);
        observed.request_digest = Some(&req);
        observed.response_digest = Some(&resp);
        let c = state
            .emit_for_observed_host_exchange(&observed)
            .expect("seal")
            .capsule;
        assert_eq!(c["action_type"], "fyi");
        assert_eq!(c["effect"]["status"], "confirmed");
        assert_eq!(c["effect"]["request_digest"], req);
        assert_eq!(c["effect"]["response_digest"], resp);
        assert_eq!(c["assurance"]["effect_mode"], "confirmed");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The admitted path is where the plugin decided: `decide`, `confirmed`
    /// over the digests of the bodies it held; the nonce fallback names this
    /// plugin.
    #[test]
    fn admitted_path_is_decide_and_confirmed_with_plugin_generated_fallback() {
        let dir = std::env::temp_dir().join(format!("cap-adm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = CapsuleState::open(&dir, "node-under-test").expect("open state");
        let mut exchange = sample_exchange("party-1");
        exchange.client_nonce = None;
        let c = state.emit_for_exchange(&exchange).expect("seal").capsule;
        assert_eq!(c["action_type"], "decide");
        assert_eq!(c["effect"]["status"], "confirmed");
        assert_eq!(
            c["effect"]["response_digest"],
            canonical_body_digest(exchange.response_bytes).unwrap()
        );
        let poc = &c["model_attestation"]["compute_attestation"]["x-mesh-poc-v1"];
        assert_eq!(poc["client_nonce"], "plugin_generated");
        assert_eq!(poc["client_nonce_source"], "plugin_generated_fallback");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// EM review #1: host digests in a recoverable spelling (uppercase hex,
    /// a `sha256:` prefix) are normalised, not refused -- a refusal drops
    /// the record.
    #[test]
    fn observe_path_normalises_host_digests_instead_of_refusing() {
        let dir = std::env::temp_dir().join(format!("cap-norm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = CapsuleState::open(&dir, "node-under-test").expect("open state");
        let req = format!("sha256:{}", "1".repeat(64));
        let resp = "A".repeat(64);
        let mut observed = observed_with(DispatchPath::RawProxy, None);
        observed.request_digest = Some(&req);
        observed.response_digest = Some(&resp);
        let c = state
            .emit_for_observed_host_exchange(&observed)
            .expect("seal")
            .capsule;
        assert_eq!(c["effect"]["status"], "confirmed");
        assert_eq!(c["effect"]["request_digest"], "1".repeat(64));
        assert_eq!(c["effect"]["response_digest"], "a".repeat(64));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An unusable host digest is treated as absent: the record still seals,
    /// `dispatched` with no response digest.
    #[test]
    fn observe_path_treats_an_unusable_host_digest_as_absent() {
        let dir = std::env::temp_dir().join(format!("cap-bad-dig-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = CapsuleState::open(&dir, "node-under-test").expect("open state");
        let mut observed = observed_with(DispatchPath::RawProxy, None);
        observed.request_digest = Some("md5:abc");
        observed.response_digest = Some("not-a-digest");
        let c = state
            .emit_for_observed_host_exchange(&observed)
            .expect("seal")
            .capsule;
        assert_eq!(c["effect"]["status"], "dispatched");
        assert!(c["effect"].get("request_digest").is_none());
        assert!(c["effect"].get("response_digest").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// EM review #1: a seal that fails must not consume a `seq` (the next
    /// good record would chain `prev_seq` to a record never written, which
    /// reads as withholding) and must be counted, never dropped silently.
    #[test]
    fn a_refused_seal_consumes_no_seq_and_is_counted() {
        let dir = std::env::temp_dir().join(format!("cap-noseq-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = CapsuleState::open(&dir, "node-under-test").expect("open state");
        // Make the ledger write fail: the record store refuses every record.
        let refuse = crate::chain_store::tests::refuse_records(&dir.join("ledger"));
        let observed = observed_with(DispatchPath::RawProxy, None);
        assert!(state.emit_for_observed_host_exchange(&observed).is_err());
        assert_eq!(state.observed_not_sealed(), 1);

        drop(refuse);
        let c = state
            .emit_for_observed_host_exchange(&observed)
            .expect("seal")
            .capsule;
        assert_eq!(seq_of(&c), (1, None), "the refused attempt consumed no seq");
        assert_eq!(state.observed_not_sealed(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    const OPERATOR_HOSTNAME: &str = "operators-machine.local";

    /// The sealed body is pushed to every counterparty at completion, so
    /// with no operator opt-in it must carry neither the host-reported
    /// hostname nor any absolute path -- on both seal paths. The binary
    /// attestation still names the measured file, by basename.
    #[test]
    fn sealed_records_carry_no_hostname_and_no_absolute_path() {
        let dir = std::env::temp_dir().join(format!("cap-nohost-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = CapsuleState::open(&dir, "node-under-test").expect("open state");
        let host = HostProvenance {
            hostname: Some(OPERATOR_HOSTNAME.to_string()),
            ..Default::default()
        };

        let mut exchange = sample_exchange("party-1");
        exchange.host_provenance = Some(host.clone());
        let admitted = state.emit_for_exchange(&exchange).expect("seal admitted");

        let mut observed = observed_with(DispatchPath::TypedFrontend, Some("node-under-test"));
        observed.host_provenance = host;
        let observed = state
            .emit_for_observed_host_exchange(&observed)
            .expect("seal observed");

        for capsule in [&admitted.capsule, &observed.capsule] {
            let poc = &capsule["model_attestation"]["compute_attestation"]["x-mesh-poc-v1"];
            assert!(poc["serving_provenance"].get("hostname").is_none());
            assert_no_host_identifying_strings(capsule, OPERATOR_HOSTNAME);
            let att = &poc["evidence_refs"]["binary_attestation"];
            let exe = std::env::current_exe().unwrap();
            assert_eq!(
                att["binary_path"].as_str().expect("binary measured"),
                exe.file_name().unwrap().to_string_lossy(),
                "the measured binary is named by basename only"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hostname_is_sealed_only_on_explicit_opt_in() {
        for raw in [
            None,
            Some(""),
            Some("0"),
            Some("off"),
            Some("yes"),
            Some("TRUE"),
        ] {
            assert!(!hostname_opt_in_for(raw), "{raw:?} must not opt in");
        }
        for raw in ["1", "true", "on"] {
            assert!(hostname_opt_in_for(Some(raw)), "{raw} opts in");
        }
        let host = HostProvenance {
            hostname: Some(OPERATOR_HOSTNAME.to_string()),
            ..Default::default()
        };
        assert_eq!(sealed_hostname(&host, false), None);
        assert_eq!(
            sealed_hostname(&host, true).as_deref(),
            Some(OPERATOR_HOSTNAME)
        );
    }

    fn seq_of(capsule: &Value) -> (u64, Option<u64>) {
        let sp = &capsule["model_attestation"]["compute_attestation"]["x-mesh-poc-v1"]
            ["serving_provenance"];
        (
            sp["seq"].as_u64().expect("seq is a u64"),
            sp["prev_seq"].as_u64(),
        )
    }

    pub(crate) fn sample_exchange<'a>(requesting_party: &'a str) -> ExchangeRecord<'a> {
        ExchangeRecord {
            model: "m",
            client_nonce: Some("nonce-1"),
            request_bytes: br#"{"model":"m","messages":[{"role":"user","content":"hi"}]}"#,
            response_bytes:
                br#"{"id":"x","choices":[{"message":{"role":"assistant","content":"hello"}}]}"#,
            latency_ms: 5.0,
            exchange_id: Some("e-1"),
            requesting_party: Some(requesting_party),
            host_provenance: None,
        }
    }

    /// Sequence per counterparty: two exchanges served for the SAME
    /// requesting party get a monotone `seq`/`prev_seq` for that pair
    /// (1 -> None, 2 -> Some(1)); a THIRD exchange for a DIFFERENT
    /// requesting party is an independent counter starting back at 1 -- the
    /// pair, not the node, is what's sequenced.
    #[test]
    fn emit_for_exchange_seals_monotone_seq_per_counterparty_pair() {
        let dir = std::env::temp_dir().join(format!("cap-seq-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = CapsuleState::open(&dir, "node-under-test").expect("open state");

        let first = state
            .emit_for_exchange(&sample_exchange("party-1"))
            .expect("seal 1");
        assert_eq!(seq_of(&first.capsule), (1, None));

        let second = state
            .emit_for_exchange(&sample_exchange("party-1"))
            .expect("seal 2");
        assert_eq!(seq_of(&second.capsule), (2, Some(1)));

        // A different counterparty is a DIFFERENT pair -- its own counter.
        let other_party = state
            .emit_for_exchange(&sample_exchange("party-2"))
            .expect("seal other party");
        assert_eq!(seq_of(&other_party.capsule), (1, None));

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A host-served OBSERVED exchange the host names no requester for (one
    /// that reached the local API, or an older host) is keyed on the honest
    /// "unknown" counterparty bucket -- never invented -- and still
    /// sequences monotonically within that bucket.
    #[test]
    fn observed_host_exchange_seals_monotone_seq_under_the_unknown_counterparty_bucket() {
        let dir = std::env::temp_dir().join(format!("cap-seq-unk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = CapsuleState::open(&dir, "node-under-test").expect("open state");
        let observed = ObservedHostExchange {
            model: "m",
            exchange_id: Some("e"),
            request_digest: None,
            response_digest: None,
            tool_calls_digest: None,
            reasoning_digest: None,
            usage: None,
            host_provenance: HostProvenance::default(),
            dispatch_path: DispatchPath::RawProxy,
            nonce: None,
            peer_capsule_id: None,
            peer_capsule_id_provenance: None,
            twin_bracket_id: None,
            response_text_digest: None,
            failure: None,
        };
        let first = state
            .emit_for_observed_host_exchange(&observed)
            .expect("seal 1");
        assert_eq!(seq_of(&first.capsule), (1, None));
        let second = state
            .emit_for_observed_host_exchange(&observed)
            .expect("seal 2");
        assert_eq!(seq_of(&second.capsule), (2, Some(1)));
        assert_eq!(
            first.capsule["model_attestation"]["compute_attestation"]["x-mesh-poc-v1"]
                ["serving_provenance"]["requesting_party"],
            "unknown"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// evidencebook#69 finding 1: a host-served exchange a mesh peer asked
    /// for names that peer, the host's authenticated `requested_by_node_id`,
    /// as its requesting party, so the peer is the record's counterparty.
    /// Each requester is its own sequenced pair. A requester-side half never
    /// takes the field (this node asked, it was not asked), and a blank one
    /// stays the honest "unknown".
    #[test]
    fn observed_host_exchange_names_the_host_authenticated_requester() {
        let dir = tempfile::tempdir().unwrap();
        let state = CapsuleState::open(dir.path(), "node-under-test").expect("open state");
        let observed =
            |dispatch_path: DispatchPath, requested_by: Option<&str>| ObservedHostExchange {
                model: "m",
                exchange_id: Some("e"),
                request_digest: None,
                response_digest: None,
                tool_calls_digest: None,
                reasoning_digest: None,
                usage: None,
                host_provenance: HostProvenance {
                    requested_by_node_id: requested_by.map(str::to_string),
                    ..HostProvenance::default()
                },
                dispatch_path,
                nonce: None,
                peer_capsule_id: None,
                peer_capsule_id_provenance: None,
                twin_bracket_id: None,
                response_text_digest: None,
                failure: None,
            };
        let seal = |dispatch_path, requested_by| {
            let emitted = state
                .emit_for_observed_host_exchange(&observed(dispatch_path, requested_by))
                .expect("seal");
            let party = poc_block(&emitted.capsule)["serving_provenance"]["requesting_party"]
                .as_str()
                .unwrap()
                .to_string();
            (party, seq_of(&emitted.capsule))
        };

        assert_eq!(
            seal(DispatchPath::RawProxy, Some("peer-a")),
            ("peer-a".to_string(), (1, None))
        );
        assert_eq!(
            seal(DispatchPath::RawProxy, Some(" peer-a ")),
            ("peer-a".to_string(), (2, Some(1)))
        );
        assert_eq!(
            seal(DispatchPath::RawProxy, Some("peer-b")),
            ("peer-b".to_string(), (1, None))
        );
        assert_eq!(seal(DispatchPath::RemoteMesh, Some("peer-a")).0, "unknown");
        assert_eq!(seal(DispatchPath::RawProxy, Some(" ")).0, "unknown");
        assert_eq!(seal(DispatchPath::RawProxy, None).0, "unknown");
    }

    /// RESTART SAFETY: the sequence counter is persisted beside the ledger
    /// (`sequence_counters.json`), not held only in memory -- reopening
    /// `CapsuleState` against the SAME `data_dir` (simulating a process
    /// restart) resumes the pair's counter at 3, never repeating 1.
    #[test]
    fn sequence_counter_survives_a_simulated_restart() {
        let dir = std::env::temp_dir().join(format!("cap-seq-restart-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        {
            let state = CapsuleState::open(&dir, "node-under-test").expect("open state");
            state
                .emit_for_exchange(&sample_exchange("party-1"))
                .expect("seal 1");
            state
                .emit_for_exchange(&sample_exchange("party-1"))
                .expect("seal 2");
        }
        // Fresh CapsuleState over the same data_dir -- the restart.
        let restarted = CapsuleState::open(&dir, "node-under-test").expect("reopen state");
        let third = restarted
            .emit_for_exchange(&sample_exchange("party-1"))
            .expect("seal 3");
        assert_eq!(seq_of(&third.capsule), (3, Some(2)));

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// #613: the audited node's receiving door. The requesting node `R` audits
    /// an exchange `A` served and delivers the audit; `A` holds it only when
    /// every check holds, seals `receipt_audit_received` once, and a refused
    /// delivery never blocks a later valid one of the same attempt.
    #[test]
    fn a_delivered_receipt_audit_is_held_and_sealed_only_when_it_checks() {
        let (rdir, adir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let odir = tempfile::tempdir().unwrap();
        let other_state = CapsuleState::open(odir.path(), "other-peer").expect("open third node");
        let r = CapsuleState::open(rdir.path(), "req-peer").expect("open requester");
        let a = CapsuleState::open(adir.path(), "aud-peer").expect("open audited");
        let key_hex = |s: &CapsuleState| hex::encode(s.signing_key().verifying_key().to_bytes());
        let registry = serde_json::json!({
            "req-peer": key_hex(&r), "aud-peer": key_hex(&a), "other-peer": key_hex(&other_state)
        })
        .to_string();
        // The exchange: R's record of it, and A's own served record of it.
        let exchange = |state: &CapsuleState, served_by: &str| {
            let mut observed = observed_with(DispatchPath::RemoteMesh, Some(served_by));
            observed.exchange_id = Some("shared-exchange");
            state.emit_for_observed_host_exchange(&observed).unwrap()
        };
        let theirs = exchange(&r, "aud-peer");
        let served_here = |state: &CapsuleState, id: &str, by: &str| {
            // The audited node served it locally, over the mesh from `by`.
            let mut observed = observed_with(DispatchPath::RawProxy, Some("aud-peer"));
            observed.exchange_id = Some(id);
            observed.host_provenance.requested_by_node_id = Some(by.to_string());
            state.emit_for_observed_host_exchange(&observed).unwrap()
        };
        served_here(&a, "shared-exchange", "req-peer");
        let audit = |status: &str, target: &str, attempt: Option<&str>, of: &str| {
            let mut member = serde_json::json!({"status": status, "target_peer_id": target});
            if let Some(attempt) = attempt {
                member["attempt_id"] = attempt.into();
            }
            r.emit_receipt_audit(member, of, None).unwrap()
        };
        let door = |body: &Value, sender: &str| {
            let node = crate::referee::hold::Node {
                ledger_dir: a.ledger_dir(),
                peer_keys: Some(&registry),
                own_key_id: &key_hex(&a),
            };
            crate::adjudication_records::hold_delivered_audit(
                &node,
                body,
                sender,
                "2026-01-14T07:00:00Z",
            )
            .unwrap()
        };
        let body = |audit: &EmittedCapsule, exchange: &EmittedCapsule| {
            serde_json::json!({
                "receipt_audit_delivery": 1,
                "audit_capsule": audit.capsule,
                "exchange_capsule": exchange.capsule,
            })
        };

        let good = audit("passed", "aud-peer", Some("a1"), &theirs.capsule_id);
        // Not an audit result: never held.
        for status in ["unverified", "not_drawn"] {
            let rec = audit(status, "aud-peer", Some("a1"), &theirs.capsule_id);
            assert_eq!(
                door(&body(&rec, &theirs), "req-peer"),
                Err("audit_not_a_result")
            );
        }
        // Names another node as its target.
        let elsewhere = audit("passed", "other-peer", Some("a2"), &theirs.capsule_id);
        assert_eq!(
            door(&body(&elsewhere, &theirs), "req-peer"),
            Err("not_about_this_node")
        );
        // A sender that did not sign it (the audited node's own announced id).
        assert_eq!(
            door(&body(&good, &theirs), "other-peer"),
            Err("audit_unverified")
        );
        // The audited node as sender: never counts its own audit.
        assert_eq!(
            door(&body(&good, &theirs), "aud-peer"),
            Err("audit_unverified")
        );
        // No attempt stated.
        let anonymous = audit("passed", "aud-peer", None, &theirs.capsule_id);
        assert_eq!(
            door(&body(&anonymous, &theirs), "req-peer"),
            Err("request_malformed")
        );
        // An exchange this node never served.
        let mut stranger = observed_with(DispatchPath::RemoteMesh, Some("aud-peer"));
        stranger.exchange_id = Some("never-served");
        let unserved = r.emit_for_observed_host_exchange(&stranger).unwrap();
        let unrelated = audit("passed", "aud-peer", Some("a3"), &unserved.capsule_id);
        assert_eq!(
            door(&body(&unrelated, &unserved), "req-peer"),
            Err("not_about_this_node")
        );
        // Nothing was held by any refusal, so the valid one still is.
        let held = door(&body(&good, &theirs), "req-peer").expect("held");
        assert_eq!(held["receipt_audit"]["status"], "passed");
        // A repeat delivery is answered from what is held, once.
        assert!(door(&body(&good, &theirs), "req-peer").is_ok());
        crate::record_push_bridge::seal_received_audit(&a, &held["receipt_audit"]).unwrap();
        crate::record_push_bridge::seal_received_audit(&a, &held["receipt_audit"]).unwrap();
        let sealed = crate::evidence_panes::read_capsule_records(a.ledger_dir())
            .iter()
            .filter(|record| crate::verdict_counts::audit_held(record).is_some())
            .count();
        assert_eq!(sealed, 1);
        // The seal itself, past the receiver's pre-check (two deliveries racing
        // through it), seals once: the ledger's index holds the audit's key.
        let again_received = crate::producer::capsule::ReceivedAudit {
            audit_capsule_id: held["receipt_audit"]["audit_capsule_id"].as_str().unwrap(),
            status: "passed",
            requesting_node_id: "req-peer",
            exchange_capsule_id: "x",
            attempt_id: "a1",
            held_exchange_capsule_id: "y",
            received_at: "2026-01-14T07:00:00Z",
        };
        assert!(a
            .emit_receipt_audit_received(&again_received)
            .unwrap()
            .is_none());
        // The exchange's own requester is the only sender it counts from: a
        // third node that learned the id and signed its own records is
        // refused, and so is an exchange whose requester this node never
        // learned.
        let third = {
            let mut observed = observed_with(DispatchPath::RemoteMesh, Some("aud-peer"));
            observed.exchange_id = Some("shared-exchange");
            let exchange = other_state
                .emit_for_observed_host_exchange(&observed)
                .unwrap();
            let mut member = serde_json::json!({"status": "failed", "target_peer_id": "aud-peer", "attempt_id": "t1"});
            member["attempt_id"] = "t1".into();
            (
                other_state
                    .emit_receipt_audit(member, &exchange.capsule_id, None)
                    .unwrap(),
                exchange,
            )
        };
        assert_eq!(
            door(&body(&third.0, &third.1), "other-peer"),
            Err("not_about_this_node")
        );
        // A served record that never learned its requester ("unknown") is
        // matched by no sender.
        served_here(&a, "unknown-requester", "unknown");
        let unk_theirs = {
            let mut observed = observed_with(DispatchPath::RemoteMesh, Some("aud-peer"));
            observed.exchange_id = Some("unknown-requester");
            r.emit_for_observed_host_exchange(&observed).unwrap()
        };
        let unk = audit("passed", "aud-peer", Some("u1"), &unk_theirs.capsule_id);
        assert_eq!(
            door(&body(&unk, &unk_theirs), "req-peer"),
            Err("not_about_this_node")
        );
        // A held audit is about an exchange, never one: no served count.
        let received = crate::evidence_panes::read_capsule_records(a.ledger_dir())
            .into_iter()
            .find(|record| crate::verdict_counts::audit_held(record).is_some())
            .unwrap();
        assert_ne!(crate::evidence_panes::label_role(&received), "served");
        assert!(crate::evidence_log::leaf_facts(&received).served.is_none());
        let rows = crate::record_push_receive::json_lines(
            a.ledger_dir(),
            crate::adjudication_records::RECEIVED_AUDITS_FILENAME,
        )
        .unwrap();
        assert_eq!(rows.len(), 1);
        // An id both records name wins over an earlier bare record that only
        // shares the digests.
        let digests2 = "cd".repeat(32);
        let leak = |d: &str| -> &'static str { Box::leak(d.to_string().into_boxed_str()) };
        let mut bare = observed_with(DispatchPath::RawProxy, Some("aud-peer"));
        bare.exchange_id = None;
        bare.request_digest = Some(leak(&digests2));
        bare.response_digest = Some(leak(&digests2));
        bare.host_provenance.requested_by_node_id = Some("req-peer".to_string());
        a.emit_for_observed_host_exchange(&bare).unwrap();
        bare.exchange_id = Some("ordered");
        let named = bare;
        let named_served = a.emit_for_observed_host_exchange(&named).unwrap();
        let mut theirs_o = observed_with(DispatchPath::RemoteMesh, Some("aud-peer"));
        theirs_o.exchange_id = Some("ordered");
        theirs_o.request_digest = Some(leak(&digests2));
        theirs_o.response_digest = Some(leak(&digests2));
        let theirs_o = r.emit_for_observed_host_exchange(&theirs_o).unwrap();
        let ord = audit("passed", "aud-peer", Some("o1"), &theirs_o.capsule_id);
        let held_o = door(&body(&ord, &theirs_o), "req-peer").expect("held");
        assert_eq!(
            held_o["receipt_audit"]["held_exchange_capsule_id"],
            named_served.capsule_id
        );
        // Matching by the request and response digests alone: refused when
        // this node's served record carries an id of its own (the requester's
        // record names none of them), paired when it carries none.
        let digests = "ab".repeat(32);
        let with_digests = |state: &CapsuleState, id: Option<&'static str>, by: Option<&str>| {
            let mut observed = observed_with(DispatchPath::RawProxy, Some("aud-peer"));
            observed.exchange_id = id;
            observed.request_digest = Some(Box::leak(digests.clone().into_boxed_str()));
            observed.response_digest = Some(Box::leak(digests.clone().into_boxed_str()));
            observed.host_provenance.requested_by_node_id = by.map(str::to_string);
            state.emit_for_observed_host_exchange(&observed).unwrap()
        };
        let r_half = {
            let mut observed = observed_with(DispatchPath::RemoteMesh, Some("aud-peer"));
            observed.exchange_id = None;
            observed.request_digest = Some(Box::leak(digests.clone().into_boxed_str()));
            observed.response_digest = Some(Box::leak(digests.clone().into_boxed_str()));
            r.emit_for_observed_host_exchange(&observed).unwrap()
        };
        with_digests(&a, Some("has-its-own-id"), Some("req-peer"));
        let d1 = audit("passed", "aud-peer", Some("d1"), &r_half.capsule_id);
        assert_eq!(
            door(&body(&d1, &r_half), "req-peer"),
            Err("not_about_this_node")
        );
        let served_bare = with_digests(&a, None, Some("req-peer"));
        let d2 = audit("passed", "aud-peer", Some("d2"), &r_half.capsule_id);
        let paired = door(&body(&d2, &r_half), "req-peer").expect("paired by digests");
        assert_eq!(
            paired["receipt_audit"]["held_exchange_capsule_id"],
            served_bare.capsule_id
        );
        // Two requests with the same prompt and answer share their digests but
        // not their nonce: the audit of the second pairs with the second
        // served record, never the first.
        let again = |state: &CapsuleState| {
            let mut observed = observed_with(DispatchPath::RemoteMesh, Some("aud-peer"));
            observed.exchange_id = Some("second-exchange");
            state.emit_for_observed_host_exchange(&observed).unwrap()
        };
        let theirs2 = again(&r);
        let served2 = served_here(&a, "second-exchange", "req-peer");
        let second = audit("passed", "aud-peer", Some("a9"), &theirs2.capsule_id);
        let held2 = door(&body(&second, &theirs2), "req-peer").expect("held");
        assert_eq!(
            held2["receipt_audit"]["held_exchange_capsule_id"],
            served2.capsule_id
        );
    }

    /// A receipt audit delivered by a peer that signs with ML-DSA: its audit
    /// and its record of the exchange, enveloped again under its ML-DSA key
    /// (each `capsule_id` unchanged), are held when the registry lists that
    /// key for the sender, and refused when it does not
    /// (Mesh-LLM/capsules-plugin#465).
    #[test]
    fn a_delivered_receipt_audit_signed_with_ml_dsa_is_held_under_the_senders_key() {
        let (rdir, adir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let r = CapsuleState::open(rdir.path(), "req-peer").expect("open requester");
        let a = CapsuleState::open(adir.path(), "aud-peer").expect("open audited");
        let key = capsule_evidence_lib::mldsa::MlDsaSigningKey::from_seed(
            agent_action_capsule::cosekey::ALG_MLDSA65,
            &[14; 32],
        )
        .unwrap();
        let key_hex = |s: &CapsuleState| hex::encode(s.signing_key().verifying_key().to_bytes());
        let mut observed = observed_with(DispatchPath::RemoteMesh, Some("aud-peer"));
        observed.exchange_id = Some("shared-exchange");
        let theirs = r.emit_for_observed_host_exchange(&observed).unwrap();
        let mut served = observed_with(DispatchPath::RawProxy, Some("aud-peer"));
        served.exchange_id = Some("shared-exchange");
        served.host_provenance.requested_by_node_id = Some("req-peer".to_string());
        a.emit_for_observed_host_exchange(&served).unwrap();
        let audit = r
            .emit_receipt_audit(
                serde_json::json!({"status": "passed", "target_peer_id": "aud-peer", "attempt_id": "a1"}),
                &theirs.capsule_id,
                None,
            )
            .unwrap();
        let under_ml_dsa = |capsule: &Value| {
            let mut capsule = capsule.clone();
            let fields = capsule.as_object_mut().unwrap();
            fields.remove("signature");
            fields.remove("key_id");
            capsule_evidence_lib::capsule::attach_producer_envelope(&mut capsule, &key).unwrap();
            capsule
        };
        let body = serde_json::json!({
            "receipt_audit_delivery": 1,
            "audit_capsule": under_ml_dsa(&audit.capsule),
            "exchange_capsule": under_ml_dsa(&theirs.capsule),
        });
        let door = |registry: &str| {
            let node = crate::referee::hold::Node {
                ledger_dir: a.ledger_dir(),
                peer_keys: Some(registry),
                own_key_id: &key_hex(&a),
            };
            crate::adjudication_records::hold_delivered_audit(
                &node,
                &body,
                "req-peer",
                "2026-01-14T07:00:00Z",
            )
            .unwrap()
        };
        let ml = hex::encode(key.public_key());
        // Its ML-DSA key listed for another peer, or not at all: refused.
        let elsewhere =
            serde_json::json!({"req-peer": key_hex(&r), "aud-peer": key_hex(&a), "other-peer": ml})
                .to_string();
        assert_eq!(door(&elsewhere), Err("audit_unverified"));
        let unlisted =
            serde_json::json!({"req-peer": key_hex(&r), "aud-peer": key_hex(&a)}).to_string();
        assert_eq!(door(&unlisted), Err("audit_unverified"));
        // Listed for the sender: held.
        let listed =
            serde_json::json!({"req-peer": [key_hex(&r), ml], "aud-peer": key_hex(&a)}).to_string();
        assert!(door(&listed).is_ok(), "{:?}", door(&listed));
    }

    /// The 2026-09-06 role ruling: `x-mesh-poc-v1.role`/`observation_point`
    /// live TOP-LEVEL, siblings of `serving_provenance` -- NOT nested inside
    /// it (that block has its own unrelated `role`-shaped fields in the
    /// Python reference emitter; colliding with them was the whole reason this
    /// ruling called out "deliberately top-level siblings").
    fn poc_block(capsule: &Value) -> &Value {
        &capsule["model_attestation"]["compute_attestation"]["x-mesh-poc-v1"]
    }

    /// capsules-plugin#521: a verdict sealed right after its exchange, and a
    /// late one right after its timeout record, name those records in the
    /// member only and pass the AAC verifier. Each is readable by that
    /// exchange's counterparty alone (#280).
    #[test]
    fn adjacent_receipt_audit_records_verify_and_go_to_the_exchange_counterparty() {
        let dir = tempfile::tempdir().unwrap();
        let state = CapsuleState::open(dir.path(), "node-under-test").expect("open state");
        let (peer, other) = ("ab".repeat(32), "cd".repeat(32));
        let exchange = |id: &str, served_by: &str| {
            let mut observed = observed_with(DispatchPath::RemoteMesh, Some(served_by));
            observed.exchange_id = Some(id);
            state.emit_for_observed_host_exchange(&observed).unwrap()
        };
        exchange("other", &other);
        let verdict = |status: &str, of: &str, prior: Option<&str>| {
            let mut member = serde_json::json!({"status": status, "target_peer_id": peer});
            if status == "failed" {
                member["receipt_peer_action"] = "blocked".into();
            }
            state.emit_receipt_audit(member, of, prior).unwrap()
        };

        let first = exchange("on-time", &peer);
        let on_time = verdict("passed", &first.capsule_id, None);
        let second = exchange("late", &peer);
        let timeout = verdict("unverified", &second.capsule_id, None);
        let late = verdict("failed", &second.capsule_id, Some(&timeout.capsule_id));
        // An action against a peer the exchange record does not name as
        // having served it: sent to neither.
        let elsewhere = exchange("elsewhere", &other);
        let mismatched = verdict("failed", &elsewhere.capsule_id, None);

        for (record, parent, of, prior) in [
            (&on_time, &first, &first, None),
            (&timeout, &second, &second, None),
            (&late, &timeout, &second, Some(&timeout.capsule_id)),
        ] {
            let capsule = &record.capsule;
            assert_eq!(capsule["chain"]["parent_capsule_id"], parent.capsule_id);
            assert!(capsule.get("references").is_none(), "{capsule}");
            let audit = &capsule["model_attestation"]["compute_attestation"]["x-mesh-poc-v1"]
                ["receipt_audit"];
            assert_eq!(audit["exchange_capsule_id"], of.capsule_id);
            assert_eq!(
                audit
                    .get("prior_verdict_capsule_id")
                    .and_then(Value::as_str),
                prior.map(String::as_str)
            );
            let mut bare = capsule.clone();
            let object = bare.as_object_mut().unwrap();
            object.remove("signature");
            object.remove("key_id");
            let verified = agent_action_capsule::verify::verify(&bare, None);
            assert!(verified.ok, "{:?}", verified.findings);
        }

        crate::evidence_log::with_index(state.ledger_dir(), "audit-test", |index| {
            for record in [&on_time, &timeout, &late] {
                let at = [index.leaf_index_of(&record.capsule_id).expect("indexed")];
                let readable = |who: &String, tier: &str| {
                    let who = std::slice::from_ref(who);
                    crate::evidence_answer::may_serve_all(index, &at, who, tier)
                };
                assert!(readable(&peer, "counterparties"));
                assert!(!readable(&other, "counterparties"));
            }
            let at = [index
                .leaf_index_of(&mismatched.capsule_id)
                .expect("indexed")];
            for who in [&peer, &other] {
                let who = std::slice::from_ref(who);
                assert!(!crate::evidence_answer::may_serve_all(
                    index,
                    &at,
                    who,
                    "counterparties"
                ));
            }
        })
        .unwrap();
        // The ledger-fetch channel decides the same way.
        let fetched = |who: &String| {
            let who = std::slice::from_ref(who);
            crate::ledger_fetch_bridge::may_serve(
                &state,
                &late.capsule_id,
                who,
                None,
                "counterparties",
            )
            .unwrap()
        };
        assert!(fetched(&peer));
        assert!(!fetched(&other));
    }

    pub(crate) fn observed_with(
        dispatch_path: DispatchPath,
        served_by_node_id: Option<&str>,
    ) -> ObservedHostExchange<'static> {
        ObservedHostExchange {
            model: "m",
            exchange_id: Some("e"),
            request_digest: None,
            response_digest: None,
            tool_calls_digest: None,
            reasoning_digest: None,
            usage: None,
            host_provenance: HostProvenance {
                served_by_node_id: served_by_node_id.map(str::to_string),
                architecture: Some("llama".to_string()),
                ..Default::default()
            },
            dispatch_path,
            nonce: None,
            peer_capsule_id: None,
            peer_capsule_id_provenance: None,
            twin_bracket_id: None,
            response_text_digest: None,
            failure: None,
        }
    }

    fn split_case(name: &str) -> Value {
        let cases: Value =
            serde_json::from_str(include_str!("../../../vectors/split-stage/hop-cases.json"))
                .unwrap();
        cases
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == name)
            .unwrap()
            .clone()
    }

    /// A released split for `name`, with every stage record sealed under its
    /// own key and handed to the collector.
    pub(super) fn released_split(name: &str) -> (crate::split_stage::SplitPlan, Vec<Value>) {
        use crate::producer::stage::{seal_stage_record, CoordinatorReceipt, StageBlock};
        use crate::split_stage::{plan_split, SplitCollector, StageEvent};
        let case = split_case(name);
        let receipt = CoordinatorReceipt::from_value(&case["receipt"]).unwrap();
        let collector = SplitCollector::<()>::default();
        collector
            .on_stage_zero(
                StageEvent {
                    block: StageBlock::from_value(&case["own"]).unwrap(),
                    exchange_id: Some("e".into()),
                    backend_exchange_id: None,
                    coordinator_term: Some(7),
                    topology: Some(
                        receipt
                            .topology
                            .iter()
                            .map(|t| t.assignment.clone().unwrap())
                            .collect(),
                    ),
                },
                0,
            )
            .unwrap();
        collector.hold(Some("e"), ());
        let records: Vec<Value> = case["carried"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| {
                let key = KeyPair::generate();
                seal_stage_record(
                    &StageBlock::from_value(&c["block"]).unwrap(),
                    None,
                    None,
                    &key.signing_key,
                )
                .unwrap()
            })
            .collect();
        for r in &records {
            let k = r["model_attestation"]["compute_attestation"]["x-mesh-stage-v1"]["stage_index"]
                .as_u64()
                .unwrap() as usize;
            let sender = receipt.topology[k]
                .assignment
                .as_ref()
                .unwrap()
                .node_id
                .clone();
            collector.on_stage_record(r, &sender, 1);
        }
        let ready = collector.take_due(2, 2_000).pop().unwrap();
        (plan_split(&ready, 2_000).unwrap(), records)
    }

    /// A stage-exchange record whose cited stage record is its own chain
    /// parent still seals: a citation of the parent keeps the type that does
    /// not repeat the chain link (`producer::capsule::citation`).
    #[test]
    fn a_stage_exchange_citing_its_chain_parent_still_seals() {
        use crate::producer::stage::seal_stage_record;
        let (plan, _) = released_split("relayed_all_agree");
        let block = plan.exchanges[0].0.clone();
        let parent = "c".repeat(64);
        let key = KeyPair::generate();
        let record =
            seal_stage_record(&block, Some(&parent), Some(&parent), &key.signing_key).unwrap();
        assert_eq!(record["references"][0]["type"], "capsule");
        let other = "d".repeat(64);
        let record =
            seal_stage_record(&block, Some(&other), Some(&parent), &key.signing_key).unwrap();
        assert_eq!(record["references"][0]["type"], "agent-action-capsule");
    }

    /// Adjudication records as releases up to v0.1.26 sealed them, with
    /// purposes AAC does not register, still pass Class 1, reopen, and still
    /// count as recorded.
    #[test]
    fn records_sealed_with_the_old_citation_purposes_stay_readable() {
        use crate::producer::capsule::{
            seal_local_record, RefusedDelivery, ADJUDICATION_ACK_REFUSED_BLOCK,
            ADJUDICATION_ISSUED_BLOCK,
        };
        let dir = std::env::temp_dir().join(format!("cap-old-purpose-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = CapsuleState::open(&dir, "node-under-test").expect("open state");
        let verdict = "5".repeat(64);
        let refused_key = format!("{verdict}/node-b");
        for (block, index_key) in [
            (ADJUDICATION_ISSUED_BLOCK, verdict.as_str()),
            (ADJUDICATION_ACK_REFUSED_BLOCK, refused_key.as_str()),
        ] {
            let sealed = state
                .emit_keyed_record(block, index_key, |head, key| {
                    let mut blocks = serde_json::Map::new();
                    blocks.insert(
                        block.into(),
                        serde_json::json!({"verdict_capsule_id": verdict, "refused_by": "node-b"}),
                    );
                    seal_local_record(
                        format!("mesh-poc/old/{block}"),
                        "n/a-old",
                        blocks,
                        Some(serde_json::json!([{
                            "type": "capsule",
                            "digest_alg": "SHA-256",
                            "digest": verdict,
                            "citation_purpose": "adjudication_verdict",
                        }])),
                        head.map(|parent| ChainLink {
                            parent_capsule_id: parent.to_string(),
                            relation: "follows".to_string(),
                        }),
                        key,
                    )
                })
                .expect("append")
                .expect("first of its key");
            let mut bare = sealed.capsule.clone();
            let object = bare.as_object_mut().unwrap();
            object.remove("signature");
            object.remove("key_id");
            let class1 = agent_action_capsule::verify::verify(&bare, None);
            assert!(class1.ok, "{:?}", class1.findings);
        }
        drop(state);

        let state = CapsuleState::open(&dir, "node-under-test").expect("reopen");
        let facts = VerdictFacts {
            verdict: "corroborated",
            verdict_capsule_id: &verdict,
            referee_node_id: "referee",
            halves: [&"3".repeat(64), &"4".repeat(64)],
            half_node_ids: ["node-a", "node-b"],
            twin_bracket_id: None,
            model_hash: None,
        };
        let again = state
            .emit_adjudication_issued(&facts, None, "2026-09-28T15:00:00Z")
            .expect("emit");
        assert!(again.is_none(), "the old record already holds this verdict");
        let again = state
            .emit_adjudication_ack_refused(&RefusedDelivery {
                verdict_capsule_id: &verdict,
                refused_by: "node-b",
                reason: "no",
                refusal_digest: &"6".repeat(64),
                refusal_key_id: None,
                refused_at: "2026-09-28T15:00:00Z",
            })
            .expect("emit");
        assert!(again.is_none(), "the old record already holds this refusal");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_split_main_record_chains_after_its_stage_exchange_records_and_names_them() {
        let dir = std::env::temp_dir().join(format!("cap-split-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = CapsuleState::open(&dir, "node-under-test").expect("open state");
        let (plan, records) = released_split("relayed_all_agree");
        let main = state
            .emit_for_observed_split_exchange(&observed_with(DispatchPath::RawProxy, None), &plan)
            .expect("seal split");
        let lines: Vec<Value> = crate::chain_store::read_chain_string(&dir.join("ledger"))
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(
            lines.len(),
            3,
            "two stage-exchange records, then the main record"
        );
        let (ex1, ex2, last) = (&lines[0], &lines[1], &lines[2]);
        assert_eq!(last["capsule_id"], Value::from(main.capsule_id.as_str()));
        assert_eq!(ex2["chain"]["parent_capsule_id"], ex1["capsule_id"]);
        assert_eq!(last["chain"]["parent_capsule_id"], ex2["capsule_id"]);
        assert_eq!(
            last["model_attestation"]["compute_attestation"]
                [crate::producer::stage::STAGE_EXCHANGE_RECORDS_BLOCK],
            serde_json::json!([ex1["capsule_id"], ex2["capsule_id"]])
        );
        assert!(last.get("references").is_none());
        // AAC Class 1 on the main record as sealed.
        let mut bare = last.clone();
        let object = bare.as_object_mut().unwrap();
        object.remove("signature");
        object.remove("key_id");
        let class1 = agent_action_capsule::verify::verify(&bare, None);
        assert!(class1.ok, "{:?}", class1.findings);
        for line in &lines {
            crate::producer::capsule::assert_citations_registered(line);
        }
        assert_eq!(ex1["references"][0]["digest"], records[0]["capsule_id"]);
        assert_eq!(
            ex1["references"][0]["citation_purpose"],
            Value::from("counterparty_half")
        );
        // The ledger reopens clean over the new record kinds.
        drop(state);
        let (_, report) = crate::producer::index::open_ledger(&dir.join("ledger")).expect("reopen");
        assert_eq!(report.valid_entries, 3);
        // And the requester's check over exactly what was sealed agrees.
        let verdict =
            crate::producer::stage_verify::verify_split_records(&main.capsule, &plan.carried)
                .unwrap();
        assert!(verdict.handoffs_agree, "{verdict:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A bundle of records that cite a counterparty record this node holds
    /// does not carry it, and passes graph closure: it declares
    /// `closure_depth` 0, so no citation is followed (#524).
    #[test]
    fn a_bundle_citing_a_held_counterparty_record_leaves_it_out() {
        let theirs_dir = tempfile::tempdir().unwrap();
        let mine_dir = tempfile::tempdir().unwrap();
        let theirs = CapsuleState::open(theirs_dir.path(), "their-node").unwrap();
        let mine = CapsuleState::open(mine_dir.path(), "my-node").unwrap();
        let foreign = theirs
            .emit_for_exchange(&sample_exchange("my-node"))
            .unwrap()
            .capsule;
        let foreign_id = foreign["capsule_id"].as_str().unwrap();

        // Held through the receiving door, as a pushed half is.
        let peer_keys = serde_json::json!({ "their-node": foreign["key_id"] }).to_string();
        let node = crate::record_push_receive::Receiver {
            ledger_dir: mine.ledger_dir(),
            signing_key: mine.signing_key(),
            peer_keys: Some(&peer_keys),
            announced: crate::peer_keys::NONE_ANNOUNCED,
            record_at_completion_off: false,
            rejected_log_limit: crate::record_push_receive::MAX_REJECTED_LOG_BYTES,
        };
        let reply = crate::record_push_receive::receive(
            &node,
            foreign.to_string().as_bytes(),
            Some("their-node"),
            "2026-10-01T00:00:00Z",
        )
        .unwrap();
        assert_eq!(reply["status"], "received", "{reply}");
        let held = std::fs::read_to_string(
            mine.ledger_dir()
                .join(crate::record_push_receive::RECEIVED_CAPSULES_FILENAME),
        )
        .unwrap();
        assert!(held.contains(foreign_id));

        // One record citing it as `counterparty_half`, and a verdict whose
        // `acted_on` entry already has the reference type AAC follows.
        let citing = mine
            .emit_citing_record(&ReceivedHalfProvenance {
                foreign_capsule_id: foreign_id,
                received_from: "their-node",
                via: "push",
                received_at: "2026-10-01T00:00:00Z",
                signature_ok: true,
                digest_match: None,
                foreign_agent_input_digest: None,
                foreign_agent_output_digest: None,
                sender_key_id: None,
                accepted_via: None,
                controller_binding: None,
                same_controller_as_receiver: None,
                own_half_capsule_id: None,
            })
            .unwrap()
            .expect("a new citing record");
        let verdict = mine
            .emit_adjudication_issued(
                &VerdictFacts {
                    verdict: "corroborated",
                    verdict_capsule_id: &"5".repeat(64),
                    referee_node_id: "my-node",
                    halves: [foreign_id, &"4".repeat(64)],
                    half_node_ids: ["their-node", "node-b"],
                    twin_bracket_id: None,
                    model_hash: None,
                },
                None,
                "2026-10-01T00:00:00Z",
            )
            .unwrap()
            .expect("a new verdict record");
        assert!(verdict.capsule["references"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["type"] == "agent-action-capsule" && r["digest"] == foreign_id));
        crate::deal_receipt::tests::cut(&mine);

        let key = crate::commitment::key_id(mine.signing_key());
        let ids = [citing.capsule_id.clone(), verdict.capsule_id.clone()];
        let bundle = crate::evidence_log::with_index(mine.ledger_dir(), &key, |index| {
            crate::deal_receipt::selected_bundle(
                index,
                &key,
                crate::deal_receipt::Selection {
                    root: &ids[1],
                    ids: &ids,
                    disclosures: Default::default(),
                    extensions: Default::default(),
                },
            )
        })
        .unwrap()
        .unwrap_or_else(|e| panic!("{e:?}"));
        let carried: Vec<&Value> = bundle["records"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| &r["capsule_id"])
            .collect();
        assert_eq!(
            carried,
            [&Value::from(ids[0].as_str()), &Value::from(ids[1].as_str())]
        );
        // Both still name the counterparty record, which is not among them.
        for record in bundle["records"].as_array().unwrap() {
            assert!(
                record["references"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|r| r["digest"] == foreign_id),
                "{record}"
            );
        }
        assert!(bundle["disclosures"]
            .as_object()
            .is_none_or(|d| d.is_empty()));
        assert_eq!(bundle["completeness"]["closure_depth"], 0);
        let checked = agent_action_capsule::bundle::verify_bundle_strict(
            &bundle,
            &agent_action_capsule::bundle::StrictOptions {
                require_signature: true,
                witness_directory: None,
                ..Default::default()
            },
        );
        for (name, claim) in &checked.claims {
            assert_ne!(
                claim.status.as_str(),
                "fail",
                "{name}: {:?}",
                claim.findings
            );
        }
    }

    /// The coordinator's push body for a split: the main record, covered by
    /// a real checkpoint, with the stage records it cites.
    fn real_split_bundle(dir: &Path) -> Value {
        use crate::producer::anchor::AnchorClient;
        let state = CapsuleState::open(dir, "rust-node").expect("open state");
        let (plan, _) = released_split("relayed_all_agree");
        let main = state
            .emit_for_observed_split_exchange(&observed_with(DispatchPath::RawProxy, None), &plan)
            .expect("seal split");
        let (mut checkpoints, _) = crate::chain_store::test_load(&dir.join("ledger"), "rust-node")
            .expect("load checkpoint state");
        let coverage = checkpoints
            .checkpoint_covering(
                &main.capsule_id,
                state.signing_key(),
                &AnchorClient::new("http://127.0.0.1:1"),
            )
            .expect("cover the main record");
        crate::record_push_bridge::split_bundle_body(&main.capsule, &coverage, &plan.carried)
    }

    #[test]
    fn a_split_bundle_carries_exactly_the_stage_records_its_receipt_names() {
        let dir = std::env::temp_dir().join(format!("cap-split-bundle-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let body = real_split_bundle(&dir);
        let carried = body[crate::record_push_bridge::SPLIT_STAGE_RECORDS]
            .as_array()
            .unwrap();
        let receipt = &body["capsule"]["model_attestation"]["compute_attestation"]
            ["x-mesh-coordinator-receipt-v1"];
        let named: Vec<&Value> = receipt["stages"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|s| s.get("bundle_ref"))
            .map(|r| &r["digest"])
            .collect();
        let carried_ids: Vec<&Value> = carried.iter().map(|r| &r["capsule_id"]).collect();
        assert_eq!(named, carried_ids);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_receiving_door_holds_a_split_bundle_as_sealed_now() {
        let dir = std::env::temp_dir().join(format!("cap-split-door-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let body = real_split_bundle(&dir);
        let held = tempfile::tempdir().unwrap();
        let key = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
        let peer_keys = serde_json::json!({ "rust-node": body["capsule"]["key_id"] }).to_string();
        let node = crate::record_push_receive::Receiver {
            ledger_dir: held.path(),
            signing_key: &key,
            peer_keys: Some(&peer_keys),
            announced: crate::peer_keys::NONE_ANNOUNCED,
            record_at_completion_off: false,
            rejected_log_limit: crate::record_push_receive::MAX_REJECTED_LOG_BYTES,
        };
        let reply = crate::record_push_receive::receive(
            &node,
            body.to_string().as_bytes(),
            Some("rust-node"),
            "2026-10-01T00:00:00Z",
        )
        .unwrap();
        assert_eq!(reply["status"], "received", "{reply}");
        let lines = |name: &str| {
            std::fs::read_to_string(held.path().join(name))
                .unwrap()
                .lines()
                .count()
        };
        assert_eq!(
            lines(crate::record_push_receive::RECEIVED_CAPSULES_FILENAME),
            1
        );
        assert_eq!(
            lines(crate::record_push_receive::RECEIVED_SPLIT_STAGE_FILENAME),
            body[crate::record_push_bridge::SPLIT_STAGE_RECORDS]
                .as_array()
                .unwrap()
                .len()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Writes `vectors/split-stage/rust-split-bundle.json`, which the
    /// Python reference's split test verifies. Run to regenerate:
    ///   cargo test writes_the_split_bundle_fixture -- --ignored
    #[test]
    #[ignore = "regenerates a committed fixture"]
    fn writes_the_split_bundle_fixture() {
        let dir = std::env::temp_dir().join(format!("split-bundle-fixture-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let body = real_split_bundle(&dir);
        let out = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../vectors/split-stage/rust-split-bundle.json");
        std::fs::write(&out, serde_json::to_string_pretty(&body).unwrap() + "\n").unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_split_is_refused_on_a_record_that_is_not_served_and_nothing_is_appended() {
        let dir = std::env::temp_dir().join(format!("cap-split-refuse-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = CapsuleState::open(&dir, "node-under-test").expect("open state");
        let (plan, _) = released_split("relayed_all_agree");
        let refused = state.emit_for_observed_split_exchange(
            &observed_with(DispatchPath::RemoteMesh, None),
            &plan,
        );
        assert!(refused.is_err());
        assert!(
            state.chain_head().is_none(),
            "no stage-exchange record without its main record"
        );
        assert_eq!(state.observed_not_sealed(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An earlier "off" policy version is sealed; the record sealed next by
    /// a pushable producer is governed by the "on" version sealed just
    /// before it, not by the stale "off" (the producers' prelude).
    fn state_with_an_earlier_off_version(tag: &str) -> (CapsuleState, std::path::PathBuf, String) {
        let dir = std::env::temp_dir().join(format!("cap-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = CapsuleState::open(&dir, "node-under-test").expect("open state");
        let off = crate::commitment::Policy::from_settings(|k| {
            (k == crate::share_policy::ENV_RECORD_AT_COMPLETION).then(|| "off".to_string())
        });
        let earlier = crate::policy_seal::seal_policy(&state, "2026-11-28T12:00:00Z", &off)
            .unwrap()
            .expect("sealed");
        (state, dir, earlier)
    }

    fn assert_governed_by_a_fresh_on_version(state: &CapsuleState, record: &str, earlier: &str) {
        match crate::policy_seal::governing(state, record) {
            crate::policy_seal::Governing::Version(v) => {
                assert!(
                    v.pushes_at_completion,
                    "the current policy, not the stale one"
                );
                assert_ne!(v.record_id, earlier);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_stage_record_is_governed_by_the_policy_sealed_just_before_it() {
        let (state, dir, earlier) = state_with_an_earlier_off_version("stage-policy");
        let case = split_case("relayed_all_agree");
        let block =
            crate::producer::stage::StageBlock::from_value(&case["carried"][0]["block"]).unwrap();
        let emitted = state.emit_stage_record(&block).expect("seal stage record");
        assert_governed_by_a_fresh_on_version(&state, &emitted.capsule_id, &earlier);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_half_sealed_without_the_checkpoint_cadence_is_governed_by_the_policy_sealed_just_before_it(
    ) {
        let (state, dir, earlier) = state_with_an_earlier_off_version("half-policy");
        let half = crate::checkpoint_cadence::seal_half(None, &state, 1, Some("nonce-1"), |c| {
            c.emit_for_exchange(&sample_exchange("node-a"))
        })
        .expect("seal half");
        assert_governed_by_a_fresh_on_version(&state, &half.capsule_id, &earlier);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_stage_record_is_sealed_through_the_single_writer_path() {
        let dir = std::env::temp_dir().join(format!("cap-stage-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = CapsuleState::open(&dir, "node-under-test").expect("open state");
        let case = split_case("relayed_all_agree");
        let block =
            crate::producer::stage::StageBlock::from_value(&case["carried"][0]["block"]).unwrap();
        let emitted = state.emit_stage_record(&block).expect("seal stage record");
        assert_eq!(
            state.chain_head().as_deref(),
            Some(emitted.capsule_id.as_str())
        );
        assert_eq!(
            emitted.capsule["model_attestation"]["compute_attestation"]["x-mesh-poc-v1"]["role"],
            Value::from("stage")
        );
        assert!(
            emitted.capsule.get("signature").is_some(),
            "enveloped like every pushed record"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// THE BUG THIS RULING CLOSES: a `RemoteMesh`-routed exchange (this node
    /// is the REQUESTER) must never be silently labeled `served` just
    /// because no `served_by_node_id` was reported (bare upstream, pre-#1668
    /// enrichment). `dispatch_path` alone is authoritative here.
    #[test]
    fn remote_mesh_with_no_enrichment_seals_role_requested_not_served() {
        let dir = std::env::temp_dir().join(format!("cap-role-rm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = CapsuleState::open(&dir, "node-under-test").expect("open state");
        let observed = observed_with(DispatchPath::RemoteMesh, None);
        let emitted = state
            .emit_for_observed_host_exchange(&observed)
            .expect("seal");
        let poc = poc_block(&emitted.capsule);
        assert_eq!(poc["role"], "requested");
        assert_eq!(poc["observation_point"], "client_egress");
        let sp = &poc["serving_provenance"];
        assert_eq!(sp["dispatch_path"], "remote_mesh");
        // No enrichment reported who served it -- honest "unknown", never a
        // fabricated claim that THIS node (the requester) served itself.
        assert_eq!(sp["served_by_node_id"], "unknown");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `TypedFrontend`/`RawProxy` both mean this node served the exchange.
    /// With no fork enrichment AND nothing learned yet, `served_by_node_id`
    /// seals the honest "unknown" -- NEVER `PLUGIN_ID`/`node_id` (the
    /// 2026-09-06 domain fix: a plugin-type label is not a mesh node id, so
    /// it must never be substituted as if it were one).
    #[test]
    fn typed_frontend_and_raw_proxy_seal_role_served() {
        for dispatch_path in [DispatchPath::TypedFrontend, DispatchPath::RawProxy] {
            let dir = std::env::temp_dir().join(format!(
                "cap-role-served-{:?}-{}",
                dispatch_path,
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            let state = CapsuleState::open(&dir, "node-under-test").expect("open state");
            let observed = observed_with(dispatch_path, None);
            let emitted = state
                .emit_for_observed_host_exchange(&observed)
                .expect("seal");
            let poc = poc_block(&emitted.capsule);
            assert_eq!(poc["role"], "served");
            assert!(poc["observation_point"].is_null());
            assert_eq!(poc["serving_provenance"]["served_by_node_id"], "unknown");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// An unrecognized `dispatch_path` (a host newer than this mirror) is
    /// labeled `role: "unknown"` -- NEVER silently defaulted to `"served"`.
    /// This is the actual bug the ruling closes: a missing/unrecognized
    /// signal must never become a claim, regardless of what
    /// `served_by_node_id` says.
    #[test]
    fn unknown_dispatch_path_seals_role_unknown_never_served() {
        let dir = std::env::temp_dir().join(format!("cap-role-unk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = CapsuleState::open(&dir, "node-under-test").expect("open state");
        // Even a served_by_node_id that would otherwise agree with "served"
        // must not upgrade an unrecognized dispatch_path out of "unknown".
        let observed = observed_with(DispatchPath::Unknown, Some("node-under-test"));
        let emitted = state
            .emit_for_observed_host_exchange(&observed)
            .expect("seal");
        let poc = poc_block(&emitted.capsule);
        assert_eq!(poc["role"], "unknown");
        assert!(poc["observation_point"].is_null());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// CONSISTENCY CHECK, agreeing case: a `RemoteMesh` event whose
    /// fork-enrichment `served_by_node_id` names a DIFFERENT node agrees
    /// with the dispatch_path-derived "requested" -- role stays "requested",
    /// not "conflict". Also: SKIP-PATH -- this node has never learned a
    /// self id (no prior locally-served event), so the check has nothing to
    /// compare against regardless; the dispatch-derived role is sealed
    /// unchanged either way.
    #[test]
    fn remote_mesh_with_agreeing_served_by_node_id_stays_requested() {
        let dir = std::env::temp_dir().join(format!("cap-role-rm-agree-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = CapsuleState::open(&dir, "node-under-test").expect("open state");
        let observed = observed_with(DispatchPath::RemoteMesh, Some("peer-node-3"));
        let emitted = state
            .emit_for_observed_host_exchange(&observed)
            .expect("seal");
        let poc = poc_block(&emitted.capsule);
        assert_eq!(poc["role"], "requested");
        assert_eq!(
            poc["serving_provenance"]["served_by_node_id"],
            "peer-node-3"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// SKIP-PATH, explicit: BEFORE any self id has been learned, a
    /// `RemoteMesh` event whose `served_by_node_id` happens to equal this
    /// node's OWN `node_id` (the old, buggy fallback value) must NOT be
    /// treated as a conflict -- `node_id` is a plugin-type label, not this
    /// node's mesh identity, and the check is skipped until a real self id
    /// is learned. This is the regression guard for the domain-confusion
    /// bug: comparing against `PLUGIN_ID`/`node_id` directly (as the old
    /// code did) would have wrongly sealed `role: "conflict"` here.
    #[test]
    fn remote_mesh_before_self_id_learned_never_conflicts_even_if_it_names_node_id() {
        let dir = std::env::temp_dir().join(format!("cap-role-rm-preskip-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = CapsuleState::open(&dir, "node-under-test").expect("open state");
        let observed = observed_with(DispatchPath::RemoteMesh, Some("node-under-test"));
        let emitted = state
            .emit_for_observed_host_exchange(&observed)
            .expect("seal");
        let poc = poc_block(&emitted.capsule);
        assert_eq!(
            poc["role"], "requested",
            "no self id learned yet -- the check must be skipped, never compared \
             against the plugin-type node_id label"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// LEARN: the FIRST locally-served (`TypedFrontend`/`RawProxy`) event
    /// that carries the fork's `served_by_node_id` enrichment teaches this
    /// node its own mesh identity -- THE regression guard for the domain
    /// bug: `served_by_node_id` here is a real mesh-node-id-shaped value
    /// (hash-like, never equal to `PLUGIN_ID`/`node_id`), and role must seal
    /// "served", never "conflict" (mutant: reintroducing a naive `self.node_id`
    /// comparison here would flip this red).
    #[test]
    fn typed_frontend_learns_self_node_id_from_first_observation_and_seals_served() {
        let dir = std::env::temp_dir().join(format!("cap-role-tf-learn-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = CapsuleState::open(&dir, "node-under-test").expect("open state");
        let real_mesh_node_id = "fa28d0dfe5f0b2c4a8f0fcb15838075e4e5f0b32d6dd5df029588e8992fad5ac";
        let observed = observed_with(DispatchPath::TypedFrontend, Some(real_mesh_node_id));
        let emitted = state
            .emit_for_observed_host_exchange(&observed)
            .expect("seal");
        let poc = poc_block(&emitted.capsule);
        assert_eq!(poc["role"], "served");
        assert_eq!(
            poc["serving_provenance"]["served_by_node_id"],
            real_mesh_node_id
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// ROTATE: a SECOND locally-served event naming a DIFFERENT
    /// `served_by_node_id` than the one already learned replaces the
    /// cached self id -- a rotation, never a "conflict" (per the standing
    /// ruling: locally-served events are the source of truth for this
    /// node's own identity and can never conflict with themselves).
    #[test]
    fn typed_frontend_with_new_served_by_node_id_rotates_learned_self_not_conflict() {
        let dir = std::env::temp_dir().join(format!("cap-role-tf-rotate-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = CapsuleState::open(&dir, "node-under-test").expect("open state");

        let first = state
            .emit_for_observed_host_exchange(&observed_with(
                DispatchPath::TypedFrontend,
                Some("node-id-a"),
            ))
            .expect("seal 1");
        assert_eq!(poc_block(&first.capsule)["role"], "served");

        let second = state
            .emit_for_observed_host_exchange(&observed_with(
                DispatchPath::TypedFrontend,
                Some("node-id-b"),
            ))
            .expect("seal 2");
        let poc = poc_block(&second.capsule);
        assert_eq!(poc["role"], "served", "a rotated self id is NOT a conflict");
        assert_eq!(poc["serving_provenance"]["served_by_node_id"], "node-id-b");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// CONSISTENCY CHECK, genuine conflict: ONLY reachable after a self id
    /// has been learned from a locally-served event. A subsequent
    /// `RemoteMesh` event (this node routed it out, "requested") whose
    /// fork-enrichment `served_by_node_id` names THIS node's own LEARNED id
    /// contradicts that -- seals `role: "conflict"`. Mutant guard: disabling
    /// the consistency check (always skip) would flip this red, since it
    /// would seal "requested" instead.
    #[test]
    fn remote_mesh_with_learned_self_node_id_seals_conflict() {
        let dir = std::env::temp_dir().join(format!("cap-role-rm-conflict-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = CapsuleState::open(&dir, "node-under-test").expect("open state");

        // First, learn this node's real mesh identity from a locally-served
        // event -- the same way `typed_frontend_learns_...` does.
        state
            .emit_for_observed_host_exchange(&observed_with(
                DispatchPath::TypedFrontend,
                Some("node-under-test-real-id"),
            ))
            .expect("seal learning event");

        // Now a RemoteMesh event claims served_by_node_id == the id we just
        // learned -- a real anomaly: we dispatched this exchange to a peer,
        // yet the enrichment says we ourselves served it.
        let observed = observed_with(DispatchPath::RemoteMesh, Some("node-under-test-real-id"));
        let emitted = state
            .emit_for_observed_host_exchange(&observed)
            .expect("seal");
        let poc = poc_block(&emitted.capsule);
        assert_eq!(poc["role"], "conflict");
        // Complementary vantage provenance is independent of the conflict --
        // this node still observed the exchange at its client-egress vantage.
        assert_eq!(poc["observation_point"], "client_egress");
        let sp = &poc["serving_provenance"];
        assert_eq!(sp["dispatch_path"], "remote_mesh");
        assert_eq!(sp["served_by_node_id"], "node-under-test-real-id");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The plugin's own directly-served `/v1` exchanges have no host
    /// envelope at all, so no `dispatch_path` signal exists on that path --
    /// but they are unambiguously "served" (this plugin admitted and served
    /// them itself), so `role` is sealed accordingly, never left `null`.
    #[test]
    fn plugin_served_exchange_seals_role_served_with_no_dispatch_path() {
        let dir = std::env::temp_dir().join(format!("cap-role-plugin-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = CapsuleState::open(&dir, "node-under-test").expect("open state");
        let emitted = state
            .emit_for_exchange(&sample_exchange("party-1"))
            .expect("seal");
        let poc = poc_block(&emitted.capsule);
        assert_eq!(poc["role"], "served");
        assert!(poc["observation_point"].is_null());
        assert!(poc["serving_provenance"]["dispatch_path"].is_null());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// MUTANT GUARD (kills the restored-fallback mutant): the plugin's own
    /// directly-served `/v1` path (`emit_for_exchange`, no host envelope at
    /// all) seals the honest "unknown" `served_by_node_id` when nothing has
    /// been learned yet -- NEVER `PLUGIN_ID`/`node_id`. Reintroducing
    /// `unwrap_or_else(|| self.node_id.clone())` here would flip this red.
    #[test]
    fn plugin_served_exchange_seals_unknown_served_by_node_id_before_learning() {
        let dir = std::env::temp_dir().join(format!("cap-role-plugin-unk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = CapsuleState::open(&dir, "node-under-test").expect("open state");
        let emitted = state
            .emit_for_exchange(&sample_exchange("party-1"))
            .expect("seal");
        let poc = poc_block(&emitted.capsule);
        assert_eq!(poc["serving_provenance"]["served_by_node_id"], "unknown");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Once a self id HAS been learned (from an earlier locally-served
    /// observed-host exchange on the SAME `CapsuleState`), the plugin's own
    /// directly-served path uses that real learned identity instead of
    /// "unknown" -- an honest fact this node genuinely knows, never a
    /// fabricated one.
    #[test]
    fn plugin_served_exchange_uses_learned_self_node_id_once_known() {
        let dir =
            std::env::temp_dir().join(format!("cap-role-plugin-learned-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = CapsuleState::open(&dir, "node-under-test").expect("open state");

        state
            .emit_for_observed_host_exchange(&observed_with(
                DispatchPath::TypedFrontend,
                Some("learned-real-id"),
            ))
            .expect("seal learning event");

        let emitted = state
            .emit_for_exchange(&sample_exchange("party-1"))
            .expect("seal");
        let poc = poc_block(&emitted.capsule);
        assert_eq!(
            poc["serving_provenance"]["served_by_node_id"],
            "learned-real-id"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// RESTART SAFETY: the learned self id is persisted beside the ledger
    /// (`learned_self_node_id.json`), not held only in memory -- reopening
    /// `CapsuleState` against the SAME `data_dir` (simulating a process
    /// restart) still has it learned, and a subsequent `RemoteMesh` event
    /// naming that same id still seals a genuine conflict.
    #[test]
    fn learned_self_node_id_survives_a_simulated_restart() {
        let dir = std::env::temp_dir().join(format!("cap-role-restart-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        {
            let state = CapsuleState::open(&dir, "node-under-test").expect("open state");
            state
                .emit_for_observed_host_exchange(&observed_with(
                    DispatchPath::TypedFrontend,
                    Some("persisted-real-id"),
                ))
                .expect("seal learning event");
        }
        // Fresh CapsuleState over the same data_dir -- the restart.
        let restarted = CapsuleState::open(&dir, "node-under-test").expect("reopen state");
        let emitted = restarted
            .emit_for_observed_host_exchange(&observed_with(
                DispatchPath::RemoteMesh,
                Some("persisted-real-id"),
            ))
            .expect("seal after restart");
        assert_eq!(poc_block(&emitted.capsule)["role"], "conflict");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Requester-side sealing on a proxied exchange: the host-forwarded
    /// terminal-event nonce becomes `client_nonce`/`client_nonce_source` on a
    /// `RemoteMesh` (requester-side) observed capsule -- THE JOIN KEY a
    /// proxied exchange's two halves share. Absent nonce keeps the
    /// pre-existing honest default, never a fabricated value.
    #[test]
    fn requester_side_capsule_carries_the_forwarded_nonce_as_join_key() {
        let dir = std::env::temp_dir().join(format!("cap-req-nonce-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = CapsuleState::open(&dir, "router-node").expect("open state");

        let mut observed = observed_with(DispatchPath::RemoteMesh, Some("peer-node"));
        observed.nonce = Some("shared-nonce-42");
        let emitted = state
            .emit_for_observed_host_exchange(&observed)
            .expect("seal");
        let poc = poc_block(&emitted.capsule);
        assert_eq!(poc["client_nonce"], "shared-nonce-42");
        assert_eq!(poc["client_nonce_source"], "host_forwarded_nonce");

        let no_nonce = observed_with(DispatchPath::RemoteMesh, Some("peer-node"));
        let emitted = state
            .emit_for_observed_host_exchange(&no_nonce)
            .expect("seal");
        let poc = poc_block(&emitted.capsule);
        assert_eq!(poc["client_nonce"], "host-served-no-nonce");
        assert_eq!(poc["client_nonce_source"], "host_served_observed");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The two-sided ledger's peer fetch: the requester-side
    /// capsule carries the PEER's self-asserted capsule id -- the lookup key
    /// a ledger fetch will dereference to populate the two-sided
    /// ledger's "theirs" column. Forwarded verbatim, labeled as self-attested
    /// (`peer_asserted`), never promoted to a verified claim.
    #[test]
    fn remote_mesh_seals_the_peer_asserted_capsule_id_as_the_fetch_join_key() {
        let dir = std::env::temp_dir().join(format!("cap-peer-capid-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = CapsuleState::open(&dir, "router-node").expect("open state");

        let mut observed = observed_with(DispatchPath::RemoteMesh, Some("peer-node"));
        observed.peer_capsule_id = Some("peer-cap-987");
        observed.peer_capsule_id_provenance = Some("peer_asserted");
        let emitted = state
            .emit_for_observed_host_exchange(&observed)
            .expect("seal");
        let sp = &poc_block(&emitted.capsule)["serving_provenance"];
        assert_eq!(sp["peer_capsule_id"], "peer-cap-987");
        assert_eq!(sp["peer_capsule_id_provenance"], "peer_asserted");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Negative half of the same check (R4): when the RemoteMesh event
    /// carries no peer-asserted capsule id (the router observed none),
    /// `peer_capsule_id` stays `null` -- never a fabricated value standing
    /// in for an absent fact.
    #[test]
    fn remote_mesh_without_a_peer_capsule_id_seals_it_null_never_fabricated() {
        let dir =
            std::env::temp_dir().join(format!("cap-peer-capid-absent-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = CapsuleState::open(&dir, "router-node").expect("open state");

        let observed = observed_with(DispatchPath::RemoteMesh, Some("peer-node"));
        let emitted = state
            .emit_for_observed_host_exchange(&observed)
            .expect("seal");
        let sp = &poc_block(&emitted.capsule)["serving_provenance"];
        assert!(sp["peer_capsule_id"].is_null());
        assert!(sp["peer_capsule_id_provenance"].is_null());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The plugin's own `/v1` handler path never receives a host envelope at
    /// all -- there is no peer half to name on it, so `emit_for_exchange`
    /// must always seal `peer_capsule_id: None`, never invent one. This is
    /// the sibling guarantee to `main.rs::seal_observed_host_exchange`'s
    /// `CapsuleIdProvenance::PeerAsserted` match (which stops a locally-
    /// served envelope's `SelfMinted` marker from being mislabeled as a
    /// peer's claim on the OBSERVE path) -- this test pins the SERVE path.
    #[test]
    fn plugin_served_exchange_never_seals_a_peer_capsule_id() {
        let dir =
            std::env::temp_dir().join(format!("cap-no-peer-on-served-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = CapsuleState::open(&dir, "solo-node").expect("open state");

        let emitted = state
            .emit_for_exchange(&ExchangeRecord {
                model: "m",
                client_nonce: None,
                request_bytes: br#"{"model":"m","messages":[]}"#,
                response_bytes: br#"{"id":"x","choices":[]}"#,
                latency_ms: 1.0,
                exchange_id: Some("e"),
                requesting_party: None,
                host_provenance: None,
            })
            .expect("seal");
        let sp = &poc_block(&emitted.capsule)["serving_provenance"];
        assert!(sp["peer_capsule_id"].is_null());
        assert!(sp["peer_capsule_id_provenance"].is_null());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// THE ACCEPTANCE TEST for requester-side sealing on a proxied exchange: a
    /// proxied exchange (peer serves it, router routes it) seals TWO
    /// independently offline-verifiable capsules -- `served` on the peer,
    /// `requested` on the router -- joined by the SHARED nonce, never by
    /// `exchange_id` (minted per-node, deliberately different on each side
    /// here to prove the join does not depend on it).
    #[test]
    fn proxied_exchange_seals_two_joinable_verified_capsules_by_nonce() {
        let peer_dir = std::env::temp_dir().join(format!("cap-join-peer-{}", std::process::id()));
        let router_dir =
            std::env::temp_dir().join(format!("cap-join-router-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&peer_dir);
        let _ = std::fs::remove_dir_all(&router_dir);

        let shared_nonce = "shared-nonce-join-key";

        // The PEER served the exchange directly through its own `/v1` handler
        // -- the pre-existing, unchanged "served" path.
        let peer_state = CapsuleState::open(&peer_dir, "peer-node").expect("open peer state");
        let peer_emitted = peer_state
            .emit_for_exchange(&ExchangeRecord {
                model: "m",
                client_nonce: Some(shared_nonce),
                request_bytes: br#"{"model":"m","messages":[{"role":"user","content":"hi"}]}"#,
                response_bytes:
                    br#"{"id":"x","choices":[{"message":{"role":"assistant","content":"hello"}}]}"#,
                latency_ms: 5.0,
                exchange_id: Some("peer-minted-exchange-id"),
                requesting_party: Some("router-node"),
                host_provenance: None,
            })
            .expect("peer seals its served half");
        let peer_poc = poc_block(&peer_emitted.capsule);
        assert_eq!(peer_poc["role"], "served");
        assert_eq!(peer_poc["client_nonce"], shared_nonce);

        // The ROUTER observed its own `RemoteMesh` terminal event for the
        // SAME exchange -- a DIFFERENT, per-node `exchange_id`, but the SAME
        // client-forwarded nonce -- and seals its own requester-role half.
        let router_state =
            CapsuleState::open(&router_dir, "router-node").expect("open router state");
        let router_observed = ObservedHostExchange {
            model: "m",
            exchange_id: Some("router-minted-exchange-id"),
            request_digest: None,
            response_digest: None,
            tool_calls_digest: None,
            reasoning_digest: None,
            usage: None,
            host_provenance: HostProvenance {
                served_by_node_id: Some("peer-node".to_string()),
                ..Default::default()
            },
            dispatch_path: DispatchPath::RemoteMesh,
            nonce: Some(shared_nonce),
            peer_capsule_id: None,
            peer_capsule_id_provenance: None,
            twin_bracket_id: None,
            response_text_digest: None,
            failure: None,
        };
        let router_emitted = router_state
            .emit_for_observed_host_exchange(&router_observed)
            .expect("router seals its requester half");
        let router_poc = poc_block(&router_emitted.capsule);
        assert_eq!(router_poc["role"], "requested");
        assert_eq!(router_poc["client_nonce"], shared_nonce);
        assert_eq!(
            router_poc["serving_provenance"]["served_by_node_id"],
            "peer-node"
        );

        // THE JOIN: both halves carry the identical nonce...
        assert_eq!(peer_poc["client_nonce"], router_poc["client_nonce"]);
        // ...while their exchange_ids deliberately differ (per-node minted) --
        // proving the join does not, and must not, depend on exchange_id.
        assert_ne!(
            peer_poc["serving_provenance"]["exchange_id"],
            router_poc["serving_provenance"]["exchange_id"]
        );

        // BOTH halves independently verify offline -- `verify().ok()`.
        let peer_vk = peer_state.keys.verifying_key();
        let (peer_ledger, _) = crate::producer::index::open_ledger(&peer_dir.join("ledger"))
            .expect("reopen peer ledger");
        let peer_entry = peer_ledger
            .lookup(&peer_emitted.capsule_id)
            .expect("lookup ok")
            .expect("peer capsule in ledger");
        let peer_report = crate::producer::verify::verify_offline(
            &peer_entry.capsule,
            &peer_entry.signed_statement,
            &peer_vk,
            None,
        );
        assert!(
            peer_report.ok(),
            "peer served-role capsule must verify offline: {:?}",
            peer_report.findings
        );

        let router_vk = router_state.keys.verifying_key();
        let (router_ledger, _) = crate::producer::index::open_ledger(&router_dir.join("ledger"))
            .expect("reopen router ledger");
        let router_entry = router_ledger
            .lookup(&router_emitted.capsule_id)
            .expect("lookup ok")
            .expect("router capsule in ledger");
        let router_report = crate::producer::verify::verify_offline(
            &router_entry.capsule,
            &router_entry.signed_statement,
            &router_vk,
            None,
        );
        assert!(
            router_report.ok(),
            "router requester-role capsule must verify offline: {:?}",
            router_report.findings
        );

        let _ = std::fs::remove_dir_all(&peer_dir);
        let _ = std::fs::remove_dir_all(&router_dir);
    }

    /// REGRESSION GUARD: a local-served (non-proxy) exchange still seals
    /// exactly ONE capsule -- the requester-side predicate must never also
    /// fire for a `TypedFrontend`/`RawProxy` dispatch path, and the plugin's
    /// own `/v1` handler (`emit_for_exchange`) is the only thing that seals
    /// it. This mirrors `is_sealable_requester_side`'s own mutual-exclusion
    /// unit test in `lifecycle_channel.rs`, at the level that matters here:
    /// the actual capsule count for one exchange.
    #[test]
    fn local_served_exchange_still_seals_exactly_one_capsule() {
        let dir = std::env::temp_dir().join(format!("cap-local-one-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = CapsuleState::open(&dir, "node-under-test").expect("open state");

        // The plugin's own handler seals the one capsule for a locally-served
        // exchange.
        state
            .emit_for_exchange(&sample_exchange("party-1"))
            .expect("seal the one served capsule");

        // The corresponding `TypedFrontend`/`RawProxy` terminal event observed
        // on the mesh channel must NOT also be sealable as the requester's
        // half (that predicate requires `RemoteMesh`) -- so a caller wiring
        // both checks together (as `main.rs` does) never double-seals.
        for dispatch_path in [DispatchPath::TypedFrontend, DispatchPath::RawProxy] {
            let wire = format!(
                r#"{{"dispatch_path":"{}","phase":"terminal","model":"m","status":200}}"#,
                crate::lifecycle_channel::dispatch_path_wire_value(&dispatch_path)
            );
            let envelope: crate::lifecycle_channel::OpenAiExchangeEnvelope =
                serde_json::from_str(&wire).expect("parse");
            assert!(
                !crate::lifecycle_channel::ObservedLifecycleEvents::is_sealable_requester_side(
                    &envelope
                ),
                "a locally-served dispatch path must never also seal a requester-role capsule"
            );
        }

        let (_ledger, report) =
            crate::producer::index::open_ledger(&dir.join("ledger")).expect("reopen ledger");
        // The exchange's subject root, then the one half: never two halves.
        assert_eq!(
            report.valid_entries, 2,
            "a local-served exchange must seal exactly one half, after its subject root"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod settlement_tests {
    use super::*;
    use crate::settlement_channel::{host_shaped_event, parse_and_check, Phase};

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("cap-settle-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    fn exchange(exchange_id: &str) -> ExchangeRecord<'_> {
        ExchangeRecord {
            model: "m",
            client_nonce: Some("n"),
            request_bytes: br#"{"model":"m","messages":[{"role":"user","content":"hi"}]}"#,
            response_bytes:
                br#"{"id":"x","choices":[{"message":{"role":"assistant","content":"y"}}]}"#,
            latency_ms: 1.0,
            exchange_id: Some(exchange_id),
            requesting_party: Some("party-1"),
            host_provenance: None,
        }
    }

    fn checked(body: &Value) -> crate::settlement_channel::PaymentLifecycleEvent {
        parse_and_check(&serde_json::to_vec(body).unwrap()).expect("host-shaped event checks")
    }

    /// A checked event seals one record onto the local head with every value
    /// copied verbatim (the amount included), under
    /// `compute_attestation["x-mesh-settlement-v1"]`.
    #[test]
    fn settlement_record_seals_verbatim_and_chains_onto_the_head() {
        let dir = temp_dir("happy");
        let state = CapsuleState::open(&dir, "node-under-test").unwrap();
        let local = state.emit_for_exchange(&exchange("ex-paid-1")).unwrap();

        let hash = "bb".repeat(32);
        let body = host_shaped_event(
            "ex-paid-1",
            Phase::OutputSettlementObserved,
            Some(1),
            Some(&hash),
            123457,
        );
        let event = checked(&body);
        let sealed = state
            .emit_settlement_record(&event.observation())
            .unwrap()
            .expect("first observation seals");

        assert_eq!(
            sealed.capsule["chain"]["parent_capsule_id"].as_str(),
            Some(local.capsule_id.as_str())
        );
        assert_eq!(sealed.capsule["chain"]["relation"], json!("follows"));
        assert!(sealed.capsule.get("references").is_none());
        let obs =
            &sealed.capsule["model_attestation"]["compute_attestation"]["x-mesh-settlement-v1"];
        assert_eq!(
            obs,
            &json!({
                "v": 1,
                "observed_by": "payer",
                "channel": "payment.lifecycle.v1",
                "exchange_id": "ex-paid-1",
                "event_ref": body["event_ref"],
                "terms_digest": body["terms_digest"],
                "phase": "output_settlement_observed",
                "source": "wallet_reported",
                "settlement": "terminal",
                "segment": 1,
                "payment_hash": hash,
                "amount_msat": 123457,
            })
        );
        assert_eq!(
            state.chain_head().as_deref(),
            Some(sealed.capsule_id.as_str())
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// The same event twice seals one record; still one after a reopen (the
    /// dedup set is rebuilt from the ledger).
    #[test]
    fn settlement_record_dedups_by_event_ref_across_reopen() {
        let dir = temp_dir("dedup");
        let state = CapsuleState::open(&dir, "node-under-test").unwrap();
        let body = host_shaped_event("ex-paid-1", Phase::TermsAccepted, None, None, 5000);
        let event = checked(&body);
        let first = state
            .emit_settlement_record(&event.observation())
            .unwrap()
            .expect("first observation seals");
        assert!(state
            .emit_settlement_record(&event.observation())
            .unwrap()
            .is_none());
        assert_eq!(
            state.chain_head().as_deref(),
            Some(first.capsule_id.as_str())
        );

        drop(state);
        let reopened = CapsuleState::open(&dir, "node-under-test").unwrap();
        assert!(reopened
            .emit_settlement_record(&event.observation())
            .unwrap()
            .is_none());
        assert_eq!(
            reopened.chain_head().as_deref(),
            Some(first.capsule_id.as_str())
        );
        let lines = crate::chain_store::read_chain_string(&dir.join("ledger")).unwrap();
        assert_eq!(lines.lines().count(), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    /// Writes a ledger fixture for host-side reader tests: two exchange
    /// records ("ex-paid-1", "ex-free-1") and the six lifecycle settlement
    /// records for "ex-paid-1". Output dir from `SETTLEMENT_FIXTURE_OUT`.
    #[test]
    #[ignore]
    fn write_settlement_ledger_fixture() {
        let out = PathBuf::from(
            std::env::var("SETTLEMENT_FIXTURE_OUT").expect("set SETTLEMENT_FIXTURE_OUT"),
        );
        let _ = fs::remove_dir_all(&out);
        let state = CapsuleState::open(&out, "fixture-node").unwrap();
        state.emit_for_exchange(&exchange("ex-paid-1")).unwrap();
        state.emit_for_exchange(&exchange("ex-free-1")).unwrap();
        let (input_hash, output_hash) = ("aa".repeat(32), "bb".repeat(32));
        for (phase, segment, hash, amount) in [
            (Phase::TermsAccepted, None, None, 5000),
            (Phase::InputInvoiceIssued, Some(0), Some(&input_hash), 1200),
            (
                Phase::InputSettlementObserved,
                Some(0),
                Some(&input_hash),
                1200,
            ),
            (
                Phase::OutputInvoiceIssued,
                Some(1),
                Some(&output_hash),
                2300,
            ),
            (
                Phase::OutputSettlementObserved,
                Some(1),
                Some(&output_hash),
                2300,
            ),
            (Phase::FinalAccounted, None, None, 3502),
        ] {
            let body = host_shaped_event(
                "ex-paid-1",
                phase,
                segment,
                hash.map(String::as_str),
                amount,
            );
            let event = checked(&body);
            let sealed = state
                .emit_settlement_record(&event.observation())
                .unwrap()
                .expect("fresh event seals");
            println!("{}", serde_json::to_string(&sealed.capsule).unwrap());
        }
    }
}

/// This node sealing its own records with ML-DSA-65
/// ([`ENV_RECORD_SIGNER`], Mesh-LLM/capsules-plugin#465).
#[cfg(test)]
mod record_signer_tests {
    use super::*;
    use crate::chain_store::{ML_DSA_KEY_FILE, ML_DSA_PUBKEY_FILE};
    use tests::sample_exchange;

    /// An ML-DSA-65 key whose signing fails from its `after`-th signature
    /// on (0: every one).
    #[derive(Debug, Clone)]
    pub(crate) struct FailingSigner {
        pub key: capsule_evidence_lib::mldsa::MlDsaSigningKey,
        pub after: usize,
        pub signed: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    impl crate::producer::capsule::ProducerSigner for FailingSigner {
        fn alg(&self) -> i64 {
            self.key.alg()
        }
        fn kid(&self) -> Vec<u8> {
            self.key.kid()
        }
        fn cose_key(&self) -> agent_action_capsule::cosekey::Key {
            self.key.cose_key()
        }
        fn sign(&self, message: &[u8]) -> Result<Vec<u8>, capsule_evidence_lib::cose::SignError> {
            let n = self
                .signed
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if n >= self.after {
                return Err(capsule_evidence_lib::cose::SignError("injected".into()));
            }
            self.key.sign(message)
        }
    }

    /// A failure at the envelope (the first signature) or at the
    /// statement (the second) refuses the seal; nothing is appended and the
    /// ledger reopens.
    #[test]
    fn a_seal_whose_signing_fails_is_refused_and_the_ledger_reopens() {
        // The nonce the first exchange sealed reaches the exchange's own two
        // signatures; a fresh one fails at its subject root first.
        for (after, nonce) in [
            (0, "nonce-1"),
            (1, "nonce-1"),
            (0, "a-fresh-nonce"),
            (1, "a-fresh-nonce"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let mut state =
                CapsuleState::open_as(dir.path(), "n", RecordAlgorithm::MlDsa65).unwrap();
            state.emit_for_exchange(&sample_exchange("p")).unwrap();
            let kept = state.capsule_ids_in_order();
            state.record_signer = RecordSigner::Failing(FailingSigner {
                key: on_disk(dir.path()),
                after,
                signed: Default::default(),
            });
            let mut exchange = sample_exchange("p");
            exchange.client_nonce = Some(nonce);
            let error = state.emit_for_exchange(&exchange).err().expect("refused");
            assert!(
                format!("{error:#}").contains("injected"),
                "{after}: {error:#}"
            );
            assert_eq!(
                state.capsule_ids_in_order(),
                kept,
                "{after}: nothing appended"
            );
            drop(state);
            let state = CapsuleState::open_as(dir.path(), "n", RecordAlgorithm::MlDsa65).unwrap();
            assert_eq!(state.capsule_ids_in_order(), kept);
            state.emit_for_exchange(&sample_exchange("p")).unwrap();
        }
    }

    /// A split exchange whose signing fails at any of its signatures (the
    /// stage records' and the main record's envelope and statement) leaves
    /// none of its stage or main records on the ledger, which reopens and
    /// seals the next split (Mesh-LLM/capsules-plugin#697).
    #[test]
    fn a_split_whose_signing_fails_appends_none_of_its_records() {
        let observed = || tests::observed_with(DispatchPath::RawProxy, None);
        let open = |dir: &Path, after: usize| {
            let mut state = CapsuleState::open_as(dir, "n", RecordAlgorithm::MlDsa65).unwrap();
            let signed = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            state.record_signer = RecordSigner::Failing(FailingSigner {
                key: on_disk(dir),
                after,
                signed: signed.clone(),
            });
            (state, signed)
        };
        // How many signatures a whole split takes.
        let dir = tempfile::tempdir().unwrap();
        let (state, signed) = open(dir.path(), usize::MAX);
        let (plan, _) = tests::released_split("relayed_all_agree");
        state
            .emit_for_observed_split_exchange(&observed(), &plan)
            .unwrap();
        let total = signed.load(std::sync::atomic::Ordering::SeqCst);
        assert!(
            total >= 6,
            "two stage records and the main record sign twice each: {total}"
        );
        assert_eq!(state.capsule_ids_in_order().len(), 3);
        for after in 0..total {
            let dir = tempfile::tempdir().unwrap();
            let (state, _) = open(dir.path(), after);
            let (plan, _) = tests::released_split("relayed_all_agree");
            let error = state
                .emit_for_observed_split_exchange(&observed(), &plan)
                .err()
                .expect("refused");
            assert!(
                format!("{error:#}").contains("injected"),
                "{after}: {error:#}"
            );
            assert!(
                state.capsule_ids_in_order().is_empty(),
                "{after}: nothing appended"
            );
            drop(state);
            let state = CapsuleState::open_as(dir.path(), "n", RecordAlgorithm::MlDsa65).unwrap();
            assert!(
                state.capsule_ids_in_order().is_empty(),
                "{after}: reopens empty"
            );
            state
                .emit_for_observed_split_exchange(&observed(), &plan)
                .unwrap();
            assert_eq!(
                state.capsule_ids_in_order().len(),
                3,
                "{after}: the next split seals"
            );
        }
    }

    /// A start cut short after the seed was linked but before its public
    /// key was written leaves no `.pub.hex`; the next start writes it.
    #[test]
    fn the_next_start_writes_a_missing_public_key_file() {
        let dir = tempfile::tempdir().unwrap();
        drop(CapsuleState::open_as(dir.path(), "n", RecordAlgorithm::MlDsa65).unwrap());
        let public = dir.path().join("keys").join(ML_DSA_PUBKEY_FILE);
        let written = std::fs::read_to_string(&public).unwrap();
        std::fs::remove_file(&public).unwrap();
        drop(CapsuleState::open_as(dir.path(), "n", RecordAlgorithm::MlDsa65).unwrap());
        assert_eq!(std::fs::read_to_string(&public).unwrap(), written);
    }

    fn on_disk(data_dir: &Path) -> capsule_evidence_lib::mldsa::MlDsaSigningKey {
        crate::chain_store::node_ml_dsa_key(&data_dir.join("keys"))
            .unwrap()
            .expect("the node keeps an ML-DSA key")
    }

    #[test]
    fn the_setting_names_the_algorithm_and_defaults_to_ed25519() {
        assert_eq!(record_algorithm_for(None), Ok(RecordAlgorithm::Ed25519));
        assert_eq!(
            record_algorithm_for(Some(" ")),
            Ok(RecordAlgorithm::Ed25519)
        );
        assert_eq!(
            record_algorithm_for(Some("Ed25519")),
            Ok(RecordAlgorithm::Ed25519)
        );
        assert_eq!(
            record_algorithm_for(Some("ML-DSA-65")),
            Ok(RecordAlgorithm::MlDsa65)
        );
        let why = record_algorithm_for(Some("ml-dsa-87")).unwrap_err();
        assert!(
            why.contains(ENV_RECORD_SIGNER) && why.contains("ed25519"),
            "{why}"
        );
    }

    #[test]
    fn an_ed25519_node_makes_no_ml_dsa_key() {
        let dir = tempfile::tempdir().unwrap();
        let state = CapsuleState::open_as(dir.path(), "n", RecordAlgorithm::Ed25519).unwrap();
        state.emit_for_exchange(&sample_exchange("p")).unwrap();
        assert!(!dir.path().join("keys").join(ML_DSA_KEY_FILE).exists());
    }

    #[test]
    fn an_ml_dsa_node_makes_its_key_once_and_seals_with_it() {
        let dir = tempfile::tempdir().unwrap();
        let state = CapsuleState::open_as(dir.path(), "n", RecordAlgorithm::MlDsa65).unwrap();
        let key = on_disk(dir.path());
        let keys_dir = dir.path().join("keys");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(keys_dir.join(ML_DSA_KEY_FILE))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        assert_eq!(
            std::fs::read_to_string(keys_dir.join(ML_DSA_PUBKEY_FILE)).unwrap(),
            format!("{}\n", hex::encode(key.public_key()))
        );

        let sealed = state.emit_for_exchange(&sample_exchange("p")).unwrap();
        let verified = capsule_evidence_lib::cose::verify_producer_envelope_with_keys(
            &sealed.capsule,
            &[capsule_evidence_lib::cose::ml_dsa_key(key.public_key()).unwrap()],
        )
        .expect("the record verifies under the node's ML-DSA key");
        assert_eq!(verified.key_id, capsule_evidence_lib::cose::key_id(&key));
        assert_eq!(sealed.capsule["key_id"], json!(verified.key_id));
        assert!(
            capsule_evidence_lib::cose::verify_producer_envelope(&sealed.capsule).is_err(),
            "no Ed25519 envelope"
        );
        let statement = crate::chain_store::statement(state.ledger_dir(), &sealed.capsule_id)
            .expect("the statement is kept");
        capsule_evidence_lib::cose::verify_signed_statement_with_key(
            &statement,
            &capsule_evidence_lib::cose::ml_dsa_key(key.public_key()).unwrap(),
        )
        .expect("the statement verifies under the node's ML-DSA key");
        assert_eq!(
            sealed.capsule.pointer(
                "/model_attestation/compute_attestation/x-mesh-poc-v1/evidence_refs/tee_attestation"
            ),
            Some(&crate::producer::tee_attest::empty(
                crate::producer::tee_attest::names::NO_TEE
            )),
            "no quote source here, so the slot is empty as on any host without a TEE"
        );
        drop(state);

        // A restart keeps the same key.
        let again = CapsuleState::open_as(dir.path(), "n", RecordAlgorithm::MlDsa65).unwrap();
        assert_eq!(on_disk(dir.path()).public_key(), key.public_key());
        again.emit_for_exchange(&sample_exchange("p")).unwrap();
    }

    #[test]
    fn a_deal_step_this_node_seals_is_signed_with_its_ml_dsa_key() {
        use crate::deal_flow::Sealer;
        let dir = tempfile::tempdir().unwrap();
        let state = CapsuleState::open_as(dir.path(), "n", RecordAlgorithm::MlDsa65).unwrap();
        let key = on_disk(dir.path());
        let step = crate::deal_records::Encoded {
            record_type: "deal_step_test",
            payload: b"{}".to_vec(),
            digest: hex::encode([7u8; 32]),
            at: "2026-12-21T00:00:00Z".into(),
        };
        let id = state
            .seal(
                &|parent| {
                    crate::deal_records::step_capsule(
                        "d-1",
                        1,
                        &step,
                        parent,
                        "op",
                        "dev",
                        1_798_000_000,
                    )
                },
                &|_| Ok(()),
            )
            .unwrap();
        let record = state.lookup(&id).unwrap().expect("the step is held");
        let verified = capsule_evidence_lib::cose::verify_producer_envelope_with_keys(
            &record.capsule,
            &[capsule_evidence_lib::cose::ml_dsa_key(key.public_key()).unwrap()],
        )
        .expect("the step verifies under the node's ML-DSA key");
        assert_eq!(verified.key_id, capsule_evidence_lib::cose::key_id(&key));
    }

    #[test]
    fn a_history_that_switches_signer_and_back_reopens() {
        let dir = tempfile::tempdir().unwrap();
        let ids: Vec<String> = [
            RecordAlgorithm::Ed25519,
            RecordAlgorithm::MlDsa65,
            RecordAlgorithm::Ed25519,
        ]
        .into_iter()
        .map(|algorithm| {
            let state = CapsuleState::open_as(dir.path(), "n", algorithm).unwrap();
            state
                .emit_for_exchange(&sample_exchange("p"))
                .unwrap()
                .capsule_id
        })
        .collect();
        let state = CapsuleState::open_as(dir.path(), "n", RecordAlgorithm::Ed25519).unwrap();
        let held = state.capsule_ids_in_order();
        for id in &ids {
            assert!(held.contains(id), "{id} is held after the reopen");
        }
    }

    #[test]
    fn a_seed_file_that_does_not_read_stops_the_start_under_either_setting() {
        for algorithm in [RecordAlgorithm::Ed25519, RecordAlgorithm::MlDsa65] {
            let dir = tempfile::tempdir().unwrap();
            drop(CapsuleState::open_as(dir.path(), "n", RecordAlgorithm::Ed25519).unwrap());
            std::fs::write(dir.path().join("keys").join(ML_DSA_KEY_FILE), b"short").unwrap();
            let error = CapsuleState::open_as(dir.path(), "n", algorithm)
                .err()
                .expect("the start is refused");
            assert!(format!("{error:#}").contains(ML_DSA_KEY_FILE), "{error:#}");
        }
    }

    #[test]
    fn two_starts_at_once_keep_one_key() {
        let dir = tempfile::tempdir().unwrap();
        let keys_dir = dir.path().join("keys");
        let made: Vec<Vec<u8>> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..4)
                .map(|_| {
                    scope.spawn(|| {
                        crate::chain_store::load_or_create_ml_dsa_key(&keys_dir)
                            .unwrap()
                            .public_key()
                            .to_vec()
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        assert!(
            made.windows(2).all(|w| w[0] == w[1]),
            "one key for every start"
        );
        let leftovers: Vec<_> = std::fs::read_dir(&keys_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty());
    }
}
