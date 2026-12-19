//! What the host's generic exchange lifecycle (`backend_selected`,
//! `request_received`, `exchange_finished`) tells this plugin that the
//! `openai.exchange.v1` envelope does not (Mesh-LLM/mesh-llm#3066 retires
//! `nonce`, `twin_bracket_id` and `capsule_id` from the envelope):
//!
//! - **The exchange id for the client.** The plugin returns the dispatch's
//!   `exchange_id` as a response header under its own prefix,
//!   `x-plugin-<hex of the plugin id>-exchange-id`. Later contributions of one
//!   name override earlier ones in the host, so returning it at
//!   `request_received` and again at each `backend_selected` leaves the client
//!   the id of the dispatch that served (a model re-pick is a new dispatch with
//!   its own id). Only the node the client talked to returns it, never one
//!   that received the request through a peer's tunnel.
//! - **The client's nonce and twin bracket**, read from the request headers
//!   the operator's grant lets through, are remembered by the session's
//!   `observation_id` and aliased to each dispatch's `exchange_id` at
//!   `backend_selected`, which is the id the envelope later carries. A value a
//!   request did not carry stays absent: the sealed record says unreported,
//!   never a made-up value.
//! - **The attempts**, `(exchange_id, attempt, target_peer_id)`, one per
//!   `backend_selected`: the peer an exchange was routed to when the envelope
//!   names none, and only when every attempt went to that one peer. `exchange_finished` carries the host's own record of the
//!   dispatch that served (`served_target_peer_id`) after the envelope has
//!   been handled, so it can only confirm: a disagreement is logged and
//!   counted, never silently reconciled.
//!
//! Everything is bounded by count (the oldest entry goes first) and held in
//! memory only.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use agent_action_capsule::canonical::MAX_SAFE_INTEGER;
use serde_json::Value;

use crate::lifecycle_channel::OpenAiExchangeEnvelope;

/// Entries each table keeps.
const MAX_HELD: usize = 1024;

/// Response header values are printable ASCII of at most this many bytes
/// (`valid_decision` in the host).
const MAX_HEADER_VALUE: usize = 1024;

/// The setting that turns the response header on. The plugin cannot see the
/// operator's grant, and a header the grant does not allow makes the whole
/// decision invalid, which a `required` failure policy answers with a 503 for
/// every request. So the operator turns this on together with the grant
/// (INSTALL.md).
pub const HEADER_SETTING: &str = "CAPSULES_EXCHANGE_ID_HEADER";

/// The request headers the plugin reads, listed in its hook declaration so the
/// operator's grant can let them through.
pub const NONCE_HEADER: &str = "x-capsule-client-nonce";
pub const TWIN_HEADER: &str = "x-mesh-twin-bracket";

/// `x-plugin-<hex of the plugin id>-exchange-id`: the prefix the host
/// requires of a plugin's response headers (`response_header_prefix`).
pub fn response_header_name() -> String {
    format!(
        "x-plugin-{}-exchange-id",
        hex::encode(crate::PLUGIN_ID.as_bytes())
    )
}

/// The header names the hook declares: the one it returns and the two it reads.
pub fn declared_headers() -> Vec<String> {
    vec![
        response_header_name(),
        NONCE_HEADER.to_string(),
        TWIN_HEADER.to_string(),
    ]
}

/// Whether the response header goes out: the operator turned it on AND the
/// operator's own grant is known to allow it (the header listed, `metadata`
/// granted). The installed package's grant does not allow it, and a header
/// the grant does not allow invalidates the whole answer, so the switch alone
/// is not enough.
pub fn header_enabled() -> bool {
    header_goes_out(header_switch_on(), &crate::settings::grant_view())
}

fn header_goes_out(switch_on: bool, grant: &crate::settings::GrantView) -> bool {
    switch_on && grant.allows_response_header(&response_header_name())
}

/// Whether the operator set [`HEADER_SETTING`].
fn header_switch_on() -> bool {
    crate::settings::var(HEADER_SETTING)
        .map(|value| {
            matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "on" | "true" | "1"
            )
        })
        .unwrap_or(false)
}

/// What a request told the plugin about itself.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct RequestFacts {
    nonce: Option<String>,
    twin_bracket_id: Option<String>,
    /// The request reached this node from a client, not through a peer's
    /// tunnel. Only the client-facing node returns the exchange id: a tunneled
    /// request's response passes the upstream's headers on, so a second node
    /// returning the same name would give the client two ids.
    client_facing: bool,
}

/// Where a dispatch's attempts went, in fixed size: the first peer, the last,
/// and whether any attempt named another. A count cap on a list of attempts
/// would let a long retry loop push the first one out and look uniform.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Route {
    attempts: u32,
    first: Option<String>,
    last: Option<String>,
    mixed: bool,
}

impl Route {
    fn push(&mut self, peer: Option<String>) {
        if self.attempts == 0 {
            self.first = peer.clone();
        } else if peer != self.first {
            self.mixed = true;
        }
        self.last = peer;
        self.attempts = self.attempts.saturating_add(1);
    }
}

struct Bounded<V> {
    map: HashMap<String, V>,
    order: VecDeque<String>,
}

impl<V> Default for Bounded<V> {
    fn default() -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
        }
    }
}

impl<V> Bounded<V> {
    fn entry(&mut self, key: &str) -> &mut V
    where
        V: Default,
    {
        if !self.map.contains_key(key) {
            self.order.push_back(key.to_string());
            while self.order.len() > MAX_HELD {
                if let Some(oldest) = self.order.pop_front() {
                    self.map.remove(&oldest);
                }
            }
        }
        self.map.entry(key.to_string()).or_default()
    }

    fn insert(&mut self, key: &str, value: V)
    where
        V: Default,
    {
        *self.entry(key) = value;
    }

    fn get(&self, key: &str) -> Option<&V> {
        self.map.get(key)
    }

    fn remove(&mut self, key: &str) {
        if self.map.remove(key).is_some() {
            self.order.retain(|held| held != key);
        }
    }
}

/// How often attempts whose bound has passed are recorded `unverified`.
pub const SWEEP_EVERY: Duration = Duration::from_secs(30);

/// How long after an exchange record is sealed its verdict is waited for. The
/// host itself reports `unverified` after a little over 11 minutes.
pub const VERDICT_BOUND: Duration = Duration::from_secs(12 * 60);

/// The statuses the host reports; any other string is `unverified`.
const AUDIT_STATUSES: [&str; 5] = ["passed", "failed", "not_drawn", "not_audited", "unverified"];
const UNVERIFIED: &str = "unverified";

/// What `exchange_finished` said, already checked against the attempt.
#[derive(Debug, Clone, Default, PartialEq)]
struct Verdict {
    status: &'static str,
    receipt_digest: Option<String>,
    receipt_version: Option<Value>,
    receipt_evidence_digest: Option<String>,
    /// Why there was no audit. The host's codes are an open set.
    receipt_no_audit_reason: Option<String>,
    /// What this node did to the peer after a failed audit.
    receipt_peer_action: Option<String>,
    receipt_block_until_ms: Option<u64>,
}

impl Verdict {
    fn unverified() -> Self {
        Self {
            status: UNVERIFIED,
            ..Self::default()
        }
    }

    fn of(event: &Value) -> Self {
        let peer_action = text(event, "receipt_peer_action").map(str::to_string);
        let status = text(event, "receipt_audit")
            .and_then(|said| AUDIT_STATUSES.into_iter().find(|known| *known == said))
            .unwrap_or(UNVERIFIED);
        Self {
            status,
            receipt_digest: text(event, "receipt_digest").map(str::to_string),
            receipt_version: event.get("receipt_version").filter(|v| v.is_u64()).cloned(),
            receipt_evidence_digest: text(event, "receipt_evidence_digest").map(str::to_string),
            receipt_no_audit_reason: text(event, "receipt_no_audit_reason").map(str::to_string),
            // The host sends an expiry only with an action. A larger integer
            // cannot be sealed, and would lose the verdict.
            receipt_block_until_ms: event
                .get("receipt_block_until_ms")
                .and_then(Value::as_u64)
                .filter(|ms| peer_action.is_some() && *ms <= MAX_SAFE_INTEGER as u64),
            receipt_peer_action: peer_action,
        }
    }
}

/// One attempt the host said it can audit, or one it reported a verdict for.
#[derive(Debug)]
struct Audit {
    exchange_id: String,
    attempt_id: String,
    peer: String,
    /// The sealed exchange record's capsule id.
    record: Option<String>,
    verdict: Option<Verdict>,
    /// When the wait for the verdict ends, set at the seal.
    deadline: Option<Instant>,
    /// The verdict came after the bound, so it follows the `unverified` record.
    late: bool,
    expiry: Expiry,
}

/// The `unverified` record the bound's end owes.
#[derive(Debug, Default, PartialEq)]
enum Expiry {
    #[default]
    NotDue,
    /// Being appended, outside the lock.
    Writing,
    /// Appended, with this capsule id.
    Written(String),
}

impl Audit {
    fn new(exchange_id: &str, attempt_id: &str, peer: &str) -> Self {
        Self {
            exchange_id: exchange_id.to_string(),
            attempt_id: attempt_id.to_string(),
            peer: peer.to_string(),
            record: None,
            verdict: None,
            deadline: None,
            late: false,
            expiry: Expiry::NotDue,
        }
    }

    /// `x-mesh-poc-v1.receipt_audit`. `basis` states what the verdict rests
    /// on: a receipt the host named, or the auditing host's word alone.
    fn member(&self, verdict: &Verdict) -> Value {
        let mut member = serde_json::json!({
            "status": verdict.status,
            "attempt_id": self.attempt_id,
            "target_peer_id": self.peer,
            "basis": if verdict.receipt_digest.is_some() { "receipt" } else { "host_reported" },
        });
        let object = member.as_object_mut().expect("built as an object");
        if let Some(digest) = &verdict.receipt_digest {
            object.insert("receipt_digest".into(), digest.clone().into());
        }
        if let Some(version) = &verdict.receipt_version {
            object.insert("receipt_version".into(), version.clone());
        }
        if let Some(digest) = &verdict.receipt_evidence_digest {
            object.insert("receipt_evidence_digest".into(), digest.clone().into());
        }
        if let Some(reason) = &verdict.receipt_no_audit_reason {
            object.insert("receipt_no_audit_reason".into(), reason.clone().into());
        }
        if let Some(action) = &verdict.receipt_peer_action {
            object.insert("receipt_peer_action".into(), action.clone().into());
        }
        if let Some(until_ms) = verdict.receipt_block_until_ms {
            object.insert("receipt_block_until_ms".into(), until_ms.into());
        }
        member
    }
}

/// A verdict record to seal.
pub struct VerdictRecord<'a> {
    pub member: Value,
    pub exchange_capsule_id: &'a str,
    pub prior_capsule_id: Option<&'a str>,
}

/// A record the trail decided on under its lock, appended outside it, so a
/// slow ledger never holds up an admission decision.
struct Job {
    member: Value,
    exchange_capsule_id: String,
    prior_capsule_id: Option<String>,
    /// `(exchange_id, attempt_id)` to write the capsule id back to, for a
    /// timeout.
    times_out: Option<(String, String)>,
}

/// Seals a verdict record and returns its capsule id; it logs its own failure.
pub type SealVerdict<'a> = dyn Fn(VerdictRecord<'_>) -> Option<String> + 'a;

/// The pending receipt audits (capsules-plugin#455): what pairs the host's
/// verdict with the exchange record this node sealed, in whichever order the
/// two arrive. Every decision is taken under one lock, and an attempt's
/// timeout record is appended before a verdict that follows it. Held in memory: a restart loses what is
/// pending, and each loss that can be seen is logged.
pub struct AuditTrail {
    held: Mutex<Held>,
    bound: Duration,
    /// Fetches the evidence of a failed audit before its record is sealed
    /// (`receipt_evidence`); unset, a verdict is sealed as it came.
    evidence: std::sync::OnceLock<crate::receipt_evidence::Worker>,
}

#[derive(Default)]
struct Held {
    audits: VecDeque<Audit>,
    /// `(exchange_id, capsule_id)` of exchange records sealed with no audit
    /// pending, for a verdict whose `backend_selected` was never seen.
    sealed: VecDeque<(String, String)>,
}

impl Default for AuditTrail {
    fn default() -> Self {
        Self::with_bound(VERDICT_BOUND)
    }
}

/// The one trail of this process.
pub fn audits() -> &'static AuditTrail {
    static TRAIL: std::sync::OnceLock<AuditTrail> = std::sync::OnceLock::new();
    TRAIL.get_or_init(AuditTrail::default)
}

impl AuditTrail {
    fn with_bound(bound: Duration) -> Self {
        Self {
            held: Mutex::default(),
            bound,
            evidence: std::sync::OnceLock::new(),
        }
    }

    /// Route failed verdicts that name evidence to this worker; once.
    pub(crate) fn set_evidence_worker(
        &self,
        worker: crate::receipt_evidence::Worker,
    ) -> Result<(), ()> {
        self.evidence.set(worker).map_err(|_| ())
    }

    pub(crate) fn evidence_worker(&self) -> Option<&crate::receipt_evidence::Worker> {
        self.evidence.get()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Held> {
        self.held.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Take a lifecycle event in.
    pub fn on_event(&self, event: &Value, seal: &SealVerdict<'_>) {
        match text(event, "phase") {
            Some("backend_selected") => self.selected(event),
            Some("exchange_finished") => {
                let jobs = self.finished(event);
                self.run(jobs, seal);
            }
            _ => {}
        }
    }

    fn selected(&self, event: &Value) {
        let Some(exchange_id) = text(event, "exchange_id") else {
            return;
        };
        let mut held = self.lock();
        // A retry of the dispatch replaces the attempt that was not served.
        held.audits
            .retain(|a| a.exchange_id != exchange_id || a.record.is_some());
        if text(event, "receipt_audit") != Some("pending") {
            return;
        }
        let (Some(attempt_id), Some(peer)) = (
            text(event, "receipt_audit_attempt_id"),
            text(event, "target_peer_id"),
        ) else {
            return;
        };
        push(&mut held.audits, Audit::new(exchange_id, attempt_id, peer));
    }

    fn finished(&self, event: &Value) -> Vec<Job> {
        let attempt = text(event, "receipt_audit_attempt_id");
        let audited = attempt.is_some() || event.get("receipt_audit").is_some();
        let served = text(event, "served_exchange_id");
        let dispatch = served.or_else(|| text(event, "exchange_id"));
        let peer = text(event, "target_peer_id");
        let mut held = self.lock();
        let Held { audits, sealed } = &mut *held;
        let of_attempt = || attempt.and_then(|id| audits.iter().position(|a| a.attempt_id == id));
        let of_exchange =
            || dispatch.and_then(|id| audits.iter().position(|a| a.exchange_id == id));
        // The served dispatch names the exchange, and then only that exchange
        // may take the verdict; a failed one names none, so the attempt does.
        let found = match served {
            Some(_) => of_exchange(),
            None => of_attempt().or_else(of_exchange),
        };
        let (index, matched) = match found {
            Some(i) => (
                i,
                attempt == Some(audits[i].attempt_id.as_str())
                    && peer == Some(audits[i].peer.as_str())
                    && served.is_none_or(|id| id == audits[i].exchange_id),
            ),
            None => {
                let (true, Some(dispatch), Some(attempt), Some(peer)) =
                    (audited, dispatch, attempt, peer)
                else {
                    return Vec::new();
                };
                tracing::warn!(
                    exchange_id = %dispatch,
                    "a receipt audit verdict for an attempt never seen pending; unverified"
                );
                let mut audit = Audit::new(dispatch, attempt, peer);
                // Used once: a redelivered event finds nothing to cite.
                audit.record = sealed
                    .iter()
                    .position(|(id, _)| id == dispatch)
                    .and_then(|at| sealed.remove(at))
                    .map(|(_, record)| record);
                push(audits, audit);
                (audits.len() - 1, false)
            }
        };
        let audit = &mut audits[index];
        if audit.verdict.is_some() {
            return Vec::new();
        }
        audit.late = audit.deadline.is_some_and(|d| Instant::now() >= d);
        audit.verdict = Some(if matched {
            Verdict::of(event)
        } else {
            Verdict::unverified()
        });
        next_job(audits, index).into_iter().collect()
    }

    /// The exchange record of `exchange_id` is sealed.
    pub fn on_sealed(&self, exchange_id: &str, capsule_id: &str, seal: &SealVerdict<'_>) {
        let job = {
            let mut held = self.lock();
            let Held { audits, sealed } = &mut *held;
            match audits
                .iter()
                .position(|a| a.exchange_id == exchange_id && a.record.is_none())
            {
                Some(index) => {
                    audits[index].record = Some(capsule_id.to_string());
                    audits[index].deadline = Some(Instant::now() + self.bound);
                    next_job(audits, index)
                }
                None => {
                    sealed.push_back((exchange_id.to_string(), capsule_id.to_string()));
                    while sealed.len() > MAX_HELD {
                        sealed.pop_front();
                    }
                    None
                }
            }
        };
        self.run(job.into_iter().collect(), seal);
    }

    /// Record `unverified` for every attempt whose bound has passed, and keep
    /// it so that a later verdict is recorded after it.
    pub fn sweep(&self, seal: &SealVerdict<'_>) {
        let now = Instant::now();
        let jobs: Vec<Job> = {
            let mut held = self.lock();
            let audits = &mut held.audits;
            let due: Vec<(String, String)> = audits
                .iter()
                .filter(|a| a.deadline.is_some_and(|d| now >= d))
                .map(|a| (a.exchange_id.clone(), a.attempt_id.clone()))
                .collect();
            due.iter()
                .filter_map(|key| {
                    let index = position(audits, key)?;
                    next_job(audits, index)
                })
                .collect()
        };
        self.run(jobs, seal);
    }

    fn run(&self, jobs: Vec<Job>, seal: &SealVerdict<'_>) {
        let mut jobs = VecDeque::from(jobs);
        while let Some(job) = jobs.pop_front() {
            // A failed audit's evidence is fetched first, by a worker no
            // caller waits for (`receipt_evidence`); a timeout record has none.
            if let (None, Some(worker)) = (&job.times_out, self.evidence.get()) {
                if crate::receipt_evidence::submit(
                    worker,
                    &job.member,
                    &job.exchange_capsule_id,
                    job.prior_capsule_id.as_deref(),
                ) {
                    continue;
                }
            }
            let written = seal(VerdictRecord {
                member: job.member,
                exchange_capsule_id: &job.exchange_capsule_id,
                prior_capsule_id: job.prior_capsule_id.as_deref(),
            });
            let Some(key) = job.times_out else {
                continue;
            };
            let mut held = self.lock();
            let audits = &mut held.audits;
            let Some(index) = position(audits, &key) else {
                continue;
            };
            match written {
                Some(id) => {
                    audits[index].expiry = Expiry::Written(id);
                    jobs.extend(next_job(audits, index));
                }
                // The next sweep tries again; a late verdict waits for it.
                None => audits[index].expiry = Expiry::NotDue,
            }
        }
    }
}

fn position(
    audits: &VecDeque<Audit>,
    (exchange_id, attempt_id): &(String, String),
) -> Option<usize> {
    audits
        .iter()
        .position(|a| &a.exchange_id == exchange_id && &a.attempt_id == attempt_id)
}

/// What the attempt at `index` owes the ledger now: the `unverified` record of
/// a passed bound first, then its verdict, after which it is forgotten.
fn next_job(audits: &mut VecDeque<Audit>, index: usize) -> Option<Job> {
    let audit = &mut audits[index];
    let record = audit.record.clone()?;
    let owes_timeout = audit.expiry == Expiry::NotDue
        && (audit.late
            || (audit.verdict.is_none() && audit.deadline.is_some_and(|d| Instant::now() >= d)));
    if owes_timeout {
        audit.expiry = Expiry::Writing;
        return Some(Job {
            member: audit.member(&Verdict::unverified()),
            exchange_capsule_id: record,
            prior_capsule_id: None,
            times_out: Some((audit.exchange_id.clone(), audit.attempt_id.clone())),
        });
    }
    if audit.expiry == Expiry::Writing {
        return None;
    }
    let member = audit.member(audit.verdict.as_ref()?);
    let prior = match &audit.expiry {
        Expiry::Written(id) => Some(id.clone()),
        _ => None,
    };
    audits.remove(index);
    Some(Job {
        member,
        exchange_capsule_id: record,
        prior_capsule_id: prior,
        times_out: None,
    })
}

fn push(held: &mut VecDeque<Audit>, audit: Audit) {
    held.push_back(audit);
    while held.len() > MAX_HELD {
        if let Some(lost) = held.pop_front() {
            if !matches!(lost.expiry, Expiry::Written(_)) {
                tracing::warn!(
                    exchange_id = %lost.exchange_id,
                    "too many pending receipt audits; this one's verdict will not be recorded"
                );
            }
        }
    }
}

#[derive(Default)]
struct Inner {
    by_observation: Bounded<RequestFacts>,
    by_exchange: Bounded<RequestFacts>,
    attempts: Bounded<Route>,
    /// `exchange_finished` events whose `served_target_peer_id` named another
    /// peer than the one the exchange was routed to.
    disagreements: u64,
}

/// The process's table of what lifecycle events said.
#[derive(Default)]
pub struct Book {
    inner: Mutex<Inner>,
}

/// The one table of this process: the hook handler writes it and the channel
/// handler reads it, in separate callbacks of one plugin.
pub fn book() -> &'static Book {
    static BOOK: std::sync::OnceLock<Book> = std::sync::OnceLock::new();
    BOOK.get_or_init(Book::default)
}

fn text<'a>(event: &'a Value, key: &str) -> Option<&'a str> {
    event
        .get(key)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
}

/// A request header's value, by name without regard to case.
fn header<'a>(event: &'a Value, name: &str) -> Option<&'a str> {
    event
        .get("headers")?
        .as_object()?
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .and_then(|(_, value)| value.as_str())
}

/// The host accepts one UUID v4 as the client nonce
/// (`x-capsule-client-nonce`); anything else is no nonce here too.
fn valid_nonce(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 36
        && bytes.iter().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => *b == b'-',
            14 => *b == b'4',
            19 => matches!(*b, b'8' | b'9' | b'a' | b'b' | b'A' | b'B'),
            _ => b.is_ascii_hexdigit(),
        })
}

/// The host's own rule for the twin bracket id: 1 to 128 characters of
/// `[A-Za-z0-9._:-]` once spaces and tabs are trimmed from its ends.
fn valid_twin(value: &str) -> Option<&str> {
    let value = value.trim_matches([' ', '\t']);
    (!value.is_empty()
        && value.len() <= 128
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '-')))
    .then_some(value)
}

fn printable(value: &str) -> bool {
    value.len() <= MAX_HEADER_VALUE && value.bytes().all(|b| b == b'\t' || (32..127).contains(&b))
}

impl Book {
    /// Take one lifecycle event in. Returns the response headers the host
    /// should add: the exchange id, at `request_received` and
    /// `backend_selected`, when the operator turned the header on.
    pub fn on_event(&self, event: &Value, header_on: bool) -> Vec<(String, String)> {
        let phase = text(event, "phase").unwrap_or_default();
        let exchange_id = text(event, "exchange_id");
        let observation = text(event, "observation_id");
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        match phase {
            "request_received" => {
                let facts = RequestFacts {
                    nonce: header(event, NONCE_HEADER)
                        .map(str::trim)
                        .filter(|v| valid_nonce(v))
                        .map(str::to_string),
                    twin_bracket_id: header(event, TWIN_HEADER)
                        .and_then(valid_twin)
                        .map(str::to_string),
                    client_facing: text(event, "origin_class") != Some("tunneled_ingress"),
                };
                if let Some(id) = exchange_id {
                    inner.by_exchange.insert(id, facts.clone());
                }
                if let Some(observation) = observation {
                    inner.by_observation.insert(observation, facts);
                }
            }
            "backend_selected" => {
                if let Some(id) = exchange_id {
                    if let Some(facts) = observation
                        .and_then(|o| inner.by_observation.get(o))
                        .cloned()
                    {
                        inner.by_exchange.insert(id, facts);
                    }
                    inner
                        .attempts
                        .entry(id)
                        .push(text(event, "target_peer_id").map(str::to_ascii_lowercase));
                }
            }
            "exchange_finished" => {
                if let Some(served) = text(event, "served_exchange_id")
                    .or(exchange_id)
                    .map(str::to_string)
                {
                    let named = text(event, "served_target_peer_id").map(str::to_ascii_lowercase);
                    let routed = inner.attempts.get(&served).and_then(|r| r.last.clone());
                    if let (Some(named), Some(routed)) = (&named, &routed) {
                        if named != routed {
                            inner.disagreements += 1;
                            tracing::warn!(
                                exchange_id = %served,
                                "exchange_finished names a different serving peer than the one the exchange was routed to"
                            );
                        }
                    }
                }
                if let Some(observation) = observation {
                    inner.by_observation.remove(observation);
                }
            }
            _ => {}
        }
        // The id goes back only from the node the client talked to, and at
        // `backend_selected` only for a session whose request was seen.
        let client_facing = match phase {
            "request_received" | "backend_selected" => observation
                .and_then(|o| inner.by_observation.get(o))
                .is_some_and(|facts| facts.client_facing),
            _ => false,
        };
        match (header_on && client_facing, exchange_id) {
            (true, Some(id)) if printable(id) => {
                vec![(response_header_name(), id.to_string())]
            }
            _ => Vec::new(),
        }
    }

    /// Fill the envelope's nonce and twin bracket id from the request that
    /// started the exchange, where the host's envelope no longer carries them.
    /// A value the envelope has stays as it is.
    pub fn enrich(&self, envelope: &mut OpenAiExchangeEnvelope) {
        let Some(id) = envelope.exchange_id.as_deref() else {
            return;
        };
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(facts) = inner.by_exchange.get(id) else {
            return;
        };
        if envelope.nonce.is_none() {
            envelope.nonce = facts.nonce.clone();
        }
        if envelope.twin_bracket_id.is_none() {
            envelope.twin_bracket_id = facts.twin_bracket_id.clone();
        }
    }

    /// The client nonce the exchange `exchange_id` was asked with, when its
    /// request carried one.
    pub fn nonce_of(&self, exchange_id: &str) -> Option<String> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.by_exchange.get(exchange_id)?.nonce.clone()
    }

    /// The peer every recorded attempt of the dispatch went to. `None` when
    /// attempts named different peers (or one named none): which of them an
    /// invoice belongs to is not known here, and the host's payer events do not
    /// say (Mesh-LLM/ln-payments-plugin#24), so no peer is guessed.
    pub fn routed_peer(&self, exchange_id: &str) -> Option<String> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let route = inner.attempts.get(exchange_id)?;
        if route.mixed {
            return None;
        }
        route.first.clone()
    }

    /// How many `exchange_finished` events disagreed with the routed peer.
    #[cfg(test)]
    pub fn disagreements(&self) -> u64 {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .disagreements
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_response_header_needs_the_switch_and_a_grant_that_allows_it() {
        use crate::settings::{ExplicitGrant, GrantView};
        let name = response_header_name();
        let grant = |metadata: bool, headers: Vec<String>| {
            GrantView::Explicit(ExplicitGrant {
                admission: false,
                metadata,
                endpoints: vec![],
                phases: vec![],
                headers,
            })
        };
        assert!(header_goes_out(true, &grant(true, vec![name.clone()])));
        // The host compares header names without regard to case.
        assert!(header_goes_out(
            true,
            &grant(true, vec![name.to_uppercase()])
        ));
        assert!(!header_goes_out(false, &grant(true, vec![name.clone()])));
        // Listed without metadata, or not listed: the host would drop the
        // whole answer, and three such answers pause the plugin's callbacks.
        assert!(!header_goes_out(true, &grant(false, vec![name.clone()])));
        assert!(!header_goes_out(
            true,
            &grant(true, declared_headers()[1..].to_vec())
        ));
        // The install's grant and a grant the plugin cannot read allow none.
        assert!(!header_goes_out(true, &GrantView::Package));
        assert!(!header_goes_out(true, &GrantView::Unknown));
    }

    const NONCE: &str = "0b1d6f1e-5a2c-4a43-9a7e-1f2e3d4c5b6a";
    const PEER_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const PEER_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn request(exchange: &str, observation: &str, headers: Value) -> Value {
        json!({"phase": "request_received", "exchange_id": exchange,
               "observation_id": observation, "headers": headers,
               "origin_class": "local_ingress"})
    }

    fn selected(exchange: &str, observation: &str, attempt: u64, peer: &str) -> Value {
        json!({"phase": "backend_selected", "exchange_id": exchange,
               "observation_id": observation, "attempt": attempt,
               "target_peer_id": peer})
    }

    fn envelope(exchange: &str) -> OpenAiExchangeEnvelope {
        serde_json::from_value(json!({
            "exchange_id": exchange, "dispatch_path": "remote_mesh",
            "phase": "terminal", "model": "m", "status": 200
        }))
        .unwrap()
    }

    /// The name satisfies the host's response-header rules
    /// (`valid_decision`, `safe_exchange_header`).
    #[test]
    fn the_header_name_is_one_the_host_accepts() {
        let name = response_header_name();
        assert_eq!(name, "x-plugin-63617073756c6573-exchange-id");
        assert!(name.starts_with(&format!(
            "x-plugin-{}-",
            hex::encode(crate::PLUGIN_ID.as_bytes())
        )));
        assert!(name.len() <= 128);
        assert!(name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'));
        for banned in ["token", "secret", "key", "auth", "cookie", "session", "jwt"] {
            assert!(!name.contains(banned), "{banned}");
        }
        for name in declared_headers() {
            assert!(name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'));
            for banned in ["token", "secret", "key", "auth", "cookie", "session", "jwt"] {
                assert!(!name.contains(banned), "{name}: {banned}");
            }
        }
    }

    /// The header is returned only when the operator turned it on, at the two
    /// phases that may carry response headers, and never at
    /// `exchange_finished`, where the response has already gone.
    #[test]
    fn the_header_is_returned_only_when_on_and_before_the_response() {
        let book = Book::default();
        let event = request("ex-1", "ob-1", json!({}));
        assert!(book.on_event(&event, false).is_empty());
        assert_eq!(
            book.on_event(&event, true),
            vec![(response_header_name(), "ex-1".to_string())]
        );
        assert_eq!(
            book.on_event(&selected("ex-1", "ob-1", 1, PEER_A), true),
            vec![(response_header_name(), "ex-1".to_string())]
        );
        let finished = json!({"phase": "exchange_finished", "exchange_id": "ex-1"});
        assert!(book.on_event(&finished, true).is_empty());
        // A value the host would refuse is never offered.
        assert!(book
            .on_event(&request("ex\u{7f}1", "ob-2", json!({})), true)
            .is_empty());
    }

    /// The hook declares the header it returns and the two it reads, with
    /// the metadata permission: a grant clips the declaration, never widens it.
    #[test]
    fn the_declaration_lists_the_header_and_asks_for_metadata() {
        let hook = crate::admission::hook_manifest();
        assert!(hook.metadata);
        assert!(hook.headers.contains(&response_header_name()));
        assert!(hook.headers.iter().any(|h| h == NONCE_HEADER));
        assert!(hook.headers.iter().any(|h| h == TWIN_HEADER));
        for phase in ["request_received", "backend_selected", "exchange_finished"] {
            assert!(hook.phases.iter().any(|p| p == phase), "{phase}");
        }
    }

    /// An envelope without the retired fields parses, and takes the nonce and
    /// twin bracket from the request that started the exchange.
    #[test]
    fn a_retired_envelope_takes_the_nonce_and_twin_from_the_request() {
        let book = Book::default();
        book.on_event(
            &request(
                "ex-1",
                "ob-1",
                json!({NONCE_HEADER: NONCE, TWIN_HEADER: " pair-7 "}),
            ),
            false,
        );
        let mut env = envelope("ex-1");
        assert!(env.nonce.is_none() && env.twin_bracket_id.is_none());
        book.enrich(&mut env);
        assert_eq!(env.nonce.as_deref(), Some(NONCE));
        assert_eq!(env.twin_bracket_id.as_deref(), Some("pair-7"));
    }

    /// A request without the headers leaves the fields unreported, and a
    /// value that is not a nonce or a bracket id is no value.
    #[test]
    fn a_request_without_the_headers_leaves_the_fields_unreported() {
        let book = Book::default();
        book.on_event(&request("ex-1", "ob-1", json!({})), false);
        book.on_event(
            &request(
                "ex-2",
                "ob-2",
                json!({NONCE_HEADER: "not-a-uuid", TWIN_HEADER: "has space"}),
            ),
            false,
        );
        for id in ["ex-1", "ex-2", "never-seen"] {
            let mut env = envelope(id);
            book.enrich(&mut env);
            assert!(env.nonce.is_none() && env.twin_bracket_id.is_none(), "{id}");
        }
    }

    /// What an envelope still carries is not replaced (a host that predates
    /// the retirement).
    #[test]
    fn an_envelope_that_carries_a_nonce_keeps_it() {
        let book = Book::default();
        book.on_event(
            &request("ex-1", "ob-1", json!({NONCE_HEADER: NONCE})),
            false,
        );
        let mut env: OpenAiExchangeEnvelope = serde_json::from_value(json!({
            "exchange_id": "ex-1", "dispatch_path": "remote_mesh", "phase": "terminal",
            "model": "m", "nonce": "from-the-envelope", "twin_bracket_id": "t-1",
            "capsule_id": "c", "capsule_id_provenance": "peer_asserted"
        }))
        .unwrap();
        book.enrich(&mut env);
        assert_eq!(env.nonce.as_deref(), Some("from-the-envelope"));
        assert_eq!(env.twin_bracket_id.as_deref(), Some("t-1"));
    }

    /// A model re-pick is a new dispatch with its own exchange id inside the
    /// same session: the facts follow it through the session's observation id.
    #[test]
    fn a_model_repick_keeps_the_requests_facts() {
        let book = Book::default();
        book.on_event(
            &request("ex-1", "ob-1", json!({NONCE_HEADER: NONCE})),
            false,
        );
        book.on_event(&selected("ex-1", "ob-1", 1, PEER_A), false);
        book.on_event(&selected("ex-2", "ob-1", 1, PEER_B), false);
        let mut env = envelope("ex-2");
        book.enrich(&mut env);
        assert_eq!(env.nonce.as_deref(), Some(NONCE));
        assert_eq!(book.routed_peer("ex-2").as_deref(), Some(PEER_B));
    }

    /// Same-model failover: two attempts of one dispatch to two peers, the
    /// second served. The payer's events name no peer, so the peer an
    /// invoice belongs to is not known and none is picked; a retry to the
    /// same peer has one. A host that names another peer than the last
    /// attempt at `exchange_finished` is counted.
    #[test]
    fn failover_across_peers_picks_no_peer_and_a_retry_to_one_peer_does() {
        let book = Book::default();
        book.on_event(&request("ex-1", "ob-1", json!({})), false);
        book.on_event(&selected("ex-1", "ob-1", 1, PEER_A), false);
        assert_eq!(book.routed_peer("ex-1").as_deref(), Some(PEER_A));
        book.on_event(&selected("ex-1", "ob-1", 2, PEER_B), false);
        assert_eq!(book.routed_peer("ex-1"), None);
        let finished = json!({"phase": "exchange_finished", "exchange_id": "ex-1",
            "served_exchange_id": "ex-1", "served_attempt": 2,
            "served_target_peer_id": PEER_B});
        book.on_event(&finished, false);
        assert_eq!(book.disagreements(), 0);
        let other = json!({"phase": "exchange_finished", "exchange_id": "ex-1",
            "served_exchange_id": "ex-1", "served_attempt": 1,
            "served_target_peer_id": PEER_A});
        book.on_event(&other, false);
        assert_eq!(book.disagreements(), 1);

        book.on_event(&selected("ex-2", "ob-2", 1, PEER_A), false);
        book.on_event(&selected("ex-2", "ob-2", 2, PEER_A), false);
        assert_eq!(book.routed_peer("ex-2").as_deref(), Some(PEER_A));
        book.on_event(&selected("ex-3", "ob-3", 1, ""), false);
        assert_eq!(book.routed_peer("ex-3"), None);

        // A long retry loop to the second peer never makes the first forgotten.
        book.on_event(&selected("ex-4", "ob-4", 1, PEER_A), false);
        for attempt in 2..60 {
            book.on_event(&selected("ex-4", "ob-4", attempt, PEER_B), false);
        }
        assert_eq!(book.routed_peer("ex-4"), None);
    }

    /// A request that reached this node through a peer's tunnel gets no
    /// header from it, at either phase: the client's node returns the id, and a
    /// second one would reach the client as a second header.
    #[test]
    fn a_tunneled_request_gets_no_header_and_an_unseen_one_none_at_selection() {
        let book = Book::default();
        let mut tunneled = request("ex-1", "ob-1", json!({}));
        tunneled["origin_class"] = json!("tunneled_ingress");
        assert!(book.on_event(&tunneled, true).is_empty());
        assert!(book
            .on_event(&selected("ex-1", "ob-1", 1, PEER_A), true)
            .is_empty());
        // A selection of a session whose request this plugin never saw (the
        // phase was not granted): no way to tell, so none.
        assert!(book
            .on_event(&selected("ex-9", "ob-9", 1, PEER_A), true)
            .is_empty());
        // The client's own node returns it at both.
        book.on_event(&request("ex-2", "ob-2", json!({})), true);
        assert_eq!(
            book.on_event(&selected("ex-2", "ob-2", 1, PEER_A), true),
            vec![(response_header_name(), "ex-2".to_string())]
        );
    }

    /// The tables never outgrow their cap.
    #[test]
    fn the_tables_are_bounded() {
        let book = Book::default();
        for i in 0..(MAX_HELD + 50) {
            let id = format!("ex-{i}");
            book.on_event(&request(&id, &format!("ob-{i}"), json!({})), false);
            book.on_event(&selected(&id, &format!("ob-{i}"), 1, PEER_A), false);
        }
        let inner = book.inner.lock().unwrap();
        assert_eq!(inner.by_exchange.map.len(), MAX_HELD);
        assert_eq!(inner.by_observation.map.len(), MAX_HELD);
        assert_eq!(inner.attempts.map.len(), MAX_HELD);
        assert!(inner.by_exchange.get("ex-0").is_none());
    }

    type Sealed = std::cell::RefCell<Vec<(Value, String, Option<String>)>>;

    /// A seal that keeps what it was given and names the records `v-1`, `v-2`…
    fn keeping(sealed: &Sealed) -> impl Fn(VerdictRecord<'_>) -> Option<String> + '_ {
        move |record| {
            let mut sealed = sealed.borrow_mut();
            sealed.push((
                record.member,
                record.exchange_capsule_id.to_string(),
                record.prior_capsule_id.map(str::to_string),
            ));
            Some(format!("v-{}", sealed.len()))
        }
    }

    fn pending(exchange: &str, attempt: &str) -> Value {
        json!({"phase": "backend_selected", "exchange_id": exchange, "target_peer_id": PEER_A,
               "receipt_audit": "pending", "receipt_audit_attempt_id": attempt})
    }

    fn verdict(exchange: &str, attempt: &str, status: &str) -> Value {
        json!({"phase": "exchange_finished", "exchange_id": exchange,
               "served_exchange_id": exchange, "target_peer_id": PEER_A,
               "receipt_audit": status, "receipt_audit_attempt_id": attempt})
    }

    fn statuses(sealed: &Sealed) -> Vec<String> {
        sealed
            .borrow()
            .iter()
            .map(|(m, _, _)| m["status"].as_str().unwrap().to_string())
            .collect()
    }

    #[test]
    fn each_status_is_recorded_and_an_unknown_one_is_unverified() {
        for (said, recorded) in [
            ("passed", "passed"),
            ("failed", "failed"),
            ("not_drawn", "not_drawn"),
            ("not_audited", "not_audited"),
            ("unverified", "unverified"),
            ("quarantined", "unverified"),
            ("pending", "unverified"),
        ] {
            let (trail, sealed) = (AuditTrail::default(), Sealed::default());
            trail.on_event(&pending("ex", "at"), &keeping(&sealed));
            trail.on_sealed("ex", "capsule", &keeping(&sealed));
            trail.on_event(&verdict("ex", "at", said), &keeping(&sealed));
            assert_eq!(statuses(&sealed), [recorded], "{said}");
            let (member, cites, prior) = sealed.borrow()[0].clone();
            assert_eq!(
                member,
                json!({"status": recorded, "attempt_id": "at", "target_peer_id": PEER_A,
                       "basis": "host_reported"})
            );
            assert_eq!((cites.as_str(), prior), ("capsule", None));
        }
    }

    #[test]
    fn a_verdict_before_the_seal_waits_for_it_and_keeps_the_receipt_identity() {
        let (trail, sealed) = (AuditTrail::default(), Sealed::default());
        trail.on_event(&pending("ex", "at"), &keeping(&sealed));
        let mut event = verdict("ex", "at", "failed");
        event["receipt_digest"] = json!("d1");
        event["receipt_version"] = json!(7);
        event["receipt_evidence_digest"] = json!("d2");
        trail.on_event(&event, &keeping(&sealed));
        assert!(sealed.borrow().is_empty());
        trail.on_sealed("ex", "capsule", &keeping(&sealed));
        assert_eq!(
            sealed.borrow()[0].0,
            json!({"status": "failed", "attempt_id": "at", "target_peer_id": PEER_A,
                   "basis": "receipt", "receipt_digest": "d1", "receipt_version": 7,
                   "receipt_evidence_digest": "d2"})
        );
    }

    /// capsules-plugin#280: each of the host's three facts is kept as sent,
    /// a reason code this node does not know included, and omitted when the
    /// host sends none or sends what cannot be sealed.
    #[test]
    fn the_hosts_reason_and_peer_action_are_kept_when_sent() {
        let past_safe = MAX_SAFE_INTEGER as u64 + 1;
        for (status, sent, kept) in [
            (
                "not_audited",
                json!({"receipt_no_audit_reason": "workers_busy"}),
                json!({"receipt_no_audit_reason": "workers_busy"}),
            ),
            (
                "unverified",
                json!({"receipt_no_audit_reason": "a_code_from_a_newer_host"}),
                json!({"receipt_no_audit_reason": "a_code_from_a_newer_host"}),
            ),
            (
                "failed",
                json!({"receipt_peer_action": "blocked", "receipt_block_until_ms": 1797547445000u64}),
                json!({"receipt_peer_action": "blocked", "receipt_block_until_ms": 1797547445000u64}),
            ),
            (
                "failed",
                json!({"receipt_peer_action": "strike"}),
                json!({"receipt_peer_action": "strike"}),
            ),
            ("not_audited", json!({}), json!({})),
            (
                "failed",
                json!({"receipt_block_until_ms": 1797547445000u64}),
                json!({}),
            ),
            (
                "failed",
                json!({"receipt_peer_action": "blocked", "receipt_block_until_ms": past_safe}),
                json!({"receipt_peer_action": "blocked"}),
            ),
            (
                "failed",
                json!({"receipt_peer_action": 1, "receipt_block_until_ms": past_safe}),
                json!({}),
            ),
        ] {
            let (trail, sealed) = (AuditTrail::default(), Sealed::default());
            trail.on_event(&pending("ex", "at"), &keeping(&sealed));
            trail.on_sealed("ex", "capsule", &keeping(&sealed));
            let mut event = verdict("ex", "at", status);
            for (key, value) in sent.as_object().unwrap() {
                event[key] = value.clone();
            }
            trail.on_event(&event, &keeping(&sealed));
            let mut expected = json!({"status": status, "attempt_id": "at",
                "target_peer_id": PEER_A, "basis": "host_reported"});
            for (key, value) in kept.as_object().unwrap() {
                expected[key] = value.clone();
            }
            assert_eq!(sealed.borrow()[0].0, expected, "{sent}");
        }
    }

    #[test]
    fn a_verdict_from_another_peer_or_attempt_is_unverified_without_its_digests() {
        for (key, value) in [
            ("target_peer_id", PEER_B),
            ("receipt_audit_attempt_id", "other"),
        ] {
            let (trail, sealed) = (AuditTrail::default(), Sealed::default());
            trail.on_event(&pending("ex", "at"), &keeping(&sealed));
            trail.on_sealed("ex", "capsule", &keeping(&sealed));
            let mut event = verdict("ex", "at", "passed");
            event["receipt_digest"] = json!("d1");
            event["receipt_peer_action"] = json!("blocked");
            event[key] = json!(value);
            trail.on_event(&event, &keeping(&sealed));
            assert_eq!(
                sealed.borrow()[0].0,
                json!({"status": "unverified", "attempt_id": "at", "target_peer_id": PEER_A,
                       "basis": "host_reported"}),
                "{key}"
            );
        }
    }

    #[test]
    fn a_finished_exchange_without_the_pending_verdict_is_unverified() {
        let (trail, sealed) = (AuditTrail::default(), Sealed::default());
        trail.on_event(&pending("ex", "at"), &keeping(&sealed));
        trail.on_sealed("ex", "capsule", &keeping(&sealed));
        trail.on_event(
            &json!({"phase": "exchange_finished", "exchange_id": "ex"}),
            &keeping(&sealed),
        );
        assert_eq!(statuses(&sealed), ["unverified"]);
    }

    #[test]
    fn a_verdict_never_seen_pending_is_unverified_in_either_order() {
        for verdict_first in [true, false] {
            let (trail, sealed) = (AuditTrail::default(), Sealed::default());
            if verdict_first {
                trail.on_event(&verdict("ex", "at", "passed"), &keeping(&sealed));
                trail.on_sealed("ex", "capsule", &keeping(&sealed));
            } else {
                trail.on_sealed("ex", "capsule", &keeping(&sealed));
                trail.on_event(&verdict("ex", "at", "passed"), &keeping(&sealed));
            }
            // Sealed first, the verdict-first entry has no record to wait on.
            assert_eq!(statuses(&sealed), ["unverified"], "{verdict_first}");
        }
    }

    #[test]
    fn a_verdict_naming_another_served_exchange_leaves_this_one_unverified() {
        let (trail, sealed) = (
            AuditTrail::with_bound(Duration::from_millis(50)),
            Sealed::default(),
        );
        trail.on_event(&pending("ex", "at"), &keeping(&sealed));
        trail.on_sealed("ex", "capsule", &keeping(&sealed));
        trail.on_event(&verdict("other", "at", "passed"), &keeping(&sealed));
        assert!(sealed.borrow().is_empty());
        std::thread::sleep(Duration::from_millis(60));
        trail.sweep(&keeping(&sealed));
        assert_eq!(statuses(&sealed), ["unverified"]);
    }

    #[test]
    fn a_verdict_after_the_bound_follows_the_unverified_record() {
        for swept in [true, false] {
            let (trail, sealed) = (AuditTrail::with_bound(Duration::ZERO), Sealed::default());
            trail.on_event(&pending("ex", "at"), &keeping(&sealed));
            trail.on_sealed("ex", "capsule", &keeping(&sealed));
            if swept {
                trail.sweep(&keeping(&sealed));
                trail.sweep(&keeping(&sealed));
            }
            trail.on_event(&verdict("ex", "at", "passed"), &keeping(&sealed));
            trail.on_event(&verdict("ex", "at", "passed"), &keeping(&sealed));
            trail.sweep(&keeping(&sealed));
            let sealed = sealed.borrow();
            // The late redelivery follows no pending entry and finds the
            // exchange sealed with nothing held: nothing more is written.
            assert_eq!(sealed.len(), 2, "{swept} {sealed:?}");
            assert_eq!(sealed[0].0["status"], "unverified");
            assert_eq!(sealed[0].2, None);
            assert_eq!(sealed[1].0["status"], "passed");
            assert_eq!(
                (sealed[1].1.as_str(), sealed[1].2.as_deref()),
                ("capsule", Some("v-1"))
            );
        }
    }

    #[test]
    fn a_failed_timeout_write_is_retried_before_the_late_verdict() {
        let (trail, sealed) = (
            AuditTrail::with_bound(Duration::from_millis(50)),
            Sealed::default(),
        );
        trail.on_event(&pending("ex", "at"), &keeping(&sealed));
        trail.on_sealed("ex", "capsule", &keeping(&sealed));
        std::thread::sleep(Duration::from_millis(60));
        trail.on_event(&verdict("ex", "at", "passed"), &|_| None);
        assert!(sealed.borrow().is_empty());
        trail.sweep(&keeping(&sealed));
        assert_eq!(statuses(&sealed), ["unverified", "passed"]);
        assert_eq!(sealed.borrow()[1].2.as_deref(), Some("v-1"));
    }

    #[test]
    fn a_crossed_attempt_does_not_consume_the_other_exchange() {
        let (trail, sealed) = (AuditTrail::default(), Sealed::default());
        for (ex, at) in [("a", "at-a"), ("b", "at-b")] {
            trail.on_event(&pending(ex, at), &keeping(&sealed));
            trail.on_sealed(ex, &format!("capsule-{ex}"), &keeping(&sealed));
        }
        trail.on_event(&verdict("b", "at-a", "passed"), &keeping(&sealed));
        trail.on_event(&verdict("a", "at-a", "passed"), &keeping(&sealed));
        let got: Vec<(String, String)> = sealed
            .borrow()
            .iter()
            .map(|(m, c, _)| (c.clone(), m["status"].as_str().unwrap().to_string()))
            .collect();
        assert_eq!(
            got,
            [
                ("capsule-b".into(), "unverified".into()),
                ("capsule-a".into(), "passed".into())
            ]
        );
    }

    #[test]
    fn a_crossed_verdict_for_an_exchange_not_pending_leaves_the_other_alone() {
        let (trail, sealed) = (AuditTrail::default(), Sealed::default());
        trail.on_event(&pending("a", "at-a"), &keeping(&sealed));
        trail.on_sealed("a", "capsule-a", &keeping(&sealed));
        trail.on_sealed("b", "capsule-b", &keeping(&sealed));
        trail.on_event(&verdict("b", "at-a", "passed"), &keeping(&sealed));
        trail.on_event(&verdict("b", "at-a", "passed"), &keeping(&sealed));
        trail.on_event(&verdict("a", "at-a", "passed"), &keeping(&sealed));
        let got: Vec<(String, String)> = sealed
            .borrow()
            .iter()
            .map(|(m, c, _)| (c.clone(), m["status"].as_str().unwrap().to_string()))
            .collect();
        assert_eq!(
            got,
            [
                ("capsule-b".into(), "unverified".into()),
                ("capsule-a".into(), "passed".into())
            ]
        );
    }

    #[test]
    fn a_redelivered_unmatched_verdict_is_recorded_once() {
        let (trail, sealed) = (AuditTrail::default(), Sealed::default());
        trail.on_sealed("ex", "capsule", &keeping(&sealed));
        trail.on_event(&verdict("ex", "at", "passed"), &keeping(&sealed));
        trail.on_event(&verdict("ex", "at", "passed"), &keeping(&sealed));
        assert_eq!(statuses(&sealed), ["unverified"]);
    }

    #[test]
    fn a_sweep_within_the_bound_records_nothing() {
        let (trail, sealed) = (AuditTrail::default(), Sealed::default());
        trail.on_event(&pending("ex", "at"), &keeping(&sealed));
        trail.on_sealed("ex", "capsule", &keeping(&sealed));
        trail.sweep(&keeping(&sealed));
        assert!(sealed.borrow().is_empty());
    }

    #[test]
    fn an_unaudited_exchange_records_nothing() {
        let (trail, sealed) = (AuditTrail::default(), Sealed::default());
        trail.on_event(&selected("ex", "ob", 1, PEER_A), &keeping(&sealed));
        trail.on_sealed("ex", "capsule", &keeping(&sealed));
        trail.on_event(
            &json!({"phase": "exchange_finished", "exchange_id": "ex"}),
            &keeping(&sealed),
        );
        assert!(sealed.borrow().is_empty());
    }

    /// A retry to an attempt the host cannot audit drops the first attempt.
    #[test]
    fn an_unaudited_retry_replaces_the_pending_attempt() {
        let (trail, sealed) = (AuditTrail::default(), Sealed::default());
        trail.on_event(&pending("ex", "at"), &keeping(&sealed));
        trail.on_event(&selected("ex", "ob", 2, PEER_B), &keeping(&sealed));
        trail.on_sealed("ex", "capsule", &keeping(&sealed));
        assert!(trail.lock().audits.is_empty());
    }

    #[test]
    fn the_pending_audits_are_bounded() {
        let (trail, sealed) = (AuditTrail::default(), Sealed::default());
        for i in 0..(MAX_HELD + 5) {
            trail.on_event(
                &pending(&format!("ex-{i}"), &format!("at-{i}")),
                &keeping(&sealed),
            );
        }
        assert_eq!(trail.lock().audits.len(), MAX_HELD);
    }

    /// capsules-plugin#616: a failed audit's evidence is fetched by the worker
    /// on every path that dispatches the verdict, once, and sealed in order.
    mod evidence {
        use super::*;
        use crate::receipt_evidence::{install, Seal, Source};
        use std::sync::{atomic::AtomicUsize, atomic::Ordering, Arc, Mutex as StdMutex};

        const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

        struct Fake {
            fetches: Arc<AtomicUsize>,
            answer: Result<&'static [u8], &'static str>,
        }

        impl Source for Fake {
            async fn fetch(&self, _digest: &str, out: &mut tokio::fs::File) -> Result<u64, String> {
                {
                    use tokio::io::AsyncWriteExt;
                    self.fetches.fetch_add(1, Ordering::SeqCst);
                    match self.answer {
                        Ok(bytes) => {
                            out.write_all(bytes).await.map_err(|e| e.to_string())?;
                            Ok(bytes.len() as u64)
                        }
                        Err(message) => Err(message.to_string()),
                    }
                }
            }
        }

        type Records = Arc<StdMutex<Vec<(Value, String, Option<String>)>>>;

        fn worker(
            trail: &AuditTrail,
            answer: Result<&'static [u8], &'static str>,
            data: &std::path::Path,
        ) -> (Arc<AtomicUsize>, Records) {
            let fetches = Arc::new(AtomicUsize::new(0));
            let records = Records::default();
            let kept = records.clone();
            let seal: Seal = Arc::new(move |record| {
                let mut kept = kept.lock().unwrap();
                kept.push((
                    record.member,
                    record.exchange_capsule_id.to_string(),
                    record.prior_capsule_id.map(str::to_string),
                ));
                Some(format!("w-{}", kept.len()))
            });
            install(
                trail,
                Fake {
                    fetches: fetches.clone(),
                    answer,
                },
                data.to_path_buf(),
                seal,
            );
            (fetches, records)
        }

        async fn sealed_by_worker(
            records: &Records,
            count: usize,
        ) -> Vec<(Value, String, Option<String>)> {
            for _ in 0..200 {
                if records.lock().unwrap().len() >= count {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            records.lock().unwrap().clone()
        }

        fn failed(exchange: &str, attempt: &str) -> Value {
            let mut event = verdict(exchange, attempt, "failed");
            event["receipt_evidence_digest"] = json!(DIGEST);
            event
        }

        #[tokio::test]
        async fn a_verdict_before_the_seal_is_fetched_once_and_sealed_with_the_outcome() {
            let data = tempfile::tempdir().unwrap();
            let (trail, sealed) = (AuditTrail::default(), Sealed::default());
            let (fetches, records) = worker(&trail, Ok(b"proof"), data.path());
            trail.on_event(&pending("ex", "at"), &keeping(&sealed));
            trail.on_event(&failed("ex", "at"), &keeping(&sealed));
            trail.on_event(&failed("ex", "at"), &keeping(&sealed));
            assert!(sealed.borrow().is_empty());
            trail.on_sealed("ex", "capsule", &keeping(&sealed));
            let records = sealed_by_worker(&records, 1).await;
            assert!(
                sealed.borrow().is_empty(),
                "the fetch path seals nothing inline"
            );
            assert_eq!(records.len(), 1);
            assert_eq!(fetches.load(Ordering::SeqCst), 1);
            let member = &records[0].0;
            assert_eq!(member["status"], "failed");
            assert_eq!(member["receipt_evidence_digest"], DIGEST);
            assert_eq!(member["receipt_evidence_fetch"], "kept");
            assert_eq!(member["receipt_evidence_bytes"], 5);
            assert_eq!(records[0].1, "capsule");
            // Sealed, so nothing is journaled any more.
            let journal = crate::receipt_evidence::dir(data.path()).join("pending");
            for _ in 0..100 {
                if std::fs::read_dir(&journal).map_or(true, |mut d| d.next().is_none()) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(std::fs::read_dir(&journal).unwrap().next().is_none());
        }

        #[tokio::test]
        async fn a_late_failed_verdict_follows_the_unverified_record() {
            let data = tempfile::tempdir().unwrap();
            let (trail, sealed) = (AuditTrail::with_bound(Duration::ZERO), Sealed::default());
            let (fetches, records) = worker(&trail, Err("receipt evidence not found"), data.path());
            trail.on_event(&pending("ex", "at"), &keeping(&sealed));
            trail.on_sealed("ex", "capsule", &keeping(&sealed));
            trail.sweep(&keeping(&sealed));
            trail.on_event(&failed("ex", "at"), &keeping(&sealed));
            let records = sealed_by_worker(&records, 1).await;
            assert_eq!(statuses(&sealed), ["unverified"]);
            assert_eq!(records.len(), 1);
            assert_eq!(fetches.load(Ordering::SeqCst), 1);
            assert_eq!(records[0].0["receipt_evidence_fetch"], "not_found");
            assert!(records[0].0.get("receipt_evidence_bytes").is_none());
            assert_eq!(
                (records[0].1.as_str(), records[0].2.as_deref()),
                ("capsule", Some("v-1"))
            );
        }

        #[tokio::test]
        async fn only_a_failed_verdict_with_a_digest_is_fetched_and_a_mismatch_is_not() {
            let data = tempfile::tempdir().unwrap();
            let (trail, sealed) = (AuditTrail::default(), Sealed::default());
            let (fetches, records) = worker(&trail, Ok(b"proof"), data.path());
            // Passed, and failed with no digest: sealed inline, no fetch.
            for (ex, status) in [("a", "passed"), ("b", "failed")] {
                trail.on_event(&pending(ex, ex), &keeping(&sealed));
                trail.on_sealed(ex, "capsule", &keeping(&sealed));
                trail.on_event(&verdict(ex, ex, status), &keeping(&sealed));
            }
            assert_eq!(statuses(&sealed), ["passed", "failed"]);
            // A failed verdict for another attempt of the peer is unverified.
            trail.on_event(&pending("c", "c1"), &keeping(&sealed));
            trail.on_sealed("c", "capsule", &keeping(&sealed));
            trail.on_event(&failed("c", "other-attempt"), &keeping(&sealed));
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert_eq!(fetches.load(Ordering::SeqCst), 0);
            assert!(records.lock().unwrap().is_empty());
        }

        #[tokio::test]
        async fn drain_waits_for_the_verdicts_the_worker_owes() {
            let data = tempfile::tempdir().unwrap();
            let (trail, sealed) = (AuditTrail::default(), Sealed::default());
            let (_fetches, records) = worker(&trail, Ok(b"proof"), data.path());
            trail.on_event(&pending("ex", "at"), &keeping(&sealed));
            trail.on_sealed("ex", "capsule", &keeping(&sealed));
            trail.on_event(&failed("ex", "at"), &keeping(&sealed));
            crate::receipt_evidence::drain(&trail, Duration::from_secs(5)).await;
            assert_eq!(records.lock().unwrap().len(), 1);
            // After the drain a failed verdict is sealed as it came, with no
            // fetch, by the caller.
            trail.on_event(&pending("late", "l1"), &keeping(&sealed));
            trail.on_sealed("late", "capsule", &keeping(&sealed));
            trail.on_event(&failed("late", "l1"), &keeping(&sealed));
            assert_eq!(statuses(&sealed), ["failed"]);
            assert!(sealed.borrow()[0].0.get("receipt_evidence_fetch").is_none());
            assert_eq!(records.lock().unwrap().len(), 1);
        }
    }
}
