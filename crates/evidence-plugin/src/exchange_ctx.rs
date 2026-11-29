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

/// Whether the operator turned the response header on.
pub fn header_enabled() -> bool {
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
}
