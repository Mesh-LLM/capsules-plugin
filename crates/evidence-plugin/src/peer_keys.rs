//! The announced-key registry a pushed record's signature is checked against.
//!
//! A record's own `key_id` and `signature` prove that the holder of that key
//! signed that exact `capsule_id`. They do not prove who holds the key. This
//! registry is the other half: a map from a mesh peer id (its full endpoint
//! id) to the `key_id` that peer is known to sign with. The key is the
//! identity a node accepts, and the peer id a push or request arrives under
//! is a hint (D-34): [`accepted_via`] accepts a key any entry gives, or one a
//! carried controller declaration binds to such a key, and says which.
//!
//! It has two sources, merged by [`registry`]:
//!
//! - **The host's announced keys,** when the host lists the `plugin_keys.v1`
//!   capability: each peer's key for this plugin, bound to that peer by its
//!   own node key and checked by the host before it lists it at
//!   `GET /api/plugin-keys` ([`announced`]); a peer the host stops listing
//!   loses its key after [`announced::UNLISTED_TTL`]. Off a host without the
//!   capability, nothing is read.
//! - **The operator's map,** `CAPSULES_PEER_KEYS`: a JSON object mapping peer
//!   id to that peer's key: the raw Ed25519 public key (its `key_id`),
//!   lowercase hex, e.g. `{"node-a": "3a1f…", "node-b": "9c02…"}`, or a list
//!   of one Ed25519 and one ML-DSA key, `{"node-b": ["9c02…", "<ML-DSA-65
//!   public key, 3904 hex>"]}`. An ML-DSA key is given whole, since a record
//!   names it only by its COSE Key Thumbprint (RFC 9679): its `key_id` is
//!   that thumbprint ([`entry_key_ids`]), and the key itself is a candidate
//!   the record's envelope is checked under ([`ml_dsa_keys_in`]). It still
//!   works alone, and is the fallback for a peer whose host announces
//!   nothing. The name may be any label: the stopgap for a node with no
//!   stable peer id.
//!
//! A peer absent from both is unknown. A peer the two sources give different
//! keys is "cannot verify" until the operator removes the stale entry: never
//! a choice between them. Only keys of one algorithm can differ: a host
//! announces an Ed25519 key alone, so an ML-DSA key the operator names
//! beside it is a second key of that peer, not a conflict. Every way the operator's value can fail (empty,
//! not JSON, not an object, the entry not a non-empty string) means "cannot
//! verify", never a guessed or default key.

/// The environment variable the registry is read from.
pub const ENV_PEER_KEYS: &str = "CAPSULES_PEER_KEYS";

/// No announced keys: for a receiver whose registry is the operator's map
/// alone.
#[cfg(test)]
pub const NONE_ANNOUNCED: &std::collections::BTreeMap<String, String> =
    &std::collections::BTreeMap::new();

/// The registry every check reads: the operator's map ([`ENV_PEER_KEYS`])
/// merged with the keys the host announced ([`announced::snapshot`]), as the
/// raw JSON object [`announced_key_in`] and [`peer_id_for_key_in`] take.
/// `None` when neither has anything.
pub fn registry() -> Option<String> {
    let configured = crate::settings::var(ENV_PEER_KEYS).ok();
    merged(configured.as_deref(), &announced::snapshot())
}

/// [`registry`] from its two sources. An operator value that is set but
/// unusable stays unusable (`Some` of itself, so every lookup is "cannot
/// verify"); a peer the two give different keys gets an empty key, which no
/// lookup accepts.
pub fn merged(
    configured: Option<&str>,
    announced: &std::collections::BTreeMap<String, String>,
) -> Option<String> {
    let configured = configured.filter(|raw| !raw.is_empty());
    let mut map = match configured {
        None => serde_json::Map::new(),
        Some(raw) => match serde_json::from_str::<serde_json::Value>(raw) {
            Ok(serde_json::Value::Object(map)) => map,
            _ => return Some(raw.to_string()),
        },
    };
    if configured.is_none() && announced.is_empty() {
        return None;
    }
    for (peer, key) in announced {
        let agreed = match map.get(peer) {
            None => serde_json::Value::String(key.clone()),
            Some(serde_json::Value::String(set)) if set == key => {
                serde_json::Value::String(key.clone())
            }
            // The operator's list agrees when its Ed25519 keys are the
            // announced one or none: its ML-DSA keys stay beside it.
            Some(serde_json::Value::Array(set)) if listed_agrees(set, key) => {
                let mut agreed = vec![serde_json::Value::String(key.clone())];
                agreed.extend(
                    set.iter()
                        .filter(|v| v.as_str().is_some_and(|v| ml_dsa_public(v).is_some()))
                        .cloned(),
                );
                serde_json::Value::Array(agreed)
            }
            // A conflict that ML-DSA keys alone cannot be: an operator's
            // single ML-DSA key beside an announced Ed25519 one.
            Some(serde_json::Value::String(set)) if ml_dsa_public(set).is_some() => {
                serde_json::Value::Array(vec![
                    serde_json::Value::String(key.clone()),
                    serde_json::Value::String(set.clone()),
                ])
            }
            Some(_) => serde_json::Value::String(String::new()),
        };
        map.insert(peer.clone(), agreed);
    }
    Some(serde_json::Value::Object(map).to_string())
}

/// Whether the operator's list `set` agrees with the announced key `key`:
/// every entry is a string, and each that is not an ML-DSA key is `key`.
fn listed_agrees(set: &[serde_json::Value], key: &str) -> bool {
    set.iter().all(|v| match v.as_str() {
        Some(v) => v == key || ml_dsa_public(v).is_some(),
        None => false,
    })
}

/// The raw ML-DSA-65 or ML-DSA-87 public key `hex` names (1952 or 2592
/// bytes), `None` for anything else.
fn ml_dsa_public(hex: &str) -> Option<Vec<u8>> {
    if hex.len() != 2 * 1952 && hex.len() != 2 * 2592 {
        return None;
    }
    hex::decode(hex).ok()
}

/// The `key_id` values a registry entry's key `value` is known by: itself
/// for an Ed25519 key (or any value that is not an ML-DSA key, which then
/// matches nothing but itself), and for an ML-DSA key the hex of its COSE
/// Key Thumbprint, under SHA-256, and for ML-DSA-87 under SHA-384 too (the
/// CNSA 2.0 form).
pub fn entry_key_ids(value: &str) -> Vec<String> {
    use agent_action_capsule::cosekey;
    let Some(key) = ml_dsa_public(value).and_then(|public| aac_ml_dsa_key(&public)) else {
        return vec![value.to_string()];
    };
    let mut hashes = vec![cosekey::ThumbprintHash::Sha256];
    if key.alg == cosekey::ALG_MLDSA87 {
        hashes.push(cosekey::ThumbprintHash::Sha384);
    }
    hashes
        .into_iter()
        .filter_map(|hash| cosekey::thumbprint(&key, hash))
        .map(hex::encode)
        .collect()
}

/// A raw ML-DSA-65 or ML-DSA-87 public key as the AKP COSE_Key this
/// crate's agent-action-capsule takes as a candidate (its bundle verifier);
/// `None` for any other length. capsule-evidence's verifiers take their own
/// (`cose::ml_dsa_key`).
pub fn aac_ml_dsa_key(public: &[u8]) -> Option<agent_action_capsule::cosekey::Key> {
    use agent_action_capsule::cosekey;
    let alg = match public.len() {
        1952 => cosekey::ALG_MLDSA65,
        2592 => cosekey::ALG_MLDSA87,
        _ => return None,
    };
    Some(cosekey::Key {
        kty: cosekey::KTY_AKP,
        alg,
        crv: 0,
        public: public.to_vec(),
    })
}

/// The key values of one registry entry: a string, or each string of a
/// list. Anything else gives none.
fn entry_values(value: &serde_json::Value) -> Vec<&str> {
    match value {
        serde_json::Value::String(key) => vec![key.as_str()],
        serde_json::Value::Array(keys) => keys.iter().filter_map(|k| k.as_str()).collect(),
        _ => Vec::new(),
    }
}

/// Whether a registry entry gives `key_id` (an empty one never matches).
fn entry_gives(value: &serde_json::Value, key_id: &str) -> bool {
    !key_id.is_empty()
        && entry_values(value)
            .into_iter()
            .filter(|key| !key.is_empty())
            .any(|key| entry_key_ids(key).iter().any(|id| id == key_id))
}

/// Whether `key_id` is the thumbprint of an ML-DSA key `registry` names. Only
/// such a record key may be bound to a checkpoint or card under another key
/// of the same peer; an Ed25519 record key keeps that key's own.
pub fn is_ml_dsa_key_id(registry: Option<&str>, key_id: &str) -> bool {
    ml_dsa_keys_in(registry)
        .iter()
        .any(|k| entry_key_ids(&hex::encode(k)).iter().any(|id| id == key_id))
}

/// The ML-DSA public keys (raw bytes) `registry` gives `peer_id` itself: the
/// ML-DSA entries of that peer's value, in order. Empty when the peer is
/// absent or names none. The page checks a record's ML-DSA envelope under
/// exactly these (`peer-key`), never under another peer's key.
pub fn ml_dsa_keys_of(registry: Option<&str>, peer_id: &str) -> Vec<Vec<u8>> {
    let parsed = registry
        .filter(|raw| !raw.is_empty() && !peer_id.is_empty())
        .and_then(|raw| serde_json::from_str::<serde_json::Value>(raw).ok());
    let Some(serde_json::Value::Object(map)) = parsed else {
        return Vec::new();
    };
    let mut keys: Vec<Vec<u8>> = Vec::new();
    for key in map.get(peer_id).map(entry_values).unwrap_or_default() {
        if let Some(public) = ml_dsa_public(key) {
            if !keys.contains(&public) {
                keys.push(public);
            }
        }
    }
    keys
}

/// Every ML-DSA public key `registry` names (raw bytes), each a candidate a
/// record's ML-DSA envelope is checked under: its `kid` picks the one it
/// names, and acceptance ([`accepted_via`]) then binds that key's `key_id`
/// to a peer as for any key.
pub fn ml_dsa_keys_in(registry: Option<&str>) -> Vec<Vec<u8>> {
    let parsed = registry
        .filter(|raw| !raw.is_empty())
        .and_then(|raw| serde_json::from_str::<serde_json::Value>(raw).ok());
    let Some(serde_json::Value::Object(map)) = parsed else {
        return Vec::new();
    };
    let mut keys: Vec<Vec<u8>> = Vec::new();
    for value in map.values() {
        for key in entry_values(value) {
            if let Some(public) = ml_dsa_public(key) {
                if !keys.contains(&public) {
                    keys.push(public);
                }
            }
        }
    }
    keys
}

/// The keys the host announces for this plugin, read from the host's
/// `GET /api/plugin-keys` when it lists `plugin_keys.v1`.
pub mod announced {
    use std::collections::BTreeMap;
    use std::sync::{Mutex, OnceLock, PoisonError};
    use std::time::{Duration, Instant};

    /// The host capability that says it announces plugin keys.
    pub const CAPABILITY: &str = "plugin_keys.v1";
    /// The operator's console URL, over the host's ([`console_url`]).
    pub const ENV_CONSOLE_URL: &str = "CAPSULES_HOST_CONSOLE_URL";
    /// The console URL mesh-llm gives each plugin it starts (mesh-llm#3468;
    /// not in v0.81.0).
    pub const ENV_HOST_CONSOLE_URL: &str = "MESH_LLM_CONSOLE_URL";
    pub const DEFAULT_CONSOLE_URL: &str = "http://127.0.0.1:3131";
    const ROUTE: &str = "/api/plugin-keys";
    const EVERY: Duration = Duration::from_secs(30);
    const TIMEOUT: Duration = Duration::from_secs(5);
    /// How long a peer the host no longer lists keeps the key it announced.
    /// While the host answers polls, a key is honoured at most
    /// `EVERY + TIMEOUT + UNLISTED_TTL` after the host last listed it (the
    /// next poll starts `EVERY` after the last one ends); while it cannot be
    /// read, nothing expires. The clock is monotonic, so time the machine
    /// spends suspended may not count. The residual is that a peer unlisted
    /// for longer is refused until the host lists it again.
    pub const UNLISTED_TTL: Duration = Duration::from_secs(600);

    /// Each peer's announced key and when the host last listed the peer
    /// with it.
    pub(super) type Known = BTreeMap<String, (String, Instant)>;

    fn known() -> &'static Mutex<Known> {
        static KNOWN: OnceLock<Mutex<Known>> = OnceLock::new();
        KNOWN.get_or_init(|| Mutex::new(Known::new()))
    }

    /// Peer id to this plugin's announced key, as last read. Empty off a
    /// host without the capability.
    pub fn snapshot() -> BTreeMap<String, String> {
        known()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|(peer, (key, _))| (peer.clone(), key.clone()))
            .collect()
    }

    /// Record `key` as announced for `peer`, as a host answer would: for
    /// tests that need a peer whose key this node knows.
    #[cfg(test)]
    pub fn announce_for_test(peer: &str, key: &str) {
        known()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(peer.to_string(), (key.to_string(), Instant::now()));
    }

    /// The host's console API base: [`ENV_CONSOLE_URL`], else
    /// [`ENV_HOST_CONSOLE_URL`], else [`DEFAULT_CONSOLE_URL`].
    pub fn console_url() -> String {
        console_url_from(
            crate::settings::var(ENV_CONSOLE_URL).ok(),
            std::env::var(ENV_HOST_CONSOLE_URL).ok(),
        )
    }

    /// [`console_url`] over the two values; a blank one is unset.
    pub(super) fn console_url_from(operator: Option<String>, host: Option<String>) -> String {
        [operator, host]
            .into_iter()
            .flatten()
            .find(|url| !url.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_CONSOLE_URL.to_string())
    }

    fn is_key(key: &str) -> bool {
        evidence_request::registry::is_digest(key)
    }

    /// Fold one `GET /api/plugin-keys` answer into `known`: this node's own
    /// key and each listed peer's key for `plugin`. A peer the answer lists
    /// without a key for `plugin` withdrew it, and is forgotten. A peer it
    /// does not list (no longer connected) keeps the key it announced until
    /// [`UNLISTED_TTL`] after the host last listed it with that key, then is
    /// forgotten: its binding was checked when received, but the host can
    /// no longer vouch for it, and an offline owner cannot be withdrawn.
    pub(super) fn fold(known: &mut Known, answer: &serde_json::Value, plugin: &str, now: Instant) {
        let mut listed: Vec<(&str, Option<&str>)> = Vec::new();
        if let Some(own) = answer.get("node_id").and_then(|v| v.as_str()) {
            listed.push((
                own,
                answer
                    .pointer(&format!("/plugin_keys/{plugin}"))
                    .and_then(|v| v.as_str()),
            ));
        }
        if let Some(peers) = answer.get("peers").and_then(|v| v.as_object()) {
            for (peer, keys) in peers {
                listed.push((peer.as_str(), keys.get(plugin).and_then(|v| v.as_str())));
            }
        }
        for (peer, key) in listed {
            if peer.is_empty() {
                continue;
            }
            match key.filter(|key| is_key(key)) {
                Some(key) => {
                    known.insert(peer.to_string(), (key.to_string(), now));
                }
                None => {
                    known.remove(peer);
                }
            }
        }
        known.retain(|_, (_, at)| now.saturating_duration_since(*at) < UNLISTED_TTL);
    }

    /// The one warning for a run of failed reads of the host's keys. Without
    /// them every pushed record from a peer is refused `signature_unverified`
    /// (a key this node does not know), most often because the host's console
    /// is not on [`DEFAULT_CONSOLE_URL`] and the host does not say where it is.
    pub(super) fn unreachable_message(url: &str, why: &str) -> String {
        format!(
            "the host's announced plugin keys are not usable from {url} ({why}); records \
             between this node and a peer can be refused signature_unverified for a key one side \
             does not know, unless CAPSULES_PEER_KEYS names it. If mesh-llm's console is on \
             another address (its --console port), set {ENV_CONSOLE_URL} to it"
        )
    }

    /// `url` without any user name or password, for the log.
    pub(super) fn redacted(url: &str) -> String {
        match reqwest::Url::parse(url) {
            Ok(mut parsed) => {
                let _ = parsed.set_username("");
                let _ = parsed.set_password(None);
                parsed.set_query(None);
                parsed.set_fragment(None);
                parsed.to_string()
            }
            Err(_) => "<unparsable console url>".to_string(),
        }
    }

    /// The run of bad polls in a row ([`start`]) and whether it has been
    /// warned about: the first bad poll is expected (the host's console starts
    /// after the plugin), two in a row are warned once, and a good poll starts
    /// over.
    #[derive(Default)]
    pub(super) struct BadPolls {
        bad: u32,
        warned: bool,
    }

    impl BadPolls {
        /// `why` is `None` for a good poll. Returns `Some(why)` when this poll
        /// is the one to warn about.
        pub(super) fn record(&mut self, why: Option<String>) -> Option<String> {
            match why {
                None => {
                    *self = Self::default();
                    None
                }
                Some(why) => {
                    self.bad += 1;
                    (self.bad >= 2 && !std::mem::replace(&mut self.warned, true)).then_some(why)
                }
            }
        }
    }

    /// Whether the host's answer lists `own_key_id` as this plugin's key for
    /// the node it speaks for.
    pub(super) fn names_own_key(
        answer: &serde_json::Value,
        plugin: &str,
        own_key_id: &str,
    ) -> bool {
        answer
            .pointer(&format!("/plugin_keys/{plugin}"))
            .and_then(|v| v.as_str())
            == Some(own_key_id)
    }

    /// Start reading the host's announced keys, when `host_supports` says it
    /// has them; otherwise do nothing, and the operator's map alone applies.
    pub fn start(host_supports: bool, plugin: &'static str, own_key_id: String) {
        static STARTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        if STARTED.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        if !host_supports {
            tracing::info!("the host announces no plugin keys; CAPSULES_PEER_KEYS alone applies");
            return;
        }
        let url = format!("{}{ROUTE}", console_url().trim_end_matches('/'));
        tokio::spawn(async move {
            let client = match reqwest::Client::builder().timeout(TIMEOUT).build() {
                Ok(client) => client,
                Err(error) => {
                    tracing::warn!(%error, "announced plugin keys are not read");
                    return;
                }
            };
            // A poll is bad when the console cannot be read or lists no key
            // of this node's. The host's console starts after the plugin, so
            // the first bad poll is expected; two in a row are a console on
            // another port, or another node's on this one (the default port is
            // shared by every node on a machine and answers fine with a
            // different mesh's keys). Warned once per run of bad polls, so it
            // is a line in the log (#650), not a refusal nobody can explain.
            let mut polls = BadPolls::default();
            loop {
                let why = match client.get(&url).send().await {
                    Ok(response) if response.status().is_success() => {
                        match response.json::<serde_json::Value>().await {
                            Ok(answer) => {
                                {
                                    let mut known =
                                        known().lock().unwrap_or_else(PoisonError::into_inner);
                                    fold(&mut known, &answer, plugin, Instant::now());
                                }
                                (!names_own_key(&answer, plugin, &own_key_id)).then(|| {
                                    "it answers, but does not list this node's own key: another node's console, or this node's key was not announced".to_string()
                                })
                            }
                            Err(error) => {
                                tracing::debug!(%error, "unreadable announced plugin keys");
                                Some(format!("unreadable answer: {error}"))
                            }
                        }
                    }
                    Ok(response) => {
                        tracing::debug!(status = %response.status(), "announced plugin keys not listed");
                        Some(response.status().to_string())
                    }
                    Err(error) => {
                        let error = error.without_url();
                        tracing::debug!(%error, "announced plugin keys not reachable");
                        Some(error.to_string())
                    }
                };
                if let Some(why) = polls.record(why) {
                    tracing::warn!("{}", unreachable_message(&redacted(&url), &why));
                }
                tokio::time::sleep(EVERY).await;
            }
        });
    }
}

/// This node's own key, announced by the host on this plugin's behalf, so a
/// peer reads it at its own `GET /api/plugin-keys` ([`announced`]) and can
/// check what this node pushes without `CAPSULES_PEER_KEYS` naming it.
pub mod own {
    /// What became of the announce.
    #[derive(Debug, PartialEq, Eq)]
    pub enum Announced {
        /// The host took the key and announces it.
        Sent,
        /// The host does not list `plugin_keys.v1`: nothing was sent.
        HostLacksCapability,
        /// The host refused the key, or did not answer.
        Refused(String),
    }

    /// Ask the host to announce `public_key`, the raw Ed25519 key every
    /// record this node seals is signed with (its `key_id`). Public bytes
    /// only. `send` is the host call (`PluginContext::announce_plugin_key`).
    /// Off a host without the capability nothing is sent, and the node runs
    /// as before: peers then need `CAPSULES_PEER_KEYS` to name it.
    pub async fn announce<F, Fut, R, E>(
        host_supports: bool,
        public_key: [u8; 32],
        send: F,
    ) -> Announced
    where
        F: FnOnce(Vec<u8>) -> Fut,
        Fut: std::future::Future<Output = Result<R, E>>,
        E: std::fmt::Display,
    {
        let key_id = hex::encode(public_key);
        if !host_supports || cfg!(feature = "mutant-own-key-not-announced") {
            tracing::info!(
                %key_id,
                "the host announces no plugin keys; this node's key was not announced"
            );
            return Announced::HostLacksCapability;
        }
        match send(public_key.to_vec()).await {
            Ok(_) => {
                tracing::info!(%key_id, "this node's key is announced by the host");
                Announced::Sent
            }
            Err(error) => {
                tracing::warn!(%key_id, %error, "this node's key was not announced");
                Announced::Refused(error.to_string())
            }
        }
    }
}

/// The `key_id` configured for `peer_id` in `registry`, the raw value of
/// [`ENV_PEER_KEYS`] (`None` when it is unset). `None` whenever the answer is
/// not a non-empty string: see the module doc.
pub fn announced_key_in(registry: Option<&str>, peer_id: &str) -> Option<String> {
    if peer_id.is_empty() {
        return None;
    }
    let raw = registry.filter(|raw| !raw.is_empty())?;
    let parsed: serde_json::Value = serde_json::from_str(raw).ok()?;
    match parsed.as_object()?.get(peer_id)? {
        serde_json::Value::String(key_id) if !key_id.is_empty() => Some(key_id.clone()),
        // A list's Ed25519 key: the one key a peer announces.
        value @ serde_json::Value::Array(_) => entry_values(value)
            .into_iter()
            .find(|key| !key.is_empty() && ml_dsa_public(key).is_none())
            .map(str::to_string),
        _ => None,
    }
}

/// Whether `registry` gives `peer_id` the key `key_id`: its entry's Ed25519
/// key, or the thumbprint of an ML-DSA key it lists ([`entry_key_ids`]).
pub fn gives_key(registry: Option<&str>, peer_id: &str, key_id: &str) -> bool {
    if peer_id.is_empty() {
        return false;
    }
    let parsed = registry
        .filter(|raw| !raw.is_empty())
        .and_then(|raw| serde_json::from_str::<serde_json::Value>(raw).ok());
    parsed
        .as_ref()
        .and_then(|p| p.get(peer_id))
        .is_some_and(|entry| entry_gives(entry, key_id))
}

/// Whether `a` and `b` are one peer's keys: equal, or both given to one
/// peer by `registry` (a peer's Ed25519 key and the ML-DSA key listed beside
/// it). A record a peer signs with its ML-DSA key is then that peer's, where
/// its Ed25519 key is what another record names.
pub fn same_peer(registry: Option<&str>, a: &str, b: &str) -> bool {
    !a.is_empty() && (a == b || keys_of_peers_of(registry, b).iter().any(|k| k == a))
}

/// The key `key_id`'s peer is named by where a party is named by its
/// Ed25519 key: `key_id` itself, unless it is an ML-DSA key's thumbprint that
/// `registry` gives exactly one peer, and that peer has an Ed25519 key; then
/// that key.
pub fn issuing_key(registry: Option<&str>, key_id: &str) -> String {
    let peers = peers_for_key_in(registry, key_id);
    match peers.as_slice() {
        [peer] => announced_key_in(registry, peer)
            .filter(|ed25519| ml_dsa_public(ed25519).is_none())
            .unwrap_or_else(|| key_id.to_string()),
        _ => key_id.to_string(),
    }
}

/// Every `key_id` `registry` gives a peer that it gives `key_id` (its
/// Ed25519 key and the thumbprints of its ML-DSA keys), `key_id` first.
/// Empty for an empty key; just `key_id` for a key no entry gives.
pub fn keys_of_peers_of(registry: Option<&str>, key_id: &str) -> Vec<String> {
    if key_id.is_empty() {
        return Vec::new();
    }
    let mut keys = vec![key_id.to_string()];
    let parsed = registry
        .filter(|raw| !raw.is_empty())
        .and_then(|raw| serde_json::from_str::<serde_json::Value>(raw).ok());
    let Some(serde_json::Value::Object(map)) = parsed else {
        return keys;
    };
    for entry in map.values().filter(|entry| entry_gives(entry, key_id)) {
        for value in entry_values(entry).into_iter().filter(|v| !v.is_empty()) {
            for id in entry_key_ids(value) {
                if !keys.contains(&id) {
                    keys.push(id);
                }
            }
        }
    }
    keys
}

/// Every peer `registry` gives exactly `key_id`, in the registry's order.
/// Empty for an empty key, an unusable registry, or a key no entry gives.
pub fn peers_for_key_in(registry: Option<&str>, key_id: &str) -> Vec<String> {
    if key_id.is_empty() {
        return Vec::new();
    }
    let parsed = registry
        .filter(|raw| !raw.is_empty())
        .and_then(|raw| serde_json::from_str::<serde_json::Value>(raw).ok());
    let Some(serde_json::Value::Object(map)) = parsed else {
        return Vec::new();
    };
    map.into_iter()
        .filter(|(_, key)| entry_gives(key, key_id))
        .map(|(peer, _)| peer)
        .collect()
}

/// How a sender's evidence key came to be accepted (D-34): the identity a
/// node accepts is the key, and the peer id it arrived under is a hint.
/// Recorded beside what was accepted as provenance (`accepted_via`); nothing
/// gates on it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AcceptedVia {
    /// A host announced the key for some peer (`plugin_keys.v1`), and the
    /// operator's map gives that peer no other key.
    HostAnnounced,
    /// Only the operator's [`ENV_PEER_KEYS`] lists it: the stopgap for a
    /// node with no stable peer id, never a binding.
    OperatorStopgap,
    /// A carried controller declaration (`controller_binding`) binds it to
    /// `anchor_key`, a key accepted one of the other two ways.
    ControllerDeclaration {
        binding_digest: String,
        anchor_key: String,
    },
}

impl AcceptedVia {
    /// The recorded token.
    pub fn token(&self) -> &'static str {
        match self {
            AcceptedVia::HostAnnounced => "host_announced",
            AcceptedVia::OperatorStopgap => "operator_stopgap",
            AcceptedVia::ControllerDeclaration { .. } => "controller_declaration",
        }
    }
}

/// A key this node accepts, how, and the peers it is bound to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Accepted {
    pub via: AcceptedVia,
    /// The peers the key (or, for a declaration, its anchor key) is bound to
    /// in the registry: the host's peers when a host announced it, else the
    /// operator's names for it. Never empty.
    pub peers: Vec<String>,
    /// The carried declaration, when it applies and binds the key, however
    /// the key was accepted: a sender's operator binding (loop step 12)
    /// rides beside a key its host announced too
    /// (Mesh-LLM/capsules-plugin#113). Recorded, never gated on.
    pub binding: Option<crate::controller_binding::Applied>,
}

/// Whether this node accepts `key_id`, from the operator's map
/// (`configured`, raw) and the host's announced keys, or through
/// `declaration`, a carried `controller-binding/0` record that applies at
/// `now` (no time: no declaration is used) and binds `key_id` to a key
/// accepted those ways. `own_key` (this node's) is never accepted, nor used
/// as a declaration's anchor, and a key
/// a carried declaration binds to it is not accepted however else it is
/// known ([`binds_to_own`]): it is this node's side, never a counterparty.
pub fn accepted_via(
    configured: Option<&str>,
    announced: &std::collections::BTreeMap<String, String>,
    key_id: &str,
    own_key: &str,
    declaration: Option<&serde_json::Value>,
    now: Option<evidence_request::time::UtcTime>,
) -> Option<Accepted> {
    let registry = merged(configured, announced);
    let direct = |key: &str| -> Option<Accepted> {
        if key == own_key {
            return None;
        }
        direct_acceptance(registry.as_deref(), announced, key)
    };
    if key_id == own_key || binds_to_own(declaration, key_id, own_key, now) {
        return None;
    }
    let binding = declaration
        .zip(now)
        .and_then(|(declaration, now)| crate::controller_binding::applies(declaration, now))
        .filter(|applied| applied.other(key_id).is_some());
    if let Some(accepted) = direct(key_id) {
        return Some(Accepted {
            binding,
            ..accepted
        });
    }
    let applied = binding?;
    let anchor = applied.other(key_id)?.to_string();
    let anchored = direct(&anchor)?;
    Some(Accepted {
        via: AcceptedVia::ControllerDeclaration {
            binding_digest: applied.digest.clone(),
            anchor_key: anchor,
        },
        peers: anchored.peers,
        binding: Some(applied),
    })
}

/// How `registry` (the merged one) binds `key` directly, with no carried
/// declaration: to the host's peers when a host announced it (an operator
/// label never adds a second name to such a key), else to the operator's
/// names for it. `None` when no entry gives it.
fn direct_acceptance(
    registry: Option<&str>,
    announced: &std::collections::BTreeMap<String, String>,
    key: &str,
) -> Option<Accepted> {
    let peers = peers_for_key_in(registry, key);
    if peers.is_empty() {
        return None;
    }
    let hosted: Vec<String> = peers
        .iter()
        .filter(|p| announced.get(*p).map(String::as_str) == Some(key))
        .cloned()
        .collect();
    Some(if hosted.is_empty() {
        Accepted {
            via: AcceptedVia::OperatorStopgap,
            peers,
            binding: None,
        }
    } else {
        Accepted {
            via: AcceptedVia::HostAnnounced,
            peers: hosted,
            binding: None,
        }
    })
}

/// The key `peer` announced for this plugin through the host
/// (`plugin_keys.v1`), when the registry binds it to `peer` by the record-push
/// door's own rule ([`accepted_via`]'s direct check): a host announcement,
/// which `peer` signed with its own node key. The operator's map alone is a
/// stopgap label, never `peer`'s own announcement, so it gives no key here.
/// `None` when the host lists no key for `peer`, the operator's map gives
/// `peer` a different one, or the key is bound to another node: never a
/// guess.
pub fn key_bound_to(
    configured: Option<&str>,
    announced: &std::collections::BTreeMap<String, String>,
    peer: &str,
) -> Option<String> {
    let registry = merged(configured, announced);
    let key = announced_key_in(registry.as_deref(), peer)?;
    let accepted = direct_acceptance(registry.as_deref(), announced, &key)?;
    (accepted.via == AcceptedVia::HostAnnounced && accepted.peers.iter().any(|p| p == peer))
        .then_some(key)
}

/// Whether `declaration` is a controller declaration that applies at `now`
/// and binds `key_id` to `own_key`, this node's own key. Its holders signed
/// that the two keys have one controller (CB v0 §6.2): a key so bound is
/// this node's side, so it is accepted from no one, however else it is
/// known.
pub fn binds_to_own(
    declaration: Option<&serde_json::Value>,
    key_id: &str,
    own_key: &str,
    now: Option<evidence_request::time::UtcTime>,
) -> bool {
    let (Some(declaration), Some(now)) = (declaration, now) else {
        return false;
    };
    !own_key.is_empty()
        && crate::controller_binding::applies(declaration, now)
            .is_some_and(|applied| applied.other(key_id) == Some(own_key))
}

/// The one announced peer whose key is `key_id` in `registry`: this node's
/// own id from its own key. `None` when no peer, or more than one, announces
/// it: never a guess.
pub fn peer_id_for_key_in(registry: Option<&str>, key_id: &str) -> Option<String> {
    if key_id.is_empty() {
        return None;
    }
    let raw = registry.filter(|raw| !raw.is_empty())?;
    let parsed: serde_json::Value = serde_json::from_str(raw).ok()?;
    let mut named = parsed
        .as_object()?
        .iter()
        .filter(|(_, key)| entry_gives(key, key_id))
        .map(|(peer, _)| peer.clone());
    match (named.next(), named.next()) {
        (Some(peer), None) => Some(peer),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A console on another port is a named, actionable line in the log, and
    /// it is said once per run of failures (#650).
    #[test]
    fn a_console_that_lacks_this_nodes_key_is_not_this_nodes_host() {
        let answer = serde_json::json!({"node_id": "n", "plugin_keys": {"capsules": "aa"}});
        assert!(announced::names_own_key(&answer, "capsules", "aa"));
        assert!(!announced::names_own_key(&answer, "capsules", "bb"));
        assert!(!announced::names_own_key(
            &serde_json::json!({}),
            "capsules",
            "aa"
        ));
    }

    #[test]
    fn two_bad_polls_in_a_row_warn_once_and_a_good_poll_starts_over() {
        let mut polls = announced::BadPolls::default();
        let bad = || Some("down".to_string());
        assert_eq!(polls.record(bad()), None, "the first bad poll is expected");
        assert_eq!(polls.record(bad()).as_deref(), Some("down"));
        assert_eq!(polls.record(bad()), None, "once per run");
        assert_eq!(polls.record(None), None);
        assert_eq!(polls.record(bad()), None, "a good poll started over");
        assert_eq!(polls.record(bad()).as_deref(), Some("down"));
    }

    #[test]
    fn the_console_url_is_the_operators_then_the_hosts_then_the_default() {
        let some = |url: &str| Some(url.to_string());
        let (mine, hosts) = ("http://127.0.0.1:4000", "http://127.0.0.1:5000");
        let url = announced::console_url_from;
        assert_eq!(url(some(mine), some(hosts)), mine);
        assert_eq!(url(None, some(hosts)), hosts);
        assert_eq!(url(some(" "), some(hosts)), hosts);
        assert_eq!(url(None, some("")), announced::DEFAULT_CONSOLE_URL);
        assert_eq!(url(None, None), announced::DEFAULT_CONSOLE_URL);
    }

    #[test]
    fn the_logged_console_url_carries_no_credentials() {
        let url = announced::redacted("http://user:secret@127.0.0.1:3131/api/plugin-keys");
        assert!(!url.contains("secret") && !url.contains("user"), "{url}");
        assert!(url.contains("127.0.0.1:3131"), "{url}");
        let url = announced::redacted("http://127.0.0.1:3131/api/plugin-keys?token=abc#frag");
        assert!(!url.contains("abc") && !url.contains("frag"), "{url}");
    }

    #[test]
    fn an_unreachable_console_is_named_with_its_remedy() {
        let message =
            announced::unreachable_message("http://127.0.0.1:3131/api/plugin-keys", "refused");
        assert!(
            message.contains("http://127.0.0.1:3131/api/plugin-keys"),
            "{message}"
        );
        assert!(message.contains(announced::ENV_CONSOLE_URL), "{message}");
        assert!(message.contains("signature_unverified"), "{message}");
    }

    #[test]
    fn only_a_configured_non_empty_string_is_an_announced_key() {
        let registry = r#"{"node-a": "ab", "node-b": "", "node-c": 7}"#;
        assert_eq!(
            announced_key_in(Some(registry), "node-a").as_deref(),
            Some("ab")
        );
        assert_eq!(
            announced_key_in(Some(registry), "node-b"),
            None,
            "empty key"
        );
        assert_eq!(
            announced_key_in(Some(registry), "node-c"),
            None,
            "not a string"
        );
        assert_eq!(announced_key_in(Some(registry), "m9"), None, "unknown peer");
        assert_eq!(announced_key_in(Some(registry), ""), None, "no peer id");
        assert_eq!(announced_key_in(None, "node-a"), None, "unset");
        assert_eq!(announced_key_in(Some(""), "node-a"), None, "empty");
        assert_eq!(
            announced_key_in(Some("{node-a:"), "node-a"),
            None,
            "not JSON"
        );
        assert_eq!(
            announced_key_in(Some(r#"["ab"]"#), "node-a"),
            None,
            "not an object"
        );
    }

    /// #412: only a node's own host announcement gives its key.
    #[test]
    fn key_bound_to_gives_a_node_only_a_key_bound_to_it() {
        let announced = |pairs: &[(&str, &str)]| -> std::collections::BTreeMap<String, String> {
            pairs
                .iter()
                .map(|(p, k)| (p.to_string(), k.to_string()))
                .collect()
        };
        let (a, b) = ("aa".repeat(32), "bb".repeat(32));
        // Host-announced.
        let host = announced(&[("node-b", &b)]);
        assert_eq!(key_bound_to(None, &host, "node-b"), Some(b.clone()));
        // The operator's map alone is a stopgap label, not node-b's own
        // announcement; agreeing with the host's, it changes nothing.
        let operator = format!(r#"{{"node-b": "{b}"}}"#);
        assert_eq!(
            key_bound_to(Some(&operator), &announced(&[]), "node-b"),
            None
        );
        assert_eq!(
            key_bound_to(Some(&operator), &host, "node-b"),
            Some(b.clone())
        );
        // An operator label on a key a host announced for another node does
        // not bind that key to the labelled node.
        let label = format!(r#"{{"node-b": "{a}"}}"#);
        let other = announced(&[("node-a", &a)]);
        assert_eq!(key_bound_to(Some(&label), &other, "node-b"), None);
        assert_eq!(
            key_bound_to(Some(&label), &other, "node-a"),
            Some(a.clone())
        );
        // The two sources disagree: no key.
        assert_eq!(key_bound_to(Some(&label), &host, "node-b"), None);
        // No announcement at all, an unknown node, or no node id.
        assert_eq!(key_bound_to(None, &announced(&[]), "node-b"), None);
        assert_eq!(key_bound_to(None, &host, "node-z"), None);
        assert_eq!(key_bound_to(None, &host, ""), None);
    }

    /// D-34: a key is accepted by what it is, under any peer id, and the
    /// way it was accepted is said. A disagreeing operator entry vetoes,
    /// and this node's own key is never a sender's.
    #[test]
    fn a_key_is_accepted_by_value_and_says_how() {
        let now = evidence_request::time::parse_utc("2026-10-28T00:00:00Z");
        let own = "ee".repeat(32);
        let accept = |configured: Option<&str>, announced: &[(&str, &str)], key: &str| {
            accepted_via(configured, &keys_of(announced), key, &own, None, now)
        };
        let host = accept(None, &[("node-a", KA)], KA).unwrap();
        assert_eq!(host.via, AcceptedVia::HostAnnounced);
        assert_eq!(host.peers, ["node-a"]);
        let stopgap = accept(Some(&format!(r#"{{"muse-vm": "{KA}"}}"#)), &[], KA).unwrap();
        assert_eq!(stopgap.via, AcceptedVia::OperatorStopgap);
        assert_eq!(stopgap.peers, ["muse-vm"]);
        let both = accept(
            Some(&format!(r#"{{"node-a": "{KA}"}}"#)),
            &[("node-a", KA), ("node-a-2", KA)],
            KA,
        )
        .unwrap();
        assert_eq!(
            both.via,
            AcceptedVia::HostAnnounced,
            "a host binding wins the label"
        );
        assert_eq!(both.peers, ["node-a", "node-a-2"]);
        let labelled = accept(
            Some(&format!(r#"{{"my-label": "{KA}"}}"#)),
            &[("node-a", KA)],
            KA,
        )
        .unwrap();
        assert_eq!(
            labelled.peers,
            ["node-a"],
            "a label adds no name to a hosted key"
        );
        assert_eq!(accept(None, &[("node-a", KA)], KB), None, "unknown key");
        assert_eq!(
            accept(
                Some(&format!(r#"{{"node-a": "{KB}"}}"#)),
                &[("node-a", KA)],
                KA
            ),
            None,
            "a disagreeing entry vetoes"
        );
        assert_eq!(
            accept(Some("{node-a:"), &[("node-a", KA)], KA),
            None,
            "unusable map"
        );
        assert_eq!(accept(None, &[("self", &own)], &own), None, "own key");
        assert_eq!(accept(None, &[("node-a", KA)], ""), None, "no key");
    }

    /// A declaration carries acceptance from an accepted key to the other
    /// key it binds, never from this node's own key, and only with a time.
    #[test]
    fn a_declaration_extends_acceptance_from_an_accepted_key_only() {
        use ed25519_dalek::SigningKey;
        let now = evidence_request::time::parse_utc("2026-10-28T00:00:00Z");
        let (anchor, member, own) = (
            SigningKey::from_bytes(&[1; 32]),
            SigningKey::from_bytes(&[2; 32]),
            SigningKey::from_bytes(&[3; 32]),
        );
        let hex_of = |k: &SigningKey| hex::encode(k.verifying_key().to_bytes());
        let (ka, km, ko) = (hex_of(&anchor), hex_of(&member), hex_of(&own));
        let binding = crate::controller_binding::bind_for_test(
            &anchor,
            &member,
            "2026-10-01T00:00:00Z",
            "2027-10-01T00:00:00Z",
        );
        let configured = format!(r#"{{"muse-controller": "{ka}"}}"#);
        let none = keys_of(&[]);
        let got = accepted_via(Some(&configured), &none, &km, &ko, Some(&binding), now).unwrap();
        assert_eq!(got.peers, ["muse-controller"]);
        let AcceptedVia::ControllerDeclaration {
            binding_digest,
            anchor_key,
        } = got.via
        else {
            panic!("a declaration");
        };
        assert_eq!(anchor_key, ka);
        assert_eq!(binding_digest.len(), 64);
        assert_eq!(
            accepted_via(Some(&configured), &none, &km, &ko, Some(&binding), None),
            None,
            "no time, no declaration"
        );
        assert_eq!(
            accepted_via(None, &none, &km, &ko, Some(&binding), now),
            None,
            "an anchor nobody accepts"
        );
        let on_own = crate::controller_binding::bind_for_test(
            &own,
            &member,
            "2026-10-01T00:00:00Z",
            "2027-10-01T00:00:00Z",
        );
        let with_self = keys_of(&[("self", ko.as_str())]);
        assert_eq!(
            accepted_via(None, &with_self, &km, &ko, Some(&on_own), now),
            None,
            "anchored on this node's own key"
        );
        let member_announced = keys_of(&[("self", ko.as_str()), ("node-m", km.as_str())]);
        assert!(accepted_via(None, &member_announced, &km, &ko, None, now).is_some());
        assert_eq!(
            accepted_via(None, &member_announced, &km, &ko, Some(&on_own), now),
            None,
            "a known key declared one controller with this node is refused"
        );
    }

    #[test]
    fn a_key_names_a_peer_only_when_exactly_one_announces_it() {
        let registry = r#"{"node-a": "ab", "node-b": "cd", "node-c": "cd"}"#;
        assert_eq!(
            peer_id_for_key_in(Some(registry), "ab").as_deref(),
            Some("node-a")
        );
        assert_eq!(
            peer_id_for_key_in(Some(registry), "cd"),
            None,
            "two peers announce it"
        );
        assert_eq!(
            peer_id_for_key_in(Some(registry), "ef"),
            None,
            "nobody announces it"
        );
        assert_eq!(peer_id_for_key_in(Some(registry), ""), None, "no key");
        assert_eq!(peer_id_for_key_in(None, "ab"), None, "unset");
    }

    fn keys_of(pairs: &[(&str, &str)]) -> std::collections::BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(p, k)| (p.to_string(), k.to_string()))
            .collect()
    }

    fn known_of(pairs: &[(&str, &str)], at: std::time::Instant) -> announced::Known {
        pairs
            .iter()
            .map(|(p, k)| (p.to_string(), (k.to_string(), at)))
            .collect()
    }

    fn keys_in(known: &announced::Known) -> std::collections::BTreeMap<String, String> {
        known
            .iter()
            .map(|(p, (k, _))| (p.clone(), k.clone()))
            .collect()
    }

    const KA: &str = "aa00000000000000000000000000000000000000000000000000000000000000";
    const KB: &str = "bb00000000000000000000000000000000000000000000000000000000000000";

    #[test]
    fn announced_keys_fill_in_beside_the_operator_map() {
        let registry = merged(
            Some(&format!(r#"{{"node-a": "{KA}"}}"#)),
            &keys_of(&[("node-b", KB)]),
        );
        assert_eq!(
            announced_key_in(registry.as_deref(), "node-a").as_deref(),
            Some(KA)
        );
        assert_eq!(
            announced_key_in(registry.as_deref(), "node-b").as_deref(),
            Some(KB)
        );
        let alone = merged(None, &keys_of(&[("node-b", KB)]));
        assert_eq!(
            announced_key_in(alone.as_deref(), "node-b").as_deref(),
            Some(KB),
            "no operator map"
        );
        assert_eq!(merged(None, &keys_of(&[])), None, "nothing from either");
    }

    #[test]
    fn two_sources_that_disagree_about_a_peer_verify_nothing_for_it() {
        let registry = merged(
            Some(&format!(r#"{{"node-a": "{KA}", "node-b": "{KB}"}}"#)),
            &keys_of(&[("node-a", KB), ("node-b", KB)]),
        );
        assert_eq!(
            announced_key_in(registry.as_deref(), "node-a"),
            None,
            "disagree"
        );
        assert_eq!(
            announced_key_in(registry.as_deref(), "node-b").as_deref(),
            Some(KB),
            "agree"
        );
        assert_eq!(
            peer_id_for_key_in(registry.as_deref(), KA),
            None,
            "the stale key names nobody"
        );
    }

    #[test]
    fn an_unusable_operator_map_stays_unusable_beside_announced_keys() {
        let registry = merged(Some("{node-a:"), &keys_of(&[("node-b", KB)]));
        assert_eq!(announced_key_in(registry.as_deref(), "node-b"), None);
    }

    #[test]
    fn the_hosts_answer_folds_in_own_and_peer_keys_for_this_plugin_only() {
        let now = std::time::Instant::now();
        let mut known = known_of(&[("gone", KA), ("withdrew", KA)], now);
        let answer = serde_json::json!({
            "node_id": "self",
            "plugin_keys": {"capsules": KA, "other": KB},
            "peers": {
                "node-b": {"capsules": KB},
                "node-c": {"other": KB},
                "withdrew": {},
                "short": {"capsules": "ab"},
            }
        });
        announced::fold(&mut known, &answer, "capsules", now);
        assert_eq!(
            keys_in(&known),
            keys_of(&[("gone", KA), ("node-b", KB), ("self", KA)]),
            "own key in; a peer with another plugin's key only, a withdrawn key and a malformed key out; \
             a peer no longer listed keeps the key it announced within the TTL"
        );
    }

    #[test]
    fn an_unlisted_peers_key_expires_after_the_ttl_and_a_listed_one_does_not() {
        use std::time::Instant;
        let t0 = Instant::now();
        let mut known = announced::Known::new();
        let both = serde_json::json!({"node_id": "self", "peers": {
            "offline": {"capsules": KA}, "online": {"capsules": KB}}});
        announced::fold(&mut known, &both, "capsules", t0);
        assert_eq!(known.len(), 2);
        // The host keeps listing `online` and stops listing `offline`.
        let only_online = serde_json::json!({"node_id": "self", "peers": {
            "online": {"capsules": KB}}});
        let before = t0 + announced::UNLISTED_TTL - std::time::Duration::from_secs(1);
        announced::fold(&mut known, &only_online, "capsules", before);
        assert_eq!(
            keys_in(&known),
            keys_of(&[("offline", KA), ("online", KB)]),
            "within the TTL"
        );
        let after = t0 + announced::UNLISTED_TTL;
        announced::fold(&mut known, &only_online, "capsules", after);
        assert_eq!(
            keys_in(&known),
            keys_of(&[("online", KB)]),
            "the unlisted key expired"
        );
        // A returning peer is refused until the host lists it again.
        announced::fold(&mut known, &both, "capsules", after);
        assert_eq!(
            keys_in(&known),
            keys_of(&[("offline", KA), ("online", KB)]),
            "re-announced"
        );
    }

    /// What `own::announce` handed the host, if anything, and its outcome.
    async fn announce_capturing(
        host_supports: bool,
        public_key: [u8; 32],
        host_answer: Result<(), &str>,
    ) -> (own::Announced, Option<Vec<u8>>) {
        let mut sent = None;
        let announced = own::announce(host_supports, public_key, |bytes| {
            sent = Some(bytes);
            async move { host_answer }
        })
        .await;
        (announced, sent)
    }

    /// A node, as a peer's receiver sees it after one push: its own state
    /// (keys and all) in a scratch directory, and the corpus's verified
    /// bare half sealed again with that node's key, so the half is one this
    /// node signed.
    struct Sender {
        _dir: tempfile::TempDir,
        state: crate::capsule_evidence::CapsuleState,
        peer_id: String,
        body: Vec<u8>,
    }

    fn sender() -> Sender {
        use crate::record_push_parity::{body_bytes, parity_dir, read_json};
        let corpus = read_json(&parity_dir().join("corpus/record_push.json"));
        let push = corpus["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["name"] == "bare_valid")
            .expect("corpus case bare_valid")["pushes"][0]
            .clone();
        let dir = tempfile::tempdir().unwrap();
        let state = crate::capsule_evidence::CapsuleState::open(dir.path(), "sender").unwrap();
        let body = sealed_by(&body_bytes(&push), state.signing_key());
        Sender {
            _dir: dir,
            state,
            peer_id: push["sender"].as_str().unwrap().to_string(),
            body,
        }
    }

    /// The half in `body`, sealed again with `key`: what that key's holder
    /// can push.
    fn sealed_by(body: &[u8], key: &ed25519_dalek::SigningKey) -> Vec<u8> {
        let mut half: serde_json::Value = serde_json::from_slice(body).unwrap();
        half["capsule_id"] =
            serde_json::json!(capsule_evidence_lib::jcs::compute_capsule_id(&half).unwrap());
        capsule_evidence_lib::capsule::attach_producer_envelope(&mut half, key).unwrap();
        half.to_string().into_bytes()
    }

    /// `sender`'s push, received by a node whose registry is `registry`:
    /// `Ok(())` when it is held, else the refusal reason.
    fn push(sender: &Sender, registry: Option<&str>) -> Result<(), String> {
        push_body(&sender.peer_id, &sender.body, registry)
    }

    /// `body`, pushed by `peer_id` to a node whose registry is `registry`.
    fn push_body(peer_id: &str, body: &[u8], registry: Option<&str>) -> Result<(), String> {
        use crate::record_push_receive::{receive, Receiver, MAX_REJECTED_LOG_BYTES};
        let dir = tempfile::tempdir().unwrap();
        let key = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
        let receiver = Receiver {
            ledger_dir: dir.path(),
            signing_key: &key,
            peer_keys: registry,
            record_at_completion_off: false,
            rejected_log_limit: MAX_REJECTED_LOG_BYTES,
            announced: crate::peer_keys::NONE_ANNOUNCED,
        };
        let reply = receive(&receiver, body, Some(peer_id), "2026-10-12T00:00:00Z").unwrap();
        match reply["reason"].as_str() {
            Some(reason) => Err(reason.to_string()),
            None => {
                assert_eq!(reply["status"], "received", "{reply}");
                Ok(())
            }
        }
    }

    /// The sender announces its key, its host lists it to the receiver's host
    /// as the sender's key for this plugin (`GET /api/plugin-keys`), and the
    /// receiver folds it in: its registry, with no `CAPSULES_PEER_KEYS`.
    async fn registry_after_announce(sender: &Sender) -> Option<String> {
        let (_, sent) = announce_capturing(true, sender.state.public_key(), Ok(())).await;
        let mut known = announced::Known::new();
        if let Some(bytes) = sent {
            let answer = serde_json::json!({
                "node_id": "receiver",
                "plugin_keys": {},
                "peers": {&sender.peer_id: {crate::PLUGIN_ID: hex::encode(bytes)}},
            });
            announced::fold(
                &mut known,
                &answer,
                crate::PLUGIN_ID,
                std::time::Instant::now(),
            );
        }
        merged(None, &keys_in(&known))
    }

    #[tokio::test]
    async fn the_announce_carries_the_key_this_nodes_records_verify_against() {
        let sender = sender();
        let (announced, sent) = announce_capturing(true, sender.state.public_key(), Ok(())).await;
        assert_eq!(announced, own::Announced::Sent);
        let sent = sent.expect("the key was handed to the host");
        let half: serde_json::Value = serde_json::from_slice(&sender.body).unwrap();
        assert_eq!(
            Some(hex::encode(&sent).as_str()),
            half["key_id"].as_str(),
            "the announced bytes are the key_id a sealed record carries"
        );
        assert_eq!(
            sent,
            sender.state.signing_key().verifying_key().to_bytes(),
            "public bytes only, never the private key"
        );
    }

    #[tokio::test]
    async fn a_peers_announced_key_verifies_its_pushed_half_with_no_configured_keys() {
        let sender = sender();
        assert_eq!(
            push(&sender, None),
            Err(crate::record_push_receive::REASON_SIGNATURE_UNVERIFIED.to_string()),
            "no registry at all: the push is unverified"
        );
        let registry = registry_after_announce(&sender).await;
        assert_eq!(push(&sender, registry.as_deref()), Ok(()));
    }

    #[tokio::test]
    async fn an_announced_key_that_disagrees_with_the_configured_one_verifies_nothing() {
        let sender = sender();
        let stale_key = ed25519_dalek::SigningKey::from_bytes(&[0x11; 32]);
        let stale_body = sealed_by(&sender.body, &stale_key);
        let configured = serde_json::json!({
            &sender.peer_id: hex::encode(stale_key.verifying_key().to_bytes()),
        })
        .to_string();
        assert_eq!(
            push_body(&sender.peer_id, &stale_body, Some(&configured)),
            Ok(()),
            "the configured key alone verifies the half its holder sealed"
        );
        let announced: std::collections::BTreeMap<String, String> =
            serde_json::from_str(&registry_after_announce(&sender).await.expect("announced"))
                .unwrap();
        let registry = merged(Some(&configured), &announced);
        assert_eq!(
            push(&sender, registry.as_deref()),
            Err(crate::record_push_receive::REASON_SIGNATURE_UNVERIFIED.to_string()),
            "the announced key does not win"
        );
        assert_eq!(
            push_body(&sender.peer_id, &stale_body, registry.as_deref()),
            Err(crate::record_push_receive::REASON_SIGNATURE_UNVERIFIED.to_string()),
            "the configured key does not win"
        );
    }

    #[tokio::test]
    async fn a_host_without_the_capability_is_sent_nothing_and_a_refusal_is_returned() {
        let (announced, sent) = announce_capturing(false, [3; 32], Ok(())).await;
        assert_eq!(announced, own::Announced::HostLacksCapability);
        assert_eq!(sent, None, "nothing is sent to an older host");
        let (announced, sent) = announce_capturing(true, [3; 32], Err("not a key")).await;
        assert_eq!(announced, own::Announced::Refused("not a key".into()));
        assert!(sent.is_some());
    }
}

/// ML-DSA keys in the registry (Mesh-LLM/capsules-plugin#465).
#[cfg(test)]
mod ml_dsa_tests {
    use super::*;
    use capsule_evidence_lib::mldsa::MlDsaSigningKey;
    use std::collections::BTreeMap;

    const ED: &str = "3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a";
    const ED_OTHER: &str = "9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c";

    fn key65() -> MlDsaSigningKey {
        MlDsaSigningKey::from_seed(agent_action_capsule::cosekey::ALG_MLDSA65, &[1u8; 32]).unwrap()
    }

    fn key87() -> MlDsaSigningKey {
        MlDsaSigningKey::from_seed(agent_action_capsule::cosekey::ALG_MLDSA87, &[2u8; 32]).unwrap()
    }

    fn public(key: &MlDsaSigningKey) -> String {
        hex::encode(key.public_key())
    }

    #[test]
    fn an_ml_dsa_key_is_known_by_its_thumbprints() {
        let k65 = key65();
        assert_eq!(
            entry_key_ids(&public(&k65)),
            [capsule_evidence_lib::cose::key_id(&k65)]
        );
        let k87 = key87();
        let cnsa = key87().with_cnsa2().unwrap();
        let ids = entry_key_ids(&public(&k87));
        assert_eq!(
            ids,
            [
                capsule_evidence_lib::cose::key_id(&k87),
                capsule_evidence_lib::cose::key_id(&cnsa)
            ]
        );
        assert_eq!(ids[1].len(), 96);
        // An Ed25519 key, or anything else, is known by itself.
        assert_eq!(entry_key_ids(ED), [ED]);
    }

    #[test]
    fn a_list_entry_gives_both_keys_to_one_peer() {
        let k65 = key65();
        let thumb = capsule_evidence_lib::cose::key_id(&k65);
        let configured = serde_json::json!({"node-b": [ED, public(&k65)]}).to_string();
        let registry = merged(Some(&configured), &BTreeMap::new());
        let registry = registry.as_deref();
        assert_eq!(peers_for_key_in(registry, ED), ["node-b"]);
        assert_eq!(peers_for_key_in(registry, &thumb), ["node-b"]);
        assert_eq!(announced_key_in(registry, "node-b").as_deref(), Some(ED));
        assert!(gives_key(registry, "node-b", &thumb));
        assert!(same_peer(registry, &thumb, ED));
        assert_eq!(
            keys_of_peers_of(registry, ED),
            [ED.to_string(), thumb.clone()]
        );
        assert_eq!(issuing_key(registry, &thumb), ED);
        assert_eq!(ml_dsa_keys_in(registry), [k65.public_key().to_vec()]);
    }

    #[test]
    fn an_ml_dsa_key_beside_an_announced_one_is_no_conflict() {
        let k65 = key65();
        let thumb = capsule_evidence_lib::cose::key_id(&k65);
        let announced = BTreeMap::from([("node-b".to_string(), ED.to_string())]);
        for configured in [
            serde_json::json!({"node-b": public(&k65)}),
            serde_json::json!({"node-b": [ED, public(&k65)]}),
            serde_json::json!({"node-b": [public(&k65)]}),
        ] {
            let registry = merged(Some(&configured.to_string()), &announced);
            let registry = registry.as_deref();
            assert_eq!(
                announced_key_in(registry, "node-b").as_deref(),
                Some(ED),
                "{configured}"
            );
            assert!(same_peer(registry, &thumb, ED), "{configured}");
        }
    }

    #[test]
    fn a_differing_ed25519_key_still_clears_the_peer() {
        let k65 = key65();
        let thumb = capsule_evidence_lib::cose::key_id(&k65);
        let announced = BTreeMap::from([("node-b".to_string(), ED.to_string())]);
        let configured = serde_json::json!({"node-b": [ED_OTHER, public(&k65)]}).to_string();
        let registry = merged(Some(&configured), &announced);
        let registry = registry.as_deref();
        assert_eq!(announced_key_in(registry, "node-b"), None);
        assert!(peers_for_key_in(registry, ED).is_empty());
        assert!(peers_for_key_in(registry, &thumb).is_empty());
        assert!(ml_dsa_keys_in(registry).is_empty());
    }

    #[test]
    fn keys_under_two_names_are_not_one_peers() {
        let k65 = key65();
        let thumb = capsule_evidence_lib::cose::key_id(&k65);
        let configured = serde_json::json!({"node-b": ED, "node-c": public(&k65)}).to_string();
        let registry = merged(Some(&configured), &BTreeMap::new());
        let registry = registry.as_deref();
        assert!(!same_peer(registry, &thumb, ED));
        // A thumbprint with no Ed25519 key beside it issues as itself.
        assert_eq!(issuing_key(registry, &thumb), thumb);
    }

    #[test]
    fn the_own_key_and_an_unknown_ml_dsa_key_are_not_accepted() {
        let k65 = key65();
        let thumb = capsule_evidence_lib::cose::key_id(&k65);
        let configured = serde_json::json!({"node-b": [ED, public(&k65)]}).to_string();
        let none = BTreeMap::new();
        assert!(accepted_via(Some(&configured), &none, &thumb, ED_OTHER, None, None).is_some());
        let other = capsule_evidence_lib::cose::key_id(&key87());
        assert!(accepted_via(Some(&configured), &none, &other, ED_OTHER, None, None).is_none());
        assert!(accepted_via(Some(&configured), &none, &thumb, &thumb, None, None).is_none());
    }
}
