//! A controller declaration: the Controller Binding v0 record (AAC
//! `spec/controller-binding-v0.md`, cited as CB), checked as CB §3, §4 and
//! §6 say, so a key the holders of two keys bound together can be accepted
//! in place of a key some host announced for a peer id (D-34).
//!
//! A binding record shows that whoever held each of its two keys signed it,
//! and nothing more (CB §7): never who holds either key. This node uses one
//! only to extend acceptance from a key it already accepts to the other key
//! the same record binds (`peer_keys::accepted_via`), and records that it
//! did. Nothing gates on it beyond that.
//!
//! **What is used.** Only the claim `same_controller_asserted` under
//! `dual_signature/0`, the declaration D-29 names. Each bound key signs as
//! its key type says (CB §3.3, §4.1): an `ed25519` key with Ed25519, a
//! `bip340` key, such as an operator's Nostr identity, with a Nostr event, a
//! `p256` key with ECDSA P-256/SHA-256, low-S only (agent-action-capsule PR 949).
//! A record that is malformed, signed by one key, outside its window at the time asked about,
//! or under a method this node does not implement does not apply (CB §6.2).
//! No revocation statement reaches this node on any channel, so revocation
//! is never checked: a binding is used until its window ends (CB §5 and
//! CB-1).
//!
//! **Where it travels.** As the member [`MEMBER`] of a pushed bundle
//! (`record_push_receive`) or of a signed evidence request
//! (`requester_auth`), as the record object itself. This node sends its
//! own binding ([`held_applying`]) only in the bundles it pushes to an
//! exchange's counterparty (`record_push_bridge::push_capsule_to_peer`),
//! never in a request or an answer: the record names the operator's Nostr
//! key. A receiver seals only the binding's digest, and whether it names
//! the same other key as its own binding ([`same_controller`], which compares
//! the key strings: a 66-character `p256` key is never a 64-character one), never a published key (`bip340` or
//! `p256`, Mesh-LLM/capsules-plugin#113).
//!
//! **This node's own binding** (loop step 12, Mesh-LLM/capsules-plugin#54).
//! A node holds at most one binding of its own key to its operator's, in
//! [`HELD_FILE`] in the data directory. `join` stores one only when it
//! binds this node's key and applies ([`binds_own`]); `doctor` reports it
//! `bound`, naming the binding by its digest and never the other key, while
//! it still applies, and `unbound` with the reason otherwise. Concurrent
//! `join`s store one at a time ([`HELD_LOCK`]).
//!
//! **The ceremony.** The node key never leaves the plugin, so `join` makes
//! the node's half: given the operator's Nostr key it builds the record
//! ([`draft`]), signs it with the node key, keeps it pending in
//! [`PENDING_FILE`], and returns the unsigned Nostr event (CB §4.1) for the
//! operator's own signer. Given that event signed, it completes the record
//! ([`complete`]) and stores it as above. The window is [`WINDOW_DAYS`] from
//! the ceremony; a later binding replaces it.

use ed25519_dalek::{Signature, VerifyingKey};
use evidence_request::time::{parse_utc, UtcTime};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

/// The member a push bundle or a signed request carries a declaration in.
pub const MEMBER: &str = "controller_binding";

/// `binding_version` of every record this document reads (CB §3.1).
pub const VERSION: &str = "controller-binding/0";

/// The one claim this node uses, and its method (CB §3.2).
pub const CLAIM_SAME_CONTROLLER: &str = "same_controller_asserted";
pub const METHOD_DUAL_SIGNATURE: &str = "dual_signature/0";

const CLAIM_DELEGATED_BY: &str = "delegated_by";
const CLAIM_SAME_ORGANIZATION: &str = "same_organization_credentialed";
const METHOD_DUAL_SIGNATURE_CREDENTIAL: &str = "dual_signature_credential/0";

/// The optional member that names each bound key's type (CB §3.1, §3.3).
const KEY_TYPES: &str = "key_types";
const KEY_TYPE_ED25519: &str = "ed25519";
const KEY_TYPE_BIP340: &str = "bip340";
/// A P-256 key in the SEC 1 compressed form (CB §3.3, agent-action-capsule
/// PR 949); it signs with ECDSA/SHA-256 over the signed octets (CB §4.1).
const KEY_TYPE_P256: &str = "p256";
/// The one revocation method CB §3.1 defines.
const REVOCATION_METHOD: &str = "revocation_statement/0";
/// The kind of the Nostr event a `bip340` key signs with (CB §4.1, CB-8).
const NOSTR_KIND: u64 = 3374;
/// The largest `created_at` CB §4.1 allows, 2^53 - 1.
const MAX_CREATED_AT: u64 = (1 << 53) - 1;

const BASE_MEMBERS: [&str; 10] = [
    "binding_version",
    "claim",
    "method",
    "keys",
    "issued_at",
    "not_before",
    "not_after",
    "revocation",
    "nonce",
    "sigs",
];

/// A CB §6.1 property, in the IP §7.1 vocabulary this node uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Pass,
    Fail,
    NotChecked,
}

/// What [`evaluate`] found. `signatures` and `window` are `None` when the
/// form failed: CB §6.1 reports no other property then.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Evaluation {
    /// The binding digest (CB §4), when the record without `sigs` has a JCS
    /// form at all.
    pub digest: Option<String>,
    pub form: Status,
    pub signatures: Option<Status>,
    pub window: Option<Status>,
}

/// A binding that applies: its two keys, each one's type, and its digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Applied {
    pub keys: [String; 2],
    /// `key_types` (CB §3.3), `ed25519` for both when the record has none.
    pub key_types: [String; 2],
    pub digest: String,
}

impl Applied {
    /// The other key this binding binds `key` to, when it binds `key`.
    pub fn other(&self, key: &str) -> Option<&str> {
        match &self.keys {
            [a, b] if a == key => Some(b),
            [a, b] if b == key => Some(a),
            _ => None,
        }
    }

    /// Whether `key` is one of this binding's keys and of type `bip340`,
    /// such as an operator's Nostr identity. Tests only; the book's rule is
    /// [`Self::is_published_key`].
    #[cfg(test)]
    pub fn is_bip340(&self, key: &str) -> bool {
        self.keys
            .iter()
            .zip(&self.key_types)
            .any(|(k, t)| k == key && t == KEY_TYPE_BIP340)
    }

    /// Whether `key` is one of this binding's keys and of a type that is
    /// often a published key (`bip340` or `p256`, CB §9.3, §9.5): such a key
    /// is never sealed, only the binding's digest is
    /// (Mesh-LLM/capsules-plugin#113).
    pub fn is_published_key(&self, key: &str) -> bool {
        self.keys
            .iter()
            .zip(&self.key_types)
            .any(|(k, t)| k == key && is_published_type(t))
    }
}

/// `record` checked at each of `times` (CB §6.1): form, signatures and
/// window. Revocation is not evaluated here (see the module doc). With no
/// `times` the window is `PASS` where agent-action-capsule's verifier reports
/// `NOT_CHECKED`; the callers that pass none read only the digest, and the
/// vector test passes the halves' times.
pub fn evaluate(record: &Value, times: &[UtcTime]) -> Evaluation {
    let digest = signing_input(record).map(|input| hex::encode(Sha256::digest(input)));
    let Some(map) = record.as_object().filter(|map| well_formed(map)) else {
        return Evaluation {
            digest,
            form: Status::Fail,
            signatures: None,
            window: None,
        };
    };
    let signatures = match map["method"].as_str() {
        // Both methods sign the same way (CB §4); `well_formed` has tied the
        // method to the claim. The credential of `dual_signature_credential/0`
        // is a separate property, which this node does not evaluate (CB-3), so
        // it does not hold the signatures back, as in agent-action-capsule's
        // `signatures` (rust/evidence-request/src/controller_binding.rs at
        // 192a4268, L689-733 against L974-989).
        Some(METHOD_DUAL_SIGNATURE | METHOD_DUAL_SIGNATURE_CREDENTIAL) => both_signed(map, record),
        // An undefined method is one this node cannot check.
        _ => Status::NotChecked,
    };
    let window = match (time(&map["not_before"]), time(&map["not_after"])) {
        (Some(from), Some(until))
            if times
                .iter()
                .all(|t| from.seconds <= t.seconds && t.seconds < until.seconds) =>
        {
            Status::Pass
        }
        _ => Status::Fail,
    };
    Evaluation {
        digest,
        form: Status::Pass,
        signatures: Some(signatures),
        window: Some(window),
    }
}

/// `record`, when it is a `same_controller_asserted` binding under
/// `dual_signature/0` that applies at `at` (CB §6.2): well formed, both keys
/// signed it, and `at` is inside its window.
pub fn applies(record: &Value, at: UtcTime) -> Option<Applied> {
    if record.get("claim").and_then(Value::as_str) != Some(CLAIM_SAME_CONTROLLER) {
        return None;
    }
    let evaluation = evaluate(record, &[at]);
    if evaluation.signatures != Some(Status::Pass) || evaluation.window != Some(Status::Pass) {
        return None;
    }
    let keys = record["keys"].as_array()?;
    let key_type = |i: usize| match record.get(KEY_TYPES) {
        Some(types) => types[i].as_str().map(str::to_string),
        None => Some(KEY_TYPE_ED25519.to_string()),
    };
    Some(Applied {
        keys: [keys[0].as_str()?.to_string(), keys[1].as_str()?.to_string()],
        key_types: [key_type(0)?, key_type(1)?],
        digest: evaluation.digest?,
    })
}

/// The file in the data directory that holds this node's own binding.
pub const HELD_FILE: &str = "controller-binding.json";

/// This node's own binding as stored, when there is one. A file that does
/// not parse strictly (a duplicate member, at any depth, included, as
/// agent-action-capsule's `strict_json` at 192a4268 refuses it) reads as JSON
/// `null`, which [`binds_own`] refuses.
pub fn read_held(data_dir: &std::path::Path) -> Option<Value> {
    let bytes = std::fs::read(data_dir.join(HELD_FILE)).ok()?;
    Some(crate::strict_json::parse(&bytes).unwrap_or(Value::Null))
}

/// This node's own binding ([`read_held`]), when it binds `own_key` and
/// applies at `at` ([`binds_own`]): the record a push bundle carries whole
/// to the exchange's counterparty, and what the commitment names by digest.
pub fn held_applying(
    data_dir: &std::path::Path,
    own_key: &str,
    at: UtcTime,
) -> Option<(Value, Applied)> {
    let record = read_held(data_dir)?;
    let applied = binds_own(&record, own_key, at).ok()?;
    Some((record, applied))
}

/// Whether `carried`, a binding a counterparty's push carried for its key
/// `sender_key`, binds that key to the same other key as this node's own
/// binding ([`held_applying`] in `data_dir`) binds `own_key` to: one
/// controller on both sides of an exchange. `None` when this node holds no
/// binding that applies at `at`, or `carried` does not bind `sender_key`.
/// Only this outcome is sealed, never the other key.
pub fn same_controller(
    carried: &Applied,
    sender_key: &str,
    data_dir: &std::path::Path,
    own_key: &str,
    at: UtcTime,
) -> Option<bool> {
    let theirs = carried.other(sender_key)?;
    let (_, held) = held_applying(data_dir, own_key, at)?;
    Some(held.other(own_key)? == theirs)
}

/// `record`, when it binds `own_key` and applies at `at` (CB §6.2); why
/// not otherwise, in words a `doctor` finding or a refused `join` carries.
pub fn binds_own(record: &Value, own_key: &str, at: UtcTime) -> Result<Applied, String> {
    let evaluation = evaluate(record, &[at]);
    if evaluation.form != Status::Pass {
        return Err(
            "it is not a well-formed controller binding record (controller-binding/0)".into(),
        );
    }
    if record["claim"].as_str() != Some(CLAIM_SAME_CONTROLLER) {
        return Err(format!("its claim is not {CLAIM_SAME_CONTROLLER}"));
    }
    match evaluation.signatures {
        Some(Status::Pass) => {}
        Some(Status::NotChecked) => {
            let unknown = record[KEY_TYPES]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .find(|t| !is_known_type(t));
            return Err(match unknown {
                Some(kind) => format!("its key type {kind} is one this node does not check"),
                None => format!(
                    "its method {} is one this node does not check",
                    record["method"].as_str().unwrap_or_default()
                ),
            });
        }
        _ => return Err("its two signatures do not both verify".into()),
    }
    if evaluation.window != Some(Status::Pass) {
        return Err("it is outside its window (not_before to not_after)".into());
    }
    let applied = applies(record, at).ok_or("it does not apply")?;
    if applied.other(own_key).is_none() {
        return Err(format!("it does not bind this node's key {own_key}"));
    }
    Ok(applied)
}

/// The file in the data directory that holds a ceremony waiting for the
/// operator's signature: the record without `sigs`, and the node's signature.
pub const PENDING_FILE: &str = "controller-binding-pending.json";

/// How long a binding the ceremony makes is in effect.
pub const WINDOW_DAYS: i64 = 365;

/// A ceremony's first half: the record binding `node` to the Nostr key
/// `controller` from `now` for [`WINDOW_DAYS`], with a nonce of 128 random
/// bits, signed by `node`, and the unsigned Nostr event the operator signs.
/// Returns `(pending, event)`; `pending` is what [`complete`] takes back.
pub fn draft(
    node: &ed25519_dalek::SigningKey,
    controller: &str,
    now: &str,
) -> Result<(Value, Value), String> {
    if !is_key(controller)
        || k256::schnorr::VerifyingKey::from_bytes(&hex::decode(controller).unwrap_or_default())
            .is_err()
    {
        return Err(format!(
            "{controller} is not a BIP-340 public key (64 lowercase hex)"
        ));
    }
    let start = chrono::DateTime::parse_from_rfc3339(now)
        .map_err(|e| format!("the time {now} does not parse: {e}"))?
        .with_timezone(&chrono::Utc);
    let end = (start + chrono::Duration::days(WINDOW_DAYS))
        .format("%Y-%m-%dT%H:%M:%SZ")
        .to_string();
    let mut nonce = [0u8; 16];
    getrandom::getrandom(&mut nonce).map_err(|e| format!("no random nonce: {e}"))?;
    if hex::encode(node.verifying_key().to_bytes()) == controller {
        return Err("the controller key is this node's own key".into());
    }
    Ok(draft_with(
        node,
        controller,
        &hex::encode(nonce),
        now,
        &end,
        start.timestamp(),
    ))
}

/// [`draft`] with its nonce, window and event time given.
fn draft_with(
    node: &ed25519_dalek::SigningKey,
    controller: &str,
    nonce: &str,
    not_before: &str,
    not_after: &str,
    created_at: i64,
) -> (Value, Value) {
    use ed25519_dalek::Signer;
    let node_key = hex::encode(node.verifying_key().to_bytes());
    let mut pair = [
        (node_key, KEY_TYPE_ED25519),
        (controller.to_string(), KEY_TYPE_BIP340),
    ];
    pair.sort();
    let record = serde_json::json!({
        "binding_version": VERSION,
        "claim": CLAIM_SAME_CONTROLLER,
        "method": METHOD_DUAL_SIGNATURE,
        "keys": [pair[0].0, pair[1].0],
        "key_types": [pair[0].1, pair[1].1],
        "issued_at": not_before,
        "not_before": not_before,
        "not_after": not_after,
        "revocation": "revocation_statement/0",
        "nonce": nonce,
    });
    let input = signing_input(&record).expect("a record of strings has a JCS form");
    let event = serde_json::json!({
        "pubkey": controller,
        "created_at": created_at,
        "kind": NOSTR_KIND,
        "tags": [],
        "content": format!("{VERSION}:{}", hex::encode(Sha256::digest(&input))),
    });
    let pending = serde_json::json!({
        "record": record,
        "node_sig": hex::encode(node.sign(&input).to_bytes()),
    });
    (pending, event)
}

/// A ceremony's second half: `pending` from [`draft`] completed with the
/// operator's signed Nostr `event`, which must be the event [`draft`] asked
/// for (its key, kind, tags and content) with a `created_at` and a `sig`.
/// The record still has to pass [`binds_own`] before it is stored.
pub fn complete(pending: &Value, event: &Value) -> Result<Value, String> {
    let mut record = pending["record"].clone();
    let input = signing_input(&record).ok_or("the pending record has no JCS form")?;
    let keys = record["keys"].as_array().cloned().unwrap_or_default();
    let types = record["key_types"].as_array().cloned().unwrap_or_default();
    let controller = keys
        .iter()
        .zip(&types)
        .find(|(_, t)| *t == KEY_TYPE_BIP340)
        .map(|(k, _)| k.clone())
        .ok_or("the pending record binds no Nostr key")?;
    let content = format!("{VERSION}:{}", hex::encode(Sha256::digest(&input)));
    if event["pubkey"] != controller {
        return Err("the event is not signed by the controller key the ceremony names".into());
    }
    if event["kind"] != NOSTR_KIND || event["tags"] != serde_json::json!([]) {
        return Err(format!(
            "the event is not of kind {NOSTR_KIND} with no tags"
        ));
    }
    if event["content"] != content.as_str() {
        return Err("the event's content is not this ceremony's record".into());
    }
    let sig = serde_json::json!({"created_at": event["created_at"], "sig": event["sig"]});
    record["sigs"] = Value::Array(
        keys.iter()
            .map(|k| {
                if *k == controller {
                    serde_json::json!({"key_id": k, "sig": sig})
                } else {
                    serde_json::json!({"key_id": k, "sig": pending["node_sig"]})
                }
            })
            .collect(),
    );
    Ok(record)
}

/// Begin a ceremony in `data_dir`: [`draft`], kept pending in
/// [`PENDING_FILE`] (replacing any earlier one); returns the event to sign.
pub fn begin(
    data_dir: &std::path::Path,
    node: &ed25519_dalek::SigningKey,
    controller: &str,
    now: &str,
) -> Result<Value, String> {
    let (pending, event) = draft(node, controller, now)?;
    let _held = HELD_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    crate::network_join::write_atomically(&data_dir.join(PENDING_FILE), &pending)
        .map_err(|e| format!("the ceremony could not be kept: {e}"))?;
    Ok(event)
}

/// Finish the pending ceremony in `data_dir` with the operator's signed
/// `event`: [`complete`], then [`store_held`]. The pending ceremony is
/// removed once its binding is stored, and kept when the event is refused.
pub fn finish(
    data_dir: &std::path::Path,
    event: &Value,
    own_key: &str,
    at: UtcTime,
) -> Result<Applied, String> {
    // One lock over reading, storing and removing, so a ceremony begun in
    // between is neither completed by this event nor removed by it.
    let _held = HELD_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let pending: Value = std::fs::read(data_dir.join(PENDING_FILE))
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .ok_or("no ceremony is pending: run join with controller first")?;
    let record = complete(&pending, event)?;
    let applied = write_held(data_dir, &record, own_key, at)?;
    let _ = std::fs::remove_file(data_dir.join(PENDING_FILE));
    Ok(applied)
}

/// Held while [`store_held`] writes: the write goes through one fixed
/// temporary file, so two `join`s at once would interleave in it.
static HELD_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Store `record` as this node's own binding, after [`binds_own`].
pub fn store_held(
    data_dir: &std::path::Path,
    record: &Value,
    own_key: &str,
    at: UtcTime,
) -> Result<Applied, String> {
    let _held = HELD_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    write_held(data_dir, record, own_key, at)
}

/// [`store_held`] with [`HELD_LOCK`] already held.
fn write_held(
    data_dir: &std::path::Path,
    record: &Value,
    own_key: &str,
    at: UtcTime,
) -> Result<Applied, String> {
    let applied = binds_own(record, own_key, at)?;
    crate::network_join::write_atomically(&data_dir.join(HELD_FILE), record)
        .map_err(|e| format!("the binding could not be stored: {e}"))?;
    Ok(applied)
}

/// CB §4: UTF-8 of JCS of the record with `sigs` removed.
fn signing_input(record: &Value) -> Option<Vec<u8>> {
    let mut covered = record.as_object()?.clone();
    covered.remove("sigs");
    evidence_request::jcs::to_string(&Value::Object(covered))
        .ok()
        .map(String::into_bytes)
}

/// CB §3.1 and §3.2: exactly the members of the record's claim type, each
/// in its form. `sigs` need only be an array here; what it holds is the
/// signatures property.
fn well_formed(map: &Map<String, Value>) -> bool {
    let claim = map.get("claim").and_then(Value::as_str);
    let (added, method_for_claim): (&[&str], &str) = match claim {
        Some(CLAIM_SAME_CONTROLLER) => (&[], METHOD_DUAL_SIGNATURE),
        Some(CLAIM_DELEGATED_BY) => (&["delegator"], METHOD_DUAL_SIGNATURE),
        Some(CLAIM_SAME_ORGANIZATION) => (&["credential"], METHOD_DUAL_SIGNATURE_CREDENTIAL),
        _ => return false,
    };
    let typed = usize::from(map.contains_key(KEY_TYPES));
    if map.len() != BASE_MEMBERS.len() + added.len() + typed
        || !BASE_MEMBERS
            .iter()
            .chain(added)
            .all(|k| map.contains_key(*k))
    {
        return false;
    }
    if map["binding_version"].as_str() != Some(VERSION) {
        return false;
    }
    // A method §3.2 defines for another claim type is malformed; one it does
    // not define at all is well formed and not checked.
    match map["method"].as_str() {
        Some(m) if m == method_for_claim => {}
        Some(METHOD_DUAL_SIGNATURE | METHOD_DUAL_SIGNATURE_CREDENTIAL) | None => return false,
        Some(_) => {}
    }
    // `key_types` first, then each key in the form of the type at its
    // position (CB §3.1).
    let types: [&str; 2] = match map.get(KEY_TYPES) {
        None => [KEY_TYPE_ED25519; 2],
        Some(types) => match types.as_array().map(Vec::as_slice) {
            Some([Value::String(a), Value::String(b)]) => [a, b],
            _ => return false,
        },
    };
    let keys: Vec<&str> = match map["keys"].as_array() {
        Some(keys) if keys.len() == 2 => keys.iter().filter_map(Value::as_str).collect(),
        _ => return false,
    };
    if keys.len() != 2
        || !keys.iter().zip(types).all(|(k, t)| is_key_of(k, t))
        || keys[0] >= keys[1]
    {
        return false;
    }
    let (Some(issued), Some(from), Some(until)) = (
        time(&map["issued_at"]),
        time(&map["not_before"]),
        time(&map["not_after"]),
    ) else {
        return false;
    };
    if from.seconds > issued.seconds || until.seconds <= issued.seconds {
        return false;
    }
    if map["revocation"] != REVOCATION_METHOD || !map["nonce"].is_string() {
        return false;
    }
    // CB §3.1, §9.3, §9.5: a record that binds a published key (Nostr or
    // P-256) carries a nonce long enough to be drawn from 128 random bits.
    let nonce = map["nonce"].as_str().unwrap_or_default();
    if types.iter().any(|t| is_published_type(t))
        && !(nonce.len() >= 32
            && nonce
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
    {
        return false;
    }
    // Each `sigs` entry is `{key_id, sig}` and nothing else; what it holds
    // is the signatures property.
    let Some(sigs) = map["sigs"].as_array() else {
        return false;
    };
    if !sigs.iter().all(|e| {
        e.as_object()
            .is_some_and(|e| e.len() == 2 && e.contains_key("key_id") && e.contains_key("sig"))
    }) {
        return false;
    }
    match claim {
        Some(CLAIM_DELEGATED_BY) => map["delegator"].as_str().is_some_and(|d| keys.contains(&d)),
        Some(CLAIM_SAME_ORGANIZATION) => map["credential"].as_object().is_some_and(|c| {
            c.len() == 3
                && c.get("issuer").and_then(Value::as_str).is_some_and(is_key)
                && c.get("method").is_some_and(Value::is_string)
                && c.get("digest").and_then(Value::as_str).is_some_and(is_key)
        }),
        _ => true,
    }
}

/// CB §4: exactly two entries `{key_id, sig}`, naming `keys` in order, each
/// verifying over the signing input as its key's type signs (§4.1).
/// `NOT_CHECKED` when `key_types` names a type this node does not know.
fn both_signed(map: &Map<String, Value>, record: &Value) -> Status {
    let types: Vec<&str> = match map.get(KEY_TYPES) {
        Some(types) => types
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect(),
        None => vec![KEY_TYPE_ED25519; 2],
    };
    if !types.iter().all(|t| is_known_type(t)) {
        return Status::NotChecked;
    }
    let (Some(keys), Some(sigs), Some(input)) = (
        map["keys"].as_array(),
        map["sigs"].as_array(),
        signing_input(record),
    ) else {
        return Status::Fail;
    };
    let good = sigs.len() == 2
        && sigs
            .iter()
            .zip(keys)
            .zip(&types)
            .all(|((entry, key), kind)| {
                let Some(entry) = entry.as_object().filter(|e| e.len() == 2) else {
                    return false;
                };
                entry.get("key_id") == Some(key)
                    && match *kind {
                        KEY_TYPE_BIP340 => nostr_signed(key, entry.get("sig"), VERSION, &input),
                        KEY_TYPE_P256 => p256_signed(key, entry.get("sig"), &input),
                        _ => verifies(key, entry.get("sig"), &input),
                    }
            });
    if good {
        Status::Pass
    } else {
        Status::Fail
    }
}

/// CB §4.1: `sig` is `{created_at, sig}`, the BIP-340 signature by `key` over
/// the id of the Nostr event (NIP-01) of kind 3374, no tags, and content
/// `<version>:<SHA-256 of the signed octets>`.
fn nostr_signed(key: &Value, sig: Option<&Value>, version: &str, signed: &[u8]) -> bool {
    let Some(sig) = sig.and_then(Value::as_object).filter(|s| s.len() == 2) else {
        return false;
    };
    let (Some(key), Some(created_at), Some(value)) = (
        key.as_str().filter(|k| is_key(k)),
        sig.get("created_at")
            .and_then(Value::as_u64)
            .filter(|t| *t <= MAX_CREATED_AT),
        sig.get("sig")
            .and_then(Value::as_str)
            .filter(|s| is_lower_hex(s, 128)),
    ) else {
        return false;
    };
    // Every value in the event is hex, a version token or an integer, so
    // NIP-01's serialization needs no escaping here.
    let event = format!(
        r#"[0,"{key}",{created_at},{NOSTR_KIND},[],"{version}:{}"]"#,
        hex::encode(Sha256::digest(signed))
    );
    let (Ok(key), Ok(value)) = (hex::decode(key), hex::decode(value)) else {
        return false;
    };
    let (Ok(key), Ok(value)) = (
        k256::schnorr::VerifyingKey::from_bytes(&key),
        k256::schnorr::Signature::try_from(value.as_slice()),
    ) else {
        return false;
    };
    key.verify_raw(&Sha256::digest(event.as_bytes()), &value)
        .is_ok()
}

fn verifies(key: &Value, sig: Option<&Value>, input: &[u8]) -> bool {
    let key = key
        .as_str()
        .and_then(|k| hex::decode(k).ok())
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
        .and_then(|b| VerifyingKey::from_bytes(&b).ok());
    let sig = sig
        .and_then(Value::as_str)
        .filter(|s| is_lower_hex(s, 128))
        .and_then(|s| hex::decode(s).ok())
        .and_then(|b| <[u8; 64]>::try_from(b).ok())
        .map(|b| Signature::from_bytes(&b));
    match (key, sig) {
        (Some(key), Some(sig)) => key.verify_strict(input, &sig).is_ok(),
        _ => false,
    }
}

/// A CB time: RFC 3339 UTC with `Z` and seconds precision (IP §5.2).
fn time(value: &Value) -> Option<UtcTime> {
    let text = value
        .as_str()
        .filter(|t| t.len() == 20 && t.ends_with('Z'))?;
    parse_utc(text)
}

fn is_key(text: &str) -> bool {
    is_lower_hex(text, 64)
}

fn is_published_type(key_type: &str) -> bool {
    key_type == KEY_TYPE_BIP340 || key_type == KEY_TYPE_P256
}

/// A key type this node checks signatures of (CB §3.3).
fn is_known_type(key_type: &str) -> bool {
    key_type == KEY_TYPE_ED25519 || is_published_type(key_type)
}

/// A `p256` key identifier: the SEC 1 compressed point, 66 lowercase hex
/// characters starting `02` or `03` (CB §3.3).
fn is_p256_key(text: &str) -> bool {
    is_lower_hex(text, 66) && (text.starts_with("02") || text.starts_with("03"))
}

/// `key` in the form of `key_type` (CB §3.1, §3.3): a `p256` key as
/// [`is_p256_key`], 64 lowercase hex characters for every other type.
fn is_key_of(key: &str, key_type: &str) -> bool {
    if key_type == KEY_TYPE_P256 {
        is_p256_key(key)
    } else {
        is_key(key)
    }
}

/// CB §4.1: ECDSA on P-256 with SHA-256 over `message`, under the SEC 1
/// compressed `key` (33 octets, first `02` or `03`), with `sig` r || s in 64
/// octets, 1 <= r, s < n and s <= n/2: low-S only, which the `p256` crate
/// does not require. Mirrors `verify_p256` in agent-action-capsule's
/// `evidence-request` `controller_binding` (192a4268, PR 949); no published
/// release carries it yet.
fn verify_p256(key: &[u8], message: &[u8], sig: &[u8]) -> bool {
    use p256::ecdsa::signature::Verifier as _;
    if key.len() != 33 || !matches!(key[0], 2 | 3) {
        return false;
    }
    let (Ok(public), Ok(parsed)) = (
        p256::ecdsa::VerifyingKey::from_sec1_bytes(key),
        p256::ecdsa::Signature::from_slice(sig),
    ) else {
        return false;
    };
    parsed.normalize_s().is_none() && public.verify(message, &parsed).is_ok()
}

/// A `p256` key's `sig`: 128 lowercase hex characters, r || s (CB §4.1).
fn p256_signed(key: &Value, sig: Option<&Value>, input: &[u8]) -> bool {
    let (Some(key), Some(sig)) = (
        key.as_str().filter(|k| is_p256_key(k)),
        sig.and_then(Value::as_str).filter(|s| is_lower_hex(s, 128)),
    ) else {
        return false;
    };
    match (hex::decode(key), hex::decode(sig)) {
        (Ok(key), Ok(sig)) => verify_p256(&key, input, &sig),
        _ => false,
    }
}

fn is_lower_hex(text: &str, len: usize) -> bool {
    text.len() == len && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// A `same_controller_asserted` binding of `a` and `b`, signed by both,
/// in effect from `not_before` until `not_after`: for tests that need a
/// declaration.
#[cfg(test)]
pub fn bind_for_test(
    a: &ed25519_dalek::SigningKey,
    b: &ed25519_dalek::SigningKey,
    not_before: &str,
    not_after: &str,
) -> Value {
    use ed25519_dalek::Signer;
    let mut pair = [a, b];
    pair.sort_by_key(|k| hex::encode(k.verifying_key().to_bytes()));
    let keys: Vec<String> = pair
        .iter()
        .map(|k| hex::encode(k.verifying_key().to_bytes()))
        .collect();
    let mut record = serde_json::json!({
        "binding_version": VERSION,
        "claim": CLAIM_SAME_CONTROLLER,
        "method": METHOD_DUAL_SIGNATURE,
        "keys": keys,
        "issued_at": not_before,
        "not_before": not_before,
        "not_after": not_after,
        "revocation": "revocation_statement/0",
        "nonce": "test-ceremony",
    });
    let input = signing_input(&record).unwrap();
    let sigs: Vec<Value> = pair
        .iter()
        .map(|k| {
            serde_json::json!({
                "key_id": hex::encode(k.verifying_key().to_bytes()),
                "sig": hex::encode(k.sign(&input).to_bytes()),
            })
        })
        .collect();
    record["sigs"] = Value::Array(sigs);
    record
}

/// A `same_controller_asserted` binding of the Ed25519 key `node` to the
/// Nostr (`bip340`) key `nostr`, signed by both as CB §4.1 says, in effect
/// from `not_before` until `not_after`: for tests and the two-node run.
#[cfg(test)]
pub fn bind_to_nostr_for_test(
    node: &ed25519_dalek::SigningKey,
    nostr: &k256::schnorr::SigningKey,
    nonce: &str,
    not_before: &str,
    not_after: &str,
) -> Value {
    let controller = hex::encode(nostr.verifying_key().to_bytes());
    let (pending, event) = draft_with(
        node,
        &controller,
        nonce,
        not_before,
        not_after,
        1_790_812_800,
    );
    complete(&pending, &sign_event_for_test(nostr, &event)).unwrap()
}

/// `event` signed with `nostr` as a NIP-01 signer does: its `id` over the
/// serialized event, and a BIP-340 signature of that id. For tests and the
/// two-node run, standing in for an operator's own signer.
#[cfg(test)]
pub fn sign_event_for_test(nostr: &k256::schnorr::SigningKey, event: &Value) -> Value {
    let serial = serde_json::to_string(&serde_json::json!([
        0,
        event["pubkey"],
        event["created_at"],
        event["kind"],
        event["tags"],
        event["content"],
    ]))
    .unwrap();
    let id = Sha256::digest(serial.as_bytes());
    let mut signed = event.clone();
    signed["id"] = hex::encode(id).into();
    signed["sig"] = hex::encode(nostr.sign_raw(&id, &[0; 32]).unwrap().to_bytes()).into();
    signed
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    fn vectors() -> Value {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../vectors/controller-binding-v0/vectors.json");
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()
    }

    fn status(s: Status) -> &'static str {
        match s {
            Status::Pass => "PASS",
            Status::Fail => "FAIL",
            Status::NotChecked => "NOT_CHECKED",
        }
    }

    /// AAC's Controller Binding v0 corpus, copied verbatim: every case's
    /// binding digest, form, signatures and window, as the corpus states
    /// them. The window is asked at each half's `issued_at` (CB §6.1).
    /// Revocation and the credential are not evaluated (module doc), so
    /// their properties are not compared.
    #[test]
    fn the_aac_vectors_evaluate_as_stated() {
        let corpus = vectors();
        let cases = corpus["cases"].as_array().unwrap();
        assert_eq!(cases.len(), corpus["count"].as_u64().unwrap() as usize);
        let mut compared = 0;
        let mut p256_compared: Vec<String> = Vec::new();
        for case in cases {
            let id = case["id"].as_str().unwrap();
            let binding: Value =
                serde_json::from_str(case["inputs"]["binding"]["octets_text"].as_str().unwrap())
                    .unwrap();
            let times: Vec<UtcTime> = case["inputs"]["halves"]
                .as_array()
                .unwrap()
                .iter()
                .map(|h| {
                    let half: Value =
                        serde_json::from_str(h["octets_text"].as_str().unwrap()).unwrap();
                    parse_utc(half["issued_at"].as_str().unwrap()).unwrap()
                })
                .collect();
            let expected = &case["expected"]["binding"];
            let got = evaluate(&binding, &times);
            assert_eq!(
                got.digest.as_deref(),
                expected["binding_digest"].as_str(),
                "{id}: digest"
            );
            let props = &expected["properties"];
            assert_eq!(
                status(got.form),
                props["controller_binding_form"],
                "{id}: form"
            );
            if got.form == Status::Fail {
                assert!(props.get("controller_binding_signatures").is_none(), "{id}");
                assert!(props.get("controller_binding_window").is_none(), "{id}");
                if id.contains("p256") {
                    p256_compared.push(id.to_string());
                }
                continue;
            }
            assert_eq!(
                status(got.signatures.unwrap()),
                props["controller_binding_signatures"],
                "{id}: signatures"
            );
            assert_eq!(
                status(got.window.unwrap()),
                props["controller_binding_window"],
                "{id}: window"
            );
            compared += 1;
            if id.contains("p256") {
                p256_compared.push(id.to_string());
            }
        }
        assert!(compared >= 8, "only {compared} cases compared in full");
        // Every p256 case of the corpus (CB §3.3, §4.1) was compared, by id,
        // none skipped as a credential case.
        let p256_ids: Vec<&str> = cases
            .iter()
            .filter_map(|c| c["id"].as_str())
            .filter(|id| id.contains("p256"))
            .collect();
        assert!(p256_ids.len() >= 20, "{p256_ids:?}");
        for id in &p256_ids {
            assert!(p256_compared.iter().any(|c| c == id), "{id} not compared");
        }
    }

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn at(t: &str) -> UtcTime {
        parse_utc(t).unwrap()
    }

    const FROM: &str = "2026-10-01T00:00:00Z";
    const UNTIL: &str = "2027-10-01T00:00:00Z";

    #[test]
    fn a_dual_signed_same_controller_binding_applies_inside_its_window_only() {
        let (a, b) = (key(1), key(2));
        let record = bind_for_test(&a, &b, FROM, UNTIL);
        let applied = applies(&record, at("2026-10-28T00:00:00Z")).expect("applies");
        let ka = hex::encode(a.verifying_key().to_bytes());
        let kb = hex::encode(b.verifying_key().to_bytes());
        assert_eq!(applied.other(&ka), Some(kb.as_str()));
        assert_eq!(applied.other(&kb), Some(ka.as_str()));
        assert_eq!(applied.other(&"0".repeat(64)), None);
        assert!(
            applies(&record, at("2026-09-30T23:59:59Z")).is_none(),
            "before"
        );
        assert!(
            applies(&record, at(UNTIL)).is_none(),
            "not_after is excluded"
        );
    }

    #[test]
    fn a_binding_that_does_not_apply_is_not_used() {
        let (a, b) = (key(1), key(2));
        let now = at("2026-10-28T00:00:00Z");
        let good = bind_for_test(&a, &b, FROM, UNTIL);

        let mut one_signed = good.clone();
        one_signed["sigs"].as_array_mut().unwrap().pop();
        let mut swapped = good.clone();
        swapped["sigs"].as_array_mut().unwrap().swap(0, 1);
        let mut resigned_by_one = good.clone();
        resigned_by_one["sigs"][1] = resigned_by_one["sigs"][0].clone();
        let mut other_method = good.clone();
        other_method["method"] = "dual_signature_v2/0".into();
        let mut delegated = good.clone();
        delegated["claim"] = CLAIM_DELEGATED_BY.into();
        let mut extra = good.clone();
        extra["note"] = "x".into();
        let mut changed = good.clone();
        changed["not_after"] = "2030-01-01T00:00:00Z".into();
        let mut fractional = good.clone();
        fractional["issued_at"] = "2026-10-01T00:00:00.5Z".into();

        for (why, record) in [
            ("one signature", one_signed),
            ("signatures out of key order", swapped),
            ("one key twice", resigned_by_one),
            ("a method this node does not implement", other_method),
            ("another claim", delegated),
            ("an unknown member", extra),
            ("a member changed after signing", changed),
            ("a time outside its form", fractional),
            ("not an object", Value::Array(vec![])),
        ] {
            assert!(applies(&record, now).is_none(), "{why}");
        }
    }

    /// `join` stores a binding of this node's key that applies, and a
    /// refused one leaves the binding already held in place.
    #[test]
    fn only_a_binding_of_this_nodes_key_that_applies_is_stored() {
        let dir = tempfile::tempdir().unwrap();
        let (node, operator, other) = (key(1), key(2), key(3));
        let own = hex::encode(node.verifying_key().to_bytes());
        let now = at("2026-10-28T00:00:00Z");
        assert_eq!(read_held(dir.path()), None);

        let good = bind_for_test(&node, &operator, FROM, UNTIL);
        let applied = store_held(dir.path(), &good, &own, now).expect("stored");
        assert_eq!(
            applied.other(&own),
            Some(hex::encode(operator.verifying_key().to_bytes()).as_str())
        );
        assert_eq!(read_held(dir.path()), Some(good.clone()));

        let mut unsigned = bind_for_test(&node, &other, FROM, UNTIL);
        unsigned["sigs"] = Value::Array(vec![]);
        for record in [bind_for_test(&other, &operator, FROM, UNTIL), unsigned] {
            assert!(store_held(dir.path(), &record, &own, now).is_err());
            assert_eq!(read_held(dir.path()), Some(good.clone()), "kept");
        }

        std::fs::write(dir.path().join(HELD_FILE), b"not json").unwrap();
        assert_eq!(read_held(dir.path()), Some(Value::Null));
        assert!(binds_own(&Value::Null, &own, now).is_err());
    }

    /// A held file with a duplicate member, at the top level or nested, reads
    /// as invalid content, not as the record the last member would make
    /// (AAC's `strict_json` refuses it at parse time), while the same bytes
    /// without the duplicate apply.
    #[test]
    fn a_held_file_with_a_duplicate_member_reads_as_invalid() {
        let dir = tempfile::tempdir().unwrap();
        let (node, operator) = (key(1), key(2));
        let own = hex::encode(node.verifying_key().to_bytes());
        let now = at("2026-10-28T00:00:00Z");
        let good = bind_for_test(&node, &operator, FROM, UNTIL);
        let raw = serde_json::to_string(&good).unwrap();
        let file = dir.path().join(HELD_FILE);

        std::fs::write(&file, &raw).unwrap();
        let held = read_held(dir.path()).unwrap();
        assert!(binds_own(&held, &own, now).is_ok(), "control");

        // The first `nonce` is replaced by the one the signatures cover, so
        // a lenient parser that keeps the last member still verifies.
        let top = raw.replacen('{', r#"{"nonce":"other","#, 1);
        let nested = raw.replacen(r#"{"key_id""#, r#"{"key_id":"x","key_id""#, 1);
        for (why, bytes) in [("top level", top), ("nested", nested)] {
            assert_ne!(bytes, raw, "{why}: the test edit applied");
            assert!(
                serde_json::from_str::<Value>(&bytes).is_ok(),
                "{why}: serde_json merges it"
            );
            std::fs::write(&file, &bytes).unwrap();
            let held = read_held(dir.path());
            assert_eq!(held, Some(Value::Null), "{why}");
            assert!(binds_own(&held.unwrap(), &own, now).is_err(), "{why}");
            assert!(held_applying(dir.path(), &own, now).is_none(), "{why}");
        }
    }

    /// `dual_signature_credential/0` signatures are checked as
    /// `dual_signature/0`'s are, whatever the credential holds: a valid
    /// organization binding passes, one with a damaged signature fails, and
    /// neither applies, because only `same_controller_asserted` does.
    #[test]
    fn organization_binding_signatures_are_checked() {
        let corpus = vectors();
        let case = corpus["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == "valid-same-organization-credentialed")
            .unwrap();
        let binding: Value =
            serde_json::from_str(case["inputs"]["binding"]["octets_text"].as_str().unwrap())
                .unwrap();
        let during = at("2026-10-28T00:00:00Z");
        let got = evaluate(&binding, &[]);
        assert_eq!(got.signatures, Some(Status::Pass));
        assert!(applies(&binding, during).is_none());

        let mut damaged = binding.clone();
        let sig = damaged["sigs"][0]["sig"].clone();
        let flipped = match sig.as_str() {
            Some(hex_sig) => {
                let mut bytes = hex::decode(hex_sig).unwrap();
                bytes[0] ^= 1;
                Value::String(hex::encode(bytes))
            }
            None => {
                let mut o = sig.clone();
                o["sig"] = Value::String("00".repeat(64));
                o
            }
        };
        damaged["sigs"][0]["sig"] = flipped;
        assert_eq!(evaluate(&damaged, &[]).signatures, Some(Status::Fail));
        assert!(applies(&damaged, during).is_none());
    }

    /// A push carries the held binding only while it applies, and a
    /// carried binding is one controller with this node's exactly when both
    /// name the same other key (Mesh-LLM/capsules-plugin#113).
    #[test]
    fn same_controller_compares_the_operator_keys_and_needs_both_bindings() {
        let nostr = |seed: u8| k256::schnorr::SigningKey::from_bytes(&[seed; 32]).unwrap();
        let nonce = "0123456789abcdef0123456789abcdef";
        let dir = tempfile::tempdir().unwrap();
        let (node, sender) = (key(1), key(2));
        let own = hex::encode(node.verifying_key().to_bytes());
        let sender_key = hex::encode(sender.verifying_key().to_bytes());
        let now = at("2026-10-28T00:00:00Z");
        let carried = |operator: u8| {
            applies(
                &bind_to_nostr_for_test(&sender, &nostr(operator), nonce, FROM, UNTIL),
                now,
            )
            .unwrap()
        };
        let theirs = carried(7);
        let operator = theirs.other(&sender_key).unwrap().to_string();
        assert!(theirs.is_bip340(&operator));
        assert!(!theirs.is_bip340(&sender_key));
        assert_eq!(
            applies(&bind_for_test(&node, &sender, FROM, UNTIL), now)
                .unwrap()
                .key_types,
            ["ed25519", "ed25519"],
            "no key_types reads as ed25519"
        );

        assert_eq!(held_applying(dir.path(), &own, now), None);
        assert_eq!(
            same_controller(&theirs, &sender_key, dir.path(), &own, now),
            None
        );

        let mine = bind_to_nostr_for_test(&node, &nostr(7), nonce, FROM, UNTIL);
        store_held(dir.path(), &mine, &own, now).unwrap();
        assert_eq!(
            held_applying(dir.path(), &own, now).map(|(r, _)| r),
            Some(mine)
        );
        assert_eq!(held_applying(dir.path(), &own, at(UNTIL)), None, "expired");
        assert_eq!(
            held_applying(dir.path(), &sender_key, now),
            None,
            "another key"
        );
        assert_eq!(
            same_controller(&theirs, &sender_key, dir.path(), &own, now),
            Some(true)
        );
        assert_eq!(
            same_controller(&carried(8), &sender_key, dir.path(), &own, now),
            Some(false)
        );
        assert_eq!(
            same_controller(&theirs, &own, dir.path(), &own, now),
            None,
            "a binding that does not bind the sender's key"
        );
    }

    /// AAC's `valid-nostr-key` binds an Ed25519 key to an operator's Nostr
    /// (`bip340`) key and applies, whichever of the two asks; its
    /// `nostr-wrong-digest` and `nostr-key-read-as-ed25519` do not.
    #[test]
    fn a_binding_to_a_nostr_key_applies_and_its_negatives_do_not() {
        let corpus = vectors();
        let binding = |id: &str| -> Value {
            let case = corpus["cases"]
                .as_array()
                .unwrap()
                .iter()
                .find(|c| c["id"] == id)
                .unwrap();
            serde_json::from_str(case["inputs"]["binding"]["octets_text"].as_str().unwrap())
                .unwrap()
        };
        let good = binding("valid-nostr-key");
        let nostr = corpus["test_keys"]["keys"]["operator-nostr"]["public"]
            .as_str()
            .unwrap();
        let now = at("2026-10-28T00:00:00Z");
        let applied = applies(&good, now).expect("applies");
        let node = applied
            .other(nostr)
            .expect("binds the Nostr key")
            .to_string();
        assert_eq!(applied.other(&node), Some(nostr));
        assert!(binds_own(&good, &node, now).is_ok());
        for id in [
            "nostr-wrong-digest",
            "nostr-key-read-as-ed25519",
            "nostr-created-at-text",
        ] {
            assert!(applies(&binding(id), now).is_none(), "{id}");
        }
    }

    /// Bindings stored from many threads at once leave one of them whole.
    #[test]
    fn concurrent_stores_leave_one_whole_binding() {
        let dir = tempfile::tempdir().unwrap();
        let node = key(1);
        let own = hex::encode(node.verifying_key().to_bytes());
        let now = at("2026-10-28T00:00:00Z");
        let records: Vec<Value> = (2..10u8)
            .map(|seed| bind_for_test(&node, &key(seed), FROM, UNTIL))
            .collect();
        std::thread::scope(|scope| {
            for record in &records {
                for _ in 0..4 {
                    scope.spawn(|| store_held(dir.path(), record, &own, now).unwrap());
                }
            }
        });
        let held = read_held(dir.path()).unwrap();
        assert!(records.contains(&held), "{held}");
    }

    /// The test helper's binding to a Nostr key applies, so the two-node run
    /// binds what this node accepts.
    #[test]
    fn the_test_nostr_binding_applies() {
        let nostr = k256::schnorr::SigningKey::from_bytes(&[7; 32]).unwrap();
        let record = bind_to_nostr_for_test(&key(1), &nostr, &"ab".repeat(16), FROM, UNTIL);
        let own = hex::encode(key(1).verifying_key().to_bytes());
        assert!(binds_own(&record, &own, at("2026-10-28T00:00:00Z")).is_ok());
    }

    /// `join` with the operator's Nostr key, then with the event the
    /// operator signed: the node's own half and the operator's make a
    /// binding that applies for a year, and the pending ceremony is gone.
    #[test]
    fn the_ceremony_binds_the_node_key_to_the_operators_nostr_key() {
        let dir = tempfile::tempdir().unwrap();
        let node = key(1);
        let own = hex::encode(node.verifying_key().to_bytes());
        let nostr = k256::schnorr::SigningKey::from_bytes(&[7; 32]).unwrap();
        let controller = hex::encode(nostr.verifying_key().to_bytes());
        let now = "2026-10-29T12:00:00Z";
        let event = begin(dir.path(), &node, &controller, now).unwrap();
        assert_eq!(event["kind"], NOSTR_KIND);
        assert!(dir.path().join(PENDING_FILE).exists());
        assert_eq!(
            read_held(dir.path()),
            None,
            "nothing is bound before the operator signs"
        );

        let applied = finish(
            dir.path(),
            &sign_event_for_test(&nostr, &event),
            &own,
            at(now),
        )
        .unwrap();
        assert_eq!(applied.other(&own), Some(controller.as_str()));
        assert!(!dir.path().join(PENDING_FILE).exists());
        let held = read_held(dir.path()).unwrap();
        assert_eq!(held["not_after"], "2027-10-29T12:00:00Z");
        assert_eq!(held["nonce"].as_str().unwrap().len(), 32);
        assert!(binds_own(&held, &own, at("2027-10-29T11:59:59Z")).is_ok());
        assert!(binds_own(&held, &own, at("2027-10-29T12:00:00Z")).is_err());

        // Two ceremonies over the same keys and time differ in their nonce.
        let again = draft(&node, &controller, now).unwrap().0;
        assert_ne!(again["record"]["nonce"], held["nonce"]);
    }

    /// An event that is not the one asked for, or signed by another key, is
    /// refused, and the pending ceremony is kept for the right one.
    #[test]
    fn the_ceremony_refuses_any_other_event() {
        let dir = tempfile::tempdir().unwrap();
        let node = key(1);
        let own = hex::encode(node.verifying_key().to_bytes());
        let nostr = k256::schnorr::SigningKey::from_bytes(&[7; 32]).unwrap();
        let other = k256::schnorr::SigningKey::from_bytes(&[8; 32]).unwrap();
        let controller = hex::encode(nostr.verifying_key().to_bytes());
        let now = "2026-10-29T12:00:00Z";
        assert!(finish(dir.path(), &Value::Null, &own, at(now))
            .unwrap_err()
            .contains("no ceremony is pending"));
        let event = begin(dir.path(), &node, &controller, now).unwrap();

        let mut by_other = event.clone();
        by_other["pubkey"] = hex::encode(other.verifying_key().to_bytes()).into();
        let mut other_content = event.clone();
        other_content["content"] = format!("{VERSION}:{}", "0".repeat(64)).into();
        let mut a_note = event.clone();
        a_note["kind"] = 1.into();
        let mut forged = sign_event_for_test(&nostr, &event);
        forged["sig"] = sign_event_for_test(&other, &event)["sig"].clone();
        for (why, bad, says) in [
            (
                "another key's event",
                sign_event_for_test(&other, &by_other),
                "not signed by the controller",
            ),
            (
                "another record",
                sign_event_for_test(&nostr, &other_content),
                "not this ceremony's record",
            ),
            (
                "a text note",
                sign_event_for_test(&nostr, &a_note),
                "kind 3374",
            ),
            ("a signature by another key", forged, "do not both verify"),
        ] {
            let err = finish(dir.path(), &bad, &own, at(now)).unwrap_err();
            assert!(err.contains(says), "{why}: {err}");
            assert!(dir.path().join(PENDING_FILE).exists(), "{why}: kept");
            assert_eq!(read_held(dir.path()), None, "{why}");
        }
        // A ceremony begun again replaces the first: the first one's event
        // no longer completes anything, and the second stays pending.
        let second = begin(dir.path(), &node, &controller, now).unwrap();
        let err = finish(
            dir.path(),
            &sign_event_for_test(&nostr, &event),
            &own,
            at(now),
        )
        .unwrap_err();
        assert!(err.contains("not this ceremony's record"), "{err}");
        assert!(finish(
            dir.path(),
            &sign_event_for_test(&nostr, &second),
            &own,
            at(now)
        )
        .is_ok());
        for bad in [own.clone(), "zz".repeat(32), "ab".to_string()] {
            assert!(draft(&node, &bad, now).is_err(), "{bad}");
        }
    }

    /// A `same_controller_asserted` binding of the Ed25519 `node` key and the
    /// P-256 `other` key, signed by both (CB §3.3, §4.1), the P-256
    /// signature low-S as the spec requires.
    fn p256_binding(node: &SigningKey, other: &p256::ecdsa::SigningKey) -> Value {
        let node_key = hex::encode(node.verifying_key().to_bytes());
        let other_key = hex::encode(other.verifying_key().to_encoded_point(true).as_bytes());
        let mut pair = [(node_key, true), (other_key, false)];
        pair.sort_by(|a, b| a.0.cmp(&b.0));
        let types: Vec<&str> = pair
            .iter()
            .map(|(_, ed)| if *ed { KEY_TYPE_ED25519 } else { KEY_TYPE_P256 })
            .collect();
        let mut record = serde_json::json!({
            "binding_version": VERSION,
            "claim": CLAIM_SAME_CONTROLLER,
            "method": METHOD_DUAL_SIGNATURE,
            "keys": [pair[0].0, pair[1].0],
            "key_types": types,
            "issued_at": FROM,
            "not_before": FROM,
            "not_after": UNTIL,
            "revocation": REVOCATION_METHOD,
            "nonce": "00112233445566778899aabbccddeeff",
        });
        resign_p256(&mut record, node, other);
        record
    }

    /// `record`'s `sigs` rebuilt over its current signing input, the P-256
    /// signature normalized to low-S.
    fn resign_p256(record: &mut Value, node: &SigningKey, other: &p256::ecdsa::SigningKey) {
        use ed25519_dalek::Signer;
        let input = signing_input(record).unwrap();
        let node_key = hex::encode(node.verifying_key().to_bytes());
        let sigs: Vec<Value> = record["keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| {
                let sig = if k.as_str() == Some(node_key.as_str()) {
                    hex::encode(node.sign(&input).to_bytes())
                } else {
                    let sig: p256::ecdsa::Signature = other.sign(&input);
                    hex::encode(sig.normalize_s().unwrap_or(sig).to_bytes())
                };
                serde_json::json!({ "key_id": k, "sig": sig })
            })
            .collect();
        record["sigs"] = Value::Array(sigs);
    }

    fn p256_key(seed: u8) -> p256::ecdsa::SigningKey {
        p256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap()
    }

    fn statuses(record: &Value) -> (Status, Option<Status>) {
        let got = evaluate(record, &[at(FROM)]);
        (got.form, got.signatures)
    }

    #[test]
    fn a_binding_to_a_p256_key_applies_and_its_tampered_forms_do_not() {
        let (node, other) = (key(7), p256_key(9));
        let good = p256_binding(&node, &other);
        let applied = applies(&good, at(FROM)).expect("applies");
        let p256_hex = hex::encode(other.verifying_key().to_encoded_point(true).as_bytes());
        assert!(applied.is_published_key(&p256_hex));
        assert!(!applied.is_published_key(&hex::encode(node.verifying_key().to_bytes())));
        assert_eq!(statuses(&good), (Status::Pass, Some(Status::Pass)));

        // A changed signed member: both signatures cover the old octets.
        let mut moved = good.clone();
        moved["not_after"] = "2027-11-01T00:00:00Z".into();
        assert_eq!(statuses(&moved), (Status::Pass, Some(Status::Fail)));
        assert!(applies(&moved, at(FROM)).is_none());

        // A flipped bit in the P-256 signature.
        let mut flipped = good.clone();
        for entry in flipped["sigs"].as_array_mut().unwrap() {
            if entry["key_id"] == p256_hex.as_str() {
                let mut sig = hex::decode(entry["sig"].as_str().unwrap()).unwrap();
                sig[40] ^= 1;
                entry["sig"] = hex::encode(sig).into();
            }
        }
        assert_eq!(statuses(&flipped), (Status::Pass, Some(Status::Fail)));

        // A signature by another P-256 key.
        let mut other_signer = good.clone();
        let stranger = p256_key(11);
        resign_p256(&mut other_signer, &node, &stranger);
        assert_eq!(statuses(&other_signer), (Status::Pass, Some(Status::Fail)));
    }

    #[test]
    fn a_high_s_p256_signature_is_refused() {
        use ed25519_dalek::Signer;
        let (node, other) = (key(7), p256_key(9));
        let mut record = p256_binding(&node, &other);
        let input = signing_input(&record).unwrap();
        let sig: p256::ecdsa::Signature = other.sign(&input);
        let low = sig.normalize_s().unwrap_or(sig);
        // n - s: the same signature with s above n/2.
        let high = p256::ecdsa::Signature::from_scalars(low.r(), -*low.s()).unwrap();
        assert!(high.normalize_s().is_some());
        let p256_hex = hex::encode(other.verifying_key().to_encoded_point(true).as_bytes());
        for entry in record["sigs"].as_array_mut().unwrap() {
            if entry["key_id"] == p256_hex.as_str() {
                entry["sig"] = hex::encode(high.to_bytes()).into();
            }
        }
        assert_eq!(statuses(&record), (Status::Pass, Some(Status::Fail)));
    }

    #[test]
    fn a_p256_key_that_is_not_a_compressed_point_makes_the_record_malformed() {
        let (node, other) = (key(7), p256_key(9));
        let good = p256_binding(&node, &other);
        let p256_hex = hex::encode(other.verifying_key().to_encoded_point(true).as_bytes());
        // Uncompressed form, a prefix other than 02 or 03, and upper case.
        let uncompressed = hex::encode(other.verifying_key().to_encoded_point(false).as_bytes());
        for bad in [
            uncompressed,
            format!("04{}", &p256_hex[2..]),
            p256_hex.to_uppercase(),
        ] {
            let mut record = good.clone();
            let text = record.to_string().replace(&p256_hex, &bad);
            record = serde_json::from_str(&text).unwrap();
            assert_eq!(evaluate(&record, &[at(FROM)]).form, Status::Fail, "{bad}");
        }
    }

    /// `verify_p256` on a valid signature: the key as signed verifies; the same
    /// key with an x that is not a coordinate (x >= p), an x with no point on
    /// the curve, an uncompressed form and a bad prefix verify nothing.
    #[test]
    fn verify_p256_refuses_a_key_that_is_not_a_point_and_accepts_the_real_one() {
        use p256::ecdsa::signature::Signer;
        let signer = p256_key(9);
        let message = b"controller binding";
        let sig: p256::ecdsa::Signature = signer.sign(message);
        let sig = sig.normalize_s().unwrap_or(sig).to_bytes();
        let real = signer.verifying_key().to_encoded_point(true);
        assert!(verify_p256(real.as_bytes(), message, &sig));
        assert!(!verify_p256(real.as_bytes(), b"another message", &sig));
        // x = 5 decodes; x = 2^256 - 1, above the field prime p, does not: a
        // coordinate is never reduced.
        let at_x = |x: &[u8; 32]| {
            p256::ecdsa::VerifyingKey::from_sec1_bytes(&[&[2u8][..], x].concat()).is_ok()
        };
        let mut five = [0u8; 32];
        five[31] = 5;
        assert!(at_x(&five));
        assert!(!at_x(&[0xff; 32]));
        let x_over_p = [&[2u8][..], &[0xff; 32]].concat();
        // x = 2: no point on P-256 has it.
        let no_point = [&[2u8][..], &[0; 31], &[2]].concat();
        let uncompressed = signer.verifying_key().to_encoded_point(false);
        let mut bad_prefix = real.as_bytes().to_vec();
        bad_prefix[0] = 4;
        for bad in [
            &x_over_p[..],
            &no_point[..],
            uncompressed.as_bytes(),
            &bad_prefix[..],
        ] {
            assert!(!verify_p256(bad, message, &sig), "{}", hex::encode(bad));
        }
    }

    #[test]
    fn a_published_key_needs_a_long_hex_nonce_and_every_key_type_needs_the_revocation_method() {
        let (node, other) = (key(7), p256_key(9));
        let mut short = p256_binding(&node, &other);
        short["nonce"] = "test-ceremony".into();
        resign_p256(&mut short, &node, &other);
        assert_eq!(evaluate(&short, &[at(FROM)]).form, Status::Fail);

        // Re-signed, so only the form check refuses it: an ed25519 pair with
        // another revocation string is not a valid binding (CB §3.1).
        let (a, b) = (key(1), key(2));
        let mut record = bind_for_test(&a, &b, FROM, UNTIL);
        assert_eq!(statuses(&record), (Status::Pass, Some(Status::Pass)));
        record["revocation"] = "some_other_method".into();
        use ed25519_dalek::Signer;
        let input = signing_input(&record).unwrap();
        for (entry, signer) in record["sigs"].as_array_mut().unwrap().iter_mut().zip(
            [&a, &b]
                .into_iter()
                .map(|k| (hex::encode(k.verifying_key().to_bytes()), k))
                .collect::<std::collections::BTreeMap<_, _>>()
                .into_values(),
        ) {
            entry["sig"] = hex::encode(signer.sign(&input).to_bytes()).into();
        }
        assert_eq!(evaluate(&record, &[at(FROM)]).form, Status::Fail);
    }

    #[test]
    fn a_sig_entry_with_a_missing_or_extra_member_is_a_form_failure() {
        let (node, other) = (key(7), p256_key(9));
        let good = p256_binding(&node, &other);
        let mut no_sig = good.clone();
        no_sig["sigs"][0].as_object_mut().unwrap().remove("sig");
        assert_eq!(evaluate(&no_sig, &[at(FROM)]).form, Status::Fail);
        let mut extra = good;
        extra["sigs"][0]["x"] = 1.into();
        assert_eq!(evaluate(&extra, &[at(FROM)]).form, Status::Fail);
    }

    #[test]
    fn an_unknown_key_type_is_reported_as_unchecked_and_a_known_one_under_an_unknown_method_as_the_method(
    ) {
        let (node, other) = (key(7), p256_key(9));
        let mut record = p256_binding(&node, &other);
        record["method"] = "future_method/9".into();
        let err = binds_own(
            &record,
            &hex::encode(node.verifying_key().to_bytes()),
            at(FROM),
        )
        .unwrap_err();
        assert!(err.contains("future_method/9"), "{err}");
    }

    /// "The same other key" is the same key string: a `bip340` key and a
    /// `p256` key are never the same, so a mixed pair reads `Some(false)`
    /// (not the same controller), never `None` (could not compare).
    #[test]
    fn a_p256_and_a_nostr_operator_key_are_never_the_same_controller() {
        let nonce = "0123456789abcdef0123456789abcdef";
        let dir = tempfile::tempdir().unwrap();
        let (node, sender) = (key(1), key(2));
        let own = hex::encode(node.verifying_key().to_bytes());
        let sender_key = hex::encode(sender.verifying_key().to_bytes());
        let now = at("2026-10-28T00:00:00Z");
        let nostr = k256::schnorr::SigningKey::from_bytes(&[7; 32]).unwrap();
        let mine = bind_to_nostr_for_test(&node, &nostr, nonce, FROM, UNTIL);
        store_held(dir.path(), &mine, &own, now).unwrap();

        let theirs = applies(&p256_binding(&sender, &p256_key(9)), now).unwrap();
        assert_eq!(
            same_controller(&theirs, &sender_key, dir.path(), &own, now),
            Some(false)
        );

        // Two p256 bindings: the same key is the same controller, another is not.
        let dir = tempfile::tempdir().unwrap();
        let mine = p256_binding(&node, &p256_key(9));
        store_held(dir.path(), &mine, &own, now).unwrap();
        assert_eq!(
            same_controller(&theirs, &sender_key, dir.path(), &own, now),
            Some(true)
        );
        let other = applies(&p256_binding(&sender, &p256_key(11)), now).unwrap();
        assert_eq!(
            same_controller(&other, &sender_key, dir.path(), &own, now),
            Some(false)
        );
    }
}
