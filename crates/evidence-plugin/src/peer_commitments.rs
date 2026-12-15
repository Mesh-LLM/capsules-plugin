//! The commitments this node holds for its peers (loop step 7, Ask,
//! acceptance item 4): the last one `mesh_commitment_fetch` fetched from
//! each peer that passed every check, so an ask can be judged against what
//! the peer advertised. A refusal carries no policy digest; what is checked
//! is the refusal against the policy the peer's commitment pins (Sherlock2,
//! Mesh-LLM/capsules-plugin#56).
//!
//! **Where.** `<data_dir>/`[`DIR`]`/<peer id>.json`, the frame as fetched
//! (`commitment::Signed::to_wire`). A later passing fetch replaces it. It is
//! never served.
//!
//! **What an ask records** ([`pinned`]): the digest of the held commitment
//! (SHA-256 of its JCS), the policy digest it pins and that policy's body,
//! in the `evidence_request` record (`crate::ask_book`), so a later fetch
//! never changes what the ask is judged against.
//!
//! **A `policy_declined`** says nothing about why, so the profile reads it as
//! policy only with the checkpoint the request pins, held when the node
//! asked and of the log in the commitment fetched for this ask (§6). For an
//! ask that could be read so ([`could_read_a_decline`]), the sender fetches
//! the peer's commitment first, and the record also keeps `log_id` and
//! `checkpoints` ([`pinned_fetched`]). Without that fetch it keeps neither,
//! and such a refusal reads `NOT_CHECKED`.
//!
//! **The check** ([`policy_check`]) of a signed refusal is the disclosure
//! pack profile's (evidencebook `docs/disclosure-pack-profile-v0.md`), run
//! by `evidencebook::policy_check` over both shapes of a policy member: the
//! earlier ones and `disclosure-pack/0`. This module gives it what this
//! node sealed and holds ([`evidence`]) and seals its answer as
//! `{status, why, policy_digest, finding, checker}`: `policy_digest`
//! whenever a commitment was held, `finding` on a `MISMATCH` only, and
//! [`CHECKER`] always, so a reader tells it from a record sealed before the
//! member existed.

use std::path::{Path, PathBuf};

use base64::Engine;
use cll::checkpoint::verify_checkpoint_cose_offline;
use evidence_request::registry::{DERIVATION_HISTORY_CARD, DERIVATION_HISTORY_CARD_2};
use evidence_request::request::{parse_json, Coverage, Derivation, Subject};
use evidencebook::policy_check::{PolicyCheckInput, PolicyEvidence, RetainedPolicy};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::commitment::{self, Signed};

pub mod evidence;

/// The directory under the data directory.
pub const DIR: &str = "peer-commitments";

/// The sealed result's `checker`: this node ran the profile's check.
pub const CHECKER: &str = "policy_check/0";

/// The sealed `why` when no commitment was held. The library words this case
/// differently; readers of records sealed earlier match this sentence, so it
/// stays.
const NOTHING_HELD: &str = "no commitment held for the peer";

fn path(data_dir: &Path, peer_id: &str) -> Option<PathBuf> {
    // A mesh id is lowercase hex: nothing else names a file here.
    (!peer_id.is_empty()
        && peer_id
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
    .then(|| data_dir.join(DIR).join(format!("{peer_id}.json")))
}

/// Hold `frame`, a commitment fetched from `peer_id` that passed every
/// check, in place of any held before.
pub fn hold(data_dir: &Path, peer_id: &str, frame: &Value) -> std::io::Result<()> {
    let path = path(data_dir, peer_id).ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "not a mesh peer id")
    })?;
    std::fs::create_dir_all(path.parent().expect("under DIR"))?;
    // One temporary file per write, so two fetches of one peer at once
    // never write into each other's file; the rename publishes one whole.
    let tmp = path.with_extension(format!(
        "json.{}.tmp",
        crate::producer::capsule::fresh_store_nonce()
    ));
    std::fs::write(&tmp, serde_json::to_vec(frame)?)?;
    std::fs::rename(&tmp, path).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })
}

/// The order fetches of one peer's commitment finished in: [`hold_ordered`]
/// takes a number from it when the fetch completes.
static FETCH_ORDER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The newest fetch each peer's held commitment came from, under a lock held
/// across the write, so one peer's writes are serialized and an earlier
/// fetch's stalled write cannot replace a later one's. The map's own lock is
/// held only to find the peer's entry: another peer's write does not wait on
/// a stalled one.
type Published =
    std::sync::Mutex<std::collections::HashMap<String, std::sync::Arc<std::sync::Mutex<u64>>>>;

fn published() -> &'static Published {
    static PUBLISHED: std::sync::OnceLock<Published> = std::sync::OnceLock::new();
    PUBLISHED.get_or_init(Default::default)
}

/// [`hold`] off the async executor and in fetch order (#535): the number is
/// taken now, when the fetch has completed; the write waits on the blocking
/// pool, and is skipped when a later fetch of the same peer has already been
/// held, so a stalled earlier write never replaces a newer commitment. The
/// write is awaited to completion even when the caller's own wait lapses.
pub async fn hold_ordered(
    data_dir: std::path::PathBuf,
    peer_id: String,
    frame: Value,
) -> std::io::Result<()> {
    let order = FETCH_ORDER.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
    crate::blocking_writes::global()
        .run(move || hold_if_newest(published(), &data_dir, &peer_id, &frame, order))
        .await
        .map_err(|refused| std::io::Error::other(refused.to_string()))?
}

fn hold_if_newest(
    published: &Published,
    data_dir: &Path,
    peer_id: &str,
    frame: &Value,
    order: u64,
) -> std::io::Result<()> {
    let entry = published
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .entry(peer_id.to_string())
        .or_default()
        .clone();
    let mut newest = entry.lock().unwrap_or_else(|e| e.into_inner());
    // Order 0 is a fetch's own first number, so "none yet" is told apart by
    // the entry having been written once.
    if *newest > order {
        return Ok(());
    }
    hold(data_dir, peer_id, frame)?;
    *newest = order;
    Ok(())
}

/// What an ask of `peer_id` records of the commitment held for it:
/// `{digest, policy_digest, policy, subjects}`. `None` when none is held, or
/// the held one no longer checks or names another node.
pub fn pinned(data_dir: &Path, peer_id: &str) -> Option<Value> {
    pin(&held(data_dir, peer_id)?)
}

/// The commitment held for `peer_id`, when it still checks and names it.
fn held(data_dir: &Path, peer_id: &str) -> Option<Signed> {
    let bytes = std::fs::read(path(data_dir, peer_id)?).ok()?;
    checked(&serde_json::from_slice(&bytes).ok()?, peer_id)
}

fn checked(frame: &Value, peer_id: &str) -> Option<Signed> {
    let signed = Signed::from_wire(frame).ok()?;
    (commitment::verify(&signed).is_empty() && signed.commitment["node_id"] == peer_id)
        .then_some(signed)
}

fn pin(signed: &Signed) -> Option<Value> {
    let policy = retained_member(&signed.policy)?;
    Some(json!({
        "digest": hex::encode(Sha256::digest(evidence_request::jcs::to_string(&signed.commitment).ok()?)),
        "policy_digest": signed.commitment.pointer("/lcap/policy_digest")?,
        "policy": policy,
        "subjects": signed.commitment.pointer("/answers/subjects")?,
    }))
}

/// [`pinned`] from `frame`, a commitment fetched from `peer_id` for this
/// ask, with `fetched_at`, when this node got it: the ask's record has its
/// own time, so a reader sees how long the peer had to change logs between
/// the two. When its checkpoint verifies under its own key, the record also
/// keeps `log_id`, that checkpoint's log, and `checkpoints`, each `{
/// checkpoint, log_id, key_id}`: that one and `held_before`
/// ([`held_checkpoint`], read before the fetch) when the same key signed it.
pub fn pinned_fetched(frame: &Value, peer_id: &str, held_before: Option<Value>) -> Option<Value> {
    let signed = checked(frame, peer_id)?;
    let mut pinned = pin(&signed)?;
    pinned["fetched_at"] = json!(crate::evidence_answer::now_utc());
    if let Some(fresh) = carried_checkpoint(&signed) {
        pinned["log_id"] = fresh["log_id"].clone();
        let earlier = held_before.filter(|c| c["key_id"] == fresh["key_id"] && *c != fresh);
        pinned["checkpoints"] = std::iter::once(fresh).chain(earlier).collect();
    }
    Some(pinned)
}

/// The checkpoint of the commitment held for `peer_id`, as
/// [`pinned_fetched`] keeps one.
pub fn held_checkpoint(data_dir: &Path, peer_id: &str) -> Option<Value> {
    carried_checkpoint(&held(data_dir, peer_id)?)
}

/// The checkpoint `signed` carries, as `{checkpoint, log_id, key_id}`
/// (`checkpoint` is the digest a request pins). `None` unless its statement
/// verifies under the commitment's own key: `commitment::verify` checks only
/// the statement's digest.
fn carried_checkpoint(signed: &Signed) -> Option<Value> {
    let statement = base64::engine::general_purpose::STANDARD
        .decode(signed.commitment.pointer("/checkpoint/bytes")?.as_str()?)
        .ok()?;
    let verified = verify_checkpoint_cose_offline(&statement);
    let checkpoint = verified.decoded.filter(|_| verified.ok)?;
    (signed.commitment["key_id"] == checkpoint.key_id.as_str()).then(|| {
        json!({
            "checkpoint": hex::encode(Sha256::digest(&statement)),
            "log_id": checkpoint.to_checkpoint_record().log_id,
            "key_id": checkpoint.key_id,
        })
    })
}

/// Whether a `policy_declined` of `request` could be read as policy (profile
/// §6): asked under `evidence-interop/1`, pinned to a checkpoint, for
/// `checkpoints` or a history card over them. Only then is the commitment
/// fetched for the ask.
pub fn could_read_a_decline(request: &Value) -> bool {
    if request["profile"] != evidence_request::envelope::PROFILE_V1 {
        return false;
    }
    let Some(request) = serde_json::to_vec(request)
        .ok()
        .and_then(|bytes| parse_json(&bytes).ok())
    else {
        return false;
    };
    matches!(request.coverage, Coverage::ExpectedPin(_))
        && match (&request.derivation, &request.subject) {
            (None, Subject::Checkpoints) => true,
            (Some(Derivation::Token(token)), Subject::Checkpoints | Subject::FullHistory) => {
                token == DERIVATION_HISTORY_CARD || token == DERIVATION_HISTORY_CARD_2
            }
            _ => false,
        }
}

/// The policy member an ask retains from the policy `file`'s bytes. A file
/// that repeats a member name says two things, and parsing keeps one of
/// them, so it is retained as its text, which the check cannot read.
fn retained_member(file: &[u8]) -> Option<Value> {
    let parsed: Value = serde_json::from_slice(file).ok()?;
    let member = parsed.get("policy")?;
    Some(match crate::strict_json::parse(file) {
        Ok(_) => member.clone(),
        Err(_) => Value::String(String::from_utf8_lossy(file).into_owned()),
    })
}

/// The check of a signed refusal of `request` for `reason` against the
/// commitment `pinned` at ask time, as it is sealed (see the module doc).
/// `evidence` is what this node can show about who asked
/// ([`evidence::gather`]) and `known_definitions` the derivation definitions
/// it holds ([`evidence::known_definitions`]). A mismatch's finding names the
/// request's digest and `response_digest`, the reply's.
pub fn policy_check(
    pinned: Option<&Value>,
    request: &Value,
    reason: &str,
    evidence: PolicyEvidence,
    known_definitions: Vec<String>,
    response_digest: &str,
) -> Value {
    // This node's request goes over the evidence channel, whose responder
    // verifies the request's own signature before it answers
    // (`requester_auth::check`): a request this node signed, addressed to
    // the responder, is authenticated as this node by the carriage. It
    // holds no inclusion proofs of the responder's log.
    let log = evidencebook::policy_check::PolicyLogEvidence {
        carriage_authenticated: evidence.authenticated,
        ..Default::default()
    };
    policy_check_with_log(
        pinned,
        request,
        reason,
        evidence,
        &log,
        known_definitions,
        response_digest,
    )
}

/// [`policy_check`] with what the asker can show about the log that answered:
/// the inclusion proofs it verified and whether the carriage authenticated
/// the request as the asker. [`policy_check`] gives only the second; the
/// shared vectors that carry both are run through here.
pub fn policy_check_with_log(
    pinned: Option<&Value>,
    request: &Value,
    reason: &str,
    evidence: PolicyEvidence,
    log: &evidencebook::policy_check::PolicyLogEvidence,
    known_definitions: Vec<String>,
    response_digest: &str,
) -> Value {
    let Some(pinned) = pinned else {
        return json!({"status": "NOT_CHECKED", "why": NOTHING_HELD, "checker": CHECKER});
    };
    // The bytes the request was sent and sealed as. A request with no such
    // form was never sealed; the check reads it as it can.
    let request = evidence_request::jcs::to_string(request)
        .map_or_else(|_| request.to_string().into_bytes(), String::into_bytes);
    let input = PolicyCheckInput {
        retained: Some(RetainedPolicy {
            policy_digest: pinned["policy_digest"]
                .as_str()
                .unwrap_or_default()
                .to_string(),
            subjects: pinned["subjects"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|s| s.as_str().map(str::to_string))
                .collect(),
            policy: pinned["policy"].to_string().into_bytes(),
            log_id: pinned["log_id"].as_str().unwrap_or_default().to_string(),
        }),
        request_digest: evidence_request::digest::request_digest(&request),
        request,
        reason: reason.to_string(),
        evidence,
        known_definitions,
        refusal_digest: response_digest.to_string(),
    };
    let mut sealed = json!(evidencebook::policy_check::policy_check_with_log(
        &input, log
    ));
    if pinned[FETCH_FAILED] == true && reason == "policy_declined" {
        not_read(&mut sealed, NOT_FETCHED);
    }
    sealed["policy_digest"] = pinned["policy_digest"].clone();
    sealed["checker"] = json!(CHECKER);
    sealed
}

/// Marks a held commitment retained because none was fetched for the ask. It may be out of date, so no `policy_declined` is read
/// against it.
const FETCH_FAILED: &str = "fetch_failed";

/// The sealed `why` under [`FETCH_FAILED`].
const NOT_FETCHED: &str =
    "no commitment was fetched for this ask, without which a policy_declined is not read";

/// The held commitment, as an ask retains it when none was fetched for it.
pub fn pinned_unfetched(data_dir: &Path, peer_id: &str) -> Option<Value> {
    let mut pinned = pinned(data_dir, peer_id)?;
    pinned[FETCH_FAILED] = json!(true);
    Some(pinned)
}

/// Make `check` a `NOT_CHECKED` saying `why`, with no finding.
fn not_read(check: &mut Value, why: &str) {
    check["status"] = json!("NOT_CHECKED");
    check["why"] = json!(why);
    if let Some(check) = check.as_object_mut() {
        check.remove("finding");
    }
}

/// The sealed `why` of [`reread_kept`].
const NO_CHECKPOINT_KEPT: &str =
    "the ask kept no checkpoint evidence, without which a policy_declined is not read as policy";

/// Correct a check kept before the profile narrowed how a `policy_declined`
/// is read: a reply read before an upgrade is sealed after it with the
/// result it was kept with. A `MISMATCH` of one whose ask kept no `log_id`
/// is `NOT_CHECKED`. It is not run again: a resumed reply no longer knows the
/// id the ask was sent as, so the check could read the asker as a lower tier.
pub fn reread_kept(verification: &mut Value, commitment: Option<&Value>) {
    let declined = verification["reason"] == "policy_declined";
    let kept_log = commitment.is_some_and(|c| c["log_id"].is_string());
    let Some(check) = verification.get_mut("policy_check") else {
        return;
    };
    if declined && !kept_log && check["status"] == "MISMATCH" {
        not_read(check, NO_CHECKPOINT_KEPT);
    }
}

#[cfg(test)]
mod tests;
