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

/// What an ask of `peer_id` records of the commitment held for it:
/// `{digest, policy_digest, policy, subjects}`. `None` when none is held, or
/// the held one no longer checks or names another node.
pub fn pinned(data_dir: &Path, peer_id: &str) -> Option<Value> {
    let bytes = std::fs::read(path(data_dir, peer_id)?).ok()?;
    let signed = Signed::from_wire(&serde_json::from_slice(&bytes).ok()?).ok()?;
    if !commitment::verify(&signed).is_empty() || signed.commitment["node_id"] != peer_id {
        return None;
    }
    let policy = retained_member(&signed.policy)?;
    Some(json!({
        "digest": hex::encode(Sha256::digest(evidence_request::jcs::to_string(&signed.commitment).ok()?)),
        "policy_digest": signed.commitment.pointer("/lcap/policy_digest")?,
        "policy": policy,
        "subjects": signed.commitment.pointer("/answers/subjects")?,
    }))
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
        }),
        request_digest: evidence_request::digest::request_digest(&request),
        request,
        reason: reason.to_string(),
        evidence,
        known_definitions,
        refusal_digest: response_digest.to_string(),
    };
    let mut sealed = json!(evidencebook::policy_check::policy_check(&input));
    sealed["policy_digest"] = pinned["policy_digest"].clone();
    sealed["checker"] = json!(CHECKER);
    sealed
}

#[cfg(test)]
mod tests;
