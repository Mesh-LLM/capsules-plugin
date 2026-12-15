//! The disclosure policy, sealed in the node's own chain each time a new
//! version takes effect (evidencebook#116 design note, Q4 (b); Sherlock2's
//! answer of 2026-11-28).
//!
//! **What is sealed.** One `disclosure_policy` record per version, a record
//! of the node's ask book ([`crate::ask_book`], so it never leaves the node):
//! `{kind: "adopted", policy_digest, policy}`, where `policy_digest` is the
//! commitment's `lcap.policy_digest` and `policy` its `policy` member, both
//! from [`crate::commitment::effective_policy`], the one value answers and
//! the commitment are built from. A version is sealed when the effective
//! policy's digest differs from the latest sealed one: before the first half
//! this node seals ([`crate::capsule_evidence::CapsuleState::seal_exchange_prelude`], so
//! an idle node has no record of its own) and before each push decision, so a change of a switch, of the answers that fit or of
//! the node's key is sealed before anything is decided under it. The same
//! settings after a restart seal nothing.
//!
//! **What it ties.** No record per push, and no push time. A half is sealed
//! in the chain before it is pushed, and each version is sealed in the same
//! chain, so the version that governs a push is the one sealed latest before
//! the half it carries ([`governing`]). A push is decided against that
//! version and the current one ([`allows_push`]): both must allow it, so a
//! half sealed under a looser version is not pushed after the policy is
//! tightened (a deferred bundle push or a retry cannot get around the
//! change), and a half sealed under a tighter one is not pushed after it is
//! loosened. A half sealed before any version was recorded is decided on the
//! current policy alone, as before.

use serde_json::{json, Value};

use crate::capsule_evidence::CapsuleState;
use crate::share_policy;

/// The record type of a sealed policy version (evidencebook's
/// `RecordTypePolicy`).
pub const RECORD_TYPE: &str = "disclosure_policy";

/// One sealed policy version, as far as a push decision reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Version {
    pub record_id: String,
    pub policy_digest: String,
    /// Whether the version pushes this node's own records at completion
    /// (`share_record_at_completion` is `counterparty`).
    pub pushes_at_completion: bool,
}

/// `record` as a sealed version, when it is one.
pub(crate) fn version_of(record: &Value) -> Option<Version> {
    let id = record.get("capsule_id")?.as_str()?;
    let header = crate::ask_book::entry_block(record)?;
    if header.get("record_type")?.as_str()? != RECORD_TYPE {
        return None;
    }
    let statement = header.get("statement")?;
    let at_completion = statement
        .get("policy")?
        .get(share_policy::RECORD_AT_COMPLETION_KEY)?
        .as_str()?;
    Some(Version {
        record_id: id.to_string(),
        policy_digest: statement.get("policy_digest")?.as_str()?.to_string(),
        pushes_at_completion: at_completion == "counterparty",
    })
}

/// The key the node's index is kept under.
fn index_key(capsules: &CapsuleState) -> String {
    hex::encode(capsules.public_key())
}

/// The latest version sealed in the chain, from the incremental index.
pub fn latest(capsules: &CapsuleState) -> anyhow::Result<Option<Version>> {
    crate::evidence_log::with_index(capsules.ledger_dir(), &index_key(capsules), |index| {
        index.latest_policy().map(|v| v.cloned())
    })?
    .map_err(anyhow::Error::msg)
}

/// What governs a half's push.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Governing {
    /// The half was sealed before the node sealed any policy version, so
    /// no version names it: the current policy alone decides.
    Unversioned,
    /// The version sealed latest before the half.
    Version(Version),
    /// The chain does not hold the half, or could not be read: nothing ties
    /// a push to a version, so none is allowed.
    NotInChain,
}

/// The version that governs the half `capsule_id`: the latest sealed before
/// it in the chain. A chain that cannot be read gives
/// [`Governing::NotInChain`].
pub fn governing(capsules: &CapsuleState, capsule_id: &str) -> Governing {
    crate::evidence_log::with_index(capsules.ledger_dir(), &index_key(capsules), |index| {
        index.governing_policy(capsule_id)
    })
    .unwrap_or(Governing::NotInChain)
}

/// Seal the effective policy as a new version when it is not the latest
/// sealed one. Returns the new record's id, or `None` when nothing changed.
pub fn seal_if_changed(capsules: &CapsuleState, now: &str) -> anyhow::Result<Option<String>> {
    // The policy is measured by signing answers under `now`, whatever format
    // the caller's clock has ([`crate::commitment::answers_fit`] takes it to
    // whole seconds); a `now` that is no UTC time measures nothing, and a
    // version sealed from that would name what was never measured.
    anyhow::ensure!(
        crate::commitment::whole_second(now).is_some(),
        "the disclosure policy could not be measured: `now` ({now}) is not a UTC time"
    );
    // The writer's turn before the policy is sampled, so a version sampled
    // here is sealed before any other caller seals a later one.
    let _turn = capsules.hold_appends();
    seal_policy(
        capsules,
        now,
        &crate::commitment::effective_policy(capsules, now, false),
    )
}

/// [`seal_if_changed`] for the policy `policy`: the snapshot a responder
/// answers under, so what it names is what was sealed.
pub fn seal_policy(
    capsules: &CapsuleState,
    now: &str,
    policy: &crate::commitment::Policy,
) -> anyhow::Result<Option<String>> {
    // The writer's turn first: it is the lock the checkpoint cadence takes
    // before it asks for a prelude, and it makes the lookup and the append
    // one step, so two callers never seal the same version twice.
    let _turn = capsules.hold_appends();
    let digest = policy.digest(capsules.signing_key());
    if latest(capsules)?.is_some_and(|v| v.policy_digest == digest) {
        return Ok(None);
    }
    // The sealed copy repeats this switch at the top, where `version_of`
    // reads it, in an earlier plugin too: one that missed it would skip the
    // version after a downgrade and could push a record sealed with sharing
    // off.
    let mut member = policy.body();
    member[share_policy::RECORD_AT_COMPLETION_KEY] = json!(policy.record_at_completion_value());
    let statement = json!({"kind": "adopted", "policy_digest": digest, "policy": member});
    let id = crate::ask_book::record_policy(capsules, now, statement)?;
    tracing::info!(
        record_id = %id,
        policy_digest = %digest,
        stranger_safe = ?policy.stranger_answers(),
        "a disclosure policy version was sealed; last fit measurement: {}",
        crate::commitment::last_fit_line(capsules.ledger_dir())
            .as_deref()
            .unwrap_or("none yet")
    );
    Ok(Some(id))
}

/// Whether the push of this node's own half `capsule_id` is allowed: the
/// current policy and the version that governed the half both push at
/// completion. Seals a changed policy first, so the decision is made against
/// a version in the chain; when that seal fails, or the half cannot be found
/// in the chain, the push is withheld.
pub fn allows_push(capsules: &CapsuleState, capsule_id: &str) -> bool {
    let now = crate::producer::timestamp::utc_now_iso8601();
    if let Err(error) = seal_if_changed(capsules, &now) {
        tracing::warn!(%error, "the disclosure policy could not be sealed -- the push is withheld");
        return false;
    }
    decide(
        capsules,
        capsule_id,
        !share_policy::record_at_completion_is_off(),
    )
}

/// The decision itself: `current_pushes` is whether the current policy pushes
/// at completion; the half's governing version must too, when it has one.
fn decide(capsules: &CapsuleState, capsule_id: &str, current_pushes: bool) -> bool {
    current_pushes
        && match governing(capsules, capsule_id) {
            Governing::Unversioned => true,
            Governing::Version(v) => v.pushes_at_completion,
            Governing::NotInChain => false,
        }
}

#[cfg(test)]
mod tests;
