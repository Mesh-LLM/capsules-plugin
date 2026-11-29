//! The exchange subject a Mesh record belongs to (evidencebook#116, design
//! note section 4; D-28; Sherlock2's answer of 2026-11-28, option A).
//!
//! **The subject.** One per exchange, identified by the SHA-256 of the
//! exchange's client nonce ([`crate::evidence_log::nonce_digest`]), never the
//! nonce itself, never an ask nonce or an `exchange_id`. A record that binds
//! no nonce, or the host-served placeholder, or one out of bounds, joins no
//! subject and gets no root.
//!
//! **The root.** A `subject_root` record of the node's ask book (so, like
//! every record of it, it never leaves the node), statement
//! `{subject_kind: "mesh_exchange", subject_id, membership: "field:/subject_id"}`,
//! sealed under the ledger's writer lock before the first member, so the
//! member chains after it. One root per subject id: the ledger index holds a
//! `subject-root:<id>` key for each, rebuilt from the records on open
//! ([`crate::producer::index::record_index_keys`]), so a root found after an
//! interruption is reused and never sealed twice. There is no `subject_close`
//! (Steven's Q2 (a)): an exchange subject stays open, and its proof is the
//! holder's commitment (first level).
//!
//! **The members.** Each record this node seals from an exchange that binds
//! the nonce (its own served and observed halves, and a split's main record)
//! carries a top-level `subject_id` and a `cites` link to the root in the
//! profile's `links` shape ([`crate::producer::capsule::SubjectMember`]), so
//! the crate's field membership rule holds on it unchanged. A record that
//! cites a foreign half carries no nonce and is no member: it reaches the
//! subject through the half it cites. No sealed record is rewritten, and
//! nothing leaves the node that did not already (the raw nonce is in the
//! record).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use evidencebook::subject::SubjectRootStatement;
use serde_json::Value;

/// The subject kind of a Mesh exchange.
pub const SUBJECT_KIND: &str = "mesh_exchange";
/// The record type of a subject's root.
pub const ROOT_RECORD_TYPE: &str = "subject_root";
/// Members carry the subject id at this header member.
pub const MEMBERSHIP: &str = "field:/subject_id";

/// The subject id `capsule` roots, when it is a `subject_root` record.
pub fn root_subject_id(capsule: &Value) -> Option<String> {
    let header = crate::ask_book::entry_block(capsule)?;
    if header.get("record_type")?.as_str()? != ROOT_RECORD_TYPE {
        return None;
    }
    Some(
        header
            .get("statement")?
            .get("subject_id")?
            .as_str()?
            .to_string(),
    )
}

/// The root's statement for `subject_id`.
pub fn root_statement(subject_id: &str) -> Value {
    SubjectRootStatement {
        subject_kind: SUBJECT_KIND.to_string(),
        subject_id: subject_id.to_string(),
        membership: MEMBERSHIP.to_string(),
    }
    .to_value()
}

/// Root ids already found on a ledger, by `(ledger dir, subject id)`: a
/// cache of what the ledger holds, filled by one read of it.
static FOUND: Mutex<Option<HashMap<(PathBuf, String), String>>> = Mutex::new(None);

/// Remember a root this process sealed.
pub(crate) fn remember(ledger_dir: &Path, subject_id: &str, root: &str) {
    let mut found = FOUND.lock().unwrap_or_else(|e| e.into_inner());
    found.get_or_insert_with(HashMap::new).insert(
        (ledger_dir.to_path_buf(), subject_id.to_string()),
        root.to_string(),
    );
}

/// The id of the root of `subject_id` on the ledger at `ledger_dir`: from the
/// cache, else from one read of the ledger. Called only when the ledger's
/// index says a root exists.
pub(crate) fn find_root(ledger_dir: &Path, subject_id: &str) -> Option<String> {
    let key = (ledger_dir.to_path_buf(), subject_id.to_string());
    if let Some(id) = FOUND
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .and_then(|m| m.get(&key))
    {
        return Some(id.clone());
    }
    let mut found = FOUND.lock().unwrap_or_else(|e| e.into_inner());
    let map = found.get_or_insert_with(HashMap::new);
    for record in crate::evidence_panes::read_capsule_records(ledger_dir) {
        if let (Some(id), Some(subject)) = (
            record.get("capsule_id").and_then(Value::as_str),
            root_subject_id(&record),
        ) {
            map.insert((ledger_dir.to_path_buf(), subject), id.to_string());
        }
    }
    map.get(&key).cloned()
}

/// Forget what was found for `ledger_dir`, so a test reaches the read of the
/// ledger a restarted process makes.
#[cfg(test)]
pub(crate) fn forget(ledger_dir: &Path) {
    if let Some(map) = FOUND.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
        map.retain(|(dir, _), _| dir != ledger_dir);
    }
}

#[cfg(test)]
mod tests;
