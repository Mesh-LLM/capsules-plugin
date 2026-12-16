//! A Terms Pack served by the digest of its definition (#326): the holder
//! side of Steven's option A on action-state-group/evidencebook#606. The
//! registry, the digest, the projection, the signature and the proofs are
//! evidencebook's; this module is what is the node's own: which packs the
//! operator opted in, which of its records a request selects and who may have
//! them.
//!
//! A pack is opted in by a file in `<ledger_dir>/terms-packs`, in
//! `capsulectl`'s pack-file format (see `docs/TERMS-PACKS.md`). Without one
//! the digest is refused as any derivation this node does not derive.

use std::collections::BTreeSet;
use std::io::Read as _;
use std::path::Path;

use base64::Engine as _;
use cll::mmr::leaf_count;
use evidence_request::registry::{Reason, SubjectForm};
use evidence_request::request::{Derivation, Request, Subject};
use evidence_request::resolve::{self, Anchor, Resolution};
use evidencebook::derivation::{DerivationDefinition, DerivationError, Derivations, Registered};
use evidencebook::request::SubjectKind;
use serde_json::{json, Map, Value};

use super::{
    holds_a_cited_key, is_counterparty, may_serve_all_to, policy_gate_applies, serving_position,
    Responder, MAX_ANSWER_RECORDS,
};
use crate::evidence_artifact::{self, Build, PackAnswer};
use crate::evidence_log::{LedgerIndex, LogView};
use crate::requester_auth::Principal;

/// The pack directory, beside the ledger.
pub(crate) const PACK_DIR: &str = "terms-packs";

/// The largest pack file read.
const MAX_PACK_BYTES: u64 = 64 * 1024;

/// The most pack files a node serves.
const MAX_PACK_FILES: usize = 64;
/// evidencebook's `MaxReplyDepth`: the deepest artifact a requester reads.
const MAX_ARTIFACT_DEPTH: usize = 32;

/// The members a pack file may hold, as `capsulectl` reads it.
const MEMBERS: [&str; 5] = ["document", "recipients", "forms", "fields", "proofs"];

/// The registry of the packs the operator opted in, when the one `derivation`
/// names is among them. `None` for every other derivation, which is answered
/// as it was before packs: nothing is read for a token derivation or for one
/// of this node's own definitions.
pub(crate) fn registry_for(
    ledger_dir: &Path,
    derivation: Option<&Derivation>,
) -> Option<Derivations> {
    let Some(Derivation::Digest(id)) = derivation else {
        return None;
    };
    if is_own_definition(id) {
        return None;
    }
    let registry = load(&ledger_dir.join(PACK_DIR));
    registry.get(id).is_some().then_some(registry)
}

/// A definition this node answers itself: a pack file never takes it over.
fn is_own_definition(id: &str) -> bool {
    id == crate::exchange_corroboration::DEFINITION_DIGEST
        || id == crate::verdict_held::DEFINITION_DIGEST
        || id == crate::verdict_held::AUDIT_DEFINITION_DIGEST
        || id == crate::evidence_artifact::settlement_count::DEFINITION_DIGEST
        || crate::service_history::is_derivation(Some(&Derivation::Digest(id.to_string())))
}

/// Every pack of `dir` that reads and registers. A file that does not is
/// logged and left out; two files that declare one document differently
/// leave that digest out altogether, whichever comes first.
fn load(dir: &Path) -> Derivations {
    // A file left unread could declare a served document narrower, so a
    // directory that is not read whole, or holds more than the limit, serves
    // none.
    let unlisted = |error: std::io::Error| {
        tracing::warn!(dir = %dir.display(), %error, "the terms packs could not be listed; none is served");
        Derivations::new()
    };
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Derivations::new(),
        Err(e) => return unlisted(e),
    };
    let mut paths = Vec::new();
    for entry in entries {
        let path = match entry {
            Ok(entry) => entry.path(),
            Err(e) => return unlisted(e),
        };
        if path.extension().is_none_or(|x| x != "json") {
            continue;
        }
        if paths.len() == MAX_PACK_FILES {
            tracing::warn!(dir = %dir.display(), max = MAX_PACK_FILES, "too many terms pack files; none is served");
            return Derivations::new();
        }
        paths.push(path);
    }
    paths.sort();
    if paths.len() > MAX_PACK_FILES {
        tracing::warn!(dir = %dir.display(), max = MAX_PACK_FILES, "too many terms pack files; none is served");
        return Derivations::new();
    }
    // The crate refuses a second, different declaration of a digest and keeps
    // the first, so the digests it refused are left out in a second pass.
    let mut seen = Derivations::new();
    let mut packs = Vec::new();
    let mut conflicting = BTreeSet::new();
    for path in paths {
        let outcome = read(&path).and_then(|definition| match seen.register(definition.clone()) {
            Ok(id) => {
                packs.push((id, definition));
                Ok(())
            }
            Err(DerivationError::Redeclared(id)) => {
                conflicting.insert(id.clone());
                Err(DerivationError::Redeclared(id).to_string())
            }
            Err(e) => Err(e.to_string()),
        });
        if let Err(why) = outcome {
            tracing::warn!(pack = %path.display(), %why, "a terms pack file is not served");
        }
    }
    let mut registry = Derivations::new();
    for (id, definition) in packs {
        if !conflicting.contains(&id) && !is_own_definition(&id) {
            // Registered once already, so this cannot fail.
            let _ = registry.register(definition);
        }
    }
    registry
}

/// One pack file, read exactly: one object, no member twice, none unknown and
/// none null. Here a pack must also name who it is for and answer with
/// proofs: this node never serves one under its sharing policy alone.
fn read(path: &Path) -> Result<DerivationDefinition, String> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if !meta.is_file() {
        return Err("not a regular file".into());
    }
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(MAX_PACK_BYTES + 1).read_to_end(&mut bytes))
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > MAX_PACK_BYTES {
        return Err(format!("larger than {MAX_PACK_BYTES} bytes"));
    }
    let Value::Object(file) = crate::strict_json::parse(&bytes).map_err(|e| e.to_string())? else {
        return Err("not a JSON object".into());
    };
    if let Some((name, _)) = file
        .iter()
        .find(|(name, value)| !MEMBERS.contains(&name.as_str()) || value.is_null())
    {
        return Err(format!("member {name:?} is unknown or null"));
    }
    let recipients = strings(&file, "recipients")?;
    if recipients.is_empty() {
        return Err("a pack names its recipients".into());
    }
    if file.get("proofs").is_some_and(|p| p != &json!(true)) {
        return Err("a pack answers with proofs".into());
    }
    let forms = strings(&file, "forms")?
        .into_iter()
        .map(|f| serde_json::from_value::<SubjectKind>(json!(f)).map_err(|e| e.to_string()))
        .collect::<Result<Vec<_>, _>>()?;
    let document = file.get("document").ok_or("no document")?;
    Ok(DerivationDefinition {
        document: serde_json::to_vec(document).map_err(|e| e.to_string())?,
        recipient: None,
        recipients,
        forms,
        fields: strings(&file, "fields")?,
        proofs: true,
    })
}

fn strings(file: &Map<String, Value>, name: &str) -> Result<Vec<String>, String> {
    file.get(name)
        .and_then(Value::as_array)
        .and_then(|list| {
            list.iter()
                .map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .ok_or_else(|| format!("{name:?} is a list of strings"))
}

/// The log as resolution sees it for a pack: a record that never leaves this
/// node, or padding, is not held, so it reads as one that does not exist.
struct PackView<'a, 'b> {
    view: &'a LogView<'b>,
    registry: &'a Derivations,
}

impl resolve::Responder for PackView<'_, '_> {
    fn holds_record(&self, digest: &str) -> bool {
        evidencebook::store::RecordSource::leaf_index_of(self.view, digest)
            .is_some_and(|i| leaves(self.view.index, i))
    }
    fn holds_correlation(&self, id: &str) -> bool {
        self.view.holds_correlation(id)
    }
    fn cites_exchange(&self, half_digest: &str) -> bool {
        self.view.cites_exchange(half_digest)
    }
    fn positional_ordering(&self) -> bool {
        self.view.positional_ordering()
    }
    fn anchors(&self) -> Vec<Anchor> {
        self.view.anchors()
    }
    fn derivation_forms(&self, derivation: &Derivation) -> Option<Vec<SubjectForm>> {
        self.registry.forms_of(derivation)
    }
}

/// Whether leaf `i` may go into an answer to anyone.
fn leaves(index: &LedgerIndex, i: u64) -> bool {
    index
        .leaves
        .get(i as usize)
        .is_some_and(|l| !l.padding && !l.never_leaves)
}

/// Which of the principal's node ids the pack grants: its key, not the id it
/// asks under, is its identity (D-34). The id it asked under when none is,
/// which the crate then refuses `not_authorized`.
fn granted<'a>(registered: &Registered, principal: &'a Principal) -> &'a str {
    principal
        .node_ids
        .iter()
        .find(|node| registered.grants().contains(node))
        .unwrap_or(&principal.node_id)
}

/// The grant, decided before the ledger is read: the identity the pack is
/// served to, or the refusal.
pub(super) fn grant<'a>(
    req: &Request,
    registry: &Derivations,
    principal: &'a Principal,
) -> Result<&'a str, Reason> {
    let Some(Derivation::Digest(id)) = &req.derivation else {
        return Err(Reason::DerivationUnsupported);
    };
    let registered = registry.get(id).ok_or(Reason::DerivationUnsupported)?;
    let requester = granted(registered, principal);
    registry.check(req, Some(requester), false)?;
    Ok(requester)
}

/// Steps 7 to 10 for a pack [`grant`] allowed: the subject at the anchor, the
/// sharing policy over the rows it selects, the size, then the signed answer.
pub(super) fn answer(
    req: &Request,
    request_bytes: &[u8],
    registry: &Derivations,
    principal: &Principal,
    requester: &str,
    responder: &Responder<'_>,
    view: &LogView<'_>,
) -> Result<Value, Reason> {
    let index = view.index;
    // Before anything is resolved, as for record bodies: an asker no row
    // could go to learns nothing of what this log holds.
    if policy_gate_applies()
        && (responder.history_segments == "off"
            || (!is_counterparty(index, &principal.node_ids)
                && !holds_a_cited_key(index, Some(&principal.key_id))))
    {
        return Err(Reason::NotAuthorized);
    }
    let anchor = match resolve::resolve(req, &PackView { view, registry }) {
        Resolution::Artifact(anchor) => anchor,
        Resolution::Refuse(reason) => return Err(reason),
    };
    let at = serving_position(view, &anchor)?;
    let covered =
        leaf_count(index.chain[at].record.mmr_size).map_err(|_| Reason::CoverageUnsatisfiable)?;
    let selected: Box<dyn Iterator<Item = u64> + '_> = match &req.subject {
        Subject::Record(digest) => {
            match evidencebook::store::RecordSource::leaf_index_of(view, digest) {
                Some(i) if i >= covered && leaves(index, i) => {
                    return Err(Reason::CoverageUnsatisfiable)
                }
                found => Box::new(found.into_iter()),
            }
        }
        Subject::Correlation(id) => Box::new(index.correlated(id).iter().copied()),
        Subject::Exchange(half) => Box::new(index.citing(half).iter().copied()),
        Subject::Range(a, b) => Box::new((*a..=*b).take_while(move |i| *i < covered)),
        Subject::FullHistory => Box::new(0..covered),
        Subject::Checkpoints | Subject::CheckpointRange(..) => Box::new(std::iter::empty()),
    };
    // Every row is gated, and no more than one past the limit is held. The
    // candidates ascend, so a row listed twice is listed twice in a row.
    let mut records: Vec<u64> = Vec::new();
    for i in selected.filter(|&i| i < covered && leaves(index, i)) {
        if policy_gate_applies()
            && !may_serve_all_to(
                index,
                &[i],
                &principal.node_ids,
                Some(&principal.key_id),
                responder.history_segments,
            )
        {
            return Err(Reason::NotAuthorized);
        }
        if records.len() as u64 <= MAX_ANSWER_RECORDS && records.last() != Some(&i) {
            records.push(i);
        }
    }
    if records.is_empty() {
        return Err(Reason::NoSuchSubject);
    }
    if records.len() as u64 > MAX_ANSWER_RECORDS {
        return Err(Reason::CapacityExceeded);
    }
    let wire = evidence_artifact::build(
        &Build {
            request: req,
            request_bytes,
            resolved: &anchor,
            at,
            records: &records,
            signing_key: responder.signing_key,
            issued_at: responder.now,
            node_id: responder.node_id,
            pack: Some(PackAnswer {
                registry,
                requester,
            }),
            witness_named: None,
        },
        view,
    )?;
    // A requester records an artifact nested deeper than it reads as failed,
    // so one is refused rather than signed and sent.
    let artifact = wire["artifact"]
        .as_str()
        .and_then(|a| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(a)
                .ok()
        })
        .ok_or(Reason::CapacityExceeded)?;
    if nested_over(&artifact, MAX_ARTIFACT_DEPTH) {
        return Err(Reason::CapacityExceeded);
    }
    Ok(wire)
}

/// Whether JSON text nests arrays and objects deeper than `max`, the
/// outermost at depth 1.
fn nested_over(json: &[u8], max: usize) -> bool {
    let (mut depth, mut in_string, mut escaped) = (0usize, false, false);
    for &byte in json {
        if in_string {
            in_string = escaped || byte != b'"';
            escaped = !escaped && byte == b'\\';
            continue;
        }
        match byte {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth += 1;
                if depth > max {
                    return true;
                }
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    false
}

#[cfg(test)]
mod tests;
