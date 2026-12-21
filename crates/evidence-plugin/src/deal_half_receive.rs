//! Receive a Goose node's deal half (`goose-deal-half/1`) that its operator
//! hands this node, and verify it under the keys the operator admitted
//! (action-state-group/evidencebook#291).
//!
//! **Why an operator tool.** A Goose node is not a mesh peer, so it cannot
//! use `record-push/1`. Goose moves a deal half as a file over whatever
//! channel the two parties use (evidencebook `python/examples/goose`), and
//! this tool is where such a file enters a Mesh node. The half's shape is
//! Goose's: `{"half": "goose-deal-half/1", "deal_id", "book_id", "steps":
//! [{"capsule", "payload"}...], "checkpoint": {"key_id", "statement"}}`,
//! and, outside the signed steps, the deal book's stapled `history_card`
//! (every half the Goose node has written since evidencebook#329) and the
//! optional stapled standard card `history_staple`, each `{"request",
//! "reply"}`. A half without `history_card`, as Goose nodes before
//! evidencebook#329 wrote them, is refused, as the Goose node refuses it.
//! Like record-push, this is plugin-internal behaviour, not a standardized
//! wire, and may change.
//!
//! **Which keys.** Never a key the half carries, and only keys the operator
//! admitted in `CAPSULES_PEER_KEYS`: a Goose node is never a mesh peer, so a
//! host announcement does not count. The steps' signing key must be one the
//! map gives a name ([`crate::peer_keys::accepted_via`] over the map alone),
//! and the half's checkpoint key must be the key it gives that name plus
//! [`CHECKPOINT_SUFFIX`]: the operator admits a Goose node with
//! `{"goose-seller": "<signing key>", "goose-seller/checkpoint": "<checkpoint
//! key>"}`, the two keys the node's `loop_join` prints.
//!
//! **The checks**, in order; the first that fails refuses the half and
//! nothing is stored or sealed:
//! 1. The text parses strictly and has exactly the members above, else
//!    `request_malformed`.
//! 2. The steps' key is accepted, else `signature_unverified`; the
//!    checkpoint's key is that peer's admitted checkpoint key, else
//!    `checkpoint_unverified`.
//! 3. Each step `n`: its Capsule carries neither member the record-push
//!    store reads as something other than a record (a bundle marker or a
//!    verdict delivery), else `record_unverified`; it passes the Class 1
//!    checks on its own bytes and its producer envelope verifies under the
//!    steps' key (`signature_unverified` otherwise); it is step `n` of the
//!    deal (its `action_id` and `deal_id`), carries its `deal_step` record
//!    header for the half's book, chains to the step before it, cites only
//!    its chain parent (the baseline may cite its admission, and a close step,
//!    in the new form, the counterparty's checkpoint: see
//!    [`OVERLAP_ACCEPTS_CURRENT_FORM`] for the two forms), commits its
//!    payload, and the payload passes x-deal-v0's record checks (evidencebook
//!    `deal::check`), else `record_unverified`.
//! 4. The steps, read in order, pass the profile's chain stage (x-deal-v0
//!    §6, evidencebook `deal::check_chain_values`), else `record_unverified`
//!    with no step; the reply says `"chain_stage": "checked"`.
//! 5. The checkpoint statement's signature verifies under its own key, and
//!    it commits exactly these steps (the MMR over their ids, in order), else
//!    `checkpoint_unverified`.
//!    Then the half carries `history_card`, else `request_malformed`; each
//!    stapled card it carries verifies with `evidencebook-deal`'s
//!    `standard_history_check::check_staple` under the steps' key (a
//!    `standard_history/1` or `/3` card is refused for a malformed value, as
//!    the Goose node's check does), and the book card is as of this
//!    checkpoint under the half's checkpoint key, else `record_unverified`.
//!    The standard card is checked and not kept.
//! 6. No step makes a serving claim the record-push store refuses
//!    (`record_push_receive::claims_verdict`, judged against this node's own
//!    records), else `record_unverified`: checked before anything is stored,
//!    so a half that store would refuse part-way is refused whole.
//!
//! These are the checks the Goose node itself runs on a counterparty's half
//! (`verify_half`), chain stage included.
//!
//! **What is kept.** Each step's Capsule is held exactly as the record-push
//! receiver holds a pushed half (`received-capsules.jsonl` with its
//! provenance, `via` [`VIA`]), the half's checkpoint and step ids go to
//! [`RECEIVED_DEAL_HALVES_FILENAME`], and this node seals the same
//! `counterparty_half` citing record for each step that it seals for a
//! pushed half. None of it enters this node's own chain except those citing
//! records. Handing the same half in again stores and seals nothing new.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use evidencebook_deal as deal;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::record_push_receive as receive;

/// The MCP operation.
pub const RECEIVE_DEAL_HALF_OPERATION: &str = "receive_deal_half";

/// The one half format this tool reads.
pub const HALF_FORMAT: &str = "goose-deal-half/1";

/// What a peer's name is suffixed with in the key registry to name its
/// checkpoint key.
pub const CHECKPOINT_SUFFIX: &str = "/checkpoint";

/// The carrier written to each held step's provenance and citing record:
/// the operator handed the half in.
pub const VIA: &str = "operator";

/// The held store of received halves: one line per distinct checkpoint
/// received, with the deal, the keys, the steps' ids and the statement.
pub const RECEIVED_DEAL_HALVES_FILENAME: &str = "received-deal-halves.jsonl";

pub const REASON_REQUEST_MALFORMED: &str = "request_malformed";
pub const REASON_SIGNATURE_UNVERIFIED: &str = "signature_unverified";
pub const REASON_RECORD_UNVERIFIED: &str = "record_unverified";
pub const REASON_CHECKPOINT_UNVERIFIED: &str = "checkpoint_unverified";

/// The overlap window (D3, evidencebook#291): while this is true, a half in
/// the current form, whose close step cites only its chain parent, is
/// accepted beside the new form, whose close step also cites the
/// counterparty's checkpoint (Steven's ruling on evidencebook#303, option
/// (a)). The window closes with the first capsules-plugin release tagged at
/// least 30 days after the first evidencebook release whose Goose reference
/// sends halves in the new form. From that release on, a half in the current
/// form is refused `record_unverified`: the PR that closes it sets this to
/// false.
pub const OVERLAP_ACCEPTS_CURRENT_FORM: bool = true;

/// The two forms a half may take, as the reply and the held line name them.
pub const FORM_CURRENT: &str = "current";
pub const FORM_CITES_COUNTERPARTY_CHECKPOINT: &str = "cites_counterparty_checkpoint";

/// More steps than this in one half is refused before any is checked. A deal
/// is a handful of steps; this bounds the work one call can ask for.
pub const MAX_STEPS: usize = 256;

/// One receipt at a time: the held-store dedup reads and then appends.
static RECEIVING: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ReceiveDealHalfArgs {
    /// The half's JSON text (`goose-deal-half/1`), exactly as the
    /// counterparty's file holds it.
    pub half: String,
}

/// Why a half was refused: one of the `REASON_*` codes, the 1-based step it
/// concerns when it concerns one, and what failed.
#[derive(Debug, PartialEq, Eq)]
pub struct Refused {
    pub reason: &'static str,
    pub step: Option<usize>,
    pub detail: String,
}

fn refused(reason: &'static str, step: Option<usize>, detail: impl Into<String>) -> Refused {
    Refused {
        reason,
        step,
        detail: detail.into(),
    }
}

/// A half that passed every check.
#[derive(Debug)]
pub struct Verified {
    pub deal_id: String,
    pub book_id: String,
    pub key_id: String,
    pub checkpoint_key_id: String,
    /// The peer name the keys were accepted under: the first, in the
    /// registry's order, whose checkpoint key matched.
    pub peer: String,
    pub accepted: crate::peer_keys::Accepted,
    /// Each step's Capsule, in order, as it arrived.
    pub capsules: Vec<Value>,
    pub statement_hex: String,
    /// [`FORM_CURRENT`] or [`FORM_CITES_COUNTERPARTY_CHECKPOINT`].
    pub form: &'static str,
    /// The counterparty checkpoints the close steps cite (the new form), in
    /// step order, each once. Cited, not verified: this node does not hold
    /// those checkpoints.
    pub counterparty_checkpoint_cites: Vec<String>,
}

/// The member that carries the deal book's own `history_card/1`, stapled
/// (evidencebook#329): `{"request": <JSON text>, "reply": <JSON text>}`.
pub const HISTORY_CARD_MEMBER: &str = "history_card";
/// The member that carries the node's `standard_history/1`, stapled, when
/// the counterparty asked for it and its user approved.
pub const HISTORY_STAPLE_MEMBER: &str = "history_staple";

/// A stapled card that passed: its anchor and the card.
struct StapledCard {
    anchor: String,
    card: Value,
}

/// Check a stapled card member under `holder`, the key the half's steps are
/// signed by: `evidencebook_deal::standard_history_check::check_staple` (the envelope verifies under the
/// holder's key and answers its own request; a `history_card/1` card has its
/// form), then the derivation is `derivation` and the card is as of the
/// envelope's anchor. As the Goose node's `verify_history_staple`.
fn stapled_card(doc: &Value, holder: &str, derivation: &str) -> Result<StapledCard, String> {
    let (Some(request), Some(reply)) = (doc["request"].as_str(), doc["reply"].as_str()) else {
        return Err("a staple is a request and a reply, both JSON text".into());
    };
    if !exact_members(doc, &["request", "reply"]) {
        return Err("a staple is a request and a reply, both JSON text".into());
    }
    let checked = evidencebook_deal::standard_history_check::check_staple(
        request.as_bytes(),
        reply.as_bytes(),
        holder,
    )
    .map_err(|e| e.to_string())?;
    if checked.derivation != derivation {
        return Err(format!(
            "the staple carries another derivation than {derivation}"
        ));
    }
    let card: Value =
        serde_json::from_slice(&checked.artifact).map_err(|e| format!("the card: {e}"))?;
    if card["anchor"] != checked.anchor.as_str() {
        return Err("the stapled card is as of another anchor than the envelope".into());
    }
    Ok(StapledCard {
        anchor: checked.anchor,
        card,
    })
}

/// The keys one call checks under.
pub struct Keys<'a> {
    /// The raw `CAPSULES_PEER_KEYS` value: the only keys a half is checked
    /// under.
    pub configured: Option<&'a str>,
    /// This node's own key, never accepted as a counterparty's.
    pub own_key: &'a str,
    /// Whether a half in the current form is still accepted: the tool passes
    /// [`OVERLAP_ACCEPTS_CURRENT_FORM`].
    pub accept_current_form: bool,
}

/// No host-announced keys: a Goose node's keys come from the operator.
static NO_ANNOUNCED: std::sync::LazyLock<BTreeMap<String, String>> =
    std::sync::LazyLock::new(BTreeMap::new);

fn exact_members(value: &Value, members: &[&str]) -> bool {
    value
        .as_object()
        .is_some_and(|m| m.len() == members.len() && members.iter().all(|k| m.contains_key(*k)))
}

/// Where a step sits in the deal, which decides the links it may carry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StepRole {
    /// Step 1: no chain parent; it may cite the admission it rests on
    /// (evidencebook#307), which is no checkpoint.
    Baseline,
    /// A `close` step: its chain parent and, in the new form, the
    /// counterparty's checkpoint (evidencebook#303).
    Close,
    /// Any other step: its chain parent alone.
    Other,
}

/// A step header's links, by x-deal-v0's rule and its two exceptions:
/// exactly one `cites` link to the chain parent (none for the baseline);
/// beside it, at most one cite of the admission on the baseline, and cites of
/// the counterparty's checkpoint on a close step. Returns those checkpoint
/// cites, in order.
pub(crate) fn step_cites(
    header: &Value,
    parent: Option<&str>,
    role: StepRole,
) -> Result<Vec<String>, &'static str> {
    let links = header["links"]
        .as_array()
        .ok_or("the record header has no links")?;
    let mut parent_cited = false;
    let mut others = Vec::new();
    for link in links {
        let target = link["target"]
            .as_str()
            .filter(|_| exact_members(link, &["target", "type"]) && link["type"] == "cites")
            .filter(|t| receive::is_lower_hex(t, 64))
            .ok_or("a header link is not a cites link to a digest")?;
        if Some(target) == parent {
            if parent_cited {
                return Err("the record header cites its chain parent more than once");
            }
            parent_cited = true;
        } else {
            others.push(target.to_string());
        }
    }
    if parent.is_some() && !parent_cited {
        return Err("the record header does not cite the step's chain parent");
    }
    match role {
        StepRole::Baseline if others.len() <= 1 => Ok(Vec::new()),
        StepRole::Baseline => Err("the baseline cites more than its admission"),
        StepRole::Close => Ok(others),
        StepRole::Other if others.is_empty() => Ok(Vec::new()),
        StepRole::Other => Err("a step that is not a close cites more than its chain parent"),
    }
}

/// The first cite that names one of the half's own steps: never a
/// counterparty checkpoint.
pub(crate) fn own_step_cite<'a>(cites: &'a [String], capsules: &[Value]) -> Option<&'a str> {
    cites
        .iter()
        .find(|cite| capsules.iter().any(|c| c["capsule_id"] == cite.as_str()))
        .map(String::as_str)
}

/// Run every check over `text` at `now` (RFC 3339, for a carried
/// declaration's validity; a half carries none, so it only feeds
/// [`crate::peer_keys::accepted_via`]).
pub fn verify(text: &[u8], keys: &Keys<'_>, now: &str) -> Result<Verified, Refused> {
    let malformed = |detail: &str| refused(REASON_REQUEST_MALFORMED, None, detail);
    let half =
        crate::strict_json::parse(text).map_err(|_| malformed("the half is not strict JSON"))?;
    let required = ["half", "deal_id", "book_id", "steps", "checkpoint"];
    let members_ok = half.as_object().is_some_and(|m| {
        required.iter().all(|k| m.contains_key(*k))
            && m.keys().all(|k| {
                required.contains(&k.as_str())
                    || k == HISTORY_CARD_MEMBER
                    || k == HISTORY_STAPLE_MEMBER
            })
    });
    if !members_ok {
        return Err(malformed(
            "a half has the members half, deal_id, book_id, steps and checkpoint, \
             and may carry history_card and history_staple",
        ));
    }
    if half["half"] != HALF_FORMAT {
        return Err(malformed("not a goose-deal-half/1"));
    }
    let (Some(deal_id), Some(book_id)) = (half["deal_id"].as_str(), half["book_id"].as_str())
    else {
        return Err(malformed("deal_id and book_id are strings"));
    };
    let steps = match half["steps"].as_array() {
        Some(steps) if !steps.is_empty() && steps.len() <= MAX_STEPS => steps,
        _ => return Err(malformed("steps is a list of 1 to 256 steps")),
    };
    let checkpoint = &half["checkpoint"];
    if !exact_members(checkpoint, &["key_id", "statement"]) {
        return Err(malformed(
            "the checkpoint has exactly the members key_id and statement",
        ));
    }
    let (Some(checkpoint_key), Some(statement_hex)) = (
        checkpoint["key_id"].as_str(),
        checkpoint["statement"].as_str(),
    ) else {
        return Err(malformed(
            "the checkpoint's key_id and statement are strings",
        ));
    };
    let statement =
        hex::decode(statement_hex).map_err(|_| malformed("the checkpoint statement is not hex"))?;
    for (i, step) in steps.iter().enumerate() {
        if !exact_members(step, &["capsule", "payload"]) {
            return Err(refused(
                REASON_REQUEST_MALFORMED,
                Some(i + 1),
                "a step has exactly the members capsule and payload",
            ));
        }
    }

    // The cheap refusals first: keys this node accepts, before any work on
    // the records' bytes.
    let key_id = steps[0]["capsule"]["key_id"]
        .as_str()
        .filter(|k| receive::is_key_id(k))
        .ok_or_else(|| refused(REASON_SIGNATURE_UNVERIFIED, Some(1), "step 1 names no key"))?;

    let accepted = crate::peer_keys::accepted_via(
        keys.configured,
        &NO_ANNOUNCED,
        key_id,
        keys.own_key,
        None,
        evidence_request::time::parse_utc(now),
    )
    .ok_or_else(|| {
        refused(
            REASON_SIGNATURE_UNVERIFIED,
            None,
            format!("this node accepts no peer with the key {key_id}"),
        )
    })?;
    let registry = crate::peer_keys::merged(keys.configured, &NO_ANNOUNCED);
    let ml_dsa = crate::peer_keys::ml_dsa_keys_in(registry.as_deref());
    let peer = accepted
        .peers
        .iter()
        .find(|peer| {
            crate::peer_keys::announced_key_in(
                registry.as_deref(),
                &format!("{peer}{CHECKPOINT_SUFFIX}"),
            )
            .is_some_and(|admitted| !admitted.is_empty() && admitted == checkpoint_key)
        })
        .cloned()
        .ok_or_else(|| {
            refused(
                REASON_CHECKPOINT_UNVERIFIED,
                None,
                format!(
                    "the checkpoint key {checkpoint_key} is not admitted as <peer>{CHECKPOINT_SUFFIX} \
                     for a peer of the key {key_id}"
                ),
            )
        })?;

    let mut nodes = cll::mmr::MemoryNodeStore::new();
    let mut cites: Vec<String> = Vec::new();
    let mut parent: Option<String> = None;
    let mut capsules = Vec::with_capacity(steps.len());
    let mut payloads = Vec::with_capacity(steps.len());
    for (i, step) in steps.iter().enumerate() {
        let n = i + 1;
        let capsule = &step["capsule"];
        let unverified = |detail: String| refused(REASON_RECORD_UNVERIFIED, Some(n), detail);
        if capsule["key_id"] != key_id {
            return Err(refused(
                REASON_SIGNATURE_UNVERIFIED,
                Some(n),
                "the step is not under the half's one key",
            ));
        }
        // The record-push store takes a body with either member for a bundle
        // or a delivered verdict, not a record: refused here, before it
        // could refuse one step part-way through holding the half.
        if [
            receive::BUNDLE_MARKER,
            crate::referee::hold::DELIVERY_MARKER,
        ]
        .iter()
        .any(|member| capsule.get(*member).is_some())
        {
            return Err(unverified(
                "the Capsule carries a member the record-push store does not take as a record"
                    .into(),
            ));
        }
        let Some(capsule_id) = receive::record_id(capsule) else {
            return Err(refused(
                REASON_SIGNATURE_UNVERIFIED,
                Some(n),
                "the Capsule fails the Class 1 checks",
            ));
        };
        match receive::signed_by(capsule, key_id, &ml_dsa) {
            receive::Signed::Yes => {}
            receive::Signed::KeyUnresolved => {
                return Err(refused(
                    REASON_SIGNATURE_UNVERIFIED,
                    Some(n),
                    "the producer envelope is ML-DSA and CAPSULES_PEER_KEYS gives no public key \
                     whose thumbprint is the half's key; its signature was not checked",
                ))
            }
            receive::Signed::No => {
                return Err(refused(
                    REASON_SIGNATURE_UNVERIFIED,
                    Some(n),
                    "the producer envelope does not verify under the half's key",
                ))
            }
        }
        let subject = format!("{deal_id}/{n}");
        if capsule["action_id"] != subject.as_str() || capsule["deal_id"] != deal_id {
            return Err(unverified(format!("not step {n} of deal {deal_id}")));
        }
        let header = &capsule["evidence_record_header"];
        if header["record_type"] != deal::STEP_RECORD_TYPE
            || header["seq"] != n
            || header["subject_ref"] != subject.as_str()
            || header["book_id"] != book_id
        {
            return Err(unverified(
                "the step does not carry its deal step's record header".into(),
            ));
        }
        let chained = capsule
            .pointer("/chain/parent_capsule_id")
            .and_then(Value::as_str);
        if chained != parent.as_deref() {
            return Err(unverified(
                "the step does not chain to the step before it".into(),
            ));
        }
        let role = if n == 1 {
            StepRole::Baseline
        } else if step["payload"].pointer("/x-deal-v0/record_type")
            == Some(&json!(deal::TYPE_CLOSE))
        {
            StepRole::Close
        } else {
            StepRole::Other
        };
        for cite in step_cites(header, parent.as_deref(), role).map_err(|e| unverified(e.into()))? {
            if !cites.contains(&cite) {
                cites.push(cite);
            }
        }
        let payload =
            serde_json::to_vec(&step["payload"]).map_err(|e| unverified(e.to_string()))?;
        let digest = deal::digest(&payload).map_err(|e| unverified(format!("record: {e}")))?;
        let committed = capsule
            .pointer("/model_attestation/compute_attestation/agent_input_digest")
            .and_then(Value::as_str);
        if committed != Some(digest.as_str()) || header["payload_commitments"] != json!([digest]) {
            return Err(unverified("the Capsule does not commit its payload".into()));
        }
        deal::check(&payload, &[]).map_err(|e| unverified(format!("record: {e}")))?;
        let id: cll::mmr::Hash = hex::decode(capsule_id)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| unverified("the capsule_id is not 32 bytes of hex".into()))?;
        cll::mmr::add_leaf(&mut nodes, cll::mmr::leaf_hash(&id))
            .map_err(|e| unverified(format!("the steps' MMR: {e}")))?;
        parent = Some(capsule_id.to_string());
        capsules.push(capsule.clone());
        payloads.push(step["payload"].clone());
    }
    // The profile's chain stage (x-deal-v0 §6), which the record checks
    // leave out: evidencebook's port of the reference checker's, as the
    // Goose node runs it on a counterparty's half (`verify_half`).
    deal::check_chain_values(&payloads).map_err(|e| {
        refused(
            REASON_RECORD_UNVERIFIED,
            None,
            format!("the half's steps are not a deal the profile allows: {e}"),
        )
    })?;

    let cp_refused = |detail: String| refused(REASON_CHECKPOINT_UNVERIFIED, None, detail);
    let verified = cll::checkpoint::verify_checkpoint_cose_offline(&statement);
    let decoded = match verified.decoded {
        Some(decoded) if verified.ok => decoded,
        _ => {
            return Err(cp_refused(format!(
                "the statement: {}",
                verified.errors.join("; ")
            )))
        }
    };
    if decoded.key_id != checkpoint_key {
        return Err(cp_refused(
            "the statement is not signed by the half's checkpoint key".into(),
        ));
    }
    use cll::mmr::NodeReader;
    let size = nodes.size();
    if decoded.mmr_size != size {
        return Err(cp_refused(
            "the checkpoint does not cover exactly the half's steps".into(),
        ));
    }
    let peaks: Vec<cll::mmr::Hash> = cll::mmr::peaks(size)
        .map_err(|e| cp_refused(format!("the steps' MMR: {e}")))?
        .into_iter()
        .map(|pos| nodes.node(pos))
        .collect();
    if decoded.new_peak_hashes != peaks
        || decoded.root != hex::encode(cll::mmr::root_from_peaks(&peaks))
    {
        return Err(cp_refused(
            "the checkpoint does not commit these steps".into(),
        ));
    }

    // The stapled cards, outside the signed steps: each presented by the
    // steps' key, and the book's card as of this half's checkpoint under the
    // half's checkpoint key, as the Goose node's `verify_half` checks them.
    // A card's holder is an Ed25519 key: the steps' key, or only for steps
    // the peer signed with an ML-DSA key the registry names, an Ed25519 key
    // the operator lists under the same peer name (its own entry, or
    // `<peer>/checkpoint`). Ed25519 steps keep their own key as holder.
    let mut holders = vec![key_id.to_string()];
    let ml_dsa_steps = crate::peer_keys::is_ml_dsa_key_id(registry.as_deref(), &key_id);
    for name in [peer.clone(), format!("{peer}{CHECKPOINT_SUFFIX}")]
        .into_iter()
        .filter(|_| ml_dsa_steps)
    {
        if let Some(listed) = crate::peer_keys::announced_key_in(registry.as_deref(), &name) {
            if !listed.is_empty() && !holders.contains(&listed) {
                holders.push(listed);
            }
        }
    }
    let card_under_a_holder = |doc: &Value, derivation: &str| {
        let mut last = String::new();
        for holder in &holders {
            match stapled_card(doc, holder, derivation) {
                Ok(card) => return Ok(card),
                Err(e) => last = e,
            }
        }
        Err(last)
    };
    if let Some(doc) = half.get(HISTORY_STAPLE_MEMBER) {
        card_under_a_holder(doc, evidencebook::staple::DERIVATION_STANDARD_HISTORY).map_err(
            |e| {
                refused(
                    REASON_RECORD_UNVERIFIED,
                    None,
                    format!("the history staple: {e}"),
                )
            },
        )?;
    }
    let Some(doc) = half.get(HISTORY_CARD_MEMBER) else {
        return Err(malformed(
            "the half carries no history_card: every half carries its deal book's card \
             (a Goose node before evidencebook#329 wrote halves without one)",
        ));
    };
    {
        let book_card = card_under_a_holder(doc, evidencebook::answer::DERIVATION_HISTORY_CARD)
            .map_err(|e| {
                refused(
                    REASON_RECORD_UNVERIFIED,
                    None,
                    format!("the history card: {e}"),
                )
            })?;
        let as_of_half =
            book_card.anchor == hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&statement));
        // Implied once `as_of_half` holds (the card's chain shares one key
        // and ends at the anchor, and the half's statement is under the
        // checkpoint key), and kept to state the Goose node's check.
        let under_key = book_card.card["history"][0]["checkpoint"]
            .as_str()
            .and_then(|h| hex::decode(h).ok())
            .and_then(|b| cll::checkpoint::verify_checkpoint_cose_offline(&b).decoded)
            .is_some_and(|cp| cp.key_id == checkpoint_key);
        if !as_of_half || !under_key {
            return Err(refused(
                REASON_RECORD_UNVERIFIED,
                None,
                "the half's book card is not as of the half's checkpoint under the half's checkpoint key",
            ));
        }
    }

    // A cite of one of the half's own steps is not a counterparty
    // checkpoint.
    if let Some(own) = own_step_cite(&cites, &capsules) {
        return Err(refused(
            REASON_RECORD_UNVERIFIED,
            None,
            format!("a step cites {own}, one of the half's own steps, beside its chain parent"),
        ));
    }
    let form = if cites.is_empty() {
        if !keys.accept_current_form {
            return Err(refused(
                REASON_RECORD_UNVERIFIED,
                None,
                "the half cites no counterparty checkpoint, and the overlap window is closed",
            ));
        }
        FORM_CURRENT
    } else {
        FORM_CITES_COUNTERPARTY_CHECKPOINT
    };
    Ok(Verified {
        form,
        counterparty_checkpoint_cites: cites,
        deal_id: deal_id.to_string(),
        book_id: book_id.to_string(),
        key_id: key_id.to_string(),
        checkpoint_key_id: checkpoint_key.to_string(),
        peer,
        accepted,
        capsules,
        statement_hex: statement_hex.to_string(),
    })
}

/// Step 5: the first step whose serving claim the record-push store refuses
/// (`record_push_receive::claims_verdict`, against this node's own records).
fn refused_claim(ledger_dir: &Path, verified: &Verified) -> std::io::Result<Option<Refused>> {
    let servers: Vec<&str> = verified.accepted.peers.iter().map(String::as_str).collect();
    for (i, capsule) in verified.capsules.iter().enumerate() {
        if let Some(reason) = receive::claims_verdict(ledger_dir, capsule, &servers)? {
            return Ok(Some(refused(
                REASON_RECORD_UNVERIFIED,
                Some(i + 1),
                format!("the Capsule's serving claim is refused: {reason}"),
            )));
        }
    }
    Ok(None)
}

/// Hold a verified half: each step through the record-push receiver's store
/// (which re-runs its own checks and dedups), then the half's line in
/// [`RECEIVED_DEAL_HALVES_FILENAME`] unless that checkpoint is held already.
pub fn hold(node: &receive::Receiver<'_>, verified: &Verified, now: &str) -> std::io::Result<()> {
    let _one_at_a_time = RECEIVING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for capsule in &verified.capsules {
        let body = serde_json::to_vec(capsule)?;
        let (reply, _) = receive::receive_via(node, &body, Some(&verified.peer), now, VIA)?;
        if reply["status"] != "received" {
            // Steps 1 to 5 ran the store's checks under the same keys, so a
            // refusal here is this node's defect, not the half's.
            return Err(std::io::Error::other(format!(
                "the record-push store refused a verified step: {reply}"
            )));
        }
    }
    let held = receive::json_lines(node.ledger_dir, RECEIVED_DEAL_HALVES_FILENAME)?;
    if !held
        .iter()
        .any(|row| row["statement"] == verified.statement_hex.as_str())
    {
        let ids: Vec<&Value> = verified.capsules.iter().map(|c| &c["capsule_id"]).collect();
        receive::append(
            node.ledger_dir,
            RECEIVED_DEAL_HALVES_FILENAME,
            &json!({
                "half": HALF_FORMAT,
                "deal_id": verified.deal_id,
                "book_id": verified.book_id,
                "received_from": verified.peer,
                "via": VIA,
                "received_at": now,
                "key_id": verified.key_id,
                "checkpoint_key_id": verified.checkpoint_key_id,
                "step_capsule_ids": ids,
                "statement": verified.statement_hex,
                "form": verified.form,
                "counterparty_checkpoint_cites": verified.counterparty_checkpoint_cites,
            }),
        )?;
    }
    Ok(())
}

/// The tool's reply for a verified, held half.
fn received_reply(verified: &Verified) -> Value {
    json!({
        "ok": true,
        "status": "received",
        "deal_id": verified.deal_id,
        "book_id": verified.book_id,
        "received_from": verified.peer,
        "key_id": verified.key_id,
        "checkpoint_key_id": verified.checkpoint_key_id,
        "steps": verified.capsules.len(),
        "form": verified.form,
        "counterparty_checkpoint_cites": verified.counterparty_checkpoint_cites,
        "chain_stage": "checked",
    })
}

fn refused_reply(refusal: &Refused) -> Value {
    json!({
        "ok": false,
        "status": "refused",
        "reason": refusal.reason,
        "step": refusal.step,
        "detail": refusal.detail,
    })
}

/// Verify and hold in one blocking call, as the tool runs it. `configured`
/// is the raw `CAPSULES_PEER_KEYS` value.
pub fn receive_half(
    ledger_dir: &Path,
    signing_key: &ed25519_dalek::SigningKey,
    configured: Option<&str>,
    text: &[u8],
    now: &str,
) -> std::io::Result<Result<Verified, Refused>> {
    let own_key = hex::encode(signing_key.verifying_key().to_bytes());
    let keys = Keys {
        configured,
        own_key: &own_key,
        accept_current_form: OVERLAP_ACCEPTS_CURRENT_FORM,
    };
    let verified = match verify(text, &keys, now) {
        Ok(verified) => verified,
        Err(refusal) => return Ok(Err(refusal)),
    };
    // This node's own ML-DSA record key is never a counterparty's, however
    // the operator's map names it (`own_key` covers its Ed25519 key).
    if receive::own_ml_dsa_key_ids(ledger_dir).contains(&verified.key_id) {
        return Ok(Err(refused(
            REASON_SIGNATURE_UNVERIFIED,
            None,
            format!("the key {} is this node's own", verified.key_id),
        )));
    }
    hold_verified(ledger_dir, signing_key, configured, verified, now)
}

/// The step after [`verify`]: refuse a half whose serving claim the
/// record-push store refuses (step 6), before anything is held, else hold
/// it.
fn hold_verified(
    ledger_dir: &Path,
    signing_key: &ed25519_dalek::SigningKey,
    configured: Option<&str>,
    verified: Verified,
    now: &str,
) -> std::io::Result<Result<Verified, Refused>> {
    if let Some(refusal) = refused_claim(ledger_dir, &verified)? {
        return Ok(Err(refusal));
    }
    let node = receive::Receiver {
        ledger_dir,
        signing_key,
        peer_keys: configured,
        announced: &NO_ANNOUNCED,
        // The operator handed this half in: like a record this node asked
        // for, it is held whatever the at-completion sharing setting says.
        record_at_completion_off: false,
        rejected_log_limit: receive::MAX_REJECTED_LOG_BYTES,
    };
    hold(&node, &verified, now)?;
    Ok(Ok(verified))
}

/// `receive_deal_half`: [`receive_and_cite`] under the operator's
/// `CAPSULES_PEER_KEYS`.
pub async fn handle(
    args: ReceiveDealHalfArgs,
    capsules: Arc<crate::capsule_evidence::CapsuleState>,
) -> mesh_llm_plugin::PluginResult<Value> {
    let configured = crate::settings::var(crate::peer_keys::ENV_PEER_KEYS).ok();
    receive_and_cite(capsules, configured, args.half).await
}

/// Verify and hold `half`, then seal each step's citing record (each dedups,
/// so handing the half in again after a failed seal seals only what is
/// missing).
pub async fn receive_and_cite(
    capsules: Arc<crate::capsule_evidence::CapsuleState>,
    configured: Option<String>,
    half: String,
) -> mesh_llm_plugin::PluginResult<Value> {
    let state = capsules.clone();
    let outcome = tokio::task::spawn_blocking(move || {
        receive_half(
            state.ledger_dir(),
            state.signing_key(),
            configured.as_deref(),
            half.as_bytes(),
            &crate::producer::timestamp::utc_now_iso8601(),
        )
    })
    .await
    .map_err(|e| {
        mesh_llm_plugin::PluginError::internal(format!("receive_deal_half did not complete: {e}"))
    })?
    .map_err(|e| {
        mesh_llm_plugin::PluginError::internal(format!(
            "receive_deal_half could not store what it verified: {e}"
        ))
    })?;
    let verified = match outcome {
        Ok(verified) => verified,
        Err(refusal) => return Ok(refused_reply(&refusal)),
    };
    for capsule in &verified.capsules {
        let bytes = serde_json::to_vec(capsule)
            .map_err(|e| mesh_llm_plugin::PluginError::internal(e.to_string()))?;
        crate::record_push_bridge::seal_citing_record(
            &capsules,
            &verified.peer,
            &bytes,
            VIA,
            Some(&verified.accepted),
        )
        .await
        .map_err(|e| {
            mesh_llm_plugin::PluginError::internal(format!(
                "the half is held but a citing record did not seal (hand it in again to retry): {e}"
            ))
        })?;
    }
    Ok(received_reply(&verified))
}

#[cfg(test)]
mod tests;

/// A deal half whose steps the counterparty signed with ML-DSA, under its
/// Ed25519 checkpoint and history card (Mesh-LLM/capsules-plugin#465). The
/// registry is the operator's alone.
#[cfg(test)]
mod ml_dsa_tests {
    use super::*;
    use capsule_evidence_lib::mldsa::MlDsaSigningKey;
    use serde_json::json;

    /// A buyer's final half of the current form, with its book's history card
    /// (`vectors/SOURCES.md`).
    const HALF: &str =
        include_str!("../../../vectors/goose-deal-half/current-buyer-final-half.json");
    const NOW: &str = "2026-11-01T00:00:00Z";

    fn key() -> MlDsaSigningKey {
        MlDsaSigningKey::from_seed(agent_action_capsule::cosekey::ALG_MLDSA65, &[4u8; 32]).unwrap()
    }

    /// `HALF` with each step enveloped again under `key` (each `capsule_id`
    /// unchanged), and the half's Ed25519 record and checkpoint keys.
    fn half_under(key: &MlDsaSigningKey) -> (Vec<u8>, String, String) {
        half_under_key_id(key, None)
    }

    /// [`half_under`], each step's `key_id` replaced by `key_id` when given.
    fn half_under_key_id(key: &MlDsaSigningKey, key_id: Option<&str>) -> (Vec<u8>, String, String) {
        let mut half: Value = serde_json::from_str(HALF).unwrap();
        assert!(
            half.get("history_card").is_some(),
            "the half carries its card"
        );
        let ed = half["steps"][0]["capsule"]["key_id"]
            .as_str()
            .unwrap()
            .to_string();
        let checkpoint = half["checkpoint"]["key_id"].as_str().unwrap().to_string();
        for step in half["steps"].as_array_mut().unwrap() {
            let capsule = &mut step["capsule"];
            let fields = capsule.as_object_mut().unwrap();
            fields.remove("signature");
            fields.remove("key_id");
            capsule_evidence_lib::capsule::attach_producer_envelope(capsule, key).unwrap();
            if let Some(key_id) = key_id {
                capsule["key_id"] = json!(key_id);
            }
        }
        (serde_json::to_vec(&half).unwrap(), ed, checkpoint)
    }

    fn check(text: &[u8], configured: &str) -> Result<Verified, Refused> {
        let own = hex::encode(
            ed25519_dalek::SigningKey::from_bytes(&[7; 32])
                .verifying_key()
                .to_bytes(),
        );
        verify(
            text,
            &Keys {
                configured: Some(configured),
                own_key: &own,
                accept_current_form: true,
            },
            NOW,
        )
    }

    #[test]
    fn the_ml_dsa_key_beside_the_peers_ed25519_keys_verifies_the_half_and_its_card() {
        let key = key();
        let (text, ed, checkpoint) = half_under(&key);
        let configured = json!({
            "goose-buyer": [ed, hex::encode(key.public_key())],
            "goose-buyer/checkpoint": checkpoint,
        })
        .to_string();
        let verified = check(&text, &configured).expect("verified");
        assert_eq!(verified.key_id, capsule_evidence_lib::cose::key_id(&key));
        assert_eq!(verified.peer, "goose-buyer");
    }

    /// The card's holder is the half's Ed25519 key: bound to the ML-DSA
    /// record key only when the operator lists it under that peer's name.
    #[test]
    fn a_card_holder_under_another_name_is_not_the_peers() {
        let key = key();
        let (text, ed, checkpoint) = half_under(&key);
        let configured = json!({
            "goose-buyer": hex::encode(key.public_key()),
            "goose-buyer/checkpoint": checkpoint,
            "someone-else": ed,
        })
        .to_string();
        let refused = check(&text, &configured).expect_err("refused");
        assert_eq!(refused.reason, "record_unverified", "{}", refused.detail);
        assert!(
            refused.detail.contains("history card"),
            "{}",
            refused.detail
        );
    }

    #[test]
    fn an_unlisted_ml_dsa_key_is_refused_before_any_record_is_read() {
        let (text, ed, checkpoint) = half_under(&key());
        let configured = json!({
            "goose-buyer": ed,
            "goose-buyer/checkpoint": checkpoint,
        })
        .to_string();
        let refused = check(&text, &configured).expect_err("refused");
        assert_eq!(refused.reason, "signature_unverified", "{}", refused.detail);
        assert!(
            refused.detail.contains("accepts no peer"),
            "{}",
            refused.detail
        );
    }

    /// ML-DSA-87 with its `kid` and the steps' `key_id` under different
    /// thumbprint hashes: one key either way round.
    #[test]
    fn an_ml_dsa_87_half_whose_kid_and_key_id_hash_differently_verifies() {
        let plain =
            MlDsaSigningKey::from_seed(agent_action_capsule::cosekey::ALG_MLDSA87, &[8; 32])
                .unwrap();
        let cnsa = MlDsaSigningKey::from_seed(agent_action_capsule::cosekey::ALG_MLDSA87, &[8; 32])
            .unwrap()
            .with_cnsa2()
            .unwrap();
        let sha256 = capsule_evidence_lib::cose::key_id(&plain);
        let sha384 = capsule_evidence_lib::cose::key_id(&cnsa);
        for (signer, key_id) in [(&plain, &sha384), (&cnsa, &sha256)] {
            let (text, ed, checkpoint) = half_under_key_id(signer, Some(key_id));
            let configured = json!({
                "goose-buyer": [ed, hex::encode(plain.public_key())],
                "goose-buyer/checkpoint": checkpoint,
            })
            .to_string();
            let verified = check(&text, &configured)
                .unwrap_or_else(|r| panic!("{key_id}: {} {}", r.reason, r.detail));
            assert_eq!(&verified.key_id, key_id);
        }
    }
}
