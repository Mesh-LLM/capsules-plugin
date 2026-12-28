//! Referee-signed verdicts about each peer, counted from this node's own
//! chain: the Peers drill's "Verdicts about them" counts, and the input the
//! opt-in stop-routing rule reads (`routing_rule`).
//!
//! Two gates, both required:
//!
//! 1. **Verified.** Only `adjudication_received` / `adjudication_issued` on this
//!    node's own chain count. Those are sealed only after the referee's
//!    signature has been checked under the key that referee announced; on the
//!    referee, it signed them itself.
//!    A verdict string in any other record counts nowhere.
//! 2. **Asked for by this node.** A signature only says which referee signed,
//!    not that anyone asked it: any peer with an announced key could mint as
//!    many verdicts about a peer as it likes. So a received verdict counts only
//!    when this node itself asked that referee about that exact pair of halves
//!    ([`REQUESTED_FILENAME`], written when this node sends an adjudicate
//!    request). A verdict delivered by anyone else, about a pair this node
//!    never put to that referee, counts nowhere. A verdict this node issued as
//!    referee is its own judgment and counts.
//!
//! Then each (referee, pair of halves) counts once, whatever number of
//! differently-signed verdicts a referee issues about it.
//!
//! Four counts per peer, each a list of the verdicts' capsule ids so the page
//! can open every one. No computed figure about a peer, nothing blended into
//! one number; the counts are this node's and are never sent to anyone.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::Path;

use crate::producer::capsule::{ADJUDICATION_ISSUED_BLOCK, ADJUDICATION_RECEIVED_BLOCK};
use serde_json::{json, Value};

pub const CORROBORATED: &str = "corroborated";
pub const INCONCLUSIVE: &str = "inconclusive";
pub const NOT_COMPARABLE: &str = "not_comparable";
pub const CONTRADICTED: &str = "contradicted";
const CONTRADICTED_PREFIX: &str = "contradicted:";

/// The four buckets, in the order the page shows them.
pub const BUCKETS: [&str; 4] = [CORROBORATED, CONTRADICTED, INCONCLUSIVE, NOT_COMPARABLE];

/// Beside the ledger: one line per adjudicate request this node sent,
/// `{referee, halves: [id, id], twin_bracket_id, asked_at}`.
pub const REQUESTED_FILENAME: &str = "requested-adjudications.jsonl";

/// `(referee, the pair of halves in sorted order)`.
type PairKey = (String, [String; 2]);

fn pair_key(referee: &str, a: &str, b: &str) -> PairKey {
    let mut halves = [a.to_string(), b.to_string()];
    halves.sort();
    (referee.to_string(), halves)
}

/// The (referee, pair) keys this node asked about. A missing or unreadable
/// file is "asked nothing": no received verdict counts.
pub fn read_requested(ledger_dir: &Path) -> HashSet<PairKey> {
    let Ok(text) = std::fs::read_to_string(ledger_dir.join(REQUESTED_FILENAME)) else {
        return HashSet::new();
    };
    text.lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter_map(|line| {
            let referee = line.get("referee")?.as_str()?.to_string();
            let halves = line.get("halves")?.as_array()?;
            match halves.as_slice() {
                [a, b] => Some(pair_key(&referee, a.as_str()?, b.as_str()?)),
                _ => None,
            }
        })
        .collect()
}

/// One verified verdict, as it bears on one judged peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerVerdict {
    pub verdict_capsule_id: String,
    /// Who signed it: the rule caps how much one referee can count.
    pub referee_node_id: String,
    /// The two judged halves' ids, sorted.
    pub pair: [String; 2],
    /// One of [`BUCKETS`].
    pub bucket: &'static str,
    /// When this node recorded the verdict (`received_at` or `issued_at`),
    /// minute-granular as sealed. `None` when the record carries neither.
    pub recorded_at: Option<String>,
    /// The model the twins served, as the verdict seals it: the counts, the
    /// bar window and the tiers are all per model.
    pub model_hash: Option<String>,
}

/// Which bucket `verdict` puts `node_id` in, when `node_id` is one of the two
/// judged twins. A contradiction naming the OTHER twin means the referee's
/// answer matched this one's (`crate::referee::verdict::referee_verdict`), so it is
/// corroborated for this one. An unknown ruling is in no bucket.
pub fn ruling_about(
    verdict: &str,
    half_node_ids: [&str; 2],
    node_id: &str,
) -> Option<&'static str> {
    if !half_node_ids.contains(&node_id) {
        return None;
    }
    if let Some(named) = verdict.strip_prefix(CONTRADICTED_PREFIX) {
        return if named == node_id {
            Some(CONTRADICTED)
        } else if half_node_ids.contains(&named) {
            Some(CORROBORATED)
        } else {
            None
        };
    }
    match verdict {
        CORROBORATED => Some(CORROBORATED),
        INCONCLUSIVE => Some(INCONCLUSIVE),
        NOT_COMPARABLE => Some(NOT_COMPARABLE),
        _ => None,
    }
}

/// The verdict block, its time key, and whether this node issued it.
fn verdict_block(record: &Value) -> Option<(&Value, &'static str, bool)> {
    let attestation = record.pointer("/model_attestation/compute_attestation")?;
    [
        (ADJUDICATION_RECEIVED_BLOCK, "received_at", false),
        (ADJUDICATION_ISSUED_BLOCK, "issued_at", true),
    ]
    .into_iter()
    .find_map(|(name, at, issued)| attestation.get(name).map(|block| (block, at, issued)))
}

/// Every counted verdict on `records` (this node's own chain), per judged
/// peer id, given the pairs this node asked about (`requested`, see
/// [`read_requested`]). Each (referee, pair of halves) counts once.
pub fn fold(records: &[Value], requested: &HashSet<PairKey>) -> BTreeMap<String, Vec<PeerVerdict>> {
    read(records, requested, true)
}

/// [`fold`] with every verdict kept, a referee's later ones on a pair it
/// already judged included: what the disputes admission rule reads, where a
/// later `corroborated` cancels.
pub fn rulings(
    records: &[Value],
    requested: &HashSet<PairKey>,
) -> BTreeMap<String, Vec<PeerVerdict>> {
    read(records, requested, false)
}

fn read(
    records: &[Value],
    requested: &HashSet<PairKey>,
    once: bool,
) -> BTreeMap<String, Vec<PeerVerdict>> {
    let mut seen_pairs: BTreeSet<PairKey> = BTreeSet::new();
    let mut by_peer: BTreeMap<String, Vec<PeerVerdict>> = BTreeMap::new();
    for record in records {
        let Some((block, at_key, issued)) = verdict_block(record) else {
            continue;
        };
        let text = |key: &str| {
            block
                .get(key)
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
        };
        let (Some(verdict), Some(verdict_capsule_id), Some(referee)) = (
            text("verdict"),
            text("verdict_capsule_id"),
            text("referee_node_id"),
        ) else {
            continue;
        };
        let [Some(a), Some(b)] = pair(block, "half_node_ids") else {
            continue;
        };
        let [Some(half_a), Some(half_b)] = pair(block, "halves") else {
            continue;
        };
        if a == b || half_a == half_b || referee == a || referee == b {
            continue;
        }
        let key = pair_key(referee, half_a, half_b);
        if !issued
            && !requested.contains(&key)
            && !cfg!(feature = "mutant-referee-counts-skip-asked-gate")
        {
            continue;
        }
        let halves = key.1.clone();
        if !seen_pairs.insert(key) && once {
            continue;
        }
        for peer in [a, b] {
            let Some(bucket) = ruling_about(verdict, [a, b], peer) else {
                continue;
            };
            by_peer
                .entry(peer.to_string())
                .or_default()
                .push(PeerVerdict {
                    verdict_capsule_id: verdict_capsule_id.to_string(),
                    referee_node_id: referee.to_string(),
                    pair: halves.clone(),
                    bucket,
                    recorded_at: text(at_key).map(str::to_string),
                    model_hash: text("model_hash").map(str::to_string),
                });
        }
    }
    by_peer
}

/// A verdict this node holds about itself: a record of a verdict delivered to
/// it (`adjudication_received`), counted in the History's `verdict_counts`.
/// No "asked for by this node" gate applies: the judged node need not have
/// asked (Steven u1598; ISH §5.3 rule 2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldVerdict {
    /// The referee-signed verdict's capsule id: what `verdict_held/1` is asked by.
    pub verdict_capsule_id: String,
    pub referee: String,
    /// The pair of halves, sorted: a (referee, pair) counts once.
    pub pair: [String; 2],
    /// The model identity hash the verdict seals, `"unknown"` when it seals none.
    pub model_hash: String,
    /// One of [`BUCKETS`], as the verdict puts this node.
    pub result: &'static str,
}

/// The verdict `record` holds about this node, when it is a received verdict
/// marked `held_as: judged` (delivered for this node's own served record; a
/// requester that asked about two other nodes' halves holds the verdict
/// without that mark and it is not about it). The judged node is the one whose
/// half this node holds (`held_half_capsule_id`), so no node id is needed. Verdicts
/// whose referee is one of the two nodes, or whose two nodes or halves are
/// the same, count nowhere (as [`fold`]).
pub fn held_about_self(record: &Value) -> Option<HeldVerdict> {
    let attestation = record.pointer("/model_attestation/compute_attestation")?;
    let block = attestation.get(ADJUDICATION_RECEIVED_BLOCK)?;
    if block.get("held_as").and_then(Value::as_str)
        != Some(crate::producer::capsule::HELD_AS_JUDGED)
    {
        return None;
    }
    let text = |key: &str| {
        block
            .get(key)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
    };
    let (verdict, referee, held) = (
        text("verdict")?,
        text("referee_node_id")?,
        text("held_half_capsule_id")?,
    );
    let [Some(a), Some(b)] = pair(block, "half_node_ids") else {
        return None;
    };
    let [Some(half_a), Some(half_b)] = pair(block, "halves") else {
        return None;
    };
    if a == b || half_a == half_b || referee == a || referee == b {
        return None;
    }
    let me = if held == half_a {
        a
    } else if held == half_b {
        b
    } else {
        return None;
    };
    let result = ruling_about(verdict, [a, b], me)?;
    let mut halves = [half_a.to_string(), half_b.to_string()];
    halves.sort();
    Some(HeldVerdict {
        verdict_capsule_id: text("verdict_capsule_id")?.to_string(),
        referee: referee.to_string(),
        pair: halves,
        model_hash: text("model_hash").unwrap_or("unknown").to_string(),
        result,
    })
}

/// For leaves `0..n` in order, the `(model_hash, result)` each counts as in
/// the History: the first verdict of each (referee, pair) counts and later
/// ones count nowhere, so a prefix of the log gives the same cells at every
/// later anchor.
pub fn counted_in_order(held: &[Option<HeldVerdict>]) -> Vec<Option<(String, String)>> {
    let mut seen: BTreeSet<(&str, &[String; 2])> = BTreeSet::new();
    held.iter()
        .map(|h| {
            let h = h.as_ref()?;
            seen.insert((h.referee.as_str(), &h.pair))
                .then(|| (h.model_hash.clone(), h.result.to_string()))
        })
        .collect()
}

/// A receipt audit this node holds about itself (its `receipt_audit_received`
/// record): one check, by a requesting node, of the receipt of an exchange
/// this node served (ISH §5.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldAudit {
    pub audit_capsule_id: String,
    /// The requesting node, which ran the audit.
    pub requester: String,
    /// This node's own served record of the exchange the audit was matched
    /// to: stable however the requester re-seals its half, so a requester
    /// cannot count one attempt twice by varying its own record.
    pub exchange: String,
    /// One check of that exchange's receipt, unique among the requester's
    /// audits of it.
    pub attempt: String,
    /// `passed` or `failed`.
    pub result: &'static str,
}

/// The receipt audit `record` holds, when it is this node's
/// `receipt_audit_received` record of a result (`passed` or `failed`); `None`
/// for any other record and any other status (`unverified`, `not_drawn` and
/// `not_audited` are not results and never counted).
pub fn audit_held(record: &Value) -> Option<HeldAudit> {
    let block = record
        .pointer("/model_attestation/compute_attestation")?
        .get(crate::producer::capsule::RECEIPT_AUDIT_RECEIVED_BLOCK)?;
    let text = |key: &str| {
        block
            .get(key)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
    };
    let result = match text("status")? {
        "passed" => "passed",
        "failed" => "failed",
        _ => return None,
    };
    Some(HeldAudit {
        audit_capsule_id: text("audit_capsule_id")?.to_string(),
        requester: text("requesting_node_id")?.to_string(),
        exchange: text("held_exchange_capsule_id")?.to_string(),
        attempt: text("attempt_id")?.to_string(),
        result,
    })
}

/// For leaves `0..n` in order, the result each receipt audit counts as in the
/// History (ISH §5.4, SH-17): the first held record of each attempt, which is
/// the requester, the exchange and the attempt together, counts, and every
/// later record of it counts nowhere, whether it repeats or contradicts the
/// result. A prefix of the log gives the same cells at every later anchor.
pub fn audits_counted_in_order(held: &[Option<HeldAudit>]) -> Vec<Option<String>> {
    let mut seen: BTreeSet<(&str, &str, &str)> = BTreeSet::new();
    held.iter()
        .map(|h| {
            let h = h.as_ref()?;
            seen.insert((
                h.requester.as_str(),
                h.exchange.as_str(),
                h.attempt.as_str(),
            ))
            .then(|| h.result.to_string())
        })
        .collect()
}

/// The verdicts this node holds about itself, in the page's shape ([`counts_json`]):
/// every bucket present, zero included, each with the capsule ids that make up its
/// count. Counted as the History counts them (each (referee, pair) once, in chain
/// order), so the Evidence page and a Service History agree. A receipt audit is
/// never one of these: it stays with the node that ran it.
pub fn held_about_self_json(our_records: &[Value]) -> Value {
    let held: Vec<Option<HeldVerdict>> = our_records.iter().map(held_about_self).collect();
    let counted = counted_in_order(&held);
    let mut out = serde_json::Map::new();
    for bucket in BUCKETS {
        let ids: Vec<&str> = held
            .iter()
            .zip(&counted)
            .filter_map(|(h, c)| match (h, c) {
                (Some(h), Some(_)) if h.result == bucket => Some(h.verdict_capsule_id.as_str()),
                _ => None,
            })
            .collect();
        out.insert(
            bucket.to_string(),
            json!({ "count": ids.len(), "verdict_capsule_ids": ids }),
        );
    }
    Value::Object(out)
}

/// A two-string array member, or `[None, None]` when it is not exactly that.
fn pair<'a>(block: &'a Value, key: &str) -> [Option<&'a str>; 2] {
    match block.get(key).and_then(Value::as_array).map(Vec::as_slice) {
        Some([a, b]) => [a.as_str(), b.as_str()],
        _ => [None, None],
    }
}

/// The page's shape: every bucket present, zero included, each with the ids
/// that make up its count.
pub fn counts_json(verdicts: &[PeerVerdict]) -> Value {
    let mut out = serde_json::Map::new();
    for bucket in BUCKETS {
        let ids: Vec<&str> = verdicts
            .iter()
            .filter(|v| v.bucket == bucket)
            .map(|v| v.verdict_capsule_id.as_str())
            .collect();
        out.insert(
            bucket.to_string(),
            json!({ "count": ids.len(), "verdict_capsule_ids": ids }),
        );
    }
    Value::Object(out)
}

/// [`counts_json`] per model hash: `{model_hash: {bucket: {count, ids}}}`.
/// A verdict that seals no model hash is under `"null"`.
pub fn counts_by_model(verdicts: &[PeerVerdict]) -> Value {
    let models: BTreeSet<Option<&str>> = verdicts.iter().map(|v| v.model_hash.as_deref()).collect();
    let mut out = serde_json::Map::new();
    for model in models {
        let these: Vec<PeerVerdict> = verdicts
            .iter()
            .filter(|v| v.model_hash.as_deref() == model)
            .cloned()
            .collect();
        out.insert(model.unwrap_or("null").to_string(), counts_json(&these));
    }
    Value::Object(out)
}

/// The five counts of the verdicts a node's references hold about it
/// (`references_tally` on the page). This plugin does not gather the
/// references' records yet; the rule is here, and judged by the parity
/// corpus, for when it does.
#[cfg_attr(not(test), allow(dead_code))]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReferenceTally {
    pub corroborated: usize,
    pub contradicted: usize,
    pub inconclusive: usize,
    pub not_comparable: usize,
    pub ack_refusals: usize,
}

#[cfg_attr(not(test), allow(dead_code))]
impl ReferenceTally {
    pub fn to_json(&self) -> Value {
        json!({
            "corroborated": self.corroborated,
            "contradicted": self.contradicted,
            "inconclusive": self.inconclusive,
            "not_comparable": self.not_comparable,
            "ack_refusals": self.ack_refusals,
        })
    }
}

#[cfg_attr(not(test), allow(dead_code))]
fn dicts_under<'a>(value: &'a Value, key: &str, out: &mut Vec<&'a serde_json::Map<String, Value>>) {
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                if k == key {
                    if let Value::Object(found) = v {
                        out.push(found);
                    }
                }
                dicts_under(v, key, out);
            }
        }
        Value::Array(items) => items.iter().for_each(|v| dicts_under(v, key, out)),
        _ => {}
    }
}

/// The verdicts about `x` among records `x`'s references hold. Only a record
/// that IS a referee's verdict, signed with the key that referee announced
/// (`peer_keys`), counts: a reference's own signature says it holds the
/// record, not that a referee signed it. Each verdict counts once, and each
/// referee once per pair. A refusal counts only when it cites a verdict
/// verified here that contradicts `x`; its own copy of the ruling is never
/// read.
#[cfg_attr(not(test), allow(dead_code))]
pub fn classify_reference_receipts(
    receipts: &[Value],
    x: &str,
    peer_keys: Option<&str>,
) -> ReferenceTally {
    let mut verified: Vec<crate::referee::hold::Facts> = Vec::new();
    let mut pairs: BTreeSet<PairKey> = BTreeSet::new();
    for receipt in receipts {
        let Some(facts) = crate::referee::hold::verdict_facts(receipt, peer_keys) else {
            continue;
        };
        let key = pair_key(&facts.referee_node_id, &facts.halves[0], &facts.halves[1]);
        if verified
            .iter()
            .any(|v| v.verdict_capsule_id == facts.verdict_capsule_id)
            || !pairs.insert(key)
        {
            continue;
        }
        verified.push(facts);
    }
    let mut tally = ReferenceTally::default();
    for facts in &verified {
        let nodes = [
            facts.half_node_ids[0].as_str(),
            facts.half_node_ids[1].as_str(),
        ];
        match ruling_about(&facts.verdict, nodes, x) {
            Some(CORROBORATED) => tally.corroborated += 1,
            Some(CONTRADICTED) => tally.contradicted += 1,
            Some(INCONCLUSIVE) => tally.inconclusive += 1,
            Some(NOT_COMPARABLE) => tally.not_comparable += 1,
            _ => {}
        }
    }
    let contradicts_x = format!("{CONTRADICTED_PREFIX}{x}");
    let mut refused: BTreeSet<&str> = BTreeSet::new();
    for receipt in receipts {
        let mut found = Vec::new();
        dicts_under(receipt, "adjudication_ack_refused", &mut found);
        for block in found {
            let Some(cited) = block.get("adjudication_capsule_id").and_then(Value::as_str) else {
                continue;
            };
            if let Some(facts) = verified.iter().find(|v| v.verdict_capsule_id == cited) {
                if facts.verdict == contradicts_x {
                    refused.insert(facts.verdict_capsule_id.as_str());
                }
            }
        }
    }
    tally.ack_refusals = refused.len();
    tally
}

/// The ids a Pane B row can be matched on: its identity's endpoint and node
/// ids, and its label without the `node:` / `endpoint:` prefix.
fn row_peer_ids(row: &Value) -> Vec<&str> {
    let mut ids: Vec<&str> = ["endpoint_id", "node_id"]
        .into_iter()
        .filter_map(|key| {
            row.pointer(&format!("/identity/{key}"))
                .and_then(Value::as_str)
        })
        .collect();
    if let Some(label) = row.get("peer_id").and_then(Value::as_str) {
        ids.extend(
            ["node:", "endpoint:"]
                .into_iter()
                .filter_map(|p| label.strip_prefix(p)),
        );
    }
    ids.retain(|id| !id.is_empty());
    ids
}

/// Put `referee_verdicts` on every attributed Pane B row, from this node's own
/// chain (`our_records`) and the pairs it asked about (in `ledger_dir`). A
/// row whose ids name no judged peer gets four zeros: zero is a fact here,
/// since the chain was read.
pub fn attach(pane_b: &mut Value, our_records: &[Value], ledger_dir: &Path) {
    let by_peer = fold(our_records, &read_requested(ledger_dir));
    let Some(rows) = pane_b.get_mut("rows").and_then(Value::as_array_mut) else {
        return;
    };
    for row in rows {
        if row.get("peer_id").is_none_or(Value::is_null) {
            continue;
        }
        let mut verdicts: Vec<PeerVerdict> = Vec::new();
        for id in row_peer_ids(row) {
            for v in by_peer.get(id).into_iter().flatten() {
                if !verdicts
                    .iter()
                    .any(|seen| seen.verdict_capsule_id == v.verdict_capsule_id)
                {
                    verdicts.push(v.clone());
                }
            }
        }
        row["referee_verdicts"] = counts_json(&verdicts);
        row["referee_verdicts_by_model"] = counts_by_model(&verdicts);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A verdict record as this node's chain holds one: `referee` judged the
    /// halves `halves` served by `nodes`.
    fn record(
        block: &str,
        verdict: &str,
        id: &str,
        referee: &str,
        halves: [&str; 2],
        nodes: [&str; 2],
    ) -> Value {
        let at = if block == ADJUDICATION_ISSUED_BLOCK {
            "issued_at"
        } else {
            "received_at"
        };
        json!({ "model_attestation": { "compute_attestation": { block: {
            "verdict": verdict,
            "verdict_capsule_id": id,
            "referee_node_id": referee,
            "halves": halves,
            "half_node_ids": nodes,
            at: "2026-09-28T15:00:00Z",
        }}}})
    }

    fn received(verdict: &str, id: &str) -> Value {
        record(
            ADJUDICATION_RECEIVED_BLOCK,
            verdict,
            id,
            "ref",
            ["ha", "hb"],
            ["a", "b"],
        )
    }

    fn asked(pairs: &[(&str, [&str; 2])]) -> HashSet<PairKey> {
        pairs
            .iter()
            .map(|(referee, [a, b])| pair_key(referee, a, b))
            .collect()
    }

    fn count(json: &Value, bucket: &str) -> u64 {
        json[bucket]["count"].as_u64().unwrap()
    }

    #[test]
    fn a_verdict_lands_in_the_bucket_for_each_twin_it_judged() {
        assert_eq!(
            ruling_about("contradicted:b", ["a", "b"], "b"),
            Some(CONTRADICTED)
        );
        assert_eq!(
            ruling_about("contradicted:b", ["a", "b"], "a"),
            Some(CORROBORATED)
        );
        assert_eq!(
            ruling_about("corroborated", ["a", "b"], "a"),
            Some(CORROBORATED)
        );
        assert_eq!(
            ruling_about("inconclusive", ["a", "b"], "b"),
            Some(INCONCLUSIVE)
        );
        assert_eq!(
            ruling_about("not_comparable", ["a", "b"], "a"),
            Some(NOT_COMPARABLE)
        );
        assert_eq!(
            ruling_about("contradicted:b", ["a", "b"], "c"),
            None,
            "not a judged twin"
        );
        assert_eq!(
            ruling_about("contradicted:c", ["a", "b"], "a"),
            None,
            "names no twin"
        );
        assert_eq!(
            ruling_about("figure:9", ["a", "b"], "a"),
            None,
            "an unknown ruling counts nowhere"
        );
    }

    #[test]
    fn only_the_receiver_verified_record_kinds_count() {
        let bare = json!({ "model_attestation": { "compute_attestation": { "adjudication": {
            "verdict": "contradicted:b", "verdict_capsule_id": "v0", "referee_node_id": "ref",
            "halves": ["ha", "hb"], "half_node_ids": ["a", "b"],
        }}}});
        let refused = json!({ "model_attestation": { "compute_attestation": { "adjudication_ack_refused": {
            "verdict": "contradicted:b", "verdict_capsule_id": "v9", "referee_node_id": "ref",
            "halves": ["ha", "hb"], "half_node_ids": ["a", "b"],
        }}}});
        let records = vec![
            bare,
            refused,
            received("contradicted:b", "v1"),
            record(
                ADJUDICATION_ISSUED_BLOCK,
                "inconclusive",
                "v2",
                "me",
                ["hc", "hd"],
                ["b", "c"],
            ),
        ];
        let by_peer = fold(&records, &asked(&[("ref", ["ha", "hb"])]));
        let b = counts_json(&by_peer["b"]);
        assert_eq!(count(&b, CONTRADICTED), 1);
        assert_eq!(
            count(&b, INCONCLUSIVE),
            1,
            "a verdict this node issued counts without a request"
        );
        assert_eq!(b[CONTRADICTED]["verdict_capsule_ids"], json!(["v1"]));
        assert_eq!(count(&counts_json(&by_peer["a"]), CORROBORATED), 1);
    }

    /// The adversarial case: peer X, with an announced key, signs N
    /// contradictions of Y, each citing one of our record ids and a made-up
    /// one, each with its own verdict id. This node never asked X anything,
    /// so none of them count.
    #[test]
    fn verdicts_from_a_referee_this_node_did_not_ask_count_nowhere() {
        let forged: Vec<Value> = (0..5)
            .map(|i| {
                record(
                    ADJUDICATION_RECEIVED_BLOCK,
                    "contradicted:y",
                    &format!("forged-{i}"),
                    "x",
                    ["ours", &format!("made-up-{i}")],
                    ["z", "y"],
                )
            })
            .collect();
        assert!(fold(&forged, &HashSet::new()).is_empty());
        // Asking X about one pair counts that pair only, never the others.
        let by_peer = fold(&forged, &asked(&[("x", ["made-up-0", "ours"])]));
        assert_eq!(by_peer["y"].len(), 1);
        // Asking a different referee about the same pair does not let X in.
        assert!(fold(&forged, &asked(&[("ref", ["ours", "made-up-0"])])).is_empty());
    }

    #[test]
    fn one_referee_counts_once_per_pair_whatever_it_signs() {
        let records = vec![
            received("contradicted:b", "v1"),
            received("contradicted:b", "v2"),
            received("contradicted:b", "v1"),
            record(
                ADJUDICATION_RECEIVED_BLOCK,
                "contradicted:b",
                "v3",
                "ref",
                ["hb", "ha"],
                ["a", "b"],
            ),
        ];
        let by_peer = fold(&records, &asked(&[("ref", ["ha", "hb"])]));
        assert_eq!(by_peer["b"].len(), 1);
        assert_eq!(
            by_peer["b"][0].verdict_capsule_id, "v1",
            "the first recorded verdict stands"
        );
    }

    #[test]
    fn a_referee_that_is_one_of_the_twins_counts_nowhere() {
        let records = vec![record(
            ADJUDICATION_RECEIVED_BLOCK,
            "contradicted:b",
            "v1",
            "a",
            ["ha", "hb"],
            ["a", "b"],
        )];
        assert!(fold(&records, &asked(&[("a", ["ha", "hb"])])).is_empty());
    }

    #[test]
    fn a_malformed_block_counts_nowhere() {
        let requested = asked(&[("ref", ["ha", "hb"])]);
        let records = vec![
            record(
                ADJUDICATION_RECEIVED_BLOCK,
                "contradicted:b",
                "v1",
                "ref",
                ["ha", "hb"],
                ["b", "b"],
            ),
            record(
                ADJUDICATION_RECEIVED_BLOCK,
                "contradicted:b",
                "v2",
                "ref",
                ["ha", "ha"],
                ["a", "b"],
            ),
            json!({ "model_attestation": { "compute_attestation": { "adjudication_received": {
                "verdict": "contradicted:b", "verdict_capsule_id": "v3", "referee_node_id": "ref",
                "halves": ["ha", "hb"], "half_node_ids": ["a"],
            }}}}),
            json!({ "model_attestation": { "compute_attestation": { "adjudication_received": {
                "verdict": "contradicted:b", "verdict_capsule_id": "v4",
                "halves": ["ha", "hb"], "half_node_ids": ["a", "b"],
            }}}}),
        ];
        assert!(fold(&records, &requested).is_empty());
    }

    #[test]
    fn the_requested_file_is_read_and_a_missing_one_asks_nothing() {
        let dir = tempfile::tempdir().unwrap();
        assert!(read_requested(dir.path()).is_empty());
        std::fs::write(
            dir.path().join(REQUESTED_FILENAME),
            "{\"referee\":\"ref\",\"halves\":[\"hb\",\"ha\"],\"twin_bracket_id\":\"t\",\"asked_at\":\"x\"}\nnot json\n{\"referee\":\"ref\",\"halves\":[\"only-one\"]}\n",
        )
        .unwrap();
        assert_eq!(read_requested(dir.path()), asked(&[("ref", ["ha", "hb"])]));
    }

    #[test]
    fn the_records_this_plugin_seals_are_the_ones_counted() {
        use crate::capsule_evidence::{CapsuleState, VerdictFacts};
        let dir = tempfile::tempdir().unwrap();
        let state = CapsuleState::open(dir.path(), "node-under-test").unwrap();
        let facts = |verdict, id| VerdictFacts {
            verdict,
            verdict_capsule_id: id,
            referee_node_id: "ref",
            halves: ["ha", "hb"],
            half_node_ids: ["a", "b"],
            twin_bracket_id: None,
            model_hash: None,
        };
        let (first, second) = ("1".repeat(64), "2".repeat(64));
        state
            .emit_adjudication_received(
                &facts("contradicted:b", &first),
                "ha",
                "a",
                "2026-09-28T15:01:00Z",
            )
            .unwrap();
        state
            .emit_adjudication_issued(
                &facts("not_comparable", &second),
                None,
                "2026-09-28T15:02:00Z",
            )
            .unwrap();
        let records = crate::evidence_panes::read_capsule_records(state.ledger_dir());
        // Same referee, same pair: the received one was first and stands.
        let b = &fold(&records, &asked(&[("ref", ["ha", "hb"])]))["b"];
        assert_eq!(b.len(), 1);
        assert_eq!(b[0].bucket, CONTRADICTED);
        assert_eq!(b[0].recorded_at.as_deref(), Some("2026-09-28T15:01:00Z"));
        // Not asked: only this node's own issued verdict counts.
        let b = &fold(&records, &HashSet::new())["b"];
        assert_eq!(b.len(), 1);
        assert_eq!(b[0].bucket, NOT_COMPARABLE);
    }

    /// A verdict judges this node when one of its halves is a record this node
    /// itself served, whoever asked the referee: a requester that asked about
    /// two other nodes' halves holds only their pushed halves or its own
    /// requested ones, and is not judged by the verdict.
    #[test]
    fn a_verdict_judges_this_node_only_when_one_half_is_its_own_served_record() {
        use crate::referee::hold::judged_half;
        let dir = tempfile::tempdir().unwrap();
        let own = |id: &str, role: &str| {
            json!({"capsule_id": id, "model_attestation": {"compute_attestation": {
                "x-mesh-poc-v1": {"role": role}}}})
        };
        let lines: Vec<String> = [own("served-half", "served"), own("asked-half", "requested")]
            .iter()
            .map(Value::to_string)
            .collect();
        std::fs::write(dir.path().join("capsules.jsonl"), lines.join("\n") + "\n").unwrap();
        assert_eq!(
            judged_half(dir.path(), &["served-half", "other"]),
            Some("served-half")
        );
        assert_eq!(
            judged_half(dir.path(), &["other", "served-half"]),
            Some("served-half")
        );
        // Asked for, not served; or not in this ledger at all (a pushed half).
        assert_eq!(judged_half(dir.path(), &["asked-half", "other"]), None);
        assert_eq!(judged_half(dir.path(), &["pushed-a", "pushed-b"]), None);
    }

    /// The bridge seals a held verdict unmarked when this node's ledger holds
    /// no served half of it: such a verdict counts nowhere in the History.
    #[test]
    fn a_held_verdict_that_judges_no_served_half_is_sealed_unmarked_and_uncounted() {
        use crate::capsule_evidence::CapsuleState;
        let dir = tempfile::tempdir().unwrap();
        let state = CapsuleState::open(dir.path(), "node-under-test").unwrap();
        let id = "1".repeat(64);
        let reply = json!({
            "verdict": "contradicted:a", "verdict_capsule_id": id, "referee_node_id": "ref",
            "halves": ["ha", "hb"], "half_node_ids": ["a", "b"],
            "held_half_capsule_id": "ha", "received_from": "ref",
            "received_at": "2026-09-28T15:01:00Z",
        });
        crate::record_push_bridge::seal_received_verdict(&state, &reply).unwrap();
        let records = crate::evidence_panes::read_capsule_records(state.ledger_dir());
        assert_eq!(records.len(), 1);
        assert!(records[0]
            .pointer("/model_attestation/compute_attestation/adjudication_received/held_as")
            .is_none());
        assert!(records.iter().filter_map(held_about_self).next().is_none());
    }

    /// Through the real seal stack: this node served one half of the pair and
    /// is judged by the verdict whichever place it takes in the pair, and the
    /// ruling is read about this node, not about the first half's node.
    #[test]
    fn a_held_verdict_about_a_served_half_is_sealed_marked_and_counted_about_this_node() {
        use crate::capsule_evidence::CapsuleState;
        let dir = tempfile::tempdir().unwrap();
        let state = CapsuleState::open(dir.path(), "node-under-test").unwrap();
        let served = state
            .emit_for_exchange(&crate::capsule_evidence::tests::sample_exchange("party-1"))
            .unwrap();
        let mine = served.capsule["capsule_id"].as_str().unwrap().to_string();
        assert_eq!(crate::evidence_panes::label_role(&served.capsule), "served");
        for (position, id) in [(0usize, "1".repeat(64)), (1usize, "2".repeat(64))] {
            let mut halves = ["other-half".to_string(), "other-half".to_string()];
            halves[position] = mine.clone();
            halves[1 - position] = format!("their-half-{position}");
            // Node `me` is judged in the half named `mine`; the other node loses.
            let nodes = if position == 0 {
                ["me", "them"]
            } else {
                ["them", "me"]
            };
            let reply = json!({
                "verdict": "contradicted:them", "verdict_capsule_id": id,
                "referee_node_id": "ref", "halves": halves, "half_node_ids": nodes,
                // What the door picks for a requester: the first half.
                "held_half_capsule_id": halves[0], "received_from": "ref",
                "received_at": "2026-09-28T15:01:00Z",
            });
            crate::record_push_bridge::seal_received_verdict(&state, &reply).unwrap();
        }
        let records = crate::evidence_panes::read_capsule_records(state.ledger_dir());
        let counted: Vec<_> = records.iter().filter_map(held_about_self).collect();
        assert_eq!(counted.len(), 2);
        // `them` was contradicted, so this node's own half is corroborated, in
        // both positions of the pair.
        assert!(
            counted.iter().all(|h| h.result == CORROBORATED),
            "{counted:?}"
        );
    }

    #[test]
    fn rows_get_all_four_counts_matched_on_any_of_their_ids() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(REQUESTED_FILENAME),
            "{\"referee\":\"ref\",\"halves\":[\"ha\",\"hb\"]}\n",
        )
        .unwrap();
        let mut pane = json!({ "rows": [
            { "peer_id": "endpoint:b", "identity": { "endpoint_id": "b", "node_id": null } },
            { "peer_id": "key:k", "identity": { "endpoint_id": null, "node_id": "a" } },
            { "peer_id": "node:z", "identity": null },
            { "peer_id": null },
        ]});
        attach(&mut pane, &[received("contradicted:b", "v1")], dir.path());
        let rows = pane["rows"].as_array().unwrap();
        assert_eq!(count(&rows[0]["referee_verdicts"], CONTRADICTED), 1);
        assert_eq!(count(&rows[1]["referee_verdicts"], CORROBORATED), 1);
        for bucket in BUCKETS {
            assert_eq!(
                count(&rows[2]["referee_verdicts"], bucket),
                0,
                "zero is shown, not hidden"
            );
        }
        assert!(
            rows[3].get("referee_verdicts").is_none(),
            "the unattributed residual names no peer"
        );
    }
    fn judged_record(verdict: &str, id: &str, referee: &str, held: &str) -> Value {
        json!({ "model_attestation": { "compute_attestation": { "adjudication_received": {
            "held_as": "judged", "verdict": verdict, "verdict_capsule_id": id,
            "referee_node_id": referee, "held_half_capsule_id": held,
            "halves": ["ha", "hb"], "half_node_ids": ["a", "b"],
        }}}})
    }

    #[test]
    fn verdicts_held_about_this_node_are_counted_once_per_referee_and_pair() {
        // Node b holds the half "hb". Zero is a fact: every bucket is present.
        let none = held_about_self_json(&[json!({ "capsule_id": "x" })]);
        for bucket in BUCKETS {
            assert_eq!(none[bucket]["count"], 0, "{bucket}");
        }
        let records = vec![
            judged_record("contradicted:b", "v1", "ref", "hb"),
            // The same (referee, pair) again counts nowhere.
            judged_record("contradicted:b", "v1b", "ref", "hb"),
            // A contradiction naming the other twin corroborates this node.
            judged_record("contradicted:a", "v2", "ref2", "hb"),
            // Held without the judged mark: not about this node.
            json!({ "model_attestation": { "compute_attestation": { "adjudication_received": {
                "verdict": "contradicted:b", "verdict_capsule_id": "v3", "referee_node_id": "ref3",
                "held_half_capsule_id": "hb", "halves": ["ha", "hb"], "half_node_ids": ["a", "b"],
            }}}}),
        ];
        let counts = held_about_self_json(&records);
        assert_eq!(counts[CONTRADICTED]["count"], 1);
        assert_eq!(counts[CONTRADICTED]["verdict_capsule_ids"], json!(["v1"]));
        assert_eq!(counts[CORROBORATED]["count"], 1);
        assert_eq!(counts[CORROBORATED]["verdict_capsule_ids"], json!(["v2"]));
        assert_eq!(counts[INCONCLUSIVE]["count"], 0);
        assert_eq!(counts[NOT_COMPARABLE]["count"], 0);
    }
}
