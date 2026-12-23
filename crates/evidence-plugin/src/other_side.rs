//! `extensions["x-mesh-other-side-v1"]` on a receipt bundle
//! (Mesh-LLM/capsules-plugin#755): this node's own statement that the exchange
//! is Confirmed, naming the other side's record by id. Nothing else of that
//! record enters the bundle: it was shared with this node only (#524).
//!
//! Confirmed is the Exchanges page's rule (`recordVerdict` in
//! `web-ui/src/features/capsules/lib/exchange-row-state.ts`), decided here from
//! the record the other side sent this node, as held on disk. A condition that
//! cannot be established leaves the member out.

use std::path::Path;

use serde_json::{json, Value};

use crate::evidence_panes::{
    full_counterparty_node_id, held_pair, label_role, model_swapped, request_digest,
    response_digest, served_by,
};
use crate::record_push_receive::{is_lower_hex, record_id, signed_by, Signed};

pub const EXTENSION: &str = "x-mesh-other-side-v1";

/// Which side of the exchange the node holding the receipt was.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Holder {
    Payer,
    Provider,
}

/// Add the member to `bundle` when the exchange this node recorded as `own_id`
/// is Confirmed.
pub(crate) fn attach(bundle: &mut Value, ledger_dir: &Path, own_id: &str, holder: Holder) {
    let Some((mine, theirs)) = held_pair(ledger_dir, own_id) else {
        return;
    };
    let Some(their_record_id) = confirmed(&mine, &theirs, holder) else {
        return;
    };
    // The role is the holder's, not the other side's.
    let role = match holder {
        Holder::Payer => "payer",
        Holder::Provider => "provider",
    };
    bundle["extensions"][EXTENSION] = json!({
        "statement": "confirmed",
        "their_record_id": their_record_id,
        "role": role,
    });
}

/// The id of `theirs` when it confirms `mine`. The pairing already requires a
/// citing record of ours saying the door verified its signature.
fn confirmed<'a>(mine: &Value, theirs: &'a Value, holder: Holder) -> Option<&'a str> {
    let configured = crate::settings::var(crate::peer_keys::ENV_PEER_KEYS).ok();
    let announced = crate::peer_keys::announced::snapshot();
    let registry = crate::peer_keys::merged(configured.as_deref(), &announced);
    // Their record as held now: its content has its id and its signature holds.
    let id = record_id(theirs)?;
    let key = theirs["key_id"].as_str()?;
    let ml_dsa = crate::peer_keys::ml_dsa_keys_in(registry.as_deref());
    if signed_by(theirs, key, &ml_dsa) != Signed::Yes {
        return None;
    }
    // Both name the same serving node.
    if served_by(theirs) != Some(served_by(mine)?) {
        return None;
    }
    match holder {
        Holder::Payer => {
            // The door holds a record's named server to its signing key only
            // when the record says it served.
            let says_served = theirs
                .pointer("/model_attestation/compute_attestation/x-mesh-poc-v1/role")
                .and_then(Value::as_str)
                == Some("served");
            if label_role(mine) != "requested" || !says_served {
                return None;
            }
        }
        Holder::Provider => {
            // From the node that was served: signed with a key that node's own
            // host announced (#412).
            if !matches!(label_role(mine), "served" | "failed") {
                return None;
            }
            let requester = full_counterparty_node_id(mine)?;
            let bound =
                crate::peer_keys::key_bound_to(configured.as_deref(), &announced, &requester)?;
            let is_theirs = bound.eq_ignore_ascii_case(key)
                || crate::peer_keys::ml_dsa_keys_of(registry.as_deref(), &requester)
                    .iter()
                    .flat_map(|k| crate::peer_keys::entry_key_ids(&hex::encode(k)))
                    .any(|i| i == key);
            if !is_theirs {
                return None;
            }
        }
    }
    // Both digests are ours, and the model is not another one.
    let cites = |ours: Option<&str>, their: Option<&str>| {
        ours.is_some_and(|d| is_lower_hex(d, 64)) && ours == their
    };
    (cites(request_digest(mine), request_digest(theirs))
        && cites(response_digest(mine), response_digest(theirs))
        && !model_swapped(mine, theirs))
    .then_some(id)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::capsule_evidence::{CapsuleState, HostProvenance, ObservedHostExchange};
    use crate::deal_receipt::tests::{cut, seal_deal};
    use crate::lifecycle_channel::DispatchPath;
    use crate::settlement_legs::tests::{dirs, two_nodes, WALLET};

    const HOST_EXCHANGE: &str = "p-ex";

    /// One half: who served and asked, the answer's digest and the weights.
    struct Sealed<'a> {
        server: &'a str,
        requester: &'a str,
        answer: char,
        weights: char,
    }

    fn seal(state: &CapsuleState, path: DispatchPath, half: &Sealed<'_>) -> Value {
        let request = "c".repeat(64);
        let response = half.answer.to_string().repeat(64);
        state
            .emit_for_observed_host_exchange(&ObservedHostExchange {
                model: "m",
                exchange_id: Some(HOST_EXCHANGE),
                request_digest: Some(&request),
                response_digest: Some(&response),
                tool_calls_digest: None,
                reasoning_digest: None,
                usage: None,
                host_provenance: HostProvenance {
                    served_by_node_id: Some(half.server.into()),
                    requested_by_node_id: Some(half.requester.into()),
                    hostname: Some("a-secret-hostname".into()),
                    gpu: Some("a-secret-gpu".into()),
                    weights_digest: Some(half.weights.to_string().repeat(64)),
                    ..Default::default()
                },
                dispatch_path: path,
                nonce: Some("nonce-755"),
                peer_capsule_id: None,
                peer_capsule_id_provenance: None,
                twin_bracket_id: None,
                response_text_digest: None,
                failure: None,
            })
            .unwrap()
            .capsule
    }

    async fn hold(mine: &Arc<CapsuleState>, sender: &str, record: &Value) -> bool {
        let bytes = serde_json::to_vec(record).unwrap();
        crate::record_push_bridge::hold_asked_record(mine, sender, &bytes)
            .await
            .unwrap()
    }

    fn announce(peer: &str, state: &CapsuleState) {
        crate::peer_keys::announced::announce_for_test(
            peer,
            &crate::commitment::key_id(state.signing_key()),
        );
    }

    /// The node holding the receipt (`mine`), the other node (`theirs`) and
    /// both mesh node ids.
    struct Pair {
        _dirs: Vec<tempfile::TempDir>,
        holder: Holder,
        mine: Arc<CapsuleState>,
        theirs: CapsuleState,
        own_id: String,
        server: String,
        requester: String,
    }

    impl Pair {
        /// `tag` keeps the node ids unique: announced keys are process-wide.
        fn new(holder: Holder, tag: char) -> Self {
            let theirs_dir = tempfile::tempdir().unwrap();
            let theirs = CapsuleState::open(theirs_dir.path(), "their-node").unwrap();
            let server = format!("{tag}a").repeat(32);
            let requester = format!("{tag}b").repeat(32);
            let mut kept = vec![theirs_dir];
            let (mine, path) = match holder {
                Holder::Payer => {
                    let dir = tempfile::tempdir().unwrap();
                    let mine = CapsuleState::open(dir.path(), "my-node").unwrap();
                    announce(&server, &theirs);
                    kept.push(dir);
                    (mine, DispatchPath::RemoteMesh)
                }
                Holder::Provider => {
                    let (a, dir) = dirs();
                    let other = tempfile::tempdir().unwrap();
                    two_nodes(other.path(), dir.path(), WALLET);
                    let mine = CapsuleState::open(dir.path(), "provider-node").unwrap();
                    announce(&requester, &theirs);
                    kept.extend([a, dir, other]);
                    (mine, DispatchPath::TypedFrontend)
                }
            };
            let own = seal(
                &mine,
                path,
                &Sealed {
                    server: &server,
                    requester: &requester,
                    answer: 'd',
                    weights: '1',
                },
            );
            let own_id = own["capsule_id"].as_str().unwrap().to_string();
            if holder == Holder::Payer {
                seal_deal(&mine, &own_id, true);
            }
            Pair {
                _dirs: kept,
                holder,
                mine: Arc::new(mine),
                theirs,
                own_id,
                server,
                requester,
            }
        }

        fn their_half(&self, answer: char, weights: char) -> Value {
            let path = match self.holder {
                Holder::Payer => DispatchPath::TypedFrontend,
                Holder::Provider => DispatchPath::RemoteMesh,
            };
            let half = Sealed {
                server: &self.server,
                requester: &self.requester,
                answer,
                weights,
            };
            seal(&self.theirs, path, &half)
        }

        fn sender(&self) -> &str {
            match self.holder {
                Holder::Payer => &self.server,
                Holder::Provider => &self.requester,
            }
        }

        fn bundle(&self) -> Value {
            cut(&self.mine);
            let ledger = self.mine.ledger_dir();
            let key = crate::commitment::key_id(self.mine.signing_key());
            match self.holder {
                Holder::Payer => crate::deal_receipt::bundle(ledger, &key, &self.own_id)
                    .unwrap_or_else(|e| panic!("{e:?}")),
                Holder::Provider => crate::provider_receipt::bundle(ledger, &key, HOST_EXCHANGE)
                    .unwrap_or_else(|e| panic!("{e:?}")),
            }
        }

        fn member(&self) -> Option<Value> {
            self.bundle()["extensions"].get(EXTENSION).cloned()
        }

        fn store(&self) -> std::path::PathBuf {
            self.mine
                .ledger_dir()
                .join(crate::record_push_receive::RECEIVED_CAPSULES_FILENAME)
        }
    }

    async fn confirmed_is_named_and_nothing_else_of_theirs(holder: Holder, tag: char, role: &str) {
        let pair = Pair::new(holder, tag);
        assert_eq!(pair.member(), None, "no record of theirs");
        let theirs = pair.their_half('d', '1');
        assert!(hold(&pair.mine, pair.sender(), &theirs).await);
        let with = pair.bundle();
        assert_eq!(
            with["extensions"][EXTENSION],
            json!({
                "statement": "confirmed",
                "their_record_id": theirs["capsule_id"],
                "role": role,
            })
        );
        // A verifier that does not know the member passes the bundle.
        let checked = agent_action_capsule::bundle::verify_bundle_strict(
            &with,
            &agent_action_capsule::bundle::StrictOptions {
                require_signature: true,
                witness_directory: None,
                ..Default::default()
            },
        );
        for (name, claim) in checked.claims {
            let status = claim.status.as_str();
            assert!(
                status == "pass" || (name == "interval_coverage" && status == "withheld"),
                "{name}: {status}"
            );
        }
        // Without their record on disk the bundle is the same but for the
        // member: no other byte of theirs is in it.
        std::fs::remove_file(pair.store()).unwrap();
        let mut stripped = with.clone();
        stripped["extensions"]
            .as_object_mut()
            .unwrap()
            .remove(EXTENSION);
        assert_eq!(stripped, pair.bundle());
        let signature = theirs["signature"].as_str().unwrap();
        assert!(!with.to_string().contains(signature));
    }

    #[tokio::test]
    async fn a_confirmed_exchange_names_the_providers_record_on_the_payers_receipt() {
        confirmed_is_named_and_nothing_else_of_theirs(Holder::Payer, '1', "payer").await;
    }

    #[tokio::test]
    async fn a_confirmed_exchange_names_the_payers_record_on_the_providers_receipt() {
        confirmed_is_named_and_nothing_else_of_theirs(Holder::Provider, '2', "provider").await;
    }

    #[tokio::test]
    async fn a_contradicting_record_is_not_confirmed() {
        for (holder, tag) in [(Holder::Payer, '3'), (Holder::Provider, '4')] {
            let pair = Pair::new(holder, tag);
            let theirs = pair.their_half('e', '1');
            assert!(hold(&pair.mine, pair.sender(), &theirs).await);
            assert_eq!(pair.member(), None);
        }
    }

    /// The door takes a requester's record whatever model it names, so on the
    /// provider's receipt the rule itself must refuse it. On the payer's, the
    /// door already refuses it, so nothing is held.
    #[tokio::test]
    async fn a_record_naming_other_weights_is_not_confirmed() {
        for (holder, tag, held) in [(Holder::Provider, '5', true), (Holder::Payer, '9', false)] {
            let pair = Pair::new(holder, tag);
            let theirs = pair.their_half('d', '2');
            assert_eq!(hold(&pair.mine, pair.sender(), &theirs).await, held);
            assert_eq!(pair.member(), None);
        }
    }

    #[tokio::test]
    async fn a_record_signed_by_another_nodes_key_is_not_confirmed() {
        let pair = Pair::new(Holder::Provider, '6');
        let theirs = pair.their_half('d', '1');
        // The signer is announced, but as some other node: the door takes the
        // record, and the node this one served announced another key.
        let other_dir = tempfile::tempdir().unwrap();
        let other = CapsuleState::open(other_dir.path(), "other").unwrap();
        announce(&pair.requester, &other);
        let bystander = "6c".repeat(32);
        announce(&bystander, &pair.theirs);
        assert!(hold(&pair.mine, &bystander, &theirs).await);
        assert_eq!(pair.member(), None);
    }

    #[tokio::test]
    async fn a_held_record_that_no_longer_verifies_is_not_confirmed() {
        for (holder, tag) in [(Holder::Payer, '7'), (Holder::Provider, '8')] {
            let pair = Pair::new(holder, tag);
            let theirs = pair.their_half('d', '1');
            assert!(hold(&pair.mine, pair.sender(), &theirs).await);
            assert!(pair.member().is_some());
            let mut unsigned = theirs.clone();
            unsigned.as_object_mut().unwrap().remove("signature");
            let mut altered = theirs.clone();
            altered["timestamp"] = json!("2001-01-01T00:00:00Z");
            for bad in [unsigned, altered] {
                std::fs::write(pair.store(), format!("{bad}\n")).unwrap();
                assert_eq!(pair.member(), None, "{bad}");
            }
        }
    }
}
