//! `GET evidence-manifest`: what this node can be asked for (the evidence
//! request draft, "Discovery: the Manifest"; agent-action-capsule
//! `spec/interop-profile-v2.md` §11.4.2 and §11.4.3).
//!
//! It says what can be asked, never what exists: every value is a text string
//! or a sorted array of them, with no count, digest of evidence, anchor, time,
//! principal or card, and it is the same for every caller. The route's JSON is
//! the RFC 8785 form (the members and every array are written in order).
//!
//! **Where.** §11.4.2 puts it at `/.well-known/evidence-manifest` on the
//! origin of the HTTP binding. mesh-llm gives a plugin no origin-root route
//! (Mesh-LLM/mesh-llm#3536), so it is served under the plugin's own HTTP
//! namespace.
//!
//! **What is left out.** `bindings` names only the `evidence-request/1` mesh
//! stream (`mesh_evidence_bridge`); its frames are JSON, not yet the
//! deterministic CBOR of the draft's stream binding. The Nostr mailbox has no
//! binding token. Nothing answers an ask over HTTP, so there is no `http`
//! token and no `request_url`; no `mcp` or `a2a` carriage answers one either.
//! No `refusal_policy` (`not_authorized` and `policy_declined` are not one
//! uniform token) and no `retention` URI.

use std::sync::Arc;

use evidence_request::registry::SubjectForm;
use mesh_llm_plugin::{http, DeclarativePluginBuilder, PluginError};
use serde_json::{json, Value};

use crate::capsule_evidence::CapsuleState;
use crate::commitment::Policy;
use crate::evidence_routes::NoArgs;

/// The request drafts whose request map this node reads; `-03` adds
/// `checkpoint_range` and `history_card/2`.
const DRAFTS: [&str; 4] = [
    "draft-mih-agent-evidence-request-00",
    "draft-mih-agent-evidence-request-01",
    "draft-mih-agent-evidence-request-02",
    "draft-mih-agent-evidence-request-03",
];

/// The `evidence-request/1` mesh stream (`mesh_evidence_bridge`).
const BINDINGS: [&str; 1] = [crate::mesh_evidence_bridge::EVIDENCE_REQUEST_CHANNEL];

/// The manifest of a node that answers under `policy`.
pub(crate) fn manifest(policy: &Policy) -> Value {
    // The commitment's list, without the two names in it that are subjects.
    let mut derivations: Vec<&str> = policy
        .derivations()
        .into_iter()
        .filter(|d| {
            ![
                crate::commitment::CHECKPOINTS,
                crate::commitment::CHECKPOINT_RANGE,
            ]
            .contains(d)
        })
        .collect();
    derivations.sort_unstable();
    // The six forms of the profiles listed (so no `checkpoint_range`).
    // `checkpoints`, `full_history` and `correlation` are answered through a
    // derivation whatever the settings; a record body only while
    // `history_segments` is on; `range` never (`evidence_answer`).
    let mut subject_forms: Vec<&str> = [
        SubjectForm::Checkpoints,
        SubjectForm::Correlation,
        SubjectForm::FullHistory,
    ]
    .into_iter()
    .chain(
        (policy.history_segments != "off")
            .then_some([SubjectForm::Exchange, SubjectForm::Record])
            .into_iter()
            .flatten(),
    )
    .map(SubjectForm::token)
    .collect();
    subject_forms.sort_unstable();
    // Members in code point order: with these ASCII strings, the JCS form.
    json!({
        "bindings": BINDINGS,
        "derivations": derivations,
        "drafts": DRAFTS,
        "profiles": crate::evidence_artifact::ANSWERED_PROFILES,
        "subject_forms": subject_forms,
    })
}

/// [`manifest`] of this node as configured now: the policy its answers and
/// its commitment are under.
fn current(capsules: &CapsuleState) -> Result<Value, PluginError> {
    capsules
        .wait_ready()
        .map_err(|error| PluginError::internal(error.to_string()))?;
    let now = crate::evidence_answer::now_utc();
    Ok(manifest(&crate::commitment::effective_policy(
        capsules, &now, false,
    )))
}

/// `builder` with the `evidence-manifest` route declared.
pub fn with_route(
    builder: DeclarativePluginBuilder,
    capsules: Arc<CapsuleState>,
) -> DeclarativePluginBuilder {
    builder.http_item(
        http::get("/evidence-manifest")
            .binding_id("evidence_manifest_document")
            .description("What this node can be asked for: the evidence request manifest.")
            .input::<NoArgs>()
            .handle(move |_args, _context| {
                let capsules = capsules.clone();
                Box::pin(async move {
                    tokio::task::spawn_blocking(move || current(&capsules))
                        .await
                        .map_err(|error| {
                            PluginError::internal(format!(
                                "evidence manifest task did not complete: {error}"
                            ))
                        })?
                })
            }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service_history::{definition_digests, Revision};

    fn policy(set: &[(&str, &str)], revision: Option<Revision>) -> Policy {
        let mut policy = Policy::from_settings(|name| {
            set.iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| value.to_string())
        });
        policy.service_history = revision.is_some();
        if let Some(revision) = revision {
            policy.service_history_revision = revision;
        }
        policy
    }

    fn listed<'a>(manifest: &'a Value, member: &str) -> Vec<&'a str> {
        manifest[member]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect()
    }

    #[test]
    fn the_body_is_jcs_with_only_sorted_text_arrays() {
        let manifest = manifest(&policy(&[], Some(Revision::Three)));
        assert_eq!(
            serde_json::to_string(&manifest).unwrap(),
            evidence_request::jcs::to_string(&manifest).unwrap()
        );
        let members: Vec<&String> = manifest.as_object().unwrap().keys().collect();
        assert_eq!(
            members,
            [
                "bindings",
                "derivations",
                "drafts",
                "profiles",
                "subject_forms"
            ]
        );
        for member in members {
            let values = listed(&manifest, member);
            assert!(!values.is_empty(), "{member}");
            assert!(values.windows(2).all(|w| w[0] < w[1]), "{member}");
        }
        assert_eq!(listed(&manifest, "bindings"), ["evidence-request/1"]);
        assert_eq!(
            listed(&manifest, "subject_forms"),
            [
                "checkpoints",
                "correlation",
                "exchange",
                "full_history",
                "record"
            ]
        );
    }

    #[test]
    fn derivations_list_the_instance_the_key_serves_and_never_the_frozen_one() {
        for (served, other) in [
            (Revision::One, Revision::Three),
            (Revision::Three, Revision::One),
        ] {
            let manifest = manifest(&policy(&[], Some(served)));
            let derivations = listed(&manifest, "derivations");
            for d in ["history_card/1", "history_card/2"] {
                assert!(derivations.contains(&d), "{d}");
            }
            for d in definition_digests(served) {
                assert!(derivations.contains(&d), "{d}");
            }
            for d in definition_digests(other) {
                assert!(!derivations.contains(&d), "{d}");
            }
            for d in [
                crate::service_history::LEGACY_DIGEST_1,
                crate::service_history::LEGACY_DIGEST_2,
            ] {
                assert!(!derivations.contains(&d), "{d}");
            }
        }
        let none = manifest(&policy(&[], None));
        for d in definition_digests(Revision::One) {
            assert!(!listed(&none, "derivations").contains(&d), "{d}");
        }
    }

    #[test]
    fn a_switch_turned_off_takes_its_answers_out() {
        let on = manifest(&policy(&[], Some(Revision::Three)));
        let off = manifest(&policy(
            &[
                (crate::share_policy::ENV_SETTLEMENT_COUNT, "off"),
                (crate::share_policy::ENV_HISTORY_SEGMENTS, "off"),
            ],
            Some(Revision::Three),
        ));
        let count = crate::evidence_artifact::settlement_count::DEFINITION_DIGEST;
        assert!(listed(&on, "derivations").contains(&count));
        assert!(!listed(&off, "derivations").contains(&count));
        assert_eq!(
            listed(&off, "subject_forms"),
            ["checkpoints", "correlation", "full_history"]
        );
    }

    #[test]
    fn a_card_the_node_no_longer_answers_is_not_listed() {
        let mut outgrown = policy(&[], None);
        outgrown.history_card_1 = false;
        outgrown.checkpoints = false;
        let manifest = manifest(&outgrown);
        let derivations = listed(&manifest, "derivations");
        assert!(!derivations.contains(&"history_card/1"));
        assert!(derivations.contains(&"history_card/2"));
        // A card is still asked over `checkpoints`.
        assert!(listed(&manifest, "subject_forms").contains(&"checkpoints"));
    }

    #[test]
    fn the_route_is_declared_as_a_get() {
        use mesh_llm_plugin::{plugin_server_info, Plugin, PluginMetadata};
        let dir = tempfile::tempdir().unwrap();
        let capsules = Arc::new(CapsuleState::open(dir.path(), "node-under-test").unwrap());
        let builder = DeclarativePluginBuilder::new(PluginMetadata::new(
            "capsules",
            "0.0.0",
            plugin_server_info("capsules", "0.0.0", "t", "t", None::<String>),
        ));
        let declared = with_route(builder, capsules.clone())
            .build()
            .manifest()
            .unwrap();
        assert_eq!(declared.http_bindings.len(), 1);
        assert_eq!(declared.http_bindings[0].path, "/evidence-manifest");
        assert_eq!(
            declared.http_bindings[0].method,
            mesh_llm_plugin::proto::HttpMethod::Get as i32
        );
        assert_eq!(
            listed(&current(&capsules).unwrap(), "profiles"),
            ["evidence-interop/0", "evidence-interop/1"]
        );
    }
}
